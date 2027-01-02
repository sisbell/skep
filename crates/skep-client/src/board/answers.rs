//! The wire's read answers, decoded (wire.md §The response envelope).
//!
//! The module is the read-side counterpart of [`frames`](super::frames),
//! each answer shape this crate reads spelled once — a discovery's `addrs`,
//! the two list answers' entries ([`list_entries`], and [`sole_entry`] for
//! a list of one) and the readers of many addresses in few lists
//! ([`read_list`], [`link_values`], [`metadata_answers`], over a list
//! answer whose entries are parsed one at a time, [`ListAnswer`]), a
//! window's page of its links' values ([`link_value_page`]), a `read_link`
//! entry's slots (every start of one, [`link_slot_starts`], and whole
//! as spans with the
//! link's age, [`LinkValue`], with the two tests of where a stored slot
//! lies, [`LinkValue::to_at_or_under`] and [`LinkValue::typed_at_or_under`],
//! and [`ToFilter`] over the first), a `delivery`'s first value, a
//! `span_set`'s content extent ([`content_extent`]) and an `ispans` answer's
//! I-map, the count by
//! home's `homes`, the line read's `line_numbers` ([`line_numbers`]), the
//! retracted-links read's `links` window, a windowed
//! link read's `page` ([`link_page`]) and an `edition_claims`
//! answer's rows, a draft's merge marker off a `doc_metadata` entry for an
//! embedder ([`merge_marker`], the merge bridge lane), the time beside
//! either list answer's entry ([`testimony`]), and behind `search`, `merge`
//! and `tree` a `delivery`'s typed items, its values and the origin of its
//! first `withheld` item, a `doc_metadata` entry's terms and the stretches
//! its shot named, a page of what is shared with every account
//! ([`universal_page`]) and one of what an account has shared ([`issued_page`]), a head member's pair, a `compare` answer's pairs, a
//! `claims` answer's rows and an answer's `as_of`. Pure functions of a
//! document the caller already
//! holds: the dial stays the caller's — under its token or as a guest — and
//! with it what the death signal means. Two answers come in several
//! documents — an image past the board's ispan budget, and a compare whose
//! operands pass its operand budget — and the module reads each whole
//! through a dial its caller hands in ([`paged_image`], with
//! [`whole_image_read`] over a [`Board`]'s own two; [`paged_compare`]): the
//! pages followed, begun again where the board refuses a moved draft's, and
//! past [`PAGE_RESTARTS`] read at one position.
//!
//! **A list is answered whole, or said unread** (SP-14). An answer that is
//! not of its reader's kind, whose list is absent or no list, or one entry of
//! whose list does not read, is no answer: its reader says so, `None` where
//! it says nothing more, and never answers the entries that did read as a
//! shorter list, nor none of them as an empty one. An empty list is a list of
//! none. An address reads where it is one the wire writes ([`is_address`]),
//! however long its numbers, so where a caller of a list read here parses an
//! address and [`parse_address`] refuses it, the one thing it can be is an
//! address past what this client holds.
//!
//! The ack and refusal readers
//! (`acked_at`, `acked_addr`, [`Rejection`](super::Rejection)) and the
//! registry reads' decoding stay at `board`'s root, where `Board` itself
//! and the suites read them, and a caller reads an envelope member such as
//! `as_of` in place.

// Every reader but `first_atom` — the board term's — is in the acting half;
// the feature-free build decodes the board term alone.
#![cfg_attr(not(feature = "acting"), allow(dead_code))]

use std::ops::Range;

use serde_json::{json, Value};
use skep_address::{subtree_of, validate, Address, Nat, Span, Tumbler};

use super::{frames, Answer, AtAnswer, Board, Rejection, Token};
use crate::address::{is_address_text, parse_address};
use crate::dial::DialError;
use crate::halt::{Halt, Refused};

/// The most digits one component of an address carries (wire.md §Value
/// encodings, "a natural carries at most 4,096 digits, a tumbler's component
/// among them").
const COMPONENT_DIGITS: usize = 4096;

/// Returns whether `text` is an address the wire writes: its one spelling, in
/// the address grammar, whatever the size of its numbers.
///
/// [`parse_address`] takes 64 bits of a component, so an address of a longer
/// one is an address here and none there. The board hands out the numbers of
/// accounts, documents and links in turn, so nothing stands at such an
/// address unless a registrar chose a node's number that long; but any
/// account may write one into a link. It is no failed read: what another
/// account wrote in it is passed over by whoever reads for this one.
pub(crate) fn is_address(text: &str) -> bool {
    // Every number of 19 digits or fewer is within 64 bits.
    const HELD: usize = 19;
    if !is_address_text(text) || text.split('.').any(|number| number.len() > COMPONENT_DIGITS) {
        return false;
    }
    if text.split('.').all(|number| number.len() <= HELD) {
        return parse_address(text).is_some();
    }
    // The grammar tells a component by whether it is zero alone, and a number
    // with no leading zero that is longer than one digit is not.
    let shape: Vec<&str> = text.split('.').map(|number| if number.len() > HELD { "1" } else { number }).collect();
    parse_address(&shape.join(".")).is_some()
}

/// Returns a discovery's addresses — the `addrs` answer — in the order served.
///
/// A discovery is `find_links_*`, `find_docs_containing` or `show_origin`.
/// `None` where the document is no such answer, a rejection among them, or an
/// entry of its list is no address (the module's doc).
pub fn addrs(v: &Value) -> Option<Vec<&str>> {
    v["addrs"].as_array()?.iter().map(address).collect()
}

/// Returns the address a member spells, `None` where it spells none
/// ([`is_address`]).
fn address(member: &Value) -> Option<&str> {
    member.as_str().filter(|text| is_address(text))
}

/// Returns a list answer's entries, in the request's order (wire.md §The
/// response envelope): a `link_value` answer's `links`, a `doc_metadata`
/// answer's `docs`.
///
/// It is the one reader that tells the two list answers by their `resp`, so
/// every reader of an entry — [`link_value`], [`merge_marker`], `metadata`,
/// `published` and the slot readers — is handed one of these and checks no
/// `resp` of its own. `None` for a document that is no such answer, a
/// rejection of the whole request among them, or whose list is no array.
pub fn list_entries(v: &Value) -> Option<&[Value]> {
    let member = match v["resp"].as_str()? {
        "link_value" => "links",
        "doc_metadata" => "docs",
        _ => return None,
    };
    v[member].as_array().map(Vec::as_slice)
}

/// Returns the one entry of a list answer of one: what a read of the one
/// address answers — its link and the link's age, its metadata, or the
/// refusal that document's read answers, in its place
/// ([`Rejection::of_one`](super::Rejection::of_one)).
///
/// `None` where the document is no list answer ([`list_entries`]) or carries
/// other than one entry.
pub fn sole_entry(v: &Value) -> Option<&Value> {
    match list_entries(v)? {
        [one] => Some(one),
        _ => None,
    }
}

/// The member a list answer named `resp` carries its entries under: a
/// `link_value` answer's `links`, a `doc_metadata` answer's `docs`, and a
/// `link_value_page`'s `links`; `None` for every other answer.
fn list_member(resp: &str) -> Option<&'static str> {
    match resp {
        "link_value" | "link_value_page" => Some("links"),
        "doc_metadata" => Some("docs"),
        _ => None,
    }
}

/// One answer's document with its list set apart: the envelope a reader
/// tests, and the entries read one at a time.
///
/// A list answer is mostly its entries, and parsed whole it stands as a tree
/// of values many times its bytes. This form holds the answer's own bytes
/// and where each entry lies in them, and parses an entry when it is asked
/// for, so a reader that decodes entry by entry holds the bytes, one
/// entry's tree and what it decoded — never the whole tree
/// ([`ListAnswer::of`]). A document already parsed is taken the same way,
/// its entries moved out of it ([`ListAnswer::from`]), so one reader reads
/// both. An answer that is no list — a rejection of the whole request among
/// them — is its document alone, with no entries.
#[derive(Debug, Clone, PartialEq)]
pub struct ListAnswer {
    /// The answer's document: where it is a list answer, every member but
    /// the list, which stands empty.
    document: Value,
    entries: Entries,
}

/// A list answer's entries, as they are held.
#[derive(Debug, Clone, PartialEq)]
enum Entries {
    /// No list: the answer is its document.
    None,
    /// The entries of a document parsed whole, moved out of it.
    Parsed(Vec<Value>),
    /// The answer's bytes, and where each entry lies in them.
    Unparsed { body: Vec<u8>, at: Vec<Range<usize>> },
}

impl ListAnswer {
    /// Reads an answer's body, its entries left as bytes where it is a list
    /// answer.
    ///
    /// The envelope — every member but the list — is parsed at once, so a
    /// refusal, a `resp` and an `as_of` are read as they are off a document
    /// parsed whole. Each entry is parsed when it is read
    /// ([`ListAnswer::each`]), and an entry that is no JSON is that read's
    /// fault. A body that is no list answer, or that does not scan as one
    /// object, is parsed whole.
    ///
    /// # Errors
    ///
    /// The parse's error where the body is no JSON document.
    pub fn of(body: Vec<u8>) -> Result<ListAnswer, serde_json::Error> {
        Self::scanned(body).or_else(|body| serde_json::from_slice::<Value>(&body).map(ListAnswer::from))
    }

    /// Reads a body that scans as a list answer, its entries left as bytes;
    /// any other body is handed back, for its reader to parse whole.
    pub(crate) fn scanned(body: Vec<u8>) -> Result<ListAnswer, Vec<u8>> {
        match scan_list(&body) {
            Some((document, at)) => Ok(ListAnswer { document, entries: Entries::Unparsed { body, at } }),
            None => Err(body),
        }
    }

    /// Returns the answer's document: the whole answer where it is no list,
    /// and a list answer's every member but its list, which stands empty.
    pub fn document(&self) -> &Value {
        &self.document
    }

    /// Returns how many entries the answer lists, or `None` where it is no
    /// list answer.
    pub fn len(&self) -> Option<usize> {
        match &self.entries {
            Entries::None => None,
            Entries::Parsed(entries) => Some(entries.len()),
            Entries::Unparsed { at, .. } => Some(at.len()),
        }
    }

    /// Returns whether the answer is a list of no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }

    /// Hands `read` each entry in the answer's order, with its index.
    ///
    /// An entry held as bytes is parsed for the call and dropped after it,
    /// so the entries are never all held as trees.
    ///
    /// # Errors
    ///
    /// `read`'s own error, at the first entry it refuses; and `unreadable`,
    /// handed the entry's index, where an entry's bytes are no JSON.
    pub fn each<E>(&self, mut read: impl FnMut(usize, &Value) -> Result<(), E>, unreadable: impl Fn(usize) -> E) -> Result<(), E> {
        match &self.entries {
            Entries::None => Ok(()),
            Entries::Parsed(entries) => entries.iter().enumerate().try_for_each(|(index, entry)| read(index, entry)),
            Entries::Unparsed { body, at } => at.iter().enumerate().try_for_each(|(index, range)| {
                let entry: Value = serde_json::from_slice(&body[range.clone()]).map_err(|_| unreadable(index))?;
                read(index, &entry)
            }),
        }
    }
}

impl From<Value> for ListAnswer {
    /// Takes a document parsed whole, its entries moved out of it where it
    /// is a list answer.
    fn from(mut document: Value) -> ListAnswer {
        let member = document["resp"].as_str().and_then(list_member);
        let entries = match member.and_then(|member| document.get_mut(member)).and_then(Value::as_array_mut) {
            Some(list) => Entries::Parsed(std::mem::take(list)),
            None => Entries::None,
        };
        ListAnswer { document, entries }
    }
}

/// Scans `body` as a list answer: its envelope parsed, and the range of each
/// entry of its list.
///
/// `None` where the body is not one JSON object whose `resp` names a list
/// answer and whose list member is an array, or names either member twice
/// — the caller then parses it whole. The scan matches brackets and skips strings, and reads no number
/// and no escape: every part it sets apart is parsed by the JSON parser
/// before it is used, the envelope here and an entry when it is read.
fn scan_list(body: &[u8]) -> Option<(Value, Vec<Range<usize>>)> {
    let mut at = skip_space(body, 0);
    if body.get(at) != Some(&b'{') {
        return None;
    }
    at = skip_space(body, at + 1);
    // Each top-level member: its key and its value, as ranges.
    let mut members: Vec<(Range<usize>, Range<usize>)> = Vec::new();
    if body.get(at) == Some(&b'}') {
        at += 1;
    } else {
        loop {
            let key = at..skip_string(body, at)?;
            at = skip_space(body, key.end);
            if body.get(at) != Some(&b':') {
                return None;
            }
            at = skip_space(body, at + 1);
            let value = at..skip_value(body, at)?;
            at = skip_space(body, value.end);
            members.push((key, value));
            match body.get(at) {
                Some(b',') => at = skip_space(body, at + 1),
                Some(b'}') => {
                    at += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    if skip_space(body, at) != body.len() {
        return None;
    }
    let key_of = |range: &Range<usize>| serde_json::from_slice::<String>(&body[range.clone()]).ok();
    // A member named twice is read here as the whole parse reads it or not
    // at all: the body is left to that parse.
    let named = |name: &str| {
        let mut found = members.iter().enumerate().filter(|(_, (key, _))| key_of(key).as_deref() == Some(name));
        let first = found.next()?;
        found.next().is_none().then_some(first.0)
    };
    let resp = key_of(&members[named("resp")?].1)?;
    let member = list_member(&resp)?;
    let list = named(member)?;
    let entries = scan_array(body, members[list].1.clone())?;
    // The envelope: the document with its list empty.
    let mut envelope = Vec::with_capacity(256);
    envelope.push(b'{');
    for (index, (key, value)) in members.iter().enumerate() {
        if index > 0 {
            envelope.push(b',');
        }
        envelope.extend_from_slice(&body[key.clone()]);
        envelope.push(b':');
        envelope.extend_from_slice(if index == list { b"[]" } else { &body[value.clone()] });
    }
    envelope.push(b'}');
    Some((serde_json::from_slice(&envelope).ok()?, entries))
}

/// Returns the range of each element of the JSON array at `range`, or `None`
/// where the bytes there are no array.
fn scan_array(body: &[u8], range: Range<usize>) -> Option<Vec<Range<usize>>> {
    if body.get(range.start) != Some(&b'[') || range.end == 0 || body.get(range.end - 1) != Some(&b']') {
        return None;
    }
    let (mut at, end) = (skip_space(body, range.start + 1), range.end - 1);
    let mut elements = Vec::new();
    if at == end {
        return Some(elements);
    }
    loop {
        let element = at..skip_value(body, at)?;
        at = skip_space(body, element.end);
        elements.push(element);
        if at == end {
            return Some(elements);
        }
        if body.get(at) != Some(&b',') {
            return None;
        }
        at = skip_space(body, at + 1);
    }
}

/// Returns the first index at or past `at` that holds no JSON whitespace.
fn skip_space(body: &[u8], mut at: usize) -> usize {
    while matches!(body.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        at += 1;
    }
    at
}

/// Returns the index past the JSON string that opens at `at`, or `None`
/// where none opens there or it does not close.
fn skip_string(body: &[u8], at: usize) -> Option<usize> {
    if body.get(at) != Some(&b'"') {
        return None;
    }
    let mut at = at + 1;
    loop {
        match body.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
}

/// Returns the index past the JSON value that opens at `at`: a string, an
/// object or an array with its brackets matched and its strings skipped, or
/// a number or a literal up to the next separator. `None` where no value
/// opens there or its brackets do not close.
fn skip_value(body: &[u8], at: usize) -> Option<usize> {
    match body.get(at)? {
        b'"' => skip_string(body, at),
        b'{' | b'[' => {
            let (mut at, mut depth) = (at, 0usize);
            loop {
                match body.get(at)? {
                    b'"' => {
                        at = skip_string(body, at)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    _ => {}
                }
                at += 1;
            }
        }
        _ => {
            let end = body[at..].iter().position(|b| matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')).map_or(body.len(), |past| at + past);
            (end > at).then_some(end)
        }
    }
}

/// Why a read of many addresses came to no answer.
///
/// The readers of this module ([`read_list`] and those over it) are pure
/// over the dial their caller hands them, so each fault is handed back in
/// the terms of the read, and the caller maps it as it maps the same fault
/// of a list of one: a dial's error as it stands, a refusal with the
/// address it is about and the answer that carried it, an answer of another
/// shape with the frame that asked for it.
#[derive(Debug, Clone, PartialEq)]
pub enum ListFault<E> {
    /// The caller's dial failed: its own error, a list of one refused past
    /// the client's cap among them.
    Read(E),
    /// The board refused a list that could not be read as shorter ones: any
    /// refusal of a list of one, and every refusal but the list's own
    /// budget. `about` is the first address the refused list named, and
    /// `answer` the rejected document.
    Refused { about: String, rejection: Rejection, answer: Value },
    /// The answer to `frame` is no list of as many entries as the frame
    /// named, or one of its entries does not read. `answer` is the answer's
    /// document, its entries left out.
    Shape { frame: Value, answer: Value },
}

/// Returns whether `halt` is the dialer's refusal of an answer past its cap
/// ([`crate::dial::MAX_ANSWER_BYTES`]): the fault a read of many addresses
/// halves its list on ([`read_list`]).
pub fn answer_too_large(halt: &Halt) -> bool {
    matches!(halt, Halt::Dial(DialError::TooLarge { .. }))
}

/// Reads many addresses in as few lists as carry them, each entry handed to
/// `entry` in the addresses' order.
///
/// `frame` builds the list frame of a run of addresses —
/// [`frames::read_link`], [`frames::doc_metadata`] — and `read` dials one
/// frame and answers its document: the caller's own dial, under its token
/// or as a guest, with its own count of frames and its own word on the
/// death signal. The addresses go a wire list's worth a frame
/// ([`frames::MAX_WIRE_LIST`]), in order, and each entry of an answer is
/// handed to `entry` with the index of its address among `addresses`, in
/// that order: an entry is the read of its one address, so an address named
/// twice is read twice and a `null` stands in its own place.
///
/// **A refused list is read as its halves.** What a list's answer weighs is
/// not known before it is read. The board refuses a list whole
/// (`too_many_items`) where its answer would weigh more than a client reads
/// or its values carry more spans than a list may, and the dialer reads no
/// answer past its cap (`too_large` says which of `read`'s errors is that
/// one). A list refused either way is read again as its two halves, the
/// first half first, down to a list of one, whose refusal is the read's. No
/// entry of a refused list was handed over, so the order holds.
///
/// `read` may answer a document parsed whole or a [`ListAnswer`] read lean
/// ([`Board::op_list`]); the entries are read one at a time either way.
///
/// # Errors
///
/// [`ListFault::Read`] with `read`'s error; [`ListFault::Refused`] where the
/// board refuses a list that cannot be halved, or refuses one for any other
/// cause; [`ListFault::Shape`] where an answer is no list of as many entries
/// as its frame named, an entry is no JSON, or `entry` answers `false` for
/// one it cannot read.
pub fn read_list<S: AsRef<str>, A: Into<ListAnswer>, E>(
    addresses: &[S],
    frame: impl Fn(&[S]) -> Value,
    mut read: impl FnMut(&Value) -> Result<A, E>,
    too_large: impl Fn(&E) -> bool,
    mut entry: impl FnMut(usize, &Value, &Value) -> bool,
) -> Result<(), ListFault<E>> {
    // The lists still to read, the next one last: each with where it begins.
    let mut lists: Vec<(usize, &[S])> = addresses.chunks(frames::MAX_WIRE_LIST).enumerate().map(|(k, list)| (k * frames::MAX_WIRE_LIST, list)).rev().collect();
    while let Some((first, list)) = lists.pop() {
        let asked = frame(list);
        // The read's answer, or `None` where the list is to be read as its
        // halves: refused past the dialer's cap, or by the board's budget.
        let answer: Option<ListAnswer> = match read(&asked) {
            Err(error) if list.len() > 1 && too_large(&error) => None,
            Err(error) => return Err(ListFault::Read(error)),
            Ok(answer) => Some(answer.into()),
        };
        let answer = match answer {
            Some(answer) => match Rejection::of(answer.document()) {
                Some(rejection) if rejection.key() == "too_many_items" && list.len() > 1 => None,
                Some(rejection) => return Err(ListFault::Refused { about: list[0].as_ref().to_string(), rejection, answer: answer.document().clone() }),
                None => Some(answer),
            },
            None => None,
        };
        let Some(answer) = answer else {
            let (head, tail) = list.split_at(list.len() / 2);
            lists.push((first + head.len(), tail));
            lists.push((first, head));
            continue;
        };
        let shape = || ListFault::Shape { frame: asked.clone(), answer: answer.document().clone() };
        if answer.len() != Some(list.len()) {
            return Err(shape());
        }
        answer.each(|index, read| if entry(first + index, read, answer.document()) { Ok(()) } else { Err(shape()) }, |_| shape())?;
    }
    Ok(())
}

/// Reads the values of many links, in order: `None` in the place of an
/// address the board answers as no link the reader may read.
///
/// It is [`read_list`] over `read_link` frames, each entry decoded as a
/// list of one's is ([`link_value`]): an address named twice is read twice,
/// and a list the board or the dialer refuses is read as its halves.
///
/// # Errors
///
/// [`read_list`]'s, an entry whose slots do not read as three lists of
/// spans a [`ListFault::Shape`].
pub fn link_values<S: AsRef<str>, A: Into<ListAnswer>, E>(
    links: &[S],
    read: impl FnMut(&Value) -> Result<A, E>,
    too_large: impl Fn(&E) -> bool,
) -> Result<Vec<Option<LinkValue>>, ListFault<E>> {
    let mut values: Vec<Option<LinkValue>> = Vec::with_capacity(links.len());
    read_list(links, |list| frames::read_link(list), read, too_large, |_, entry, _| link_value(entry).map(|value| values.push(value)).is_some())?;
    Ok(values)
}

/// Reads the metadata of many documents, in order, each as the answer a
/// `doc_metadata` list of that one document gives.
///
/// It is [`read_list`] over `doc_metadata` frames. An entry is a document's
/// metadata or, in its place, the refusal a read of it alone answers, and
/// each comes back under the list's own `resp` and `as_of` as a list of one
/// — the document [`sole_entry`], [`Rejection::of_one`] and
/// [`Rejection::refused_one`] read — so a caller decides of each document
/// what it decides of the one it read alone.
///
/// # Errors
///
/// [`read_list`]'s.
pub fn metadata_answers<S: AsRef<str>, A: Into<ListAnswer>, E>(
    docs: &[S],
    read: impl FnMut(&Value) -> Result<A, E>,
    too_large: impl Fn(&E) -> bool,
) -> Result<Vec<Value>, ListFault<E>> {
    let mut answers: Vec<Value> = Vec::with_capacity(docs.len());
    read_list(docs, |list| frames::doc_metadata(list), read, too_large, |_, entry, envelope| {
        answers.push(json!({"resp": "doc_metadata", "as_of": envelope["as_of"], "docs": [entry]}));
        true
    })?;
    Ok(answers)
}

/// Returns the load refusal a list answer of one gives its one address in
/// that address's place, read at a past position: `history_busy`, or
/// `history_reclaimed` with its `floor` (wire.md §Reading history).
///
/// It is that position's refusal as a read of the one address met it, the
/// answer [`Board::op_at`] gives such a list; `None` for every other
/// document and entry.
pub(crate) fn sole_load_refusal(v: &Value) -> Option<AtAnswer> {
    let entry = sole_entry(v)?;
    match entry["code"].as_str()? {
        "history_busy" => Some(AtAnswer::Busy),
        "history_reclaimed" => Some(AtAnswer::HistoryReclaimed { floor: entry["floor"].as_u64() }),
        _ => None,
    }
}

/// What a `read_link` entry says of one slot of its link.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SlotStarts<'a> {
    /// The entry holds no link: `link: null`, the answer of an address no
    /// link stands at and of a link the reader may not read (wire.md §Links
    /// (raw reads)).
    NoLink,
    /// The start of every span of the slot, in the order served; none for an
    /// empty slot, the any-principal grant's `to` (PUB-5.8).
    Starts(Vec<&'a str>),
    /// The entry carries no `link`, or its link no such slot, the slot is no
    /// list, or a span of it names no start that is an address.
    Unread,
}

/// Returns the start of every span of a `read_link` entry's slot at `index`.
///
/// The entry is one of a `link_value` answer's ([`list_entries`]). The
/// read-back order is 0 from, 1 to, 2 type. A grant reader needs the whole
/// slot: a `to` naming two is a record of neither kind (PUB-5.15). So a slot
/// is never cut at a span that does not read ([`SlotStarts::Unread`]): of a
/// `to` of one such span nothing would be left, and an empty `to` is the
/// grant to every account.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn link_slot_starts(v: &Value, index: usize) -> SlotStarts<'_> {
    if v.get("link").is_some_and(Value::is_null) {
        return SlotStarts::NoLink;
    }
    let spans = v["link"]["slots"].get(index).and_then(Value::as_array);
    spans.and_then(|spans| spans.iter().map(|span| address(&span["start"])).collect()).map_or(SlotStarts::Unread, SlotStarts::Starts)
}

/// One span of a `read_link` answer's slot, as stored (wire.md §Value
/// encodings).
///
/// It is the span's `start` and `width` in their dotted spelling, kept
/// verbatim: [`LinkSpan::count`] reads a width that is one count at the
/// start's depth — a content I-span's, a unit span's — and [`LinkSpan::is_unit`]
/// whether it is the unit span at `start`, the address form's spelling of
/// one address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkSpan {
    /// The span's start, a dotted address.
    pub start: String,
    /// The span's width, a dotted displacement.
    pub width: String,
}

impl LinkSpan {
    /// Returns the width as a count where it is zeros then one natural at
    /// the start's depth — `0.0.0.0.0.0.0.5` under an eight-component start —
    /// and `None` for any other shape.
    pub fn count(&self) -> Option<u64> {
        let (starts, widths): (Vec<&str>, Vec<&str>) = (self.start.split('.').collect(), self.width.split('.').collect());
        if starts.len() != widths.len() || widths.len() < 2 {
            return None;
        }
        if widths[..widths.len() - 1].iter().any(|c| *c != "0") {
            return None;
        }
        natural(widths[widths.len() - 1])
    }

    /// Returns whether the span is the unit span at `start`.
    pub fn is_unit(&self) -> bool {
        self.count() == Some(1)
    }
}

/// A `read_link` answer's value: the three slots as spans, the link's age
/// and its state (wire.md §The response envelope, `link_value`).
///
/// The slots and `at` never change once a link is read. `retracted_at` is
/// the link's state as of the read that answered it: it moves once, from
/// `None` to a position, and never back, since a retraction is never
/// undone. So a value that names a position says so for good, and one that
/// names none says the link was active when it was read. It is the board's
/// own word on "already retracted" — the tombstone its plan reads — and a
/// reader decides that by this member, never by a search for links of the
/// retraction type aimed at the link: such a search answers a link typed by
/// an ancestor of that type as well, and misses a retraction that was
/// itself retracted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkValue {
    /// The `from` slot, in the order served.
    pub from: Vec<LinkSpan>,
    /// The `to` slot.
    pub to: Vec<LinkSpan>,
    /// The type slot.
    pub ty: Vec<LinkSpan>,
    /// The position of the commit that minted the link; `None` where the
    /// board serves `null` — a link a build before the position map minted.
    pub at: Option<u64>,
    /// The time of that commit, in milliseconds since the Unix epoch; `None`
    /// where the board serves `null`, having lost it.
    pub time: Option<u64>,
    /// The position of the link's earliest retraction, across every home
    /// that retracted it; `None` where the board serves `null` — an active
    /// link, or one whose every retraction a build before the position map
    /// minted.
    pub retracted_at: Option<u64>,
}

impl LinkValue {
    /// Returns the type slot's first address — the type a one-span slot
    /// names, which every exact-type test this crate makes reads.
    pub fn type_address(&self) -> Option<&str> {
        self.ty.first().map(|s| s.start.as_str())
    }

    /// Returns whether the stored type slot is EXACTLY the unit span at `ty`.
    ///
    /// It is the reader's own exact test (the link-sets design's wire-lane
    /// decision 9): the wire matches a type slot by overlap, so a query over
    /// a subtype answers its parent's links too, and a row is kept only
    /// where its stored slot is the one address.
    pub fn typed_exactly(&self, ty: &str) -> bool {
        self.ty.len() == 1 && self.ty[0].start == ty && self.ty[0].is_unit()
    }

    /// Returns whether the stored type slot is one span at or under `ty`.
    ///
    /// The wire matches a type slot by overlap, so a search by a type
    /// answers its subtypes' links, which lie under it, and also a link whose
    /// type slot only contains it — one typed by the registry document, or
    /// by the node. A row is kept only where its stored slot is one span
    /// inside `ty`'s subtree, by [`to_at_or_under`](Self::to_at_or_under)'s
    /// test of a span: the type asked, or types under it. A slot of two
    /// spans names more than a type and fails, as does a pair that is no
    /// span and a `ty` that is no address.
    pub fn typed_at_or_under(&self, ty: &str) -> bool {
        self.ty.len() == 1 && subtree_ends(ty).is_some_and(|sub| lies_within(&self.ty[0], &sub))
    }

    /// Returns whether the stored `to` is exactly `addr`'s unit span.
    ///
    /// One span, the address's own. The wire matches a `to` by overlap, so a search for an address also
    /// answers a link whose stored `to` only contains it, and one whose `to`
    /// lies beneath it. A record that names one link as its whole `to` — a
    /// retraction's target — is kept only where its stored slot is that one
    /// address, as [`typed_exactly`](Self::typed_exactly) keeps a type.
    pub fn to_exactly(&self, addr: &str) -> bool {
        self.to.len() == 1 && self.to[0].start == addr && self.to[0].is_unit()
    }

    /// Returns whether some span of the stored `to` lies at or under `addr`.
    ///
    /// A span lies at or under an address where it is inside that address's
    /// subtree: with `sub` the subtree's span (`skep_address::subtree_of`),
    /// `sub.start() <= span.start()` and `span.reach() <= sub.reach()`. The
    /// wire matches a `to` by overlap, so a search for an address also
    /// answers a link whose stored `to` only contains it — one naming the
    /// whole account, or the node — and this is the reader's own test of the
    /// stored slot (the mailbox design §5): the mail search's of a mailbox,
    /// the thread search's of a letter (§6). Every span of the slot is
    /// asked, so a `to` naming many addresses passes for each of them. It is
    /// never a prefix test of a span's start: a span that starts at `addr`
    /// and runs on past its subtree lies outside it. A pair that is no span
    /// — a start that is no address, a width that is no displacement the
    /// start admits — is passed over, and an `addr` that is no address
    /// answers false.
    pub fn to_at_or_under(&self, addr: &str) -> bool {
        subtree_ends(addr).is_some_and(|sub| self.to.iter().any(|span| lies_within(span, &sub)))
    }
}

/// Returns the two ends of an address's subtree: its span's start and reach.
///
/// `None` where `addr` is no address.
fn subtree_ends(addr: &str) -> Option<(Tumbler, Tumbler)> {
    let sub = subtree_of(parse_address(addr)?.tumbler());
    Some((sub.start().clone(), sub.reach()))
}

/// Returns whether a stored span lies inside the subtree `(start, reach)`.
///
/// The span's start is read as an address, as `parse_address` reads one,
/// its width as a displacement of dotted naturals, and the two as
/// `skep_address`'s `Span`. A pair that is no span — a start that is no
/// address, a width off its spelling, a zero width, a width acting deeper
/// than the start — answers false.
fn lies_within(span: &LinkSpan, (start, reach): &(Tumbler, Tumbler)) -> bool {
    let stored = || {
        let width = span.width.split('.').map(|c| natural(c).map(Nat::from)).collect::<Option<Vec<Nat>>>()?;
        Span::new(parse_address(&span.start)?.tumbler().clone(), Tumbler::new(width).ok()?).ok()
    };
    stored().is_some_and(|s| start <= s.start() && s.reach() <= *reach)
}

/// Which links of a `to` search a reader keeps.
///
/// The wire matches a `to` by overlap, so a search for an address answers
/// the links whose stored `to` lies at or under it and those whose stored
/// `to` only contains it. The filter is a value its caller passes and a
/// reading of a link's stored slot: it writes nothing, and a link it leaves
/// out can always be asked for, by [`ToFilter::Overlapping`] (the mailbox
/// design §5, §10). It reads the `to` slot alone; a reader holding a row to
/// a type asks [`LinkValue::typed_at_or_under`] beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ToFilter {
    /// Keeps a link where some span of its stored `to` lies at or under the
    /// address asked ([`LinkValue::to_at_or_under`]).
    #[default]
    AtOrUnder,
    /// Keeps every link the board answered, one whose stored `to` only
    /// contains the address among them.
    Overlapping,
}

impl ToFilter {
    /// Returns whether the filter keeps `link`, read for `addr`.
    ///
    /// `link` is one the board answered a search for `addr` with, so
    /// [`ToFilter::Overlapping`] keeps it untested.
    pub fn keeps(self, link: &LinkValue, addr: &str) -> bool {
        match self {
            ToFilter::AtOrUnder => link.to_at_or_under(addr),
            ToFilter::Overlapping => true,
        }
    }
}

/// Decodes one entry of a `read_link` answer ([`list_entries`]):
/// `Some(None)` for `link: null`, the absent address's answer (wire.md §The
/// read predicate), `Some(Some(value))` for a link — its slots, its `at`
/// and its `retracted_at`, each position `None` where the board serves
/// `null` — and `None` for an entry whose slots do not read as three lists
/// of spans.
pub fn link_value(v: &Value) -> Option<Option<LinkValue>> {
    if v["link"].is_null() {
        return Some(None);
    }
    let slots = v["link"]["slots"].as_array()?;
    if slots.len() != 3 {
        return None;
    }
    let slot = |index: usize| -> Option<Vec<LinkSpan>> {
        slots[index]
            .as_array()?
            .iter()
            .map(|s| Some(LinkSpan { start: s["start"].as_str()?.to_string(), width: s["width"].as_str()?.to_string() }))
            .collect()
    };
    Some(Some(LinkValue { from: slot(0)?, to: slot(1)?, ty: slot(2)?, at: v["at"].as_u64(), time: v["time"].as_u64(), retracted_at: v["retracted_at"].as_u64() }))
}

/// The board's price of a publication: a `publish_cost` answer (wire.md
/// §The response envelope).
///
/// The first six figures are the terms of the price the board refuses a
/// `publish` on ahead of its lock, each as the board counted it, and
/// `read_budget`, `entry_budget` and `byte_budget` the three budgets it
/// holds them to: the reads in all, the homes × the entries among them by
/// themselves, and the staged bytes. The
/// seventh, `units`, is the shot's re-insert as the store would stage it,
/// with the two budgets the store itself refuses a shot past
/// (`too_many_values`): `unit_budget` for the units and `position_budget`
/// for the distinct positions the draft-native ispans name, which the board
/// does not answer and a reader counts off its own request. They are read
/// here and summed nowhere but in [`PublishCost::reads`] and
/// [`PublishCost::entry_reads`], the total and the product the answer
/// leaves to its reader; no budget is known to this library but by this
/// answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishCost {
    /// The caller's link-holding homes.
    pub homes: u64,
    /// The `links`, `originals`, `read_with` and `supersede` entries.
    pub entries: u64,
    /// The re-window's steps.
    pub rewindow: u64,
    /// The twin fence's stabs, one per re-inserted ispan.
    pub fence: u64,
    /// The ispans placed by reference, one lookup of the shot's existence
    /// walk each: every ispan the shot does not re-insert.
    pub by_reference: u64,
    /// The bytes the commit would stage.
    pub staged_bytes: u64,
    /// The units the shot's re-insert would be staged as: an atom, or a
    /// whole run of single bytes, each two records — as far as the board
    /// counted them (wire.md, the `publish_cost` entry: nothing past the
    /// positions' budget, one past the units' budget, and what stands ahead
    /// of a position holding no value).
    pub units: u64,
    /// The budget the reads are held to.
    pub read_budget: u64,
    /// The budget `homes × entries`, the entries' reads over the homes, is
    /// held to by itself, inside the reads'.
    pub entry_budget: u64,
    /// The budget the staged bytes are held to.
    pub byte_budget: u64,
    /// The budget the store holds the units to.
    pub unit_budget: u64,
    /// The budget the store holds the distinct positions a shot's
    /// draft-native ispans name to.
    pub position_budget: u64,
}

impl PublishCost {
    /// Returns the entries' reads over the homes: `homes × entries`,
    /// saturating — the product the board holds to `entry_budget`.
    pub fn entry_reads(&self) -> u64 {
        self.homes.saturating_mul(self.entries)
    }

    /// Returns the in-lock reads:
    /// `homes × entries + rewindow + fence + by_reference`, saturating —
    /// the total the board holds to `read_budget`.
    pub fn reads(&self) -> u64 {
        self.entry_reads()
            .saturating_add(self.rewindow)
            .saturating_add(self.fence)
            .saturating_add(self.by_reference)
    }
}

/// Decodes a `publish_cost` answer; `None` for a document that is no
/// `publish_cost` answer or lacks one of its twelve figures as a
/// non-negative integer.
pub fn publish_cost(v: &Value) -> Option<PublishCost> {
    if v["resp"].as_str() != Some("publish_cost") {
        return None;
    }
    let figure = |member: &str| v[member].as_u64();
    Some(PublishCost {
        homes: figure("homes")?,
        entries: figure("entries")?,
        rewindow: figure("rewindow")?,
        fence: figure("fence")?,
        by_reference: figure("by_reference")?,
        staged_bytes: figure("staged_bytes")?,
        units: figure("units")?,
        read_budget: figure("read_budget")?,
        entry_budget: figure("entry_budget")?,
        byte_budget: figure("byte_budget")?,
        unit_budget: figure("unit_budget")?,
        position_budget: figure("position_budget")?,
    })
}

/// One row of a `count_v_by_home` answer (wire.md §The response envelope,
/// `homes`): a home and how many of its distinct active links touch the
/// region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeCount {
    /// The home: a document or a version member.
    pub home: String,
    /// Its distinct active links touching the region.
    pub n: u64,
}

/// Decodes a `homes` answer: the rows in the order served and `exhausted`.
///
/// `None` for a document that is no such answer, or a row missing a member.
pub fn homes(v: &Value) -> Option<(Vec<HomeCount>, bool)> {
    if v["resp"].as_str() != Some("homes") {
        return None;
    }
    let rows = v["homes"].as_array()?.iter().map(|r| Some(HomeCount { home: r["home"].as_str()?.to_string(), n: r["n"].as_u64()? })).collect::<Option<Vec<_>>>()?;
    Some((rows, v["exhausted"].as_bool()?))
}

/// One number of a `line_numbers` answer, with its flag.
///
/// `masked` is true where an ispan the reader may not read lies at or before
/// what `number` numbers — anywhere in the document, for the line count —
/// and the board counted no line break of it (wire.md §Content & provenance
/// reads): a flagged number is the reader's own count, never a name another
/// reader shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flagged {
    /// The number answered.
    pub number: u64,
    /// Whether a withheld ispan lies at or before what `number` numbers.
    pub masked: bool,
}

/// A `line_numbers` answer (wire.md §The response envelope, `line_numbers`).
///
/// The two lists answer the request's entry for entry, in request order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineNumbers {
    /// The line each position asked lies on, counted from one.
    pub positions: Vec<Flagged>,
    /// The content ordinal each line asked starts at.
    ///
    /// `None` where the board served `null`: the number names no line.
    pub lines: Vec<Option<Flagged>>,
    /// The document's line count.
    pub count: Flagged,
}

/// Decodes a `line_numbers` answer.
///
/// `None` for a document that is no such answer, an item missing a member, a
/// number that is no natural within `u64`, or a start outside the content
/// subspace.
pub fn line_numbers(v: &Value) -> Option<LineNumbers> {
    if v["resp"].as_str() != Some("line_numbers") {
        return None;
    }
    let flagged = |item: &Value, number: &Value| Some(Flagged { number: natural(number.as_str()?)?, masked: item["masked"].as_bool()? });
    let start = |item: &Value| {
        let at = &item["start"];
        (at["subspace"].as_str() == Some("1")).then(|| flagged(item, &at["ordinal"])).flatten()
    };
    let positions = v["positions"].as_array()?.iter().map(|item| flagged(item, &item["line"]));
    let lines = v["lines"].as_array()?.iter().map(|item| if item.is_null() { Some(None) } else { start(item).map(Some) });
    Some(LineNumbers { positions: positions.collect::<Option<_>>()?, lines: lines.collect::<Option<_>>()?, count: flagged(&v["count"], &v["count"]["n"])? })
}

/// One row of a `find_links_v_history` answer (wire.md §The response
/// envelope, `links`): the link, the position that minted it and the
/// position of its earliest retraction, `None` where the board serves
/// `null` — active, or before the position map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    /// The link.
    pub a: String,
    /// The position of the commit that minted it.
    pub at: Option<u64>,
    /// The position of its earliest retraction; `None` where active.
    pub retracted_at: Option<u64>,
}

/// One window of the retracted-links read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    /// The rows, in ascending address order past the cursor.
    pub links: Vec<HistoryRow>,
    /// The continuation cursor.
    pub next: Option<String>,
    /// Whether the window is terminal.
    pub exhausted: bool,
}

/// Decodes a `links` answer — the retracted-links read's window.
///
/// `None` for a document that is no such answer, or a row missing its link.
pub fn history(v: &Value) -> Option<History> {
    if v["resp"].as_str() != Some("links") {
        return None;
    }
    let links = v["links"]
        .as_array()?
        .iter()
        .map(|r| Some(HistoryRow { a: r["a"].as_str()?.to_string(), at: r["at"].as_u64(), retracted_at: r["retracted_at"].as_u64() }))
        .collect::<Option<Vec<_>>>()?;
    Some(History { links, next: v["next"].as_str().map(str::to_string), exhausted: v["exhausted"].as_bool()? })
}

/// One page of a windowed link read (wire.md §The response envelope, `page`).
///
/// It is the `window` of a `window_ftt` answer, its members under the
/// wire's names. A read is drained by asking each next page past this one's
/// `next`, until a page answers `exhausted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPage {
    /// The links, in ascending address order strictly past the cursor.
    pub batch: Vec<String>,
    /// The cursor the next page is asked past.
    ///
    /// It is the batch's last address, or, where the batch is empty, the
    /// cursor this page was asked past: `None` at the start of a read.
    pub next: Option<String>,
    /// Whether the window is terminal: it holds fewer links than were asked.
    pub exhausted: bool,
}

/// Decodes a `page` answer — one window of a windowed link read.
///
/// `None` for a document that is no such answer, a batch entry that is no
/// address, or a window without its `exhausted`: a page read shorter would
/// pass a link over in silence (the module's doc). `next` is the answer's own
/// member and never read off the batch: an empty window past a cursor carries
/// that cursor, and one at the start carries none.
pub fn link_page(v: &Value) -> Option<LinkPage> {
    if v["resp"].as_str() != Some("page") {
        return None;
    }
    let window = &v["window"];
    let batch = window["batch"].as_array()?.iter().map(|a| address(a).map(str::to_string)).collect::<Option<Vec<_>>>()?;
    Some(LinkPage { batch, next: window["next"].as_str().map(str::to_string), exhausted: window["exhausted"].as_bool()? })
}

/// One page of a window's links' values (wire.md §The response envelope,
/// `link_value_page`): the answer of a `window_ftt` or a `window_v` asked
/// `"values": true` ([`frames::window_four_values`]).
///
/// Each row is a link's address with its value, in ascending address order
/// strictly past the cursor — what a `read_link` of that address answers
/// the same reader at the page's position, less its time. A window answers
/// the links that stand alone, so a row's `retracted_at` is `None`: the
/// link was active when the page was read. A link homed where the reader
/// may not read is no row, so the rows' count tells nothing of the links
/// left out.
///
/// **`exhausted` is said by the page, never told by its rows' count.** The
/// board ends a page before the row that would take it past a bound — its
/// rows, its spans or what an answer may weigh — and says `exhausted:
/// false` there, so a page shorter than the `n` asked is the last page only
/// where it says so. A read is drained by asking each next page past this
/// one's `next` until a page answers `exhausted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkValuePage {
    /// The page's rows: each link's address and its value.
    pub links: Vec<(String, LinkValue)>,
    /// The cursor the next page is asked past: the last row's address, or,
    /// where the page holds no row, the cursor this page was asked past.
    pub next: Option<String>,
    /// Whether the read ran out of links: the terminal signal.
    pub exhausted: bool,
}

/// Decodes a `link_value_page` answer — one page of a window's links'
/// values.
///
/// `None` for a document that is no such answer, a page without its
/// `exhausted`, and a row that is no address beside a link's value: a row's
/// `link` is never `null` on this wire, so a row that carries none is a
/// malformed page and never an absent link.
pub fn link_value_page(v: &Value) -> Option<LinkValuePage> {
    if v["resp"].as_str() != Some("link_value_page") {
        return None;
    }
    let links = v["links"].as_array()?.iter().map(link_value_row).collect::<Option<Vec<_>>>()?;
    Some(LinkValuePage { links, next: v["next"].as_str().map(str::to_string), exhausted: v["exhausted"].as_bool()? })
}

/// Decodes a `link_value_page` answer read as a list answer
/// ([`Board::op_list`]), each row parsed as it is decoded and dropped after:
/// [`link_value_page`] for a page whose rows were left as bytes, so a page
/// near what an answer may weigh is never held as one tree.
///
/// `None` as [`link_value_page`] answers it.
pub fn link_value_page_listed(answer: &ListAnswer) -> Option<LinkValuePage> {
    let v = answer.document();
    if v["resp"].as_str() != Some("link_value_page") {
        return None;
    }
    let mut links = Vec::with_capacity(answer.len()?);
    answer.each(|_, row| link_value_row(row).map(|row| links.push(row)).ok_or(()), |_| ()).ok()?;
    Some(LinkValuePage { links, next: v["next"].as_str().map(str::to_string), exhausted: v["exhausted"].as_bool()? })
}

/// Decodes one row of a `link_value_page` answer: the link's address and
/// its value. `None` for a row without its address, or whose `link` is
/// `null` or does not read.
pub fn link_value_row(row: &Value) -> Option<(String, LinkValue)> {
    Some((row["a"].as_str()?.to_string(), link_value(row)??))
}

/// One row of an `edition_claims` answer (wire.md §The response envelope):
/// a claim of the edition class, its home the edition, the endset its `to`
/// denotes and whether the home has retracted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditionClaim {
    /// The claim link's address.
    pub claim: String,
    /// The edition the claim is homed in.
    pub home: String,
    /// The endset the claim's `to` denotes.
    pub to: Vec<LinkSpan>,
    /// `false` where the home has retracted it.
    pub active: bool,
}

/// Decodes an `edition_claims` answer's rows in the order served.
///
/// `None` for a document that is no such answer, and where a row of it does
/// not read: one without its claim, its home or a span of its `to`, or whose
/// `active` is present and no boolean. An absent `active` is true.
pub fn edition_claims(v: &Value) -> Option<Vec<EditionClaim>> {
    if v["resp"].as_str() != Some("edition_claims") {
        return None;
    }
    let row = |row: &Value| {
        let to = row["to"].as_array()?.iter().map(|s| Some(LinkSpan { start: s["start"].as_str()?.to_string(), width: s["width"].as_str()?.to_string() })).collect::<Option<Vec<_>>>()?;
        Some(EditionClaim { claim: address(&row["claim"])?.to_string(), home: address(&row["home"])?.to_string(), to, active: active(row)? })
    };
    v["claims"].as_array()?.iter().map(row).collect()
}

/// Returns whether a claim's row says it is active: an absent member says it
/// is, and one that is no boolean says nothing, `None`.
fn active(row: &Value) -> Option<bool> {
    row.get("active").map_or(Some(true), Value::as_bool)
}

/// Returns a `delivery`'s first item as the one composite value a record is.
///
/// The value (wire.md §Content values) is an `atom` item's text, or an
/// `atom_hex` item's bytes. `None` for any other item — a `content` or
/// `hex` item is a run of per-byte values and never a record's text, a
/// `ref` a link position, a `withheld` item a value the reader may not read
/// — and for a document that is no delivery, holds no item, or whose
/// `atom_hex` does not decode.
pub(crate) fn first_atom(v: &Value) -> Option<Vec<u8>> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let item = v["items"].as_array()?.first()?;
    if let Some(text) = item["atom"].as_str() {
        return Some(text.as_bytes().to_vec());
    }
    crate::hex::decode(item["atom_hex"].as_str()?)
}

/// Returns the composite value at each of a `delivery`'s `positions`, in
/// order: a record's bytes where an `atom` or `atom_hex` item stands at the
/// position, `None` at a position of any other item.
///
/// It is [`first_atom`] for a read of many positions, a spec of width one
/// apiece: an item holds one position where it is an atom, and as many as
/// it carries otherwise — a `content` item's bytes or a `hex` run's, one a
/// position, which the board may join across specs; a `withheld` item's
/// width; any other kind's `width`, one where it carries none, a composite
/// value given by its length among them, whose bytes were not asked — so each
/// position's item is found whatever the board joined. An `atom_hex` that
/// does not decode is `None` at its position, as [`first_atom`] reads it.
///
/// `None` for a document that is no delivery, and for one whose items do
/// not hold exactly `positions` positions: no position of it can be told
/// from another's.
pub(crate) fn delivery_atoms_at(v: &Value, positions: usize) -> Option<Vec<Option<Vec<u8>>>> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let mut atoms: Vec<Option<Vec<u8>>> = Vec::with_capacity(positions);
    for item in v["items"].as_array()? {
        let width = if let Some(text) = item["atom"].as_str() {
            atoms.push(Some(text.as_bytes().to_vec()));
            0
        } else if let Some(hex) = item["atom_hex"].as_str() {
            atoms.push(crate::hex::decode(hex));
            0
        } else if let Some(text) = item["content"].as_str() {
            text.len()
        } else if let Some(hex) = item["hex"].as_str() {
            hex.len() / 2
        } else if let Some(withheld) = item.get("withheld") {
            withheld["width"].as_str().and_then(|w| w.parse().ok())?
        } else {
            usize::try_from(other_kinds_width(item)).ok()?
        };
        // Held to the positions asked before a width is taken at its word.
        if width > positions - atoms.len().min(positions) {
            return None;
        }
        atoms.extend(std::iter::repeat_n(None, width));
    }
    (atoms.len() == positions).then_some(atoms)
}

/// Returns how many positions an item of no kind read by name holds.
///
/// A kind that holds positions carries its width inside the kind, where the
/// `withheld` item carries its own (wire.md §Content values), so a client
/// that does not know the kind keeps the item in its place and its count of
/// positions runs on. One that carries no width holds one position.
fn other_kinds_width(item: &Value) -> u64 {
    item.as_object().into_iter().flat_map(serde_json::Map::values).find_map(|kind| kind["width"].as_str()?.parse().ok()).unwrap_or(1)
}

/// One item of a `delivery`, as the wire types it (wire.md §Value encodings).
///
/// It comes before the search index's own typing: a `content` item's bytes
/// or a `hex` run's, a composite value at one position, a `withheld` ispan
/// at its width with its origin, and an item kind this crate does not know,
/// kept at the width it carries by the wire's forward rule.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Delivered {
    /// One `content` item's UTF-8 bytes, or a `hex` run's bytes.
    ///
    /// The bytes are one per position.
    Text(Vec<u8>),
    /// An `atom`, an `atom_hex`, or a `long_value`, which gives the value by
    /// its length: one position, a composite value.
    Atom,
    /// A `withheld` ispan: `width` positions, the origin document's address.
    Withheld { origin: String, width: u64 },
    /// A kind this crate does not know, at the width it carries.
    ///
    /// The width is 1 where it carries none.
    Unknown { width: u64 },
}

/// Returns a `delivery`'s items in order with its `as_of`.
///
/// It is the feed consumer's read of a document's content (wire.md §The
/// response envelope), each item typed as [`Delivered`]; `None` for a
/// document that is no delivery or carries no `as_of`, or one whose `hex`
/// run or `withheld` item does not parse.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn delivery(v: &Value) -> Option<(Vec<Delivered>, u64)> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let as_of = v["as_of"].as_u64()?;
    let mut items = Vec::new();
    for item in v["items"].as_array()? {
        let typed = if let Some(text) = item["content"].as_str() {
            Delivered::Text(text.as_bytes().to_vec())
        } else if let Some(hex) = item["hex"].as_str() {
            Delivered::Text(crate::hex::decode(hex)?)
        } else if ["atom", "atom_hex", "long_value"].iter().any(|kind| item.get(kind).is_some()) {
            Delivered::Atom
        } else if let Some(w) = item.get("withheld") {
            let width = w["width"].as_str().and_then(|w| w.parse().ok())?;
            Delivered::Withheld { origin: w["origin"].as_str()?.to_string(), width }
        } else {
            Delivered::Unknown { width: other_kinds_width(item) }
        };
        items.push(typed);
    }
    Some((items, as_of))
}

/// Returns a `doc_metadata` entry's `published` bit (wire.md §Namespace).
///
/// The entry is one of a `doc_metadata` answer's ([`list_entries`]). `None`
/// for an entry without the bit — a refused document's among them.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn published(v: &Value) -> Option<bool> {
    v["published"].as_bool()
}

/// One row of a `universal_grants` answer: an address, and who shared it with
/// every account.
pub(crate) type UniversalRow = (Address, Vec<Address>);

/// One page of a `universal_grants` read.
///
/// Its addresses are as the board spells them, however long a number of one
/// is ([`is_address`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UniversalPage {
    /// The rows, in address order, past the cursor asked.
    pub(crate) rows: Vec<UniversalRow>,
    /// The address the next page is asked past; `None` on the last.
    pub(crate) next: Option<Address>,
}

/// Decodes the page of a `universal_grants` answer that was asked past `past`
/// (wire.md §Grants).
///
/// `None` for a document that is no such answer, and where anything of it does
/// not read: a row whose prefix or one of whose issuers is no address; a row
/// out of its order, or at or before the cursor; a page that does not say
/// whether it is the last; and one that is not and does not say where the next
/// one begins, past every row it gives and past the cursor, so that a read by
/// pages always gets on.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn universal_page(v: &Value, past: Option<&Address>) -> Option<UniversalPage> {
    let rows = universal_rows(v, past)?;
    let last = rows.last().map(|(prefix, _)| prefix);
    let next = next_past(v, past, last)?;
    Some(UniversalPage { rows, next })
}

/// Decodes the answer to a `universal_grants` that named no page: the rows, all
/// of them. `None` where it does not read, as a page's rows do not
/// ([`universal_page`]), and for one that says that there is more.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn universal_whole(v: &Value) -> Option<Vec<UniversalRow>> {
    let is_whole = v.get("exhausted").is_none_or(|last| *last == Value::Bool(true));
    universal_rows(v, None).filter(|_| is_whole)
}

/// Returns the rows of a `universal_grants` answer, each past the one before it
/// and the first past `past`.
fn universal_rows(v: &Value, past: Option<&Address>) -> Option<Vec<UniversalRow>> {
    if v["resp"].as_str() != Some("universal_grants") {
        return None;
    }
    let long = |member: &Value| long_address(member.as_str()?);
    let mut rows: Vec<UniversalRow> = Vec::new();
    for row in v["rows"].as_array()? {
        let prefix = long(&row["prefix"])?;
        if rows.last().map(|(prefix, _)| prefix).or(past).is_some_and(|reached| prefix <= *reached) {
            return None;
        }
        rows.push((prefix, row["issuers"].as_array()?.iter().map(long).collect::<Option<_>>()?));
    }
    Some(rows)
}

/// Returns where the page after `v` begins, `Some(None)` where `v` is the last.
///
/// `None` where the page does not say whether it is the last, and where it is
/// not and its `next` is not past `past`, where it was asked, or before `last`,
/// the last row it gives.
fn next_past(v: &Value, past: Option<&Address>, last: Option<&Address>) -> Option<Option<Address>> {
    if v["exhausted"].as_bool()? {
        return Some(None);
    }
    let next = long_address(v["next"].as_str()?)?;
    let gets_on = past.is_none_or(|past| next > *past) && last.is_none_or(|last| next >= *last);
    gets_on.then_some(Some(next))
}

/// What the board makes of one grant (wire.md §The response envelope,
/// `issued_grants`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IssuedState {
    /// `stands`.
    Stands,
    /// `taken_back`, by this record.
    TakenBack(Address),
    /// `counts_for_nothing`.
    CountsForNothing,
}

/// One grant as an `issued_grants` answer gives it.
///
/// Its addresses are as the board spells them, however long a number of one
/// is ([`is_address`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuedRow {
    pub(crate) at: Address,
    pub(crate) prefix: Address,
    /// What of the prefix the grant reaches, where that is less than all.
    pub(crate) opens: Option<Address>,
    /// The one reader; `None` is every account.
    pub(crate) grantee: Option<Address>,
    pub(crate) replaces: Option<Address>,
    pub(crate) state: IssuedState,
}

/// One page of an `issued_grants` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuedPage {
    /// The grants, in address order, past the cursor asked.
    pub(crate) rows: Vec<IssuedRow>,
    /// The address the next page is asked past; `None` on the last.
    pub(crate) next: Option<Address>,
}

/// Decodes the page of an `issued_grants` answer that was asked past `past`.
///
/// `None` for a document that is no such answer, and where anything of it does
/// not read: a row with a member missing, `grantee` above all, since none
/// there would read as every account; a state this client does not know; a row
/// out of its order, or at or before the cursor; and a page that is not the
/// last and does not say where the next one begins, past every row it gives
/// and past the cursor, so that a read by pages always gets on.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn issued_page(v: &Value, past: Option<&Address>) -> Option<IssuedPage> {
    if v["resp"].as_str() != Some("issued_grants") {
        return None;
    }
    let long = |member: &Value| long_address(member.as_str()?);
    let maybe = |row: &Value, name: &str| match row.get(name)? {
        Value::Null => Some(None),
        member => long(member).map(Some),
    };
    let mut reached = past.cloned();
    let mut rows = Vec::new();
    for row in v["rows"].as_array()? {
        let at = long(&row["at"]).filter(|at| reached.as_ref().is_none_or(|reached| at > reached))?;
        reached = Some(at.clone());
        let by = maybe(row, "taken_back_by")?;
        let state = match (row["state"].as_str()?, by) {
            ("stands", None) => IssuedState::Stands,
            ("taken_back", Some(by)) => IssuedState::TakenBack(by),
            ("counts_for_nothing", None) => IssuedState::CountsForNothing,
            _ => return None,
        };
        rows.push(IssuedRow { at, prefix: long(&row["prefix"])?, opens: maybe(row, "opens")?, grantee: maybe(row, "grantee")?, replaces: maybe(row, "replaces")?, state });
    }
    let next = next_past(v, past, rows.last().map(|last| &last.at))?;
    Some(IssuedPage { rows, next })
}

/// Returns the address `text` spells, its numbers of any size the wire writes
/// ([`is_address`]), where [`parse_address`] takes 64 bits of each.
fn long_address(text: &str) -> Option<Address> {
    if !is_address(text) {
        return None;
    }
    let numbers: Option<Vec<Nat>> = text.split('.').map(|number| number.parse().ok()).collect();
    validate(Tumbler::new(numbers?).ok()?).ok()
}

/// Returns the `(position, chain)` pair a `skep-head` record names.
///
/// It is read off the delivery of a head member's first atom (wire.md §The
/// other endpoints) — the pair an `H.k` names, re-read byte-equal at the
/// resume (`search.md` §5.4); `None` where the delivery holds no such
/// record.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn head_pair(v: &Value) -> Option<(u64, [u8; 32])> {
    let bytes = first_atom(v)?;
    let rec: Value = serde_json::from_slice(&bytes).ok()?;
    if rec["type"].as_str() != Some("skep-head") {
        return None;
    }
    Some((rec["position"].as_u64()?, rec["chain"].as_str().and_then(crate::hex::decode32)?))
}

/// One pair of a `compare` answer (wire.md §The response envelope).
///
/// It is a shared ispan of `width` positions at content ordinal `u1` in `d1`
/// and `u2` in `d2` — the jump's landing rule reads these (`search.md`
/// §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correspondence {
    /// The first operand's document.
    pub d1: String,
    /// The second operand's document.
    pub d2: String,
    /// The ispan's first content ordinal in `d1`.
    pub u1: u64,
    /// The ispan's first content ordinal in `d2`.
    pub u2: u64,
    /// The ispan's positions.
    pub width: u64,
}

/// Returns a `compare` answer's pairs, in the order served.
///
/// Each is over the content subspace; `None` for a document that is no such
/// answer — a short page among them, `compare_page`, which is never read as
/// the report it begins ([`paged_compare`] reads the pages) — or one whose
/// pair names another subspace or does not parse ([`pair_key`], the one
/// reading of a pair, which the pages' merge sorts by too) — the landing
/// rule reads a whole answer or none.
#[cfg_attr(not(feature = "search"), allow(dead_code))]
pub(crate) fn compare_pairs(v: &Value) -> Option<Vec<Correspondence>> {
    if v["resp"].as_str() != Some("compare") {
        return None;
    }
    v["pairs"]
        .as_array()?
        .iter()
        .map(|pair| {
            let ((_, s1, u1), (_, s2, u2), width) = pair_key(pair)?;
            (s1 == 1 && s2 == 1).then(|| Some(Correspondence { d1: pair["d1"].as_str()?.to_string(), d2: pair["d2"].as_str()?.to_string(), u1, u2, width }))?
        })
        .collect()
}

/// One foot of a `compare` pair as the report orders it: its document's
/// address, component by component, then its subspace and its ordinal.
type Foot = (Vec<u64>, u64, u64);

/// A `compare` pair beside its key ([`pair_key`]): what the pages' merge
/// sorts.
type Keyed = ((Foot, Foot, u64), Value);

/// Returns a `compare` pair's key in the report's one order: its first
/// foot, its second, and its width — the pair's five members, addresses in
/// tumbler order. `None` where a member is absent or no canonical natural,
/// or an address is no dotted list of them.
///
/// It is the one reading of a pair: [`compare_pairs`] decodes by it and
/// the pages' merge ([`compare_pass`]) sorts by it, so a pair the merge
/// cannot place is a pair no reader decodes.
fn pair_key(pair: &Value) -> Option<(Foot, Foot, u64)> {
    let foot = |d: &str, u: &str| -> Option<Foot> {
        let address = pair[d].as_str()?.split('.').map(natural).collect::<Option<Vec<u64>>>()?;
        Some((address, natural(pair[u]["subspace"].as_str()?)?, natural(pair[u]["ordinal"].as_str()?)?))
    };
    Some((foot("d1", "u1")?, foot("d2", "u2")?, natural(pair["width"].as_str()?)?))
}

/// Returns a `delivery`'s items as the value at each position, in order.
///
/// The values follow wire.md §Value encodings: a `content` item's bytes one
/// per position, a `hex` run's likewise, an `atom` or `atom_hex` item the
/// one composite value at its position — the values a `publish` body
/// spells, and the value rule compares, one item a position. `None` for a
/// document that is no delivery, and for an item that is no value a caller
/// can spell: a `withheld` ispan, whose origin [`withheld_origin`] answers, a
/// `ref`, a hex that does not decode, a kind this crate does not know.
#[cfg_attr(not(any(feature = "merge", feature = "tree")), allow(dead_code))]
pub(crate) fn delivery_values(v: &Value) -> Option<Vec<Vec<u8>>> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let mut out = Vec::new();
    for item in v["items"].as_array()? {
        if let Some(text) = item["content"].as_str() {
            out.extend(text.bytes().map(|b| vec![b]));
        } else if let Some(hex) = item["hex"].as_str() {
            out.extend(crate::hex::decode(hex)?.into_iter().map(|b| vec![b]));
        } else if let Some(text) = item["atom"].as_str() {
            out.push(text.as_bytes().to_vec());
        } else if let Some(hex) = item["atom_hex"].as_str() {
            out.push(crate::hex::decode(hex)?);
        } else {
            return None;
        }
    }
    Some(out)
}

/// Returns a `delivery`'s items as the value at each position, in order, and
/// `None` at each position the board withholds from the reader.
///
/// It is [`delivery_values`] for a read that lets a withheld passage stand.
/// `None` for a document that is no delivery, for one that does not hold
/// exactly `positions` positions, and for an item that is neither a value nor
/// withheld.
#[cfg(feature = "acting")]
pub(crate) fn delivery_readable(v: &Value, positions: u64) -> Option<Vec<Option<Vec<u8>>>> {
    let mut out: Vec<Option<Vec<u8>>> = Vec::new();
    for item in v["items"].as_array().filter(|_| v["resp"].as_str() == Some("delivery"))? {
        match item.get("withheld") {
            Some(withheld) => {
                let width: u64 = withheld["width"].as_str()?.parse().ok()?;
                // Held to the positions asked before a width is taken at its word.
                if width > positions.saturating_sub(out.len() as u64) {
                    return None;
                }
                out.extend(std::iter::repeat_n(None, width as usize));
            }
            None => out.extend(delivery_values(&serde_json::json!({"resp": "delivery", "items": [item]}))?.into_iter().map(Some)),
        }
    }
    (out.len() as u64 == positions).then_some(out)
}

/// One item of a `delivery`, as a reader that goes past what it cannot use
/// counts it: with its value where [`Delivered`] tells only that one stands
/// there, and with its kind.
#[cfg(feature = "tree")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Counted<'v> {
    /// Values of a byte each, one a position.
    Bytes(Vec<u8>),
    /// One value, at its one position.
    Value(Vec<u8>),
    /// Positions the reader may not read.
    Withheld {
        /// The document they were written in.
        origin: &'v str,
        /// How many they are.
        width: u64,
    },
    /// Positions whose item holds no value, though the wire gives its kind: a
    /// link's, or a value told by its length.
    NoValue {
        /// The item's kind.
        kind: &'v str,
        /// How many positions it holds.
        width: u64,
    },
    /// Positions whose item is of a kind the wire gives no reader yet.
    Unknown {
        /// The item's kind.
        kind: &'v str,
        /// How many positions it holds.
        width: u64,
    },
}

/// Returns a `delivery`'s items, each with the positions it holds.
///
/// An item of a kind this crate does not know is told by its kind and counted
/// by the `width` inside it, one position where it carries none (wire.md §Value
/// encodings). `None` for a document that is no delivery, and for an item whose
/// positions cannot be counted: every one past it would be a guess.
#[cfg(feature = "tree")]
pub(crate) fn counted(v: &Value) -> Option<Vec<Counted<'_>>> {
    let items = v["items"].as_array().filter(|_| v["resp"].as_str() == Some("delivery"))?;
    let one = |item| -> Option<Counted<'_>> {
        let members: &serde_json::Map<String, Value> = Value::as_object(item)?;
        let (kind, held) = members.iter().next().filter(|_| members.len() == 1)?;
        let width = || match held.get("width") {
            None => Some(1),
            Some(width) => width.as_str().and_then(natural).or_else(|| width.as_u64()),
        };
        Some(match kind.as_str() {
            "content" => Counted::Bytes(held.as_str()?.as_bytes().to_vec()),
            "hex" => Counted::Bytes(crate::hex::decode(held.as_str()?)?),
            "atom" => Counted::Value(held.as_str()?.as_bytes().to_vec()),
            "atom_hex" => Counted::Value(crate::hex::decode(held.as_str()?)?),
            "withheld" => Counted::Withheld { origin: held["origin"].as_str()?, width: held["width"].as_str().and_then(natural)? },
            "ref" | "long_value" => Counted::NoValue { kind, width: width()? },
            _ => Counted::Unknown { kind, width: width()? },
        })
    };
    items.iter().map(one).collect()
}

/// Returns an `i_delivery`'s items as the value at each position, in order.
///
/// The answer is `retrieve_i`'s, the read by identity: one item a stretch
/// of the positions asked, each with its first address and its `width`
/// (wire.md §The response envelope, `i_delivery`) — a `content` or `hex`
/// item a maximal stretch of single-byte values, a byte a position; an
/// `atom` or `atom_hex` item the one composite value, at its one position;
/// and a `null` `value` a stretch of positions the document never minted, or
/// link positions. Each item is expanded here by its width, so the answer
/// is one value a position asked — a per-byte value its one byte — and
/// `None` in the place of each position that holds none. `None` for a
/// document that is no `i_delivery`, and for an item that spells no values
/// for its positions: no `value` or no `width`, a width of zero, a stretch
/// of bytes of another length than its width, a composite value wider than
/// one position, a hex that does not decode, a kind this crate does not
/// know.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn i_delivery_values(v: &Value) -> Option<Vec<Option<Vec<u8>>>> {
    if v["resp"].as_str() != Some("i_delivery") {
        return None;
    }
    let mut out = Vec::new();
    for item in v["items"].as_array()? {
        let value = item.get("value")?;
        let width = usize::try_from(natural(item["width"].as_str()?)?).ok().filter(|width| *width > 0)?;
        if value.is_null() {
            out.extend(std::iter::repeat_n(None, width));
            continue;
        }
        let stretch = match (value["content"].as_str(), value["hex"].as_str()) {
            (Some(text), _) => Some(text.as_bytes().to_vec()),
            (None, Some(hex)) => Some(crate::hex::decode(hex)?),
            (None, None) => None,
        };
        if let Some(bytes) = stretch {
            // A byte a position: a stretch of another length is no answer
            // to the positions it claims.
            if bytes.len() != width {
                return None;
            }
            out.extend(bytes.into_iter().map(|byte| Some(vec![byte])));
            continue;
        }
        let atom = match value["atom"].as_str() {
            Some(text) => text.as_bytes().to_vec(),
            None => crate::hex::decode(value["atom_hex"].as_str()?)?,
        };
        if width != 1 {
            return None;
        }
        out.push(Some(atom));
    }
    Some(out)
}

/// Returns a `delivery`'s atoms with the positions its items cover.
///
/// Each atom is the `atom` or `atom_hex` item's offset among those
/// positions, from 0, with its bytes; a `content` item's and a `hex` run's
/// bytes are counted, one position each, and kept nowhere (wire.md §Value
/// encodings). `None` where [`delivery_values`] answers `None`.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn delivery_atoms(v: &Value) -> Option<(u64, Vec<(u64, Vec<u8>)>)> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    let (mut covered, mut atoms) = (0u64, Vec::new());
    for item in v["items"].as_array()? {
        if let Some(text) = item["content"].as_str() {
            covered += text.len() as u64;
        } else if let Some(hex) = item["hex"].as_str() {
            covered += crate::hex::decode(hex)?.len() as u64;
        } else if let Some(text) = item["atom"].as_str() {
            atoms.push((covered, text.as_bytes().to_vec()));
            covered += 1;
        } else if let Some(hex) = item["atom_hex"].as_str() {
            atoms.push((covered, crate::hex::decode(hex)?));
            covered += 1;
        } else {
            return None;
        }
    }
    Some((covered, atoms))
}

/// Returns the origin of a `delivery`'s first `withheld` item.
///
/// The item is an ispan the reader may not read inside a document it may,
/// masked at the ispan's own position (wire.md §Value encodings; §The read
/// predicate: "a delivery masks per ispan"), and its origin is the document
/// the ispan was minted under. `None` for a document that is no delivery, or
/// one that holds no such item.
#[cfg_attr(not(any(feature = "merge", feature = "tree")), allow(dead_code))]
pub(crate) fn withheld_origin(v: &Value) -> Option<&str> {
    if v["resp"].as_str() != Some("delivery") {
        return None;
    }
    v["items"].as_array()?.iter().find_map(|item| item.get("withheld")?["origin"].as_str())
}

/// A `doc_metadata` answer's terms (wire.md §The response envelope).
///
/// They are the publication bit, the owner account, the shot terms a
/// member carries — `placed`, the positions the client's ispans cover,
/// `base_extent`, and `shot_base`, the base the shot recorded (skep #1111)
/// — `source`, the address a `version`- or `stage`-minted document was born
/// sharing (the member or bare document its snapshot took), with
/// `source_copied`, the count of it the copy took, a staged draft's
/// recorded base — `base`, the member or bare document its next publication
/// lands after, and `base_copied`, the extent the copy took of it (the
/// staging act, B3-S10) — the merge marker beside the base, `merge` — each
/// `None` where the address carries none — `own_count`, the address named's
/// own content count, and `arranged_at`, the position its text last changed
/// at.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Metadata {
    /// The trunk document the address named projects to (`doc_metadata`'s
    /// `doc`): the address itself for a document, its document for a version
    /// member; `None` where the answer carries none.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) doc: Option<String>,
    pub(crate) published: bool,
    pub(crate) owner: String,
    /// The newest member of the document's trunk (`doc_metadata`'s `head`):
    /// the same member whichever address of the document was named; `None`
    /// where the board serves `null`, a chain with no member.
    pub(crate) head: Option<String>,
    pub(crate) placed: Option<u64>,
    pub(crate) base_extent: Option<u64>,
    /// The base recorded for the shot that minted the address named.
    ///
    /// It is the member or memberless document the request named, which a
    /// daughter's address does not always name; `None` in the birth shape
    /// and where no shot minted the address.
    pub(crate) shot_base: Option<String>,
    /// The stretches of that base the shot's ispans replaced.
    ///
    /// They are `doc_metadata`'s `stretches` (wire.md §The response
    /// envelope), read whole or said unread ([`shot_stretches`]). An entry
    /// whose stretches do not read is still an entry: every other term of it
    /// stands, and a reader that never asks for the stretches answers as it
    /// would. One that asks and finds [`Stretches::Unread`] has an answer it
    /// cannot read, and faces it so ([`unread_stretches`]).
    pub(crate) stretches: Stretches,
    /// How many shots that named a stretch list stand between the address
    /// named and the nearest base none minted (`doc_metadata`'s
    /// `chain_depth`): 0 for a member of a shot that named none; `None`
    /// where no shot minted the address, and at a board that serves none.
    pub(crate) chain_depth: Option<u64>,
    pub(crate) source: Option<String>,
    /// Beside `source`, the count of it the copy took at the mint.
    ///
    /// It stays fixed however the source has grown since; `None` exactly
    /// where `source` is.
    pub(crate) source_copied: Option<u64>,
    /// The draft base the board records for the address named: the member
    /// or bare document its next publication lands after, moved by each
    /// publication the draft renders and by each `set_arrangement` naming a
    /// base to record; `None` where the board records none.
    pub(crate) base: Option<String>,
    /// Beside `base`, the extent the draft's copy took of it.
    pub(crate) base_copied: Option<u64>,
    /// The merge the draft carries, the marker beside its base (wire.md
    /// §The response envelope, `doc_metadata`'s `merge`): set by a
    /// `set_arrangement` that names a base and a merge — stamped at its
    /// commit, or put back as it stood where the merge names its position —
    /// cleared by one naming a base and no merge and by the `publish` that
    /// moves the base; `None` where the draft carries none, and [`Unread`]
    /// where its sides do not all read, which whoever asks for the marker
    /// faces.
    pub(crate) merge: Result<Option<MergeMarker>, Unread>,
    /// The content count of the address named's own arrangement, never
    /// floated (wire.md §The response envelope, `doc_metadata`'s
    /// `own_count`): for a bare published document whose chain has a
    /// member, the count of the arrangement it held before its first
    /// version, which a draft begun before version 1 was copied from;
    /// `None` where the answer carries no such count, a board that serves
    /// none.
    pub(crate) own_count: Option<u64>,
    /// The position of the commit that minted the address named — a version
    /// member its own mint (wire.md §The response envelope, `doc_metadata`,
    /// "the age of the address named"); `None` where the board serves
    /// `null`, an address a build before the position map minted.
    pub(crate) at: Option<u64>,
    /// The position the address named's text last changed at.
    ///
    /// It is `doc_metadata`'s `arranged_at` (wire.md §The response
    /// envelope): the text a reader of the address named reads, the
    /// member's three forms kept apart.
    pub(crate) arranged_at: ArrangedAt,
}

/// A `doc_metadata` answer's `arranged_at`, as the board served it.
///
/// It is wire.md §The response envelope's member. The member absent and the
/// member `null` are two answers: a merge's fence holds a side unchanged by
/// its `arranged_at`, so an answer that carries none tells it nothing (the
/// `merge::reads` module's doc).
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrangedAt {
    /// No such member: an older board, which keeps no such position.
    Unserved,
    /// `null`: a document never arranged since its mint, or one minted
    /// before the board kept the position.
    Unarranged,
    /// The position the text last changed at.
    At(u64),
}

impl ArrangedAt {
    /// Returns the position served, `None` where none is.
    #[cfg_attr(not(feature = "merge"), allow(dead_code))]
    pub(crate) fn position(self) -> Option<u64> {
        match self {
            ArrangedAt::At(q) => Some(q),
            ArrangedAt::Unserved | ArrangedAt::Unarranged => None,
        }
    }

    /// Returns the form `doc_metadata`'s `arranged_at` member spells.
    ///
    /// A member that is neither `null` nor a number reads as unserved.
    fn of(member: Option<&Value>) -> ArrangedAt {
        match member {
            Some(Value::Null) => ArrangedAt::Unarranged,
            Some(q) => q.as_u64().map_or(ArrangedAt::Unserved, ArrangedAt::At),
            None => ArrangedAt::Unserved,
        }
    }
}

/// The merge marker a draft carries (wire.md §The response envelope,
/// `doc_metadata`'s `merge`; the landing lane's R2).
///
/// It is the merge's sides by address, possibly empty — a daughter of the
/// trunk's chain, or a private draft at the draft-side form — the version
/// the merge was composed on and that version's content count as read at
/// the compose — what the base beside it records — and the position of the
/// commit that stamped the marker on the document. The board records it at
/// a `set_arrangement` naming a base and a merge, copies it to a draft
/// staged from the marked one — its `at` that stage's, the copy's own mint,
/// which marks no landing in the copy — puts one back as it stood, its `at`
/// kept, at a `set_arrangement` whose merge names that position (a
/// withdrawal's undo, the undo of a landing made over it; skep #870, #964),
/// and clears it at the draft's own `publish` and at a `set_arrangement`
/// naming a base and no merge (the withdrawal, an undo of a landing over no
/// marker). An embedder reads it off a `doc_metadata` entry through
/// [`merge_marker`]: the editor's shell, for the supersession claim its
/// publication carries and the re-open of a merge the draft already carries
/// (the merge bridge lane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeMarker {
    /// The merge's sides by address, possibly empty.
    pub sides: Vec<String>,
    /// The trunk member the merge was composed on.
    pub head: String,
    /// The head's content count as read at the compose; `None` where the
    /// board serves none.
    pub head_copied: Option<u64>,
    /// The position of the commit that stamped the marker on the draft — a
    /// landing's, or the stage's that copied it — which a marker put back
    /// keeps; `None` where the board serves none.
    pub at: Option<u64>,
}

/// Returns the merge marker a `doc_metadata` entry carries.
///
/// The entry is one of a `doc_metadata` answer's ([`list_entries`]). It is
/// `None` for an entry that does not read: one that is no document's
/// metadata — without its `published` bit, a refused document's among them —
/// or whose marker names a side that is no address; `Some(None)` where the
/// draft carries no marker, `merge` null or absent, or an object naming no
/// head or no sides; else `Some(Some(marker))`. The public read of the
/// marker (the merge bridge lane): the dial is the caller's, under its token
/// or as a guest, as every reader of this module leaves it.
pub fn merge_marker(v: &Value) -> Option<Option<MergeMarker>> {
    v["published"].as_bool()?;
    marker_of(v).ok()
}

/// A list an entry carries, one entry of which does not read.
///
/// The list is no list at all: what of it did read is not answered.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unread;

/// Returns the marker a `doc_metadata` answer's `merge` member spells.
///
/// A feed row's `merge` reads alike, with no `head_copied` and an `at` only
/// where its write put a marker back (wire.md §The change feed). `None`
/// where the member is no object naming its head and its sides.
///
/// # Errors
///
/// [`Unread`] where a side it names is no address: a marker of fewer sides
/// would be another merge's.
pub(crate) fn marker_of(v: &Value) -> Result<Option<MergeMarker>, Unread> {
    let merge = &v["merge"];
    let (Some(head), Some(sides)) = (merge["head"].as_str(), merge["sides"].as_array()) else { return Ok(None) };
    let sides = sides.iter().map(|side| address(side).map(str::to_string)).collect::<Option<Vec<_>>>().ok_or(Unread)?;
    Ok(Some(MergeMarker { sides, head: head.to_string(), head_copied: merge["head_copied"].as_str().and_then(natural), at: merge["at"].as_u64() }))
}

/// Returns the documents a `/changes` row names, in the order served (wire.md
/// §The change feed).
///
/// They are none where the row names none: its `docs` absent, or `null` as a
/// bare row's is. `None` where the member is no list, or an entry of it is no
/// address.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn row_docs(row: &Value) -> Option<Vec<&str>> {
    match &row["docs"] {
        Value::Null => Some(Vec::new()),
        docs => docs.as_array()?.iter().map(address).collect(),
    }
}

/// Returns the versions that a `/changes` row says its commit made, by their
/// own addresses.
///
/// Three operations make one, and each row names them at its own place:
///
/// - a `publish` and a `version` name the one they made first (wire.md §The
///   change feed);
/// - a `land`, the operation that puts a finished change into its tree, names
///   the tree first, then each version that its commit made, and then every
///   other document that it wrote (CHANGE-SETS-1179, CHANGE-SETS-1393).
///
/// None for every other row: one of a write that makes no version, one that
/// lost its record and so names no document, and one whose operation this
/// client does not know, which is never taken for a publication.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn versions_made(row: &Value) -> Vec<&str> {
    let docs = row_docs(row).unwrap_or_default();
    let is_version = |doc: &&str| crate::address::document_of(doc).is_some_and(|document| document != **doc);
    match row["op"].as_str() {
        Some("publish" | "version") => docs.into_iter().take(1).filter(is_version).collect(),
        Some("land") => docs.into_iter().skip_while(|doc| !is_version(doc)).take_while(is_version).collect(),
        _ => Vec::new(),
    }
}

/// Returns what is said of `address` where its marker's sides do not read.
///
/// It is the cause the fault of such an answer names, whichever caller's.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn unread_marker(address: &str) -> String {
    format!("the `merge` of {address} names a side that is no address")
}

/// Decodes one entry of a `doc_metadata` answer ([`list_entries`]).
///
/// `None` for an entry without its owner or its `published` bit — a refused
/// document's among them. A `source`, a `shot_base` or a `base` that is
/// neither a string nor absent reads as absent: the merge checks the address
/// it names itself. A `merge` that is no object naming its head and its sides
/// reads as absent too ([`marker_of`]).
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn metadata(v: &Value) -> Option<Metadata> {
    let count = |member: &str| v[member].as_str().and_then(natural);
    Some(Metadata {
        doc: v["doc"].as_str().map(str::to_string),
        published: v["published"].as_bool()?,
        owner: v["owner"].as_str()?.to_string(),
        head: v["head"].as_str().map(str::to_string),
        placed: count("placed"),
        base_extent: count("base_extent"),
        shot_base: v["shot_base"].as_str().map(str::to_string),
        stretches: shot_stretches(v),
        chain_depth: v["chain_depth"].as_u64(),
        source: v["source"].as_str().map(str::to_string),
        source_copied: count("source_copied"),
        base: v["base"].as_str().map(str::to_string),
        base_copied: count("base_copied"),
        merge: marker_of(v),
        own_count: count("own_count"),
        at: v["at"].as_u64(),
        arranged_at: ArrangedAt::of(v.get("arranged_at")),
    })
}

/// Decodes one entry of a `doc_metadata` answer's `stretches`: its `start`,
/// its `width` and its `placed`. `None` where one of the three is no
/// natural.
fn stretch(entry: &Value) -> Option<(u64, u64, u64)> {
    let term = |member: &str| entry[member].as_str().and_then(natural);
    Some((term("start")?, term("width")?, term("placed")?))
}

/// The stretches a shot named, with what did not read told apart.
///
/// A list is never cut at an entry that does not read. A length summed over
/// part of it, or a member set against part of it, would be wrong and say
/// nothing (SP-14), so what does not read whole is no list at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stretches {
    /// `null`: the shot named its whole arrangement, whose `placed`
    /// positions lead the member, or no shot minted the address.
    Unnamed,
    /// Every entry of the list, each `(start, width, placed)`, in its order:
    /// `width` positions of the base from `start` on replaced by `placed`
    /// positions of the shot's own. A list of no entry replaced nothing.
    Whole(Vec<(u64, u64, u64)>),
    /// The member is absent or no list, or one of its entries does not read.
    Unread,
}

/// Decodes the `stretches` of one entry of a `doc_metadata` answer
/// ([`list_entries`]), the whole list or none of it.
pub(crate) fn shot_stretches(v: &Value) -> Stretches {
    match v.get("stretches") {
        Some(Value::Null) => Stretches::Unnamed,
        Some(Value::Array(list)) => list.iter().map(stretch).collect::<Option<Vec<_>>>().map_or(Stretches::Unread, Stretches::Whole),
        Some(_) | None => Stretches::Unread,
    }
}

/// Returns what is said of `address` where its stretches do not read.
///
/// It is the cause the fault of such an answer names, whichever caller's.
#[cfg_attr(not(feature = "acting"), allow(dead_code))]
pub(crate) fn unread_stretches(address: &str) -> String {
    format!("the `stretches` of {address} are no list that reads whole")
}

/// When the board says a position committed (wire.md §The response envelope,
/// `link_value`'s `time` and `time_from`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Testimony {
    /// The time, in unix milliseconds.
    pub time: u64,
    /// Where the board read it, which says how exact it is.
    pub from: TimeFrom,
}

/// Where the board read a position's time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeFrom {
    /// The change feed's own row for the position: exact to the minute.
    Feed,
    /// The newest hourly time record at or below the position: exact to the
    /// hour.
    Anchor,
}

/// Reads the time beside an address's `at`, off one entry of a `read_link`
/// or a `doc_metadata` answer ([`list_entries`]).
///
/// It is read apart from [`LinkValue`], whose members never change once a
/// link is read: the same position is testified by the feed while its row
/// stands and by an hourly record after. `None` where the board holds no
/// reading for the position, where the entry is no link's or document's, and
/// for a row of a page of values, which carries no time.
pub fn testimony(v: &Value) -> Option<Testimony> {
    let from = match v["time_from"].as_str()? {
        "feed" => TimeFrom::Feed,
        "anchor" => TimeFrom::Anchor,
        _ => return None,
    };
    Some(Testimony { time: v["time"].as_u64()?, from })
}

/// One claim of an `in_claims` or `out_claims` answer.
///
/// It holds the claim's address, its `old`, its `new`, its home and whether
/// it is active (wire.md §The response envelope, `claims`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The claim's own address.
    pub claim: String,
    /// The document or link it claims superseded.
    pub old: String,
    /// The one it names as the successor.
    pub new: String,
    /// The document it is homed in, whose owner wrote it.
    pub home: String,
    /// Whether it is active; true where the board does not say.
    pub active: bool,
}

/// Returns a `claims` answer's rows in the order served.
///
/// `None` for a document that is no such answer, and where a row of it does
/// not read: one of whose four addresses is none, or whose `active` is
/// present and no boolean. An absent `active` is true.
pub fn claims(v: &Value) -> Option<Vec<Claim>> {
    if v["resp"].as_str() != Some("claims") {
        return None;
    }
    let row = |row: &Value| {
        let named = |member: &str| address(&row[member]).map(str::to_string);
        Some(Claim { claim: named("claim")?, old: named("old")?, new: named("new")?, home: named("home")?, active: active(row)? })
    };
    v["claims"].as_array()?.iter().map(row).collect()
}

/// Returns an answer's `as_of` (wire.md §The response envelope).
///
/// It is `None` where the document carries none.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn as_of(v: &Value) -> Option<u64> {
    v["as_of"].as_u64()
}

/// Returns how many content positions a `span_set` answer arranges.
///
/// The answer is `retrieve_doc_v_span_set`'s; the count is the width of its
/// span at the content subspace's first position, `1.1` — and 0 where no
/// span of the set stands there, the document holding no content.
///
/// `None` for a document that is no such answer, a rejection among them, a
/// span that names no start, and a width that does not read: a length that
/// was not read is never nothing (the module's doc).
pub fn content_extent(v: &Value) -> Option<u64> {
    if v["resp"].as_str() != Some("span_set") {
        return None;
    }
    let spans = v["set"].as_array()?.iter().map(|span| Some((span["start"].as_str()?, &span["width"]))).collect::<Option<Vec<_>>>()?;
    match spans.into_iter().find(|(start, _)| *start == "1.1") {
        Some((_, width)) => width.as_str()?.rsplit('.').next()?.parse().ok(),
        None => Some(0),
    }
}

/// The most ispans one `image` answer carries — M8's ispan budget.
///
/// The budget is `MAX_IMAGE_ISPANS`: an image of more ispans is answered a page
/// of this many, under `image_page`, and where the rest begins
/// (wire.md §The response envelope). It is the board's one number for the
/// ispans a region resolves, so it is also the most ispans a region read's
/// spans may resolve before the board refuses the read `image_too_large`
/// (wire.md §Rejection codes): the publication cuts a region into parts by
/// it (`publication::RegionBound::BOARD`). The number alone is mirrored
/// here — the board's, stated in wire.md, and derived nowhere in this
/// crate — as the delivery budget is beside the feed consumer; a whole
/// image, read in pages, holds as many ispans as its document does.
pub(crate) const MAX_IMAGE_ISPANS: usize = 1 << 12;

/// How many times a paged read begins again at the head.
///
/// A page set is one state's: the board refuses the continuation of a draft
/// written since its page was read (`page_moved`), and the reader begins
/// again from its first page. Past this many restarts it stops reading at
/// the head and reads every page as of its last first page's `as_of`,
/// through `/op-at`, where a state does not move ([`in_one_state`]).
///
/// The form is a count because the two reads cost by different things. A
/// restart re-reads the live image: 13 ms for the 16 pages of a draft of
/// 65,536 ispans, measured in process. The read at a position costs one
/// reconstruction, by the position's distance above its base and not by the
/// draft: 29 ms a commit above a base the board holds and 10.6 s a
/// checkpoint cadence above it, measured the same way over a world of three
/// documents — a board's is larger — and it holds one of the board's two
/// reconstruction permits for as long. So the position read is from twice
/// to eight hundred times a restart and never the cheaper, and a reader
/// leaves the head only where restarts stop helping: a draft that moves
/// under this many readings in a row, each a few round trips long, is being
/// written faster than it can be read, and no further restart is likelier
/// to land. Three keeps what an unlucky reader loses first to four live
/// readings, tens of milliseconds, a small part of the reconstruction that
/// follows.
pub const PAGE_RESTARTS: u32 = 3;

/// One ispan of an `image` answer.
///
/// It holds `width` content I-addresses from `first` — each the ispan's
/// `prefix` and one ordinal — arranged from V-ordinal `ordinal` on, in
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageIspan {
    /// The I-addresses' components before their last.
    pub prefix: String,
    /// The first I-address's last component.
    pub first: u64,
    /// The I-addresses the ispan holds.
    pub width: u64,
    /// The V-ordinal the ispan's first I-address is arranged at.
    pub ordinal: u64,
}

/// Returns an `image` answer's I-map over content ordinals `1 ..= extent`.
///
/// The map is the answer's ispans in V order — AUTH-2.114's I→V inversion, the
/// deposit's read-back and the admitted read alike; [`ordinal_of`] answers
/// an I-address's V-ordinal off it. `None` for a document that is no `ispans`
/// answer — a short page among them, `image_page`, which carries no `ispans`
/// and is never read as the image it begins — an ispan that does not parse, an
/// ispan whose last I-address passes the range, or widths that arrange more
/// positions than the extent asked: one unreadable ispan would shift every
/// ordinal after it onto another position's bytes, so the map is whole or
/// absent, and its size is the ispans' whatever widths the board names. It
/// holds as many ispans as the answer does: one the board gave whole, at
/// most its ispan budget, or an image [`paged_image`] read in pages, as many
/// as its document arranges. Both readers reach a record's bytes through
/// the arrangement and never by identity (`retrieve_i`): an atom a later
/// edit un-arranged must fail the read-back (AUTH-2.115).
pub(crate) fn image_ispans(v: &Value, extent: u64) -> Option<Vec<ImageIspan>> {
    if v["resp"].as_str() != Some("ispans") {
        return None;
    }
    let ispans = v["ispans"].as_array()?;
    let mut arranged: u64 = 0;
    let mut out = Vec::with_capacity(ispans.len());
    for ispan in ispans {
        let (prefix, last) = ispan["i_start"].as_str()?.rsplit_once('.')?;
        let first = natural(last)?;
        let width = natural(ispan["width"].as_str()?)?;
        // The ispan's last I-address, `first + width - 1`, within the range.
        first.checked_add(width.saturating_sub(1))?;
        let ordinal = arranged.checked_add(1)?;
        arranged = arranged.checked_add(width).filter(|a| *a <= extent)?;
        out.push(ImageIspan { prefix: prefix.to_string(), first, width, ordinal });
    }
    Some(out)
}

/// A document's whole image: every ispan it arranges, in V order.
///
/// Its invariant, kept by `Image::tiled`, the one constructor of every image
/// but the empty one — [`whole_image`] decodes a board's answer through it,
/// and `history::mapped_image` maps an image through it: the ispans tile the
/// content positions from 1 with no gap — each ispan's `ordinal` one past the
/// positions before it — none holds no address, the last I-address of each
/// lies within `u64`, and the positions together are [`Image::extent`],
/// below `u64::MAX`, so the position one past an ispan's last is a `u64` too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Image {
    /// The ispans, in V order.
    ispans: Vec<ImageIspan>,
    /// How many content positions they arrange.
    extent: u64,
}

impl Image {
    /// Returns the image of `pieces`, in V order, each an ispan's I-address
    /// prefix, its first I-address's last component and its width.
    ///
    /// Each ispan's `ordinal` is the image's own, one past the positions
    /// before it from 1, so no caller names one. `None` where a piece holds
    /// no address, where a piece's last I-address passes `u64`, or where the
    /// positions together reach `u64::MAX`: the type's invariant, held here.
    pub(crate) fn tiled(pieces: impl IntoIterator<Item = (String, u64, u64)>) -> Option<Image> {
        let (mut ispans, mut extent) = (Vec::new(), 0u64);
        for (prefix, first, width) in pieces {
            first.checked_add(width.checked_sub(1)?)?;
            // `extent` stays below `u64::MAX`, so the next ordinal is a `u64`.
            let ordinal = extent + 1;
            extent = extent.checked_add(width).filter(|extent| *extent < u64::MAX)?;
            ispans.push(ImageIspan { prefix, first, width, ordinal });
        }
        Some(Image { ispans, extent })
    }

    /// Returns the ispans, in V order.
    pub fn ispans(&self) -> &[ImageIspan] {
        &self.ispans
    }

    /// Returns how many content positions the document arranges.
    pub fn extent(&self) -> u64 {
        self.extent
    }
}

/// Decodes an `image` answer read over a document's whole content.
///
/// The answer is of an `image` whose region reaches from the first content
/// ordinal past every position the document arranges, which the board clips
/// to the arrangement; its ispans come in V order, an ispan the document places
/// twice standing twice (wire.md §The response envelope, `ispans`). `None` for
/// a document that is no `ispans` answer — a short page, `image_page`, among
/// them — an ispan that does not parse, or ispans whose I-addresses pass `u64`
/// or whose positions reach `u64::MAX`: the image is whole or absent, never
/// a part read as the whole (SP-14). An image past the board's ispan budget
/// is read whole by [`paged_image`], whose answer this decodes.
pub fn whole_image(v: &Value) -> Option<Image> {
    let ispans = image_ispans(v, u64::MAX - 1)?;
    Image::tiled(
        ispans.into_iter().filter(|ispan| ispan.width > 0).map(|ispan| (ispan.prefix, ispan.first, ispan.width)),
    )
}

/// One pass over a paged read's pages: what its frames answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Pass {
    /// The read's answer.
    ///
    /// It is the whole answer as one document of the read's own `resp` —
    /// an image's `ispans`, a compare's `compare`: the board's own where
    /// the read fit one answer, else the pages' entries together under the
    /// whole answer's member with the first page's `as_of` — or, where a
    /// frame answered neither a page nor the whole, that frame's document
    /// as the board gave it: a rejection, or a shape this client does not
    /// read. The caller reads it as it reads any answer of that read.
    Answered(Value),
    /// A continuation was refused `page_moved`: the draft changed.
    ///
    /// The pages read are of a state the draft has left and are no answer.
    Moved {
        /// The board's rejection, whole.
        refusal: Value,
        /// The first page's `as_of`, where it carried one.
        as_of: Option<u64>,
    },
}

/// Reads one pass over the pages of the `image` frame `first`.
///
/// `send` dials one frame and answers its document. The first frame's
/// answer is the read's where it is no short page. A short page —
/// `resp` `image_page`, at most the ispan budget of ispans under `ispans`,
/// and `next` naming where the rest begins — is followed: the continuation
/// ([`frames::image_continued`]) sends `next` back whole, until a frame
/// answers the last page, whose `resp` is `ispans`. The pages' ispans then
/// stand in order in one document of `resp` `ispans`, each whole, no page
/// having cut an ispan; its
/// `as_of` is the first page's, the position the read began at.
///
/// A page that is not the wire's — no ispan or more than the budget, a
/// go-on naming no ordinal inside the span past where the page began, a
/// first frame of more than one span — ends the pass with that page's
/// document for its answer, which no reader takes for an image: a part is
/// never read as the whole (SP-14).
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn image_pass<E>(first: &Value, mut send: impl FnMut(&Value) -> Result<Value, E>) -> Result<Pass, E> {
    let mut answer = send(first)?;
    if answer["resp"].as_str() != Some("image_page") {
        return Ok(Pass::Answered(answer));
    }
    let as_of = answer["as_of"].as_u64();
    let (mut frame, mut ispans) = (first.clone(), Vec::new());
    loop {
        let page = answer["ispans"].as_array().filter(|page| (1..=MAX_IMAGE_ISPANS).contains(&page.len()));
        let next = page.and_then(|_| frames::image_continued(&frame, &answer["next"]));
        let (Some(page), Some(next)) = (page, next) else { return Ok(Pass::Answered(answer)) };
        ispans.extend(page.iter().cloned());
        frame = next;
        answer = send(&frame)?;
        match answer["resp"].as_str() {
            Some("image_page") => {}
            Some("ispans") => {
                let Some(last) = answer["ispans"].as_array() else { return Ok(Pass::Answered(answer)) };
                ispans.extend(last.iter().cloned());
                return Ok(Pass::Answered(json!({"resp": "ispans", "ispans": ispans, "as_of": as_of})));
            }
            _ if Rejection::of(&answer).is_some_and(|r| r.key() == "page_moved") => {
                return Ok(Pass::Moved { refusal: answer, as_of });
            }
            _ => return Ok(Pass::Answered(answer)),
        }
    }
}

/// Runs `pass` until its pages are one state's, and answers them.
///
/// `pass(None)` reads where the reader reads — the head, or the position
/// its act names — and `pass(Some(at))` reads every frame as of `at`,
/// through `/op-at`. A pass refused `page_moved` is begun again, at most
/// [`PAGE_RESTARTS`] times; past them the read is made once more as of the
/// last pass's first page, a position the draft stood at and can no longer
/// move under, and that state is answered whole. The one loop every paged
/// read runs, whatever it reads beside its pages: a pass that reads an
/// extent before its image reads both again, and at the position reads
/// both there.
///
/// Where the last pass's first page named no position, or the pass at the
/// position is itself refused, the answer is the board's `page_moved`
/// rejection, for the caller to refuse as it refuses any.
///
/// # Errors
///
/// `pass`'s, as they stand.
pub fn in_one_state<E>(mut pass: impl FnMut(Option<u64>) -> Result<Pass, E>) -> Result<Value, E> {
    let mut restarts = 0;
    loop {
        match pass(None)? {
            Pass::Answered(answer) => return Ok(answer),
            Pass::Moved { .. } if restarts < PAGE_RESTARTS => restarts += 1,
            Pass::Moved { refusal, as_of: None } => return Ok(refusal),
            Pass::Moved { as_of: Some(at), .. } => {
                return Ok(match pass(Some(at))? {
                    Pass::Answered(answer) => answer,
                    Pass::Moved { refusal, .. } => refusal,
                });
            }
        }
    }
}

/// Reads the image the frame `first` asks for whole, as one state.
///
/// `first` is an `image` frame of one span ([`frames::image`],
/// [`frames::image_own`]); `send(frame, at)` dials one frame, at the head
/// where `at` is `None` and as of the position otherwise. An image within
/// the board's ispan budget is one frame and its answer; one past it is
/// ⌈ispans ÷ 4,096⌉ frames, each answered ([`image_pass`]), begun again where
/// the board refuses a moved draft's continuation and past
/// [`PAGE_RESTARTS`] read at one position ([`in_one_state`]).
///
/// The answer is the read's one document ([`Pass::Answered`]): an `ispans`
/// document holding the whole image, which `image_ispans` and [`whole_image`]
/// decode, or the board's own where it answered no image.
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn paged_image<E>(first: &Value, mut send: impl FnMut(&Value, Option<u64>) -> Result<Value, E>) -> Result<Value, E> {
    in_one_state(|at| image_pass(first, |frame| send(frame, at)))
}

/// Reads one pass over the pages of the `compare` frame `first`.
///
/// `send` dials one frame and answers its document. The first frame's
/// answer is the read's where it is no short page. A short page — `resp`
/// `compare_page`, the call's pairs under `pairs`, and `next` naming where
/// each operand's next page begins — is followed: the continuation
/// ([`frames::compare_continued`]) sends `next` back whole beside both
/// operands as first sent, until a frame answers the last page, whose
/// `resp` is `compare`. The pages' pairs then stand in one document of
/// `resp` `compare`, in the one presentation: sorted by `d1`, `u1`, `d2`,
/// `u2` and then `width` — the pair's own five members, a total order —
/// which is the report one whole `compare` answers, pair for pair; its
/// `as_of` is the first page's.
///
/// A page that is not the wire's — a go-on that names no place past the
/// one its page began at, a pair that does not parse — ends the pass AT
/// THAT PAGE with its document for the answer, which no reader takes for a
/// report: a short page is none, and a last page holding a pair that does
/// not parse is one the pairs' decoder reads as none. A part is never read
/// as the whole (SP-14).
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn compare_pass<E>(first: &Value, mut send: impl FnMut(&Value) -> Result<Value, E>) -> Result<Pass, E> {
    let mut answer = send(first)?;
    if answer["resp"].as_str() != Some("compare_page") {
        return Ok(Pass::Answered(answer));
    }
    let as_of = answer["as_of"].as_u64();
    let place = |go_on: &Value| -> Option<(u64, u64)> { Some((natural(go_on["rho1"]["at"].as_str()?)?, natural(go_on["rho2"]["at"].as_str()?)?)) };
    // Each page's pairs beside their keys, read as the page arrives: a
    // pair that does not parse ends the pass at its own page.
    let keyed = |page: &Value| -> Option<Vec<Keyed>> {
        page["pairs"].as_array()?.iter().map(|pair| Some((pair_key(pair)?, pair.clone()))).collect()
    };
    let (mut pairs, mut at) = (Vec::new(), (1u64, 1u64));
    loop {
        // The grid's next cell lies past this one: the first operand's page
        // on, or the same page of it against the second's next.
        let (Some(page), Some(next)) = (keyed(&answer), place(&answer["next"]).filter(|next| *next > at)) else {
            return Ok(Pass::Answered(answer));
        };
        pairs.extend(page);
        at = next;
        let frame = frames::compare_continued(first, &answer["next"]);
        answer = send(&frame)?;
        match answer["resp"].as_str() {
            Some("compare_page") => {}
            Some("compare") => {
                let Some(last) = keyed(&answer) else { return Ok(Pass::Answered(answer)) };
                pairs.extend(last);
                // The report's one order: the key orders pairs totally, so
                // the listing is the same whatever pages handed them over.
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                let pairs: Vec<Value> = pairs.into_iter().map(|(_, pair)| pair).collect();
                return Ok(Pass::Answered(json!({"resp": "compare", "pairs": pairs, "as_of": as_of})));
            }
            _ if Rejection::of(&answer).is_some_and(|r| r.key() == "page_moved") => {
                return Ok(Pass::Moved { refusal: answer, as_of });
            }
            _ => return Ok(Pass::Answered(answer)),
        }
    }
}

/// Reads the report the `compare` frame `first` asks for whole, as one
/// state.
///
/// `send(frame, at)` dials one frame, at the head where `at` is `None` and
/// as of the position otherwise. Operands within the board's operand budget
/// are one frame and its answer; past it the read is a page of the one
/// operand against a page of the other, a frame each ([`compare_pass`]),
/// begun again where the board refuses a continuation for an operand that
/// has moved and past [`PAGE_RESTARTS`] read at one position
/// ([`in_one_state`]), as an image's pages are.
///
/// The answer is the read's one document ([`Pass::Answered`]): a `compare`
/// document holding the whole report, which the pairs' decoder reads, or
/// the board's own where it answered no report.
///
/// # Errors
///
/// `send`'s, as they stand.
pub fn paged_compare<E>(first: &Value, mut send: impl FnMut(&Value, Option<u64>) -> Result<Value, E>) -> Result<Value, E> {
    in_one_state(|at| compare_pass(first, |frame| send(frame, at)))
}

/// Reads an image whole over `board` under `token`: [`Board::op`]'s answer.
///
/// It is [`paged_image`] with the board's own two dials, `op` at the head
/// and `op_at` at a position, and answers as `op` does: the document — the
/// whole image, or the board's own answer where it gave no image — or the
/// death signal, at whichever frame it rode.
///
/// # Errors
///
/// [`Board::op`]'s and [`Board::op_at`]'s; and where the read went to a
/// position and the board refused it there — every reconstruction permit
/// in use, the position reclaimed, past the head or inside a commit — the
/// transport's refusal, [`Halt::Refused`], under the board's own name for
/// it.
pub fn whole_image_read(board: &Board, token: Option<&Token>, first: &Value) -> Result<Answer, Halt> {
    /// Why a frame gave no document: the death signal, or a halt.
    enum Stop {
        Closed,
        Halt(Halt),
    }
    let read = paged_image(first, |frame, at| match at {
        None => match board.op(token, frame).map_err(Stop::Halt)? {
            Answer::Document(v) => Ok(v),
            Answer::Closed => Err(Stop::Closed),
        },
        Some(at) => match at_document(board.op_at(token, at, frame).map_err(Stop::Halt)?) {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err(Stop::Closed),
            Err(refused) => Err(Stop::Halt(Halt::Refused(refused))),
        },
    });
    match read {
        Ok(v) => Ok(Answer::Document(v)),
        Err(Stop::Closed) => Ok(Answer::Closed),
        Err(Stop::Halt(halt)) => Err(halt),
    }
}

/// Returns the document a read at a position answered, `None` for the
/// death signal.
///
/// # Errors
///
/// The board's refusal of the position, under its own name and status and
/// with the member it carries (wire.md §Reading history): `503
/// history_busy`, `410 history_reclaimed` with `floor`, `400 beyond_head`
/// with `head`, `400 not_a_position` with `nearest`.
pub(crate) fn at_document(answer: AtAnswer) -> Result<Option<Value>, Refused> {
    let refused = |status: u16, error: &str, member: &str, value: Option<u64>| {
        let mut body = json!({"error": error});
        if let Some(value) = value {
            body[member] = json!(value);
        }
        Refused { status, code: error.to_string(), detail: None, op: None, body }
    };
    match answer {
        AtAnswer::Document(v) => Ok(Some(v)),
        AtAnswer::Closed => Ok(None),
        AtAnswer::Busy => Err(refused(503, "history_busy", "", None)),
        AtAnswer::HistoryReclaimed { floor } => Err(refused(410, "history_reclaimed", "floor", floor)),
        AtAnswer::BeyondHead { head } => Err(refused(400, "beyond_head", "head", head)),
        AtAnswer::NotAPosition { nearest } => Err(refused(400, "not_a_position", "nearest", nearest)),
    }
}

/// Returns the V-ordinal `atom` is arranged at among `ispans`, in V order.
///
/// The first ispan holding it answers; `None` where no ispan does.
pub(crate) fn ordinal_of(ispans: &[ImageIspan], atom: &str) -> Option<u64> {
    let (prefix, last) = atom.rsplit_once('.')?;
    let n = natural(last)?;
    ispans.iter()
        .find(|r| r.prefix == prefix && r.first <= n && n - r.first < r.width)
        .and_then(|r| r.ordinal.checked_add(n - r.first))
}

/// Parses a natural in its one spelling.
///
/// The spelling is decimal digits, no sign, no leading zero. The value must
/// lie within `u64`; any other text is `None`.
fn natural(text: &str) -> Option<u64> {
    let canonical = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// A board's `image` answered in pages, for this crate's unit tests.
///
/// One document's ispans served as the wire serves them — the page that fits
/// under `image_page` with its go-on, a continuation from the go-on's
/// place, a moved draft's continuation refused — so a suite pins what a
/// reader sends, page by page, with no daemon.
#[cfg(test)]
pub(crate) mod paging {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Mutex;

    use serde_json::{json, Value};

    use super::MAX_IMAGE_ISPANS;

    /// One `image` frame a [`Paged`] board served: the position it was read
    /// at, `None` the head; its span's first ordinal and width; and whether
    /// it carried a go-on.
    pub(crate) type Served = (Option<u64>, u64, u64, bool);

    /// A document of many ispans, read through `image`.
    pub(crate) struct Paged {
        /// The document.
        pub(crate) doc: String,
        /// Its ispans in V order, each its first I-address and its width.
        pub(crate) ispans: Vec<(String, u64)>,
        /// The position the next read at the head is answered at.
        head: AtomicU64,
        /// The continuations at the head yet to be refused `page_moved`.
        moved: AtomicU32,
        /// Every `image` frame served, in order.
        served: Mutex<Vec<Served>>,
    }

    impl Paged {
        /// Returns `doc` holding `count` ispans of one position each, none
        /// I-adjacent to the next, its head at position 100.
        pub(crate) fn of(doc: &str, count: u64) -> Paged {
            let ispans = (1..=count).map(|k| (format!("{doc}.0.1.{}", 2 * k), 1)).collect();
            Paged { doc: doc.to_string(), ispans, head: AtomicU64::new(100), moved: AtomicU32::new(0), served: Mutex::new(Vec::new()) }
        }

        /// Refuses the next `continuations` continuations at the head
        /// `page_moved`, as a draft written between two pages does.
        pub(crate) fn moving(self, continuations: u32) -> Paged {
            self.moved.store(continuations, Ordering::Relaxed);
            self
        }

        /// Returns the ispans as an `ispans` answer's would be.
        pub(crate) fn wire_ispans(&self) -> Vec<Value> {
            self.ispans.iter().map(|(i_start, width)| json!({"i_start": i_start, "width": width.to_string()})).collect()
        }

        /// Returns every `image` frame served so far, in order.
        pub(crate) fn served(&self) -> Vec<Served> {
            self.served.lock().expect("no poisoning").clone()
        }

        /// Answers the `image` frame `frame`, at the head or as of `at`.
        ///
        /// Each answer at the head stands one position past the last; one
        /// as of `at` stands at `at`.
        pub(crate) fn answer(&self, frame: &Value, at: Option<u64>) -> Value {
            let part = |member: &str, prefix: &str| -> u64 { frame["region"][0][member].as_str().and_then(|s| s.strip_prefix(prefix)).and_then(|n| n.parse().ok()).expect("a content span") };
            let (from, width) = (part("start", "1."), part("width", "0."));
            let continued = !frame["cur"].is_null();
            self.served.lock().expect("no poisoning").push((at, from, width, continued));
            let as_of = at.unwrap_or_else(|| self.head.fetch_add(1, Ordering::Relaxed));
            let refused = continued && at.is_none() && self.moved.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1)).is_ok();
            if refused {
                return json!({"resp": "rejected", "code": "page_moved", "disposition": "permanent", "op": "image", "site": {"addr": self.doc}});
            }
            if continued {
                assert_eq!(frame["cur"]["at"], from.to_string(), "a continuation begins where its go-on says: {frame}");
                assert_eq!(frame["cur"]["surface"], self.doc, "and sends the go-on back whole: {frame}");
            }
            // The ispans the span resolves: each ispan one V-position wide here
            // or wider, clipped to the span's positions.
            let (mut v, mut resolved) = (1u64, Vec::new());
            for (i_start, ispan_width) in &self.ispans {
                let (lo, hi) = (v.max(from), (v + ispan_width).min(from.saturating_add(width)));
                if lo < hi {
                    let (prefix, first) = i_start.rsplit_once('.').expect("an I-address");
                    let first: u64 = first.parse().expect("an ordinal");
                    resolved.push((lo, hi - lo, json!({"i_start": format!("{prefix}.{}", first + (lo - v)), "width": (hi - lo).to_string()})));
                }
                v += ispan_width;
            }
            if resolved.len() <= MAX_IMAGE_ISPANS {
                let ispans: Vec<Value> = resolved.into_iter().map(|(_, _, ispan)| ispan).collect();
                return json!({"resp": "ispans", "as_of": as_of, "ispans": ispans});
            }
            resolved.truncate(MAX_IMAGE_ISPANS);
            let reach = resolved.last().map_or(from, |(lo, w, _)| lo + w);
            let page: Vec<Value> = resolved.into_iter().map(|(_, _, ispan)| ispan).collect();
            json!({"resp": "image_page", "as_of": as_of, "ispans": page, "next": {"at": reach.to_string(), "surface": self.doc, "arranged_at": 7}})
        }
    }
}

#[cfg(test)]
mod tests;
