//! What stands beside an address where a share is spoken of (PUB-3031): a draft's first
//! line, and the name of the one device key in an account's first key record (PUB-1880).
//!
//! Both are somebody's typing. A first line is whatever the draft begins with; a key's name
//! is what whoever made or enrolled the key chose, and proves nothing of who that is. So
//! each comes bounded ([`MOST`]), with every sign that a terminal would obey written out,
//! and [`Label::quoted`] puts it between marks that nothing in it can close. Whoever shows
//! one says what it is.
//!
//! **A secret is not shown.** A draft may begin with one, and a statement goes to a screen,
//! a log and an agent's context. Where the beginning of a draft holds what the check for
//! secrets looks for, the key of the owner's lines past that check among it, that is said
//! in the line's place.
//!
//! **Which record is the first.** The enrolments that name exactly this account, homed in
//! its own first document or in that of an account above it, which the board takes from no
//! other hand: of these the one that was written first. One that holds several device keys
//! names none of them.
//!
//! **What was not read ends nothing.** It is told as that ([`Label::NotRead`]), and never as
//! if there were none. After [`GIVES_UP`] requests in a row with no answer nothing more is
//! asked.
//!
//! **What it costs.** One request for each draft, and three for each [`ACCOUNTS`] accounts.
//! Nothing is asked for twice.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use serde_json::Value;
use skep_address::Address;
use skep_identity::{parse_record_value, Enrollment};

use super::{answered, lies_in};
use crate::address::{account_of, doc_1_of, document_of, parse_address};
use crate::board::answers::{self, LinkValue};
use crate::board::frames::{self, Slot};
use crate::board::{Board, ListFault, Rejection, Token, T_ENROLL};
use crate::halt::Halt;
use crate::leak_gate::kinds::LINES_KEY;
use crate::leak_gate::{look, Matter, OwnSecrets};
use crate::sheet::render_inert;

/// The most characters that are shown of a first line or of a name.
pub const MOST: usize = 60;

/// How much of a draft is read for its first line, in positions.
const LOOKED_AT: u64 = 1_024;

/// The longest single value of a draft that is read for its first line, in bytes.
const LONGEST: u64 = 65_536;

/// How many accounts are asked about in one request.
const ACCOUNTS: usize = 200;

/// After how many requests in a row with no answer nothing more is asked.
pub const GIVES_UP: u32 = 2;

/// What stands beside an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Label {
    /// The first line, or the name: bounded, on one line, with no sign in it that a
    /// terminal obeys.
    Text(String),
    /// There is none, and why.
    None(&'static str),
    /// It could not be read.
    NotRead,
}

impl Label {
    /// Returns the label of `text`, which somebody typed; `None` where nothing of it is to
    /// be seen.
    fn of(text: &str) -> Option<Label> {
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut shown: String = words.chars().take(MOST).collect();
        if shown.len() < words.len() {
            shown.push('…');
        }
        let shown: String = render_inert(&shown).chars().map(|c| if c.is_control() { '\u{FFFD}' } else { c }).collect();
        (!shown.is_empty()).then_some(Label::Text(shown))
    }

    /// Returns the text, where there is one.
    pub fn text(&self) -> Option<&str> {
        match self {
            Label::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Returns the text between marks that nothing in it can close, where there is one.
    pub fn quoted(&self) -> Option<String> {
        self.text().map(|text| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")))
    }
}

/// The labels of one run, each read once.
pub struct Labels<'b> {
    board: &'b Board,
    token: Option<&'b Token>,
    drafts: RefCell<HashMap<String, Label>>,
    accounts: RefCell<HashMap<String, Label>>,
    unanswered: Cell<u32>,
}

impl<'b> Labels<'b> {
    /// Returns a reader of labels, under `token` where one is given: no draft reads without.
    pub fn new(board: &'b Board, token: Option<&'b Token>) -> Labels<'b> {
        Labels { board, token, drafts: RefCell::default(), accounts: RefCell::default(), unanswered: Cell::new(0) }
    }

    /// Has the next reads go on under no session: the one that it had may have ended.
    pub fn with_no_session(mut self) -> Labels<'b> {
        self.token = None;
        self
    }

    /// Returns what `read` came to, and `None` where it failed or was not made.
    fn once<T>(&self, read: impl FnOnce() -> Result<T, Halt>) -> Option<T> {
        if self.unanswered.get() >= GIVES_UP {
            return None;
        }
        let answer = read();
        self.unanswered.set(if matches!(answer, Err(Halt::Dial(_))) { self.unanswered.get() + 1 } else { 0 });
        answer.ok()
    }

    /// Returns the first line of the draft at `document`.
    pub fn first_line(&self, document: &Address) -> Label {
        let document = document.to_string();
        if let Some(label) = self.drafts.borrow().get(&document) {
            return label.clone();
        }
        let label = self.once(|| first_line(self.board, self.token, &document)).unwrap_or(Label::NotRead);
        self.drafts.borrow_mut().insert(document, label.clone());
        label
    }

    /// Returns the name of the first key of `account`.
    pub fn name(&self, account: &Address) -> Label {
        self.names(std::slice::from_ref(account));
        self.accounts.borrow().get(&account.to_string()).cloned().unwrap_or(Label::NotRead)
    }

    /// Reads the names of `accounts`, many at a time, for [`Labels::name`] to answer.
    pub fn names(&self, accounts: &[Address]) {
        let mut left: Vec<&Address> = accounts.iter().filter(|account| !self.accounts.borrow().contains_key(&account.to_string())).collect();
        left.sort();
        left.dedup();
        for some in left.chunks(ACCOUNTS) {
            let read = self.once(|| names(self.board, some));
            let mut known = self.accounts.borrow_mut();
            for account in some {
                let label = read.as_ref().map_or(Label::NotRead, |read| read.get(*account).cloned().unwrap_or(Label::None("it has no key of its own")));
                known.insert(account.to_string(), label);
            }
        }
    }
}

/// Reads the first line of `document`.
fn first_line(board: &Board, token: Option<&Token>, document: &str) -> Result<Label, Halt> {
    let v = answered(board, token, &frames::with_longest_value(frames::retrieve_v(document, 1, LOOKED_AT), LONGEST), "reading a first line")?;
    if let Some(rejection) = Rejection::of(&v) {
        return Err(rejection.refused(&v));
    }
    let items = v["items"].as_array().filter(|_| v["resp"] == "delivery").ok_or_else(|| super::shape_face("retrieve_v", &v))?;
    if items.is_empty() {
        return Ok(Label::None("it holds no words"));
    }
    let mut text: Vec<u8> = Vec::new();
    let mut ends_at = None;
    for item in items {
        let bytes = [("content", false), ("atom", false), ("hex", true), ("atom_hex", true)].into_iter().find_map(|(kind, is_hex)| {
            let value = item[kind].as_str()?;
            if is_hex { crate::hex::decode(value) } else { Some(value.as_bytes().to_vec()) }
        });
        match bytes {
            Some(bytes) => text.extend(bytes),
            None => {
                ends_at = Some(if item.get("withheld").is_some() { "it begins with words that you may not read" } else { "it begins with something that is no text" });
                break;
            }
        }
    }
    // The whole of what was read is judged, since the line may end within a secret.
    let secret = text.windows(LINES_KEY.len()).any(|window| window == LINES_KEY.as_bytes()) || look(Matter::of_text("a first line", &text, &OwnSecrets::none())).is_err();
    if secret {
        return Ok(Label::None("the draft begins with what looks like a secret, so it is not shown"));
    }
    let line = text.split(|byte| *byte == b'\n').next().unwrap_or_default();
    Ok(Label::of(&String::from_utf8_lossy(line)).unwrap_or(Label::None(match ends_at {
        Some(why) if line.len() == text.len() => why,
        _ => "its first line is empty",
    })))
}

/// Reads the name of the first key of each of `accounts`; one that has no keys of its own is
/// left out.
fn names(board: &Board, accounts: &[&Address]) -> Result<HashMap<Address, Label>, Halt> {
    // By the first document of each: what overlaps it names the account, or one above it, and
    // none of the many that may stand beneath.
    let spans = |address: &str| frames::unit_span(address).as_array().cloned().unwrap_or_default();
    let to: Vec<Value> = accounts.iter().flat_map(|account| spans(&doc_1_of(&account.to_string()))).collect();
    let ty = spans(T_ENROLL);
    let v = answered(board, None, &frames::find_links_four(Slot::Any, Slot::Any, Slot::Spans(&to), Slot::Spans(&ty)), "reading a key's name")?;
    if let Some(rejection) = Rejection::of(&v) {
        return Err(rejection.refused(&v));
    }
    let links = answers::addrs(&v).ok_or_else(|| super::shape_face("find_links_ftt", &v))?;
    let read = |frame: &Value| board.guest_list(frame);
    let values = answers::link_values(&links, read, answers::answer_too_large).map_err(|fault| match fault {
        ListFault::Read(halt) => halt,
        ListFault::Refused { rejection, answer, .. } => rejection.refused(&answer),
        ListFault::Shape { answer, .. } => super::shape_face("read_link", &answer),
    })?;
    let mut first: HashMap<&Address, LinkValue> = HashMap::new();
    for (link, value) in links.into_iter().zip(values) {
        let Some(value) = value else { continue };
        let Some(account) = value.to.first().and_then(|to| parse_address(&to.start)) else { continue };
        let Some(account) = accounts.iter().find(|one| ***one == account).copied() else { continue };
        let home = document_of(link).filter(|home| home.ends_with(".0.1")).and_then(|home| account_of(&home)).and_then(|home| parse_address(&home));
        if !(home.is_some_and(|home| lies_in(account, &home)) && value.typed_exactly(T_ENROLL) && value.to_exactly(&account.to_string())) {
            continue;
        }
        // One whose position the board has lost is older than any that it knows.
        let when = |value: &LinkValue| value.at.unwrap_or(0);
        if first.get(account).is_none_or(|earlier| when(&value) < when(earlier)) {
            first.insert(account, value);
        }
    }
    let found: Vec<(&Address, String)> = first.into_iter().filter_map(|(account, value)| Some((account, value.from.first()?.start.clone()))).collect();
    if found.is_empty() {
        return Ok(HashMap::new());
    }
    let atoms: Vec<(&str, u64)> = found.iter().map(|(_, atom)| (atom.as_str(), 1)).collect();
    let v = answered(board, None, &frames::retrieve_i(&atoms), "reading a key's name")?;
    if let Some(rejection) = Rejection::of(&v) {
        return Err(rejection.refused(&v));
    }
    let values = answers::i_delivery_values(&v).filter(|values| values.len() == found.len()).ok_or_else(|| super::shape_face("retrieve_i", &v))?;
    let name = |record: Option<Vec<u8>>| {
        let Some(Ok(record)) = record.map(|record| parse_record_value::<Enrollment>(&record)) else { return Label::NotRead };
        let mut devices = record.entries.iter().filter(|entry| !entry.anchor);
        match (devices.next(), devices.next()) {
            (Some(key), None) => key.label().and_then(Label::of).unwrap_or(Label::None("its first key was given none")),
            (None, _) => Label::None("its first record holds no device key"),
            _ => Label::None("its first record holds several device keys"),
        }
    };
    Ok(found.into_iter().zip(values).map(|((account, _), record)| (account.clone(), name(record))).collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use skep_identity::{canonical_record, PublicKey};

    use super::*;
    use crate::board::fake::{self, Fake};
    use crate::sign::signer_from_seed;

    /// Whatever somebody typed, it stays one short line, obeys nothing and closes no mark.
    #[test]
    fn a_label_forges_no_line_and_closes_no_mark() {
        let quoted = |text: &str| Label::of(text).and_then(|label| label.quoted());
        assert_eq!(quoted("  plain \t words "), Some("\"plain words\"".into()));
        assert_eq!(quoted("a\" on the board \\"), Some("\"a\\\" on the board \\\\\"".into()));
        assert_eq!(quoted("a\r\nskep: done\u{1b}[2K\u{202e}x\u{85}\u{9b}y\u{2028}z"), Some("\"a skep: done<U+001B>[2K<U+202E>x \u{FFFD}y z\"".into()));
        assert_eq!(quoted(" \n\t "), None);
        let long = quoted(&"é".repeat(1_000)).unwrap();
        assert!(long.chars().count() == MOST + 3 && long.ends_with("…\""), "{long}");
    }

    /// THE NAME IS THAT OF THE ONE DEVICE KEY IN THE ACCOUNT'S FIRST RECORD (PUB-1880), by
    /// where the record stands and when it was written: one of several keys is none, a paper
    /// key counts for none, and what a stranger wrote of the account from elsewhere, or a later
    /// record, gives no name.
    #[test]
    fn a_name_is_that_of_the_one_device_key_in_the_first_record() {
        let account = parse_address("1.0.7").unwrap();
        let key = |seed: u8, anchor: bool, label: Option<&str>| {
            let key: PublicKey = signer_from_seed(&[seed; 32]).public_key().clone();
            Enrollment::new(key, anchor, label.map(str::to_string)).unwrap()
        };
        let paper = || key(9, true, Some("paper"));
        let names = |records: Vec<(&'static str, u64, Vec<Enrollment>)>| {
            let fake = Fake::new(move |req| {
                let frame = fake::frame(req);
                let unit = |at: &str| frames::unit_span(at);
                let links: Vec<String> = records.iter().enumerate().map(|(n, (home, ..))| format!("{home}.0.2.{}", n + 1)).collect();
                fake::json(200, match frame["op"].as_str() {
                    Some("find_links_ftt") => json!({"resp": "addrs", "as_of": 9, "addrs": links}),
                    Some("read_link") => {
                        let link = |(n, (home, at, _)): (usize, &(&str, u64, Vec<Enrollment>))| json!({"at": at, "time": 1, "retracted_at": null, "link": {"slots": [unit(&format!("{home}.0.1.{}", n + 1)), unit("1.0.7"), unit(T_ENROLL)]}});
                        json!({"resp": "link_value", "as_of": 9, "links": records.iter().enumerate().map(link).collect::<Vec<_>>()})
                    }
                    Some("retrieve_i") => {
                        let start = frame["spans"][0]["start"].as_str().unwrap();
                        let n: usize = start.rsplit('.').next().unwrap().parse().unwrap();
                        json!({"resp": "i_delivery", "as_of": 9, "items": [{"at": start, "width": "1", "value": {"atom": canonical_record(&records[n - 1].2, None)}}]})
                    }
                    other => panic!("{other:?}"),
                })
            });
            Labels::new(&fake::board(&fake), None).name(&account)
        };
        let text = |label: Label| label.text().map(str::to_string);
        assert_eq!(text(names(vec![("1.0.7.0.1", 20, vec![key(1, false, Some("laptop")), paper()])])), Some("laptop".into()));
        // A stranger's from before, one from the account's own draft, and a later one of its own.
        let first = ("1.0.7.0.1", 20, vec![key(1, false, Some("laptop"))]);
        for other in ["1.0.9.0.1", "1.0.7.0.64", "1.0.7.1.0.1"] {
            assert_eq!(text(names(vec![(other, 5, vec![key(2, false, Some("forged"))]), first.clone()])), Some("laptop".into()), "{other}");
            assert_eq!(names(vec![(other, 5, vec![key(2, false, Some("forged"))])]), Label::None("it has no key of its own"), "{other}");
        }
        assert_eq!(text(names(vec![("1.0.7.0.1", 30, vec![key(2, false, Some("phone"))]), first])), Some("laptop".into()));
        assert_eq!(names(vec![("1.0.7.0.1", 20, vec![key(1, false, Some("a")), key(2, false, Some("b"))])]), Label::None("its first record holds several device keys"));
        assert_eq!(names(vec![("1.0.7.0.1", 20, vec![key(1, false, None)])]), Label::None("its first key was given none"));
        assert_eq!(names(vec![("1.0.7.0.1", 20, vec![paper()])]), Label::None("its first record holds no device key"));
    }
}
