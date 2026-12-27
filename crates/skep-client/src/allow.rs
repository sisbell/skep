//! The owner's lines past the check for secrets, as the check reads them.
//!
//! An account's owner lets one exact value pass by a record in their account's
//! first document (`skep_registry`'s `allow_line`, PUB-2915, PUB-2916). This
//! module reads those records off a board and says which value one lets pass
//! ([`Lines::by`]); it writes none. The act that writes one is
//! `ceremony::allow_line`'s, and the check that asks is
//! [`leak_gate`](crate::leak_gate)'s.
//!
//! **Whose lines count** (`whose`; PUB-2901, PUB-2902). Those of the account
//! whose key set opens the publisher's: its own, or the nearest account above it
//! that has keys. So whoever gave an account away has no say in it any more. An
//! account at or beneath an agent space goes by the account that the topmost
//! such space belongs to, whatever keys stand beneath it.
//!
//! **Which records are lines.** A link typed exactly so, homed in that document,
//! made from one value of it and with no target, whose value reads as a line
//! with a signature in it (PUB-2989). Words that read like one are none.
//!
//! **Which line counts for a value** (`latest`; PUB-2990, PUB-2991). One at a
//! time. The records are walked in the order they were written, those taken back
//! among them: the first for the value has nothing to replace, and each later
//! one takes the place of the one it names. Any line that names the latest moves
//! it, whether its key can be read or not, and one that names anything else
//! counts for nothing: an older line, a copy of one sent again. So a newer line
//! that is taken back never brings an older one back. The latest counts where it
//! stands:
//!
//! - it is not taken back;
//! - its key can be read, and the fingerprint made under it is the line's;
//! - its signature verifies under a key that opens the account now. The board
//!   judged it when it was written, by the keys of that day; judged by today's, a
//!   line that a thief's key wrote ends with that key, and so does one that was
//!   left in an account before it was given away.
//!
//! **What cannot be read lets nothing pass** (PUB-2849): a read that fails gives
//! no line at all, with the reason, and never an error of its own, since an act
//! with no match goes on without it.
//!
//! **What it costs.** Where no line stands, the key set and one search in that
//! one document. Else every link of that document is read by its address, some
//! thousand a request, then the lines' own words, their keys and the head the
//! signatures name. A link that anybody else makes to the document is homed in a
//! document of theirs and is never read.

use std::collections::BTreeMap;

use skep_address::Address;
use skep_identity::{framed, SigAlgRow, ALLOW_LINE_TAG};
use skep_registry::{parse_allow_line, t_allow_line, AllowLine, Day};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::address::{doc_1_of, document_of, parent_account, parse_address};
use crate::board::answers::{self, LinkValue};
use crate::board::{frames, Answer, Board, KeySet, KeySetAnswer, ListFault, Rejection, Token};
use crate::halt::Halt;
use crate::leak_gate::kinds::{LINES_KEY, LINES_KEY_DIGITS};
use crate::leak_gate::LinesRead;
use crate::share::agent_space_of;
use crate::sign::RecordFrame;

pub mod values;

#[cfg(test)]
mod tests;

/// How many links of a document are read at a time.
const LINKS: u64 = 1024;

/// How many positions a written key takes, a byte each.
pub(crate) const KEY_WIDTH: u64 = (LINES_KEY.len() + LINES_KEY_DIGITS) as u64;

/// The key that the fingerprints of an owner's lines are made under.
///
/// It prints as none of itself and is wiped as it is dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Key([u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(…)")
    }
}

impl Key {
    pub(crate) fn of(bytes: [u8; 32]) -> Key {
        Key(bytes)
    }

    /// Returns the key that `text` spells, and `None` for any other text.
    pub(crate) fn parse(text: &[u8]) -> Option<Key> {
        let digits = std::str::from_utf8(text).ok()?.strip_prefix(LINES_KEY)?;
        crate::hex::decode32(digits).map(Key)
    }

    /// Returns the key as it is written.
    pub(crate) fn text(&self) -> String {
        format!("{LINES_KEY}{}", crate::hex::encode(&self.0))
    }

    /// Returns the fingerprint of `value` under the key: BLAKE3 in its keyed
    /// mode over the value framed under the line's tag (PUB-2977, PUB-2997,
    /// PUB-2978).
    pub(crate) fn fingerprint(&self, value: &[u8]) -> [u8; 32] {
        let mut framed = framed(ALLOW_LINE_TAG, &[value]);
        let print = *blake3::keyed_hash(&self.0, &framed).as_bytes();
        framed.zeroize();
        print
    }
}

/// One owner's line, as it was read.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    /// Its link.
    pub(crate) link: Address,
    /// What it says.
    pub(crate) says: AllowLine,
    /// The key it names, where that could be read.
    pub(crate) key: Option<Key>,
    /// Whether it was taken back.
    pub(crate) taken_back: bool,
    /// Whether a key that opens the account now signed it; asked only of a line
    /// that was not taken back.
    pub(crate) signed: bool,
}

/// The owner's lines, as a board gave them.
///
/// Only their reading makes them ([`Lines::read_for`]), so nothing else can say
/// that a value may pass:
///
/// ```compile_fail,E0451
/// let lines = skep_client::allow::Lines { read: Default::default(), lines: Vec::new() };
/// ```
#[derive(Debug, Clone)]
pub struct Lines {
    read: LinesRead,
    lines: Vec<Line>,
}

impl Lines {
    /// Returns no line at all: nobody asked for them.
    pub fn none() -> Lines {
        Lines { read: LinesRead::default(), lines: Vec::new() }
    }

    /// Returns no line at all, since they could not be read, for the reason
    /// `why`.
    pub fn not_read(why: impl Into<String>) -> Lines {
        Lines { read: LinesRead { unread: Some(why.into()), ..LinesRead::default() }, lines: Vec::new() }
    }

    /// Reads the lines that count for what `account` publishes, under `token`.
    ///
    /// It never fails: what cannot be read lets nothing pass, and says why.
    pub fn read_for(board: &Board, token: &Token, account: &str) -> Lines {
        let whose = match whose(board, account) {
            Ok(Some(whose)) => whose,
            Ok(None) => return Lines::none(),
            Err(halt) => return Lines::not_read(reason(&halt)),
        };
        Lines::of(board, token, &whose)
    }

    /// Reads the lines of the account that `whose` names.
    pub(crate) fn of(board: &Board, token: &Token, whose: &Whose) -> Lines {
        let read = LinesRead { owner: parse_address(&whose.account), document: parse_address(&doc_1_of(&whose.account)), unread: None };
        match read_lines(board, token, whose) {
            Ok(lines) => Lines { read, lines },
            Err(halt) => Lines { read: LinesRead { unread: Some(reason(&halt)), ..read }, lines: Vec::new() },
        }
    }

    /// Reads the lines of the account that `whose` names, those taken back too
    /// where none stands any more: a new line has to name the latest, taken back
    /// or not.
    ///
    /// # Errors
    ///
    /// What cannot be read, since a line written over what is not known could
    /// count for nothing.
    pub(crate) fn all_of(board: &Board, token: &Token, whose: &Whose) -> Result<Lines, Halt> {
        let (home, ty) = (doc_1_of(&whose.account), t_allow_line().to_string());
        let standing = standing(board, token, &home, &ty)?;
        let read = LinesRead { owner: parse_address(&whose.account), document: parse_address(&home), unread: None };
        Ok(Lines { read, lines: every_line(board, token, whose, &home, &ty, &standing)? })
    }

    /// Returns whose lines they are, and why they were not read where they were
    /// not.
    pub fn read(&self) -> LinesRead {
        self.read.clone()
    }

    /// Returns the address of the line that lets `value` pass, where one does.
    pub fn by(&self, value: &[u8]) -> Option<Address> {
        self.standing(value).map(|line| line.link.clone())
    }

    /// Returns the line that lets `value` pass, where one does.
    pub(crate) fn standing(&self, value: &[u8]) -> Option<&Line> {
        self.latest(value).filter(|line| line.is_for(value) && !line.taken_back && line.signed)
    }

    /// Returns the latest line for `value`, whether it counts or not: the one
    /// that a new line has to name.
    pub(crate) fn latest(&self, value: &[u8]) -> Option<&Line> {
        let mut latest: Option<&Line> = None;
        for line in &self.lines {
            let follows = match latest {
                Some(latest) => line.says.replaces.as_ref() == Some(&latest.link),
                None => line.says.replaces.is_none() && line.is_for(value),
            };
            if follows {
                latest = Some(line);
            }
        }
        latest
    }

    /// Returns a key that a line of theirs names and that could be read, with
    /// the address it was written at.
    pub(crate) fn a_key(&self) -> Option<(&Address, &Key)> {
        self.lines.iter().find_map(|line| Some((&line.says.key, line.key.as_ref()?)))
    }
}

impl Line {
    fn is_for(&self, value: &[u8]) -> bool {
        let print = |key: &Key| crate::hex::encode(&key.fingerprint(value)) == self.says.fingerprint.as_str();
        self.key.as_ref().is_some_and(print)
    }

    /// Returns since when its secret is dead, where the line says so.
    pub(crate) fn dead_since(&self) -> Option<&Day> {
        self.says.dead_since.as_ref()
    }
}

/// The account whose lines count for another, with the keys that open it.
#[derive(Debug, Clone)]
pub(crate) struct Whose {
    /// The account.
    pub(crate) account: String,
    /// Its keys, as they stand.
    pub(crate) keys: KeySet,
}

/// Returns whose lines count for what `account` publishes; nothing where no key
/// opens it, as on a board that nobody has claimed.
///
/// # Errors
///
/// The key set's read's.
pub(crate) fn whose(board: &Board, account: &str) -> Result<Option<Whose>, Halt> {
    let of_an_agent = parse_address(account).and_then(|account| agent_space_of(&account)).map(|owner| owner.to_string());
    let mut at = Some(of_an_agent.unwrap_or_else(|| account.to_string()));
    while let Some(account) = at {
        if let KeySetAnswer::Set(keys) = board.key_set(&account)? {
            if !keys.is_empty() {
                return Ok(Some(Whose { account, keys }));
            }
        }
        at = parent_account(&account);
    }
    Ok(None)
}

/// Returns why a read failed, in few words.
fn reason(halt: &Halt) -> String {
    crate::halt::clipped(&halt.to_string(), 300).to_string()
}

/// Reads one frame under `token`.
fn asked(board: &Board, token: &Token, frame: &serde_json::Value) -> Result<serde_json::Value, Halt> {
    match board.op(Some(token), frame)? {
        Answer::Closed => Err(ended()),
        Answer::Document(v) => match Rejection::of(&v) {
            Some(rejection) => Err(rejection.refused(&v)),
            None => Ok(v),
        },
    }
}

fn ended() -> Halt {
    Halt::face("the session ended while the owner's lines were read", "the board answered `Skepd-Session: closed`", "open a session and do it again")
}

fn shape(v: &serde_json::Value) -> Halt {
    Halt::face("the board answered a shape this client does not know", crate::halt::clipped(&v.to_string(), 200).to_string(), "this is a fault in this client or the board")
}

/// Reads every line of an account's first document, in the order they were
/// written.
fn read_lines(board: &Board, token: &Token, whose: &Whose) -> Result<Vec<Line>, Halt> {
    let (home, ty) = (doc_1_of(&whose.account), t_allow_line().to_string());
    // Without one that stands there is nothing to weigh.
    let standing = standing(board, token, &home, &ty)?;
    if standing.is_empty() {
        return Ok(Vec::new());
    }
    every_line(board, token, whose, &home, &ty, &standing)
}

/// Reads which lines of `home` nobody took back.
fn standing(board: &Board, token: &Token, home: &str, ty: &str) -> Result<Vec<String>, Halt> {
    let v = match board.op(Some(token), &frames::find_links_ftt_home(ty, home))? {
        Answer::Closed => return Err(ended()),
        Answer::Document(v) => v,
    };
    match Rejection::of(&v) {
        Some(rejection) if rejection.key() == "doc_not_registered" => Ok(Vec::new()),
        Some(rejection) => Err(rejection.refused(&v)),
        None => Ok(answers::addrs(&v).ok_or_else(|| shape(&v))?.into_iter().map(str::to_string).collect()),
    }
}

/// Reads every line of `home`, those taken back among them, of which `standing`
/// are the links a search answered as not taken back.
fn every_line(board: &Board, token: &Token, whose: &Whose, home: &str, ty: &str, standing: &[String]) -> Result<Vec<Line>, Halt> {
    let is_one = |value: &LinkValue| {
        let [from] = value.from.as_slice() else { return None };
        (value.typed_exactly(ty) && value.to.is_empty() && from.is_unit() && document_of(&from.start).as_deref() == Some(home)).then(|| from.start.clone())
    };
    let mut links: Vec<(String, LinkValue, String)> = Vec::new();
    for from in (1..).step_by(LINKS as usize) {
        let addresses: Vec<String> = (from..from + LINKS).map(|n| format!("{home}.0.2.{n}")).collect();
        let read = answers::link_values(&addresses, |frame| board.op_list(Some(token), frame)?.ok_or_else(ended), answers::answer_too_large).map_err(|fault| match fault {
            ListFault::Read(halt) => halt,
            ListFault::Refused { rejection, answer, .. } => rejection.refused(&answer),
            ListFault::Shape { answer, .. } => shape(&answer),
        })?;
        // The links of a document are numbered with no gap, and this one is
        // published: an address that no link stands at is past the last.
        let ends = read.last().is_none_or(Option::is_none);
        links.extend(addresses.into_iter().zip(read).filter_map(|(link, value)| {
            let value = value?;
            let atom = is_one(&value)?;
            Some((link, value, atom))
        }));
        if ends {
            break;
        }
    }
    let mut records = Vec::new();
    for part in links.chunks(frames::MAX_WIRE_LIST) {
        let atoms: Vec<(&str, u64)> = part.iter().map(|(_, _, atom)| (atom.as_str(), 1)).collect();
        let v = asked(board, token, &frames::retrieve_i(&atoms))?;
        let atoms = answers::i_delivery_values(&v).filter(|atoms| atoms.len() == part.len()).ok_or_else(|| shape(&v))?;
        records.extend(part.iter().zip(atoms).filter_map(|((link, value, _), atom)| {
            let record = parse_allow_line(&atom?).ok()?;
            let sig = record.sig.clone()?;
            Some((parse_address(link)?, value.retracted_at.is_some() || !standing.contains(link), record, sig))
        }));
    }
    let keys = keys_at(board, token, records.iter().map(|(_, _, record, _)| &record.line.key));
    let mut lines = Vec::with_capacity(records.len());
    for (link, taken_back, record, sig) in records {
        let signed = !taken_back && signed_now(board, whose, home, ty, &record.canonical_sigless(), &sig)?;
        lines.push(Line { link, key: keys.get(&record.line.key).cloned(), says: record.line, taken_back, signed });
    }
    Ok(lines)
}

/// Reads the keys written at `addresses`: those that the board gives and that
/// read as one. Each address is asked of alone, since a read of several is
/// refused whole where one is withheld.
pub(crate) fn keys_at<'k>(board: &Board, token: &Token, addresses: impl IntoIterator<Item = &'k Address>) -> BTreeMap<Address, Key> {
    let mut keys: BTreeMap<Address, Option<Key>> = BTreeMap::new();
    for address in addresses {
        if !keys.contains_key(address) {
            let text = asked(board, token, &frames::retrieve_i(&[(&address.to_string(), KEY_WIDTH)])).ok().and_then(|v| text_of(&v));
            keys.insert(address.clone(), text.and_then(|text| Key::parse(&text)));
        }
    }
    keys.into_iter().filter_map(|(address, key)| Some((address, key?))).collect()
}

/// Returns the text that a read by identity answers, and nothing where a position
/// of it holds none or a value of more bytes than one.
fn text_of(v: &serde_json::Value) -> Option<Vec<u8>> {
    let one = |value: Option<Vec<u8>>| value.filter(|value| value.len() == 1).map(|value| value[0]);
    answers::i_delivery_values(v)?.into_iter().map(one).collect()
}

/// Returns whether `sig` is one of a key that opens the account now, over the
/// record that `sigless` spells in `home`.
///
/// # Errors
///
/// The read of the board's head's.
fn signed_now(board: &Board, whose: &Whose, home: &str, ty: &str, sigless: &str, sig: &str) -> Result<bool, Halt> {
    let (Some(term), Some(blob)) = (board.board_term()?, crate::hex::decode(sig)) else { return Ok(false) };
    Ok(whose.keys.enrolled.iter().any(|enrolled| {
        let alg = enrolled.key.alg();
        let frame = RecordFrame { alg, board: term, home_account: &whose.account, home, ty, to: &[], sigless: sigless.as_bytes() }.compose();
        let row = SigAlgRow::of_token(alg);
        row.zip(frame).is_some_and(|(row, frame)| skep_signature::verify(row.tag, &enrolled.key, &frame, &blob).is_ok())
    }))
}
