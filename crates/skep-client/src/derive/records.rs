//! The one admitted read (`client.md` §1.1; §9 items 44, 50).
//!
//! It reads an account's credential records over its two residence
//! addresses — AUTH-5.68's discovery per AUTH-2.113, `find_links_ftt` over
//! the enroll and retire types naming the account, per record `read_link`
//! at the address it answered, a content read bounded to the credential
//! atoms that discovery returned (`retrieve_v` at the atom's position, the
//! I→V inversion over `image`, AUTH-2.114), the bisection over `/op-at` for
//! each record's position (at most 2·⌈log₂ head⌉ + 3 probes, AUTH-5.68) — once
//! a walk, where the walk hands each reading the positions it has found
//! ([`Placed`]), since a position never changes (AUTH-1929) — and
//! the hand: at a record carrying its own `sig` — every record above the
//! claim — the key that verifies it over the `record` frame, this store's
//! own keys first, then a trial over the set that opens the home's account
//! as of the record's base as the board serves it (AUTH-2.94; P12) — an
//! ATTRIBUTION, who signed, never a verdict: whether the record counts is
//! the signature-filtered table's to say (`crate::verify`), which judges
//! every record of this read under its own candidates and grades; at a
//! record with no `sig` — the ceremony's own genesis — `/changes.key` at
//! that position. Below the retention floor a
//! position-addressed read answers `history_reclaimed` — an answer, never an
//! exit (§2.3) — and the order is derived position-free, genesis-first
//! (AUTH-2.100) plus link-address order (AUTH-5.69); the position and the
//! hand are then not derivable and the face asserts neither (§9 item 50).
//!
//! **Which links are the account's.** The discovery matches by overlap, so it
//! answers links that are no record of the account's, and any account may
//! write one. A link is kept only where its stored type is exactly the kind's
//! and its stored `to` exactly the account (AUTH-1219). One whose own read the
//! board refuses for its weight is passed over too: a credential link's three
//! slots never weigh so much, so it is another's, whatever its `to` says, and
//! it ends nobody's read. Any other link that does not read, or whose read the
//! board refuses, could be the account's own, and ends the read naming it, as
//! does a record whose bytes do not read (SP-14): passed over, a key's record
//! would be missing and nothing would say so.
//!
//! The label a fingerprint carries is the one on the record that first
//! enrolled it (AUTH-5.69).
//!
//! `H.1`'s pair is the record frame's `board` term and every entry frame's,
//! read once per board by [`Board::board_term`]; the frame itself is
//! `skep_identity::RecordFrame`'s, the bytes the writing hand signed,
//! composed by the shared table's trial ([`signer_of`]) over the record as
//! the table reads it ([`CredentialRecord`]).

use std::collections::HashMap;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use skep_address::Address;
use skep_identity::{parse_record_value, signer_of, BoardTerm, CredentialRecord, Enrollment, Fingerprint, HybridBlob, PublicKey, RecordKind};

use crate::address::{document_of, parent_account, parse_address, within_principal_depth};
use crate::board::answers::ImageIspan;
use crate::board::{answers, frames, guest_closed, off_the_wire, value_read, Answer, AtAnswer, Board, ChangeKey, KeySet, KeySetAnswer, LinkSpan, LinkValue, ListFault, Rejection, ValueRead, T_CLAIM, T_ENROLL, T_RETIRE};
use crate::halt::Halt;

#[cfg(test)]
mod tests;

/// A credential record's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An enrollment record.
    Enroll,
    /// A retirement record.
    Retire,
}

impl Kind {
    /// Returns the record class's type address.
    ///
    /// It is the deposit's declaration, its link's type and the record
    /// frame's `ty` row alike (AUTH-5.4; PUB-2.63).
    pub fn type_address(self) -> &'static str {
        match self {
            Kind::Enroll => T_ENROLL,
            Kind::Retire => T_RETIRE,
        }
    }

    /// Returns the kind as the shared table names it.
    pub fn record_kind(self) -> RecordKind {
        match self {
            Kind::Enroll => RecordKind::Enroll,
            Kind::Retire => RecordKind::Retire,
        }
    }
}

/// The hand that wrote a record, as this read names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hand {
    /// A key: the one that verifies the record's own `sig`.
    ///
    /// At an unsigned row, it is the one `/changes.key` testifies.
    Key(Fingerprint),
    /// An unsigned row's bare-session testimony — the ceremony's genesis.
    Bare,
    /// The board's own daemon.
    System,
    /// A `sig` no candidate verifies.
    ///
    /// It is an operator's hand past the check (AUTH-4.54), or a record
    /// carried from another home or board: "signed by no key of this
    /// account's set", inert to the filter.
    NoKeyVerifies,
    /// Not readable here, and the face asserts none.
    ///
    /// Below the retention floor, a lost testimony, no `H.1`.
    Unreadable(String),
}

/// One credential record, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The record's kind.
    pub kind: Kind,
    /// The deposit's link address.
    pub link: String,
    /// The home — a doc 1 (AUTH-2.127).
    pub home: String,
    /// The home's account (ω over the home).
    pub home_account: String,
    /// The subject — the link's `to`, the account the read was made for.
    pub subject: String,
    /// The record atom's I-address.
    pub atom: String,
    /// The record's own bytes, as the atom holds them.
    pub bytes: Vec<u8>,
    /// The sig-less canonical record (AUTH-4.58: the record's identity).
    pub sigless: String,
    /// The `sig` member, where the record carries one.
    pub sig: Option<String>,
    /// An enrollment's entries.
    pub enrolled: Vec<Enrollment>,
    /// A retirement's fingerprints.
    pub retired: Vec<Fingerprint>,
    /// The commit position, where it is above the floor.
    pub position: Option<u64>,
    /// The base — the greatest committed position below `position`.
    pub base: Option<u64>,
    /// The hand.
    pub hand: Hand,
    /// Whether the act is anchor-grade by its own entries: an anchor-flagged
    /// enrollment (AUTH-3.20, AUTH-3.22).
    ///
    /// A retirement's grade — whether it names an anchor of the set as of its
    /// base — is read off the signature-filtered table at that base and never
    /// off the board's served set (the signed-ops design record §4.5's clause
    /// (a)), so it is the table's to read (`crate::verify`) and `false` here.
    pub anchor_grade: bool,
}

/// A record's addresses as [`skep_address::Address`]es — the members the
/// record frame and the shared table take typed, parsed from the read's
/// dotted spellings.
pub(crate) struct RecordAddresses {
    link: Address,
    home: Address,
    home_account: Address,
    subject: Address,
    ty: Address,
}

/// The read's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Records {
    /// The account the read was made for.
    pub account: String,
    /// The records, genesis-first.
    ///
    /// The records whose position is not known follow in link-address order,
    /// then the rest by position.
    pub records: Vec<Record>,
    /// The committed head the read was made at.
    pub head: u64,
    /// The retention floor, where a position-addressed read met it.
    pub floor: Option<u64>,
    /// The attestation boundary — the board's claim entry.
    ///
    /// It is read as the position of the claim link `find_links` answers
    /// (signed-ops §5.5); `None` while unclaimed, or below the floor
    /// (undeterminable).
    pub claim_entry: Option<u64>,
    /// Whether the board is claimed at all.
    pub claimed: bool,
}

impl Records {
    /// Returns the genesis record — the first enrollment of the read.
    ///
    /// AUTH-2.100: genesis at most once.
    pub fn genesis(&self) -> Option<&Record> {
        self.records.iter().find(|r| r.kind == Kind::Enroll)
    }

    /// Returns the record that first enrolled `fp`, where one stands.
    ///
    /// It is the one (AUTH-5.69) whose label the key carries, and whose link
    /// a supersession trail names as its `old` (AUTH-5.59 step 2).
    pub fn enrollment_of(&self, fp: &Fingerprint) -> Option<&Record> {
        self.records.iter().find(|r| r.kind == Kind::Enroll && r.enrolled.iter().any(|e| Fingerprint::of(&e.key) == *fp))
    }

    /// Returns the label carried by the record that first enrolled `fp`.
    ///
    /// AUTH-5.69: `None` where that record carried none (a label is never
    /// empty, AUTH-1.24); every later mention is informational.
    pub fn label_of(&self, fp: &Fingerprint) -> Option<String> {
        self.enrollment_of(fp)?.enrolled.iter().find(|e| Fingerprint::of(&e.key) == *fp)?.label().map(str::to_string)
    }

    /// Returns the retirement record naming `fp`, where one stands.
    pub fn retirement_of(&self, fp: &Fingerprint) -> Option<&Record> {
        self.records.iter().find(|r| r.kind == Kind::Retire && r.retired.contains(fp))
    }

    /// Returns the label of a hand, where the hand is a key.
    ///
    /// It is the key's label as this account's records first enrolled it
    /// (AUTH-5.69).
    pub fn label_of_hand(&self, hand: &Hand) -> Option<String> {
        match hand {
            Hand::Key(fp) => self.label_of(fp),
            _ => None,
        }
    }
}

/// One entry the person holds, for the whole-set compare.
///
/// It is the payload this device composed, or an anchor file's public
/// members (`client.md` §2.2 `verify`; AUTH-4.58's detection; P25):
/// fingerprint and anchor flag, and the label where it carries one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The entry's fingerprint.
    pub fingerprint: Fingerprint,
    /// The entry's anchor flag.
    pub anchor: bool,
    /// The entry's label, where it carries one.
    pub label: Option<String>,
}

/// One difference between the genesis record and what the person holds.
///
/// It is a key added, a key missing, a flag flipped: halt in AUTH-5.53's
/// terms, this account is *not* yours to keep as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// In the genesis and not held.
    Added { fingerprint: Fingerprint, anchor: bool, label: Option<String> },
    /// Held and not in the genesis.
    Missing { fingerprint: Fingerprint, anchor: bool, label: Option<String> },
    /// Held and present, the anchor flag flipped.
    FlagFlipped { fingerprint: Fingerprint, held_anchor: bool, genesis_anchor: bool },
}

/// The whole-set compare's answer.
///
/// It holds the differences, and the current set's further entries listed
/// as later acts for the person to recognise (P27), never as differences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WholeSet {
    /// The differences between the genesis record and what is held.
    pub differences: Vec<Difference>,
    /// The current set's further entries, as later acts.
    pub later: Vec<Held>,
}

/// Runs the whole-set compare: the genesis record against `held`.
///
/// The genesis record — the first enrollment of the admitted read, its
/// bytes readable position-free below the floor — is compared entry for
/// entry, fingerprint and anchor flag; the current enrolled set's further
/// entries are the later acts. `None` where the account has no genesis
/// record to compare against.
pub fn compare_whole_set(records: &Records, current: &KeySet, held: &[Held]) -> Option<WholeSet> {
    let genesis = records.genesis()?;
    let mut differences = Vec::new();
    let genesis_entries: Vec<Held> = genesis
        .enrolled
        .iter()
        .map(|e| Held { fingerprint: Fingerprint::of(&e.key), anchor: e.anchor, label: e.label().map(str::to_string) })
        .collect();
    for g in &genesis_entries {
        match held.iter().find(|h| h.fingerprint == g.fingerprint) {
            None => differences.push(Difference::Added { fingerprint: g.fingerprint, anchor: g.anchor, label: g.label.clone() }),
            Some(h) if h.anchor != g.anchor => {
                differences.push(Difference::FlagFlipped { fingerprint: g.fingerprint, held_anchor: h.anchor, genesis_anchor: g.anchor })
            }
            Some(_) => {}
        }
    }
    for h in held {
        if !genesis_entries.iter().any(|g| g.fingerprint == h.fingerprint) {
            differences.push(Difference::Missing { fingerprint: h.fingerprint, anchor: h.anchor, label: h.label.clone() });
        }
    }
    let later: Vec<Held> = current
        .enrolled
        .iter()
        .filter(|e| !genesis_entries.iter().any(|g| g.fingerprint == e.fingerprint))
        .map(|e| Held { fingerprint: e.fingerprint, anchor: e.anchor, label: records.label_of(&e.fingerprint) })
        .collect();
    Some(WholeSet { differences, later })
}

impl Record {
    /// Returns the record's addresses parsed, `None` where one the board
    /// served does not parse — a record that cannot be framed.
    pub(crate) fn addresses(&self) -> Option<RecordAddresses> {
        Some(RecordAddresses {
            link: parse_address(&self.link)?,
            home: parse_address(&self.home)?,
            home_account: parse_address(&self.home_account)?,
            subject: parse_address(&self.subject)?,
            ty: parse_address(self.kind.type_address())?,
        })
    }

    /// Returns the record as the shared table reads it, over `addresses`,
    /// its own ([`Record::addresses`]).
    pub(crate) fn as_credential<'a>(&'a self, addresses: &'a RecordAddresses) -> CredentialRecord<'a> {
        CredentialRecord {
            kind: self.kind.record_kind(),
            link: &addresses.link,
            home: &addresses.home,
            home_account: &addresses.home_account,
            subject: &addresses.subject,
            ty: &addresses.ty,
            sigless: self.sigless.as_bytes(),
            sig: self.sig.as_deref(),
            enrolled: &self.enrolled,
            retired: &self.retired,
            position: self.position,
        }
    }

    /// Returns the first candidate whose own row verifies `blob` — the trial.
    ///
    /// It is the shared table's trial ([`signer_of`]), run over candidates
    /// of this reader's choosing: both halves of `blob` verify over this
    /// record's `record` frame under that candidate's row (AUTH-4.32's rule,
    /// as `skep_signature::verify` holds it) — the frame composed from the
    /// record's own home, home account, kind, subject and sig-less body, and
    /// re-composed per candidate since `alg` names the signing key's token.
    /// `None` where no candidate verifies, or an address of the record does
    /// not parse and no frame can be composed.
    pub fn signed_by<'a>(&self, term: BoardTerm, blob: &[u8], candidates: impl IntoIterator<Item = (&'a Fingerprint, &'a PublicKey)>) -> Option<Fingerprint> {
        let addresses = self.addresses()?;
        signer_of(&self.as_credential(&addresses), term, blob, candidates, |tag, key, message, blob| skep_signature::verify(tag, key, message, blob).is_ok())
    }
}

/// One `/op-at` probe of a link's presence.
enum Probe {
    Present,
    Absent,
    Reclaimed { floor: Option<u64> },
    NotAPosition { nearest: Option<u64> },
}

/// Makes the discovery `frame` as of `at`, answering whether it finds `link`.
///
/// # Errors
///
/// [`Board::op_at`]'s; the board's refusal of the discovery and an answer of
/// it that does not read whole, neither ever the link's absence (SP-14);
/// history reads that stay busy.
fn probe(board: &Board, at: u64, frame: &Value, link: &str) -> Result<Probe, Halt> {
    for attempt in 0..8 {
        match board.op_at(None, at, frame)? {
            AtAnswer::Document(v) => {
                if let Some(r) = Rejection::of(&v) {
                    return Err(r.refused(&v));
                }
                let present = answers::addrs(&v).ok_or_else(|| off_the_wire("find_links_ftt", crate::halt::clipped(&v.to_string(), 200)))?.contains(&link);
                return Ok(if present { Probe::Present } else { Probe::Absent });
            }
            AtAnswer::HistoryReclaimed { floor } => return Ok(Probe::Reclaimed { floor }),
            AtAnswer::NotAPosition { nearest } => return Ok(Probe::NotAPosition { nearest }),
            AtAnswer::BeyondHead { .. } => return Ok(Probe::Absent),
            // A token-free `op_at` halts on the death signal itself; the arm
            // answers the same halt rather than trust that it never comes.
            AtAnswer::Closed => return Err(guest_closed()),
            AtAnswer::Busy => thread::sleep(Duration::from_millis(20 * (attempt + 1))),
        }
    }
    Err(Halt::face(
        "the board's history reads stayed busy",
        "`/op-at` answered `history_busy` eight times running: every reconstruction permit is in use",
        "retry shortly; a historical read is bounded by the board's reconstruction pool",
    ))
}

/// Returns the least position at which `find_links_ftt` returns the link.
///
/// It is the bisection (AUTH-5.68): `None` below the floor, with the floor
/// met, if any. A `nearest` the board answers — the greatest position at or
/// below the one sent (wire.md §Reading history) — is taken only inside the
/// range it was asked of, `(lo, mid]` in the loop and `(lo, head]` at the
/// head, so every step halves the open range whatever the board answers and
/// the read ends in at most 2·⌈log₂ head⌉ + 3 probes.
///
/// # Errors
///
/// The probes' halts ([`probe`]) — the reads' errors, the death signal, an
/// answer that does not read, and history reads that stay busy.
fn position_of(board: &Board, frame: &Value, link: &str, head: u64) -> Result<(Option<u64>, Option<u64>), Halt> {
    // The lowest readable position first: a 410 names the floor.
    let mut floor: Option<u64> = None;
    let mut lo: u64 = 0; // absent, or unreadable, here
    match probe(board, 0, frame, link)? {
        Probe::Reclaimed { floor: f } => {
            let f = f.unwrap_or(1);
            floor = Some(f);
            match probe(board, f, frame, link)? {
                Probe::Present => return Ok((None, floor)),
                Probe::Reclaimed { .. } => return Ok((None, floor)),
                _ => lo = f,
            }
        }
        Probe::Present => return Ok((Some(0), None)),
        _ => {}
    }
    let mut hi = head;
    match probe(board, hi, frame, link)? {
        Probe::Present => {}
        Probe::NotAPosition { nearest: Some(n) } if n > lo && n <= head => hi = n,
        _ => return Ok((None, floor)),
    }
    // A floor at or past the head the board answered for: no position above
    // it to bisect.
    if lo >= hi {
        return Ok((None, floor));
    }
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        match probe(board, mid, frame, link)? {
            Probe::Present => hi = mid,
            Probe::Absent => lo = mid,
            Probe::Reclaimed { floor: f } => {
                floor = floor.or(f);
                lo = mid;
            }
            Probe::NotAPosition { nearest } => match nearest {
                Some(n) if n > lo && n <= mid => match probe(board, n, frame, link)? {
                    Probe::Present => hi = n,
                    _ => lo = mid,
                },
                _ => lo = mid,
            },
        }
    }
    Ok((Some(hi), floor))
}

/// Returns the base of a record at `position`.
///
/// It is the greatest committed position below it.
///
/// # Errors
///
/// [`Board::op_at`]'s errors.
fn base_of(board: &Board, position: u64) -> Result<Option<u64>, Halt> {
    if position == 0 {
        return Ok(None);
    }
    let frame = frames::span_set(crate::board::HEAD_DOCUMENT);
    for attempt in 0..8 {
        return match board.op_at(None, position - 1, &frame)? {
            AtAnswer::Document(_) => Ok(Some(position - 1)),
            AtAnswer::NotAPosition { nearest } => Ok(nearest),
            AtAnswer::Busy => {
                thread::sleep(Duration::from_millis(20 * (attempt + 1)));
                continue;
            }
            _ => Ok(None),
        };
    }
    Ok(None)
}

/// Returns the set that opens `account` as of `at`.
///
/// It reads `key_set` at the account and, while empty, at each account
/// above it (AUTH-4.30 (i)), at that position. The account is ω's prefix as
/// the board named it; one deeper than the namespace delegates is
/// unreadable here, never climbed.
///
/// # Errors
///
/// [`Board::key_set_at`]'s errors.
fn set_opening_at(board: &Board, account: &str, at: u64) -> Result<Option<KeySet>, Halt> {
    if !within_principal_depth(account) {
        return Ok(None);
    }
    let mut acc = account.to_string();
    loop {
        match board.key_set_at(&acc, at)? {
            Some(KeySetAnswer::Set(set)) if !set.is_empty() => return Ok(Some(set)),
            Some(KeySetAnswer::Set(_)) => match parent_account(&acc) {
                Some(p) => acc = p,
                None => return Ok(Some(KeySet::default())),
            },
            _ => return Ok(None),
        }
    }
}

/// Returns a home's I→V inversion (AUTH-2.114).
///
/// It is the ispans its content I-addresses are arranged in, off
/// `retrieve_doc_v_span_set` and `image` — every ispan the home arranges, the
/// image read in pages where it holds more than one answer carries.
///
/// # Errors
///
/// [`Board::guest`]'s errors, and [`answers::whole_image_read`]'s; the
/// board's refusal of the home's extent, and an extent or an I-map that does
/// not read whole, never a home with no record in it (SP-14).
fn inversion(board: &Board, home: &str) -> Result<Vec<ImageIspan>, Halt> {
    let v = board.guest(&frames::span_set(home))?;
    if let Some(r) = Rejection::of(&v) {
        return Err(r.refused_about(&v, &format!("the length of {home}, a credential record's home")));
    }
    let extent = answers::content_extent(&v).ok_or_else(|| off_the_wire("retrieve_doc_v_span_set", format!("of {home}: {}", crate::halt::clipped(&v.to_string(), 200))))?;
    if extent == 0 {
        return Ok(Vec::new());
    }
    let image = match answers::whole_image_read(board, None, &frames::image(home, 1, extent))? {
        Answer::Document(image) => image,
        Answer::Closed => return Err(guest_closed()),
    };
    answers::image_ispans(&image, extent).ok_or_else(|| off_the_wire("image", crate::halt::clipped(&image.to_string(), 200)))
}

/// Returns the record atom's bytes at `atom` in `home`, through the inversion.
///
/// `None` where the home's arrangement does not hold the atom, and where the
/// value there is of another kind, no atom's.
///
/// # Errors
///
/// [`Board::guest`]'s errors; the board's refusal of the value, and a value
/// that does not read or that the board withholds, each naming the atom: a
/// record is never dropped for bytes that were not read (SP-14).
fn atom_bytes(board: &Board, home: &str, ispans: &[ImageIspan], atom: &str) -> Result<Option<Vec<u8>>, Halt> {
    let Some(ordinal) = answers::ordinal_of(ispans, atom) else { return Ok(None) };
    let v = board.guest(&frames::retrieve_v(home, ordinal, 1))?;
    if let Some(r) = Rejection::of(&v) {
        return Err(r.refused_about(&v, &format!("the value at {atom}, a credential record's")));
    }
    match value_read(&v) {
        Some(ValueRead::Atom(bytes)) => Ok(Some(bytes)),
        Some(ValueRead::Other) => Ok(None),
        Some(ValueRead::Withheld) | None => Err(off_the_wire("retrieve_v", format!("the credential record at {atom} does not read: {}", crate::halt::clipped(&v.to_string(), 200)))),
    }
}

/// Returns the links a search for `account`'s records of the type `ty` finds.
///
/// They come as addresses, each with the document it lies in, in address
/// order. The four-set query matches by span overlap, so a link of a type
/// beneath `ty`, or naming an account above `account` or beneath it, answers
/// too, and the caller keeps the account's own ([`atom_named`]).
///
/// # Errors
///
/// [`Board::guest_addrs`]'s errors, an answer that does not read whole among
/// them; an address of it that lies in no document, which is no link's.
fn links_of(board: &Board, ty: &str, account: &str) -> Result<Vec<(String, String)>, Halt> {
    let mut links = board.guest_addrs(&frames::find_links_ftt(ty, account))?;
    links.sort_by_cached_key(|l| components(l));
    links.into_iter().map(|link| document_of(&link).map(|home| (link.clone(), home)).ok_or_else(|| off_the_wire("find_links_ftt", format!("it names {link}, which lies in no document")))).collect()
}

/// Returns a dotted-decimal spelling's components.
///
/// They are the key address order sorts by, component by component.
fn components(address: &str) -> Vec<u128> {
    address.split('.').filter_map(|c| c.parse().ok()).collect()
}

/// Returns the spans of the slot at `index` of a `read_link` entry's link: 0
/// its `from`, 1 its `to`, 2 its type.
///
/// `None` where the slot is no list, or a span of it names no start that is an
/// address, or no width.
fn slot_spans(entry: &Value, index: usize) -> Option<Vec<LinkSpan>> {
    let spans = entry["link"]["slots"].get(index)?.as_array()?;
    spans.iter().map(|span| Some(LinkSpan { start: span["start"].as_str().filter(|start| answers::is_address(start))?.to_string(), width: span["width"].as_str()?.to_string() })).collect()
}

/// Returns the halt of a link whose `read_link` entry does not read.
fn unread_link(link: &str, entry: &Value) -> Halt {
    off_the_wire("read_link", format!("the link at {link} does not read: {}", crate::halt::clipped(&entry.to_string(), 200)))
}

/// Returns the one address the link at `link` is aimed at, off its `read_link`
/// entry, where the link's type is exactly `ty`.
///
/// It is the reader's two tests of a link a search answered (AUTH-1219): the
/// stored type is the one unit span at `ty`, and the stored `to` one address's
/// own unit span, which the caller compares with the address it searched for.
/// `None` where either fails, and where no link is there (`link: null`): such
/// a link is no record of the class, whatever its `from` holds, and its `from`
/// is not looked at.
///
/// # Errors
///
/// A type or a `to` that does not read, naming the link: it could be the
/// record searched for (SP-14).
pub(crate) fn sole_subject(link: &str, entry: &Value, ty: &str) -> Result<Option<String>, Halt> {
    if entry.get("link").is_some_and(Value::is_null) {
        return Ok(None);
    }
    let (Some(to), Some(typed)) = (slot_spans(entry, 1), slot_spans(entry, 2)) else { return Err(unread_link(link, entry)) };
    let value = LinkValue { from: Vec::new(), to, ty: typed, at: None, time: None, retracted_at: None };
    Ok(value.to.first().map(|span| span.start.clone()).filter(|subject| value.typed_exactly(ty) && value.to_exactly(subject)))
}

/// Returns the atom the link at `link` names, off its `read_link` entry, where
/// the link is a record of `account`'s of the type `ty`.
///
/// `None` where it is no such record ([`sole_subject`]), and where its `from`
/// names nothing.
///
/// # Errors
///
/// [`sole_subject`]'s; and a `from` that does not read, of a link that is the
/// account's.
fn atom_named(link: &str, entry: &Value, ty: &str, account: &str) -> Result<Option<String>, Halt> {
    if sole_subject(link, entry, ty)?.as_deref() != Some(account) {
        return Ok(None);
    }
    let from = slot_spans(entry, 0).ok_or_else(|| unread_link(link, entry))?;
    Ok(from.into_iter().next().map(|span| span.start))
}

/// Reads the one link at `link`, for the atom it names where it is a record of
/// `account`'s of the type `ty` ([`atom_named`]).
///
/// A link the board refuses for its weight alone is none. A credential link's
/// `to` and type are one address each, and its `from`, even as many addresses
/// of the one home it lies in as a slot holds, weighs less than an answer may.
/// So a link no answer carries is another's, which any account may aim at any
/// other's, and it never ends this read.
///
/// # Errors
///
/// The reads' halts; every other refusal of the read, naming the link; an
/// answer that is no list of one; and [`atom_named`]'s.
fn atom_named_alone(board: &Board, link: &str, ty: &str, account: &str) -> Result<Option<String>, Halt> {
    let v = board.guest(&frames::read_link(&[link]))?;
    match Rejection::of(&v) {
        Some(r) if r.key() == "too_many_items" => Ok(None),
        Some(r) => Err(r.refused_about(&v, &format!("the credential link at {link}"))),
        None => atom_named(link, answers::sole_entry(&v).ok_or_else(|| unread_link(link, &v))?, ty, account),
    }
}

/// Reads each of `links`, the links a search for `account`'s records of the
/// type `ty` answered, in order: the atom each names, `None` for one that is
/// no record of the account's.
///
/// The links go a wire list's worth a `read_link` list
/// ([`answers::read_list`]), each `(link, home)` read by its link. Where the
/// board refuses a link's own read, or answers no list, each link is read
/// alone and judged by its own answer ([`atom_named_alone`]).
///
/// # Errors
///
/// The reads' halts; the first link that does not read and could be the
/// account's, or whose own read is refused but for its weight, naming it.
fn atoms_named(board: &Board, links: &[(String, String)], ty: &str, account: &str) -> Result<Vec<Option<String>>, Halt> {
    let addresses: Vec<&str> = links.iter().map(|(link, _)| link.as_str()).collect();
    let mut atoms = Vec::with_capacity(links.len());
    let listed = answers::read_list(&addresses, |list| frames::read_link(list), |frame| board.guest_list(frame), answers::answer_too_large, |index, entry, _| {
        atoms.push(atom_named(addresses[index], entry, ty, account));
        true
    });
    match listed {
        Ok(()) => atoms.into_iter().collect(),
        Err(ListFault::Read(halt)) => Err(halt),
        Err(ListFault::Refused { .. } | ListFault::Shape { .. }) => addresses.iter().map(|link| atom_named_alone(board, link, ty, account)).collect(),
    }
}

/// The positions a walk's readings of the records have found, by the link's
/// address.
///
/// A walk that reads an account's records again after each of its own writes
/// hands each reading the last one's ([`credential_records_from`]), so each
/// record's position is searched for once (AUTH-1929: a position never
/// changes, and may be cached). A position that was not found is not kept: the
/// link may have been minted after the head that reading took, and is asked
/// for again.
#[derive(Debug, Clone, Default)]
pub(crate) struct Placed {
    /// Each link's position and base, the claim link's among them.
    links: HashMap<String, (u64, Option<u64>)>,
    /// The retention floor the searches met, if any.
    floor: Option<u64>,
}

impl Placed {
    /// Returns the positions `records` found.
    #[cfg(feature = "acting")]
    pub(crate) fn of(records: &Records) -> Placed {
        Placed { links: records.records.iter().filter_map(|r| Some((r.link.clone(), (r.position?, r.base)))).collect(), floor: records.floor }
    }

    /// Returns the position `link` was minted at, searched for by `frame` up
    /// to `head` where no reading has found it.
    ///
    /// # Errors
    ///
    /// [`position_of`]'s.
    fn position(&mut self, board: &Board, frame: &Value, link: &str, head: u64) -> Result<Option<u64>, Halt> {
        if let Some((position, _)) = self.links.get(link) {
            return Ok(Some(*position));
        }
        let (position, floor) = position_of(board, frame, link, head)?;
        self.floor = floor.or(self.floor);
        if let Some(position) = position {
            self.links.insert(link.to_string(), (position, None));
        }
        Ok(position)
    }

    /// Returns the base of the record at `link`, at `position`, asked for
    /// where no reading has found it.
    ///
    /// # Errors
    ///
    /// [`base_of`]'s.
    fn base(&mut self, board: &Board, link: &str, position: u64) -> Result<Option<u64>, Halt> {
        if let Some((_, Some(base))) = self.links.get(link) {
            return Ok(Some(*base));
        }
        let base = base_of(board, position)?;
        self.links.insert(link.to_string(), (position, base));
        Ok(base)
    }
}

/// Reads the account's credential records, with their positions and hands.
///
/// Each call makes the whole read: R0 makes it once and holds it for the
/// walk, and a walk reads it again where its own writes moved the records.
/// `own` is this store's own keys, tried first at a signed record's hand.
///
/// # Errors
///
/// Any of its reads' errors; the bisection's probes halt on the death
/// signal and on history reads that stay busy. A link that could be the
/// account's and does not read, one whose own read the board refuses but for
/// its weight, and a record whose bytes do not read each halt naming it (the
/// module's doc); `link: null` says that none is there.
pub fn credential_records(board: &Board, account: &str, own: &[(Fingerprint, PublicKey)]) -> Result<Records, Halt> {
    credential_records_from(board, account, own, &mut Placed::default())
}

/// Reads the account's credential records as [`credential_records`] does,
/// handed the positions `placed` a walk has found.
///
/// The records are read again whole, so one another hand wrote is found; only
/// the search for a position already found, and for its base, is not made
/// again. What this reading finds is kept in `placed` for the next.
///
/// # Errors
///
/// [`credential_records`]'s.
pub(crate) fn credential_records_from(board: &Board, account: &str, own: &[(Fingerprint, PublicKey)], placed: &mut Placed) -> Result<Records, Halt> {
    let health = board.health()?;
    let head = health.log_position();
    let claimed = health.claimant().is_some();
    let term = board.board_term()?;

    // The attestation boundary: the claim link's position.
    let mut claim_entry = None;
    if claimed {
        if let Some(claimant) = health.claimant() {
            let frame = frames::find_links_ftt_from(T_CLAIM, claimant);
            if let Some(link) = board.guest_addrs(&frame)?.first() {
                claim_entry = placed.position(board, &frame, link, head)?;
            }
        }
    }

    let mut inversions: HashMap<String, Vec<ImageIspan>> = HashMap::new();
    let mut owners: HashMap<String, String> = HashMap::new();
    let mut records = Vec::new();
    for kind in [Kind::Enroll, Kind::Retire] {
        let ty = kind.type_address();
        // The kind's links with their homes, read in as few lists as carry
        // them, and of each that is a record of this account's the atom it
        // names (AUTH-2.113's residence read is per subject).
        let links = links_of(board, ty, account)?;
        let atoms = atoms_named(board, &links, ty, account)?;
        for ((link, home), atom) in links.into_iter().zip(atoms) {
            let Some(atom) = atom.as_deref() else { continue };
            if !inversions.contains_key(&home) {
                inversions.insert(home.clone(), inversion(board, &home)?);
            }
            let Some(bytes) = atom_bytes(board, &home, &inversions[&home], atom)? else { continue };
            let home_account = match owners.get(&home) {
                Some(a) => a.clone(),
                None => {
                    let a = board.effective_owner(&home)?.map(|o| o.prefix).unwrap_or_default();
                    owners.insert(home.clone(), a.clone());
                    a
                }
            };
            let (enrolled, retired, sig, sigless, anchor_grade) = match kind {
                Kind::Enroll => match parse_record_value::<Enrollment>(&bytes) {
                    Ok(v) => {
                        let grade = v.entries.iter().any(|e| e.anchor);
                        let sigless = v.sigless_canonical_record();
                        (v.entries, Vec::new(), v.sig, sigless, grade)
                    }
                    Err(_) => continue,
                },
                Kind::Retire => match parse_record_value::<Fingerprint>(&bytes) {
                    Ok(v) => {
                        let sigless = v.sigless_canonical_record();
                        (Vec::new(), v.entries, v.sig, sigless, false)
                    }
                    Err(_) => continue,
                },
            };
            let frame = frames::find_links_ftt(ty, account);
            let position = placed.position(board, &frame, &link, head)?;
            let base = match position {
                Some(p) => placed.base(board, &link, p)?,
                None => None,
            };
            // A retirement's grade is the signature-filtered table's to read,
            // at the record's base and off that table alone — never off the
            // board's served set, the fold's (the signed-ops design record
            // §4.5's clause (a)): `anchor_grade` carries the enrollment
            // reading alone, and `false` at a retirement.
            let mut record = Record {
                kind,
                link: link.clone(),
                home: home.clone(),
                home_account: home_account.clone(),
                subject: account.to_string(),
                atom: atom.to_string(),
                bytes,
                sigless,
                sig,
                enrolled,
                retired,
                position,
                base,
                hand: Hand::Unreadable("not yet read".into()),
                anchor_grade,
            };
            record.hand = hand_of(board, &record, term, own, base)?;
            records.push(record);
        }
    }

    // Genesis-first, then the records with no position in link-address order
    // (AUTH-5.69's position-free arm), then by position: the genesis is the
    // enrollment homed in the genesis registry's doc 1 — another account's,
    // or the own doc 1's lowest link.
    records.sort_by(|a, b| {
        let genesis = |r: &Record| (r.kind == Kind::Enroll && r.home_account != account) as u8;
        genesis(b).cmp(&genesis(a)).then_with(|| match (a.position, b.position) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => components(&a.home).cmp(&components(&b.home)).then_with(|| components(&a.link).cmp(&components(&b.link))),
        })
    });
    Ok(Records { account: account.to_string(), records, head, floor: placed.floor, claim_entry, claimed })
}

/// Returns the accounts whose key records an account's own rest on, in the order
/// to read them in.
///
/// They are the claimant's, every account above `account`, top-down, and
/// `account` itself, each once: an agent's first record is signed by a key from
/// above, and a top-level account's by the claimant's.
pub fn accounts_read(claimant: &str, account: &str) -> Vec<String> {
    let mut above: Vec<String> = std::iter::successors(Some(account.to_string()), |a| parent_account(a)).collect();
    above.retain(|a| a != claimant);
    above.push(claimant.to_string());
    above.reverse();
    above
}

/// Returns the hand of one record.
///
/// A signed record's comes by the trial, an unsigned one's by
/// `/changes.key` at its position; unreadable where the inputs are not. The
/// hand is WHO SIGNED — this store's own keys tried first, then every key of
/// the set the board serves as opening the home's account at the record's
/// base — and never whether the record counts: that is the
/// signature-filtered table's verdict (`crate::verify`), under its own
/// candidates and at the act's grade, so a key that signed outside its
/// grade is named here and inert there.
///
/// # Errors
///
/// The set read's errors, and the `/changes` read's.
fn hand_of(board: &Board, record: &Record, term: Option<BoardTerm>, own: &[(Fingerprint, PublicKey)], base: Option<u64>) -> Result<Hand, Halt> {
    match &record.sig {
        Some(sig_hex) => {
            let Some(term) = term else { return Ok(Hand::Unreadable("the board has no H.1, so no record frame can be composed".into())) };
            let Some(blob) = HybridBlob::parse_hex(sig_hex) else { return Ok(Hand::NoKeyVerifies) };
            // This store's own keys first.
            if let Some(fp) = record.signed_by(term, blob.as_bytes(), own.iter().map(|(f, k)| (f, k))) {
                return Ok(Hand::Key(fp));
            }
            let Some(base) = base else { return Ok(Hand::Unreadable("below the retention floor: the record's base is not readable at this board".into())) };
            let Some(set) = set_opening_at(board, &record.home_account, base)? else {
                return Ok(Hand::Unreadable("the set as of the record's base is not readable at this board".into()));
            };
            let candidates = set.enrolled.iter().map(|e| (&e.fingerprint, &e.key));
            Ok(match record.signed_by(term, blob.as_bytes(), candidates) {
                Some(fp) => Hand::Key(fp),
                None => Hand::NoKeyVerifies,
            })
        }
        None => match record.position {
            None => Ok(Hand::Unreadable("below the retention floor: the position does not answer, and the hand with it".into())),
            Some(p) => Ok(match board.changes_key(p)? {
                ChangeKey::Key(fp) => Hand::Key(fp),
                ChangeKey::Bare => Hand::Bare,
                ChangeKey::System => Hand::System,
                ChangeKey::Lost => Hand::Unreadable("the row's testimony was lost (`key: null`)".into()),
                ChangeKey::Signed => Hand::Unreadable("the row carries no testimony and the record no `sig`".into()),
                ChangeKey::NoEntry => Hand::Unreadable("no feed row at the record's position".into()),
                ChangeKey::HistoryReclaimed { .. } => Hand::Unreadable("below the feed's floor".into()),
            }),
        },
    }
}
