//! Which keys counted for an account, and since when, read for a verdict.
//!
//! The table of keys is the one that every checker keeps ([`FilteredTable`]). Built here,
//! it takes the key records of three kinds of account in one order, that of their
//! positions: of the account itself, of each account above it, and of the board's
//! claimant (SIGNED-OPS-1837). An agent's first record stands in a document of the
//! account above it and is signed by a key from above, so without those records no key of
//! the agent's is known.
//!
//! **Each position comes from the link itself**, which the board keeps for good
//! (SIGNED-OPS-1575). No past state is asked for, so what is read of a board does not
//! grow with its past, and an act below the oldest state that the board keeps is judged
//! as any other.
//!
//! **The claim is a link that was read**: of the claim's exact type, in the first document
//! of the account that it leads from, and leading from no other (SIGNED-OPS-1843). The
//! board's word of who its claimant is says only which one to look for.
//!
//! **A record that is not read leaves a gap** and is never passed over (SIGNED-OPS-1535).
//! It is fetched by its own address, so one that its page shows no more counts still. From
//! one that this build cannot read, or that the board does not serve, that account's keys
//! are not known, and before it they are. One with no position leaves them unknown from
//! the start.
//!
//! **Only where a record could count is one looked for**: in the first document of the
//! account itself, of the account above it, and of the claimant (AUTH-2.62, AUTH-2.127).
//! Nobody else writes there, so no stranger's link is read, and none can stop a read.
//!
//! The other read of key records, [`credential_records`](crate::derive::records), serves
//! the commands. It names the hand that wrote each record too, by the board's past.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use skep_address::Address;
use skep_identity::{parse_record_value, Admission, BoardTerm, CredentialRecord, Enrollment, FilteredTable, Fingerprint, Outcome, RecordKind, Until};

use super::door::{Door, Stop};
use super::places::Stretch;
use super::word::{KeyGap, Met, Retired};
use crate::address::{doc_1_of, parent_account, parse_address, within_principal_depth};
use crate::board::frames::{self, Slot};
use crate::board::{LinkValue, T_CLAIM, T_ENROLL, T_RETIRE};
use crate::derive::records::accounts_read;

/// The board's claim, as its link says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Claim {
    /// The account that claimed the board.
    pub(super) claimant: String,
    /// The position of the claim.
    pub(super) at: u64,
}

/// A record that was not read: from where on, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gap {
    account: String,
    from: u64,
    record: String,
    why: KeyGap,
}

/// The first key record of an account that counts: what gave it keys of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FirstKeys {
    /// The key that signed it; `None` for the record that claimed the board, which none
    /// did.
    pub(crate) by: Option<Fingerprint>,
    /// Its position.
    pub(crate) at: u64,
}

/// The keys of an account and of whoever its own rest on.
#[derive(Debug)]
pub(super) struct Keys {
    /// The table.
    pub(super) table: FilteredTable,
    gaps: Vec<Gap>,
    /// The first record of each account that counts.
    first: HashMap<String, FirstKeys>,
    /// The board's position before the records were read.
    pub(super) head: u64,
}

impl Keys {
    /// Returns why the set that opens `account` at `position` is not known.
    pub(super) fn not_known(&self, account: &str, position: u64) -> Met {
        // An account's own gap says more than one that it rests on.
        let on_the_way = |gap: &&Gap| gap.from < position;
        let own = self.gaps.iter().filter(on_the_way).filter(|gap| gap.account == account).min_by_key(|gap| gap.from);
        match own.or_else(|| self.gaps.iter().filter(on_the_way).min_by_key(|gap| gap.from)) {
            Some(gap) => Met::KeysNotKnown { account: gap.account.clone(), from: gap.from, record: Some(gap.record.clone()), why: gap.why },
            None => Met::KeysNotKnown { account: account.to_string(), from: 0, record: None, why: KeyGap::NotServed },
        }
    }

    /// Returns the first record that gave `account` keys of its own; `None` where there is
    /// none, and where one before it was not read.
    pub(super) fn first(&self, account: &str) -> Option<FirstKeys> {
        let first = self.first.get(account)?;
        (!self.gaps.iter().any(|gap| gap.account == account && gap.from <= first.at)).then_some(*first)
    }

    /// Returns the name under which `key`, which counted for `account` at `position`, was
    /// enrolled: whatever its enroller typed.
    pub(super) fn name(&self, account: &Address, position: u64, key: &Fingerprint) -> Option<String> {
        self.counted(account, position, key)?.1.label.clone()
    }

    /// Returns the admission of `key` that counted for `account` at `position`, with the
    /// account that it stands at: this one, or one above it.
    fn counted(&self, account: &Address, position: u64, key: &Fingerprint) -> Option<(Address, &Admission)> {
        let mut opens = Some(account.clone());
        while let Some(at) = opens {
            if let Some(admission) = self.table.as_of(&at, position).find(|admission| admission.fingerprint == *key) {
                return Some((at, admission));
            }
            opens = parent_account(&at.to_string()).as_deref().and_then(parse_address);
        }
        None
    }

    /// Returns whether `key`, which counted for `account` at `position`, was retired
    /// since.
    pub(super) fn retired(&self, account: &Address, position: u64, key: &Fingerprint) -> Retired {
        let Some((at, admission)) = self.counted(account, position, key) else { return Retired::NotKnown };
        match admission.until {
            Until::RetiredAt(since) => Retired::Since(since),
            _ if self.gaps.iter().any(|gap| gap.account == at.to_string()) => Retired::NotKnown,
            _ => Retired::No,
        }
    }
}

/// A key record, as far as it was read.
struct Record {
    subject: String,
    link: String,
    home: String,
    at: Option<u64>,
    kind: RecordKind,
    /// Its bytes, `None` where the board serves none.
    bytes: Option<Vec<u8>>,
}

/// The reader of the claim and the keys, which keeps what it read whole.
#[derive(Default)]
pub(super) struct KeyReader {
    claim: RefCell<Option<Claim>>,
    keys: RefCell<HashMap<String, Rc<Keys>>>,
}

fn unit(address: &str) -> Vec<serde_json::Value> {
    frames::unit_span(address).as_array().cloned().unwrap_or_default()
}

/// Returns the document or the version that the link at `link` stands in.
pub(super) fn home_of(link: &str) -> Option<(&str, u64)> {
    let (rest, number) = link.rsplit_once('.')?;
    Some((rest.strip_suffix(".0.2")?, number.parse().ok()?))
}

fn homed_in(link: &str, homes: &[String]) -> Option<String> {
    let (home, _) = home_of(link)?;
    homes.iter().find(|one| *one == home).cloned()
}

fn leads_from_exactly(link: &LinkValue, account: &str) -> bool {
    matches!(link.from.as_slice(), [one] if one.start == account && one.is_unit())
}

impl KeyReader {
    /// Returns the board's claim.
    ///
    /// **Cost.** Once a reader: `/health`, a search and a `read_link` list.
    pub(super) fn claim(&self, door: &Door<'_>) -> Result<Claim, Stop> {
        if let Some(claim) = self.claim.borrow().as_ref() {
            return Ok(claim.clone());
        }
        let health = door.health()?;
        let Some(claimant) = health.claimant().map(str::to_string) else { return Err(Met::NoClaim { claimant: None }.into()) };
        let homes = [doc_1_of(&claimant)];
        let mut found = door.found(&frames::find_links_four(Slot::Spans(&unit(&homes[0])), Slot::Spans(&unit(&claimant)), Slot::Any, Slot::Spans(&unit(T_CLAIM))), &claimant)?;
        found.retain(|link| homed_in(link, &homes).is_some());
        let links = door.links(&found)?;
        let claims: Vec<(&String, LinkValue)> = found.iter().zip(links).filter_map(|(address, link)| Some((address, link?))).filter(|(_, link)| link.typed_exactly(T_CLAIM) && leads_from_exactly(link, &claimant)).collect();
        // The first is the claim, so one whose place is not known leaves it unknown.
        if let Some((address, _)) = claims.iter().find(|(_, link)| link.at.is_none()) {
            return Err(Met::NoPosition(address.to_string()).into());
        }
        let Some(at) = claims.iter().filter_map(|(_, link)| link.at).min() else { return Err(Met::NoClaim { claimant: Some(claimant) }.into()) };
        let claim = Claim { claimant, at };
        *self.claim.borrow_mut() = Some(claim.clone());
        Ok(claim)
    }

    /// Returns the keys by which an act of `account` at `position` is judged.
    ///
    /// They are kept, and read anew for an act past the board's position at the read.
    ///
    /// **Cost.** `/health`, and for each account one search for its enrolments, one for its
    /// retirements, a `read_link` list of what they answer and one read of the records.
    pub(super) fn of(&self, door: &Door<'_>, account: &str, position: u64, term: BoardTerm) -> Result<Rc<Keys>, Stop> {
        if let Some(keys) = self.keys.borrow().get(account).filter(|keys| keys.head >= position) {
            return Ok(keys.clone());
        }
        if !within_principal_depth(account) {
            return Err(Met::TooMuch(account.to_string()).into());
        }
        let claim = self.claim(door)?;
        // What a reading was answered may be older than an act that it meets later: then the
        // keys are asked for anew.
        let door = match door.health()?.log_position() {
            head if head >= position => door.clone(),
            _ => door.anew(),
        };
        let (door, head) = (&door, door.health()?.log_position());
        let mut records = Vec::new();
        for subject in accounts_read(&claim.claimant, account) {
            records.extend(records_of(door, &subject, &claim.claimant)?);
        }
        let keys = Rc::new(table(records, &claim, term, head));
        self.keys.borrow_mut().insert(account.to_string(), keys.clone());
        Ok(keys)
    }
}

/// Reads the key records of `subject` wherever one could count.
fn records_of(door: &Door<'_>, subject: &str, claimant: &str) -> Result<Vec<Record>, Stop> {
    let own = doc_1_of(subject);
    let mut homes = vec![own.clone()];
    homes.extend(parent_account(subject).iter().map(|above| doc_1_of(above)));
    homes.push(doc_1_of(claimant));
    homes.dedup();
    let mut out = Vec::new();
    // A key is retired in the account's own first document alone (AUTH-2.76).
    for (kind, ty, homes) in [(RecordKind::Enroll, T_ENROLL, homes.as_slice()), (RecordKind::Retire, T_RETIRE, &homes[..1])] {
        let in_homes: Vec<serde_json::Value> = homes.iter().flat_map(|home| unit(home)).collect();
        let mut found = door.found(&frames::find_links_four(Slot::Spans(&in_homes), Slot::Any, Slot::Spans(&unit(subject)), Slot::Spans(&unit(ty))), subject)?;
        found.retain(|link| homed_in(link, homes).is_some());
        let links = within_an_answer(door, &found)?;
        let mut atoms = Vec::new();
        for (link, value) in found.into_iter().zip(links) {
            let Some(value) = value else { continue };
            let home = homed_in(&link, homes).unwrap_or_default();
            // A link that the search found and that is not served could be a record.
            let atom = match &value {
                None => None,
                Some(value) if !(value.typed_exactly(ty) && value.to_exactly(subject)) => continue,
                Some(value) => value.from.first().and_then(|span| span.start.rsplit_once('.')).and_then(|(prefix, number)| Some(Stretch { prefix: prefix.to_string(), first: number.parse().ok()?, width: 1, place: 0 })),
            };
            if let Some(atom) = atom {
                atoms.push((out.len(), atom));
            }
            out.push(Record { subject: subject.to_string(), link, home, at: value.and_then(|value| value.at), kind, bytes: None });
        }
        fetch(door, &atoms, &mut out)?;
    }
    Ok(out)
}

/// Reads `links`, each as [`Door::links`] does, or as `None` where the board refuses it
/// for its weight alone.
///
/// A key record's link is three short slots and never weighs so much, so such a one is
/// none, whoever wrote it there.
fn within_an_answer(door: &Door<'_>, links: &[String]) -> Result<Vec<Option<Option<LinkValue>>>, Stop> {
    match door.links(links) {
        Ok(read) => Ok(read.into_iter().map(Some).collect()),
        Err(Stop::Met(Met::Refused { code, .. })) if code == "too_many_items" => match links {
            [_] => Ok(vec![None]),
            _ => links.iter().map(|one| Ok(within_an_answer(door, std::slice::from_ref(one))?.pop().flatten())).collect(),
        },
        Err(stop) => Err(stop),
    }
}

/// Fetches the bytes of `atoms`, each for the record at its index, by their own
/// addresses: all at once, and one by one where the board refuses that.
fn fetch(door: &Door<'_>, atoms: &[(usize, Stretch)], records: &mut [Record]) -> Result<(), Stop> {
    if atoms.is_empty() {
        return Ok(());
    }
    let runs: Vec<Stretch> = atoms.iter().map(|(_, atom)| atom.clone()).collect();
    match door.by_address(&runs) {
        Ok(values) => {
            for ((index, _), value) in atoms.iter().zip(values) {
                records[*index].bytes = value;
            }
            Ok(())
        }
        Err(Stop::Met(_)) if atoms.len() > 1 => atoms.iter().try_for_each(|one| fetch(door, std::slice::from_ref(one), records)),
        // Refused alone, it is a record that the board does not serve.
        Err(Stop::Met(_)) => Ok(()),
        Err(halt) => Err(halt),
    }
}

/// Builds the table of `records`, in the order of their positions.
fn table(mut records: Vec<Record>, claim: &Claim, term: BoardTerm, head: u64) -> Keys {
    records.sort_by_cached_key(|record| (record.at, parse_address(&record.link)));
    let mut table = FilteredTable::new(parse_address(&claim.claimant).map(|claimant| (claim.at, claimant)));
    let mut gaps = Vec::new();
    let mut first = HashMap::new();
    for record in &records {
        let Some(subject) = parse_address(&record.subject) else { continue };
        let why = match admit(&mut table, record, &subject, term) {
            Ok(outcome) => {
                if let (Outcome::Admitted { signer }, RecordKind::Enroll, Some(at)) = (outcome, record.kind, record.at) {
                    first.entry(record.subject.clone()).or_insert(FirstKeys { by: signer, at });
                }
                continue;
            }
            Err(why) => why,
        };
        // Above an account that holds a key, nobody enrols one for it (AUTH-2.71), so what
        // such a record holds changes nothing.
        if record.home != doc_1_of(&record.subject) && table.current(&subject).next().is_some() {
            continue;
        }
        let from = record.at.unwrap_or(0);
        table.missing(&subject, from);
        gaps.push(Gap { account: record.subject.clone(), from, record: record.link.clone(), why });
    }
    Keys { table, gaps, first, head }
}

/// Hands `record` to the table and returns what that made of it, or why it was not read.
fn admit(table: &mut FilteredTable, record: &Record, subject: &Address, term: BoardTerm) -> Result<Outcome, KeyGap> {
    let Some(at) = record.at else { return Err(if record.bytes.is_some() { KeyGap::NoPosition } else { KeyGap::NotServed }) };
    let Some(bytes) = &record.bytes else { return Err(KeyGap::NotServed) };
    let (enrolled, retired, sig, sigless) = match record.kind {
        RecordKind::Enroll => match parse_record_value::<Enrollment>(bytes) {
            Ok(value) => {
                let sigless = value.sigless_canonical_record();
                (value.entries, Vec::new(), value.sig, sigless)
            }
            Err(_) => return Err(KeyGap::Unread),
        },
        RecordKind::Retire => match parse_record_value::<Fingerprint>(bytes) {
            Ok(value) => {
                let sigless = value.sigless_canonical_record();
                (Vec::new(), value.entries, value.sig, sigless)
            }
            Err(_) => return Err(KeyGap::Unread),
        },
    };
    let ty = match record.kind {
        RecordKind::Enroll => T_ENROLL,
        RecordKind::Retire => T_RETIRE,
    };
    let account = crate::address::account_of(&record.home);
    let addresses = (parse_address(&record.link), parse_address(&record.home), account.as_deref().and_then(parse_address), parse_address(ty));
    let (Some(link), Some(home), Some(home_account), Some(ty)) = addresses else { return Err(KeyGap::Unread) };
    let credential = CredentialRecord { kind: record.kind, link: &link, home: &home, home_account: &home_account, subject, ty: &ty, sigless: sigless.as_bytes(), sig: sig.as_deref(), enrolled: &enrolled, retired: &retired, position: Some(at) };
    // What the table refuses adds no key and takes none away; one that it cannot judge for
    // a gap above, it marks itself.
    Ok(table.admit(&credential, Some(term), |tag, key, message, blob| skep_signature::verify(tag, key, message, blob).is_ok()))
}
