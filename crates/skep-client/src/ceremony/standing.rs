//! The shares that stand once a key was retired, shown to whoever retired it (PUB-3028).
//!
//! A share is its account's own record and outlives the key that signed it (PUB-3027): who
//! holds a stolen key for a minute shares all with an account of their own, and reads on
//! once the key is ended. So each walk that retires a key that somebody else may have held
//! ends with this list: at every `retire` (CLIENT-3113), at the recovery of a stolen device
//! (CLIENT-3112), behind the containment of an agent's account (CLIENT-2001), and where a
//! lost paper key may be in somebody's hands.
//!
//! **It is read behind the last retirement**, and never before it: until then the key can
//! write one share more. It asks for no session, as the board answers each of these reads
//! to everybody (PUB-3050), so it is shown also where the walk ended its own session.
//!
//! **Of which accounts** ([`Opened`]). A walk from the account whose key was retired, by
//! the addresses beneath each account it reaches and by the key records in the first
//! document of each. It takes in each account that has no keys of its own, each whose own
//! set holds a retired key or held it, and each that got its first keys by a record which a
//! retired key signed. It follows every key that the account has retired, and not this
//! run's alone: whoever recovers once the stolen key was retired elsewhere is shown what
//! that key opened all the same. An account that another key gave keys of its own was open
//! to the account above until then, so what it shared before is shown, and nothing beneath
//! it is walked (AUTH-1899).
//!
//! **By which key** each was written is told by its own signature, under the keys that
//! counted when it was written (SIGNED-OPS-1502), and never by what the board says of it.
//! A key tells a key. Whose hand held it is the person's to say, and nothing here does.
//!
//! **What cannot be read takes nothing else with it.** Each account, each page and each
//! share stands by itself: what was not read is named with its account and why, and the
//! rest is shown. It never reads as if nothing were shared. Nothing here fails: the
//! retirement is done by then.
//!
//! **The line that ends a share** is one for this person, now: with the key of this store
//! that opens the account as its keys stand behind the walk, or none where there is none.
//! A line that names where the keys stand is said under a rule of its own, `PUB-3028
//! (line)`, where the person is at a page ([`Person::may_name_the_store`]): an embedder
//! keeps the statements of that rule in its own window (CLIENT-1102).
//!
//! **At an agent's account** no key is left to end a share with once it is contained, so
//! [`offer`] takes them back there, each only by the person's yes, under the paper key that
//! the walk still holds.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;

use skep_address::{Address, Level};
use skep_identity::Fingerprint;

use super::enumerate::{enroll_links_homed, frontier_children};
use super::handshake::{handshake, Session, Site};
use super::say;
use crate::address::{doc_1_of, parse_address, MAX_PRINCIPAL_COMPONENTS};
use crate::board::{Board, KeySet, KeySetAnswer, Scope};
use crate::clock::clock;
use crate::derive::{hirer_of, principal_of};
use crate::halt::Halt;
use crate::person::{Confirmation, Consent, Person, Public, Question};
use crate::share::{self, Grant, GrantState, Grantee, Issuer, Refusal, Short, CUSTODY_NOTE};
use crate::sheet::{render_inert, shell_path, shell_word};
use crate::sign::Signer;
use crate::store::{default_store_dir, FileStore, KeySelector, Purpose};
use crate::verify::reader::{Reader, Written};
use crate::verify::word::{Met, NotDeterminable, Retired, WhatWasThere, Word};

#[cfg(test)]
mod tests;

/// After how many requests in a row with no answer nothing more is asked.
const GIVES_UP: u32 = 5;

/// What is said of what was not asked for then.
const STOPPED: &str = "the board had stopped answering, so it was not asked";

/// How many shares' signatures are looked at in one go.
const A_GO: usize = 200;

/// How the walk that shows the list stands as it does.
pub(crate) struct After<'a> {
    pub(crate) board: &'a Board,
    pub(crate) store: &'a FileStore,
    /// The account whose keys it retires, which has a set of its own.
    pub(crate) account: &'a str,
    /// That account's principal.
    pub(crate) principal: u64,
    /// Its keys as the walk found them.
    pub(crate) before: &'a KeySet,
    /// The keys that the walk has retired.
    pub(crate) retired: &'a [Fingerprint],
    /// Whether a hand went on enrolling keys past the walk's last round.
    pub(crate) enrolling: bool,
    /// The paper key that the walk still holds and offers to end each share under: at the
    /// containment alone.
    pub(crate) paper: Option<Fingerprint>,
    /// Whether the account is an agent's by the person's word.
    pub(crate) agents: bool,
}

/// What was shown.
pub(crate) struct Shown {
    rows: Vec<Row>,
    /// What the end of the run says once more: that not everything could be read.
    pub(crate) warning: Option<String>,
}

/// Why an account is one that a retired key opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum How {
    /// It is the account whose key it was, or has no keys of its own and lies beneath one
    /// that it opened.
    Opens,
    /// Its own set holds the key, or held it.
    InItsSet,
    /// A record that the key signed gave it its first keys.
    FirstKeys,
    /// It has keys of its own, and which key gave it them could not be told.
    NotTold,
    /// Another key gave it keys of its own, at this position where that is known. Until
    /// then the key opened it.
    Until(u64),
}

/// An account that a retired key opened.
#[derive(Debug, Clone)]
struct Opened {
    account: String,
    how: How,
    /// The keys that open it now; `None` where they could not be read.
    keys: Option<Rc<KeySet>>,
    /// The account whose set that is.
    keys_of: String,
}

/// By which key a share was written, as far as its order goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    ByThisRun,
    ByAnother,
    NotTold,
    Counts,
}

/// One share that stands, and what is told of it.
struct Row {
    grant: Grant,
    account: String,
    group: Group,
    written: Written,
    way: Way,
}

/// How a person ends a share.
#[derive(Debug, Clone)]
enum Way {
    /// A line of `skep share`, as `principal`, with the key of this file where the store
    /// would not find it by itself; and what has to come first, where something has.
    Line { principal: u64, key: Option<PathBuf>, first: Option<Line> },
    /// The walk from a paper key of the account.
    Paper(Line),
    /// The same walk, for an account that lies beneath the person's own and is opened by
    /// its keys, once this device is let in again.
    Again(Line),
    /// This walk offers it.
    Offered,
    /// None that this person has: why.
    None(String),
}

/// A line to type, and whether it names where the person's keys stand.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    text: String,
    names_a_place: bool,
}

/// What was not read: of which account what, and why.
#[derive(Default)]
struct Lacks(BTreeMap<(String, String), Vec<String>>);

impl Lacks {
    fn put(&mut self, account: &str, what: &str, why: String) {
        self.0.entry((what.to_string(), why)).or_default().push(account.to_string());
    }
}

/// The reads, and how many of them in a row had no answer.
struct Asking<'a> {
    board: &'a Board,
    unanswered: Cell<u32>,
}

impl Asking<'_> {
    /// Returns what `read` came to, or why it was not made: the board answers nothing any
    /// more.
    fn once<T>(&self, read: impl FnOnce(&Board) -> Result<T, Halt>) -> Result<T, String> {
        if self.gave_up() {
            return Err(STOPPED.to_string());
        }
        let answer = read(self.board);
        self.counts(answer.as_ref().err());
        answer.map_err(|halt| halt.in_a_line())
    }

    /// Returns whether nothing more is asked.
    fn gave_up(&self) -> bool {
        self.unanswered.get() >= GIVES_UP
    }

    fn counts(&self, failed: Option<&Halt>) {
        self.unanswered.set(if matches!(failed, Some(Halt::Dial(_))) { self.unanswered.get() + 1 } else { 0 });
    }
}

impl After<'_> {
    /// Returns the store's folder as a flag of a line, where it is not the one that skep
    /// looks in by itself.
    fn dir(&self) -> Option<String> {
        let root = std::path::absolute(self.store.root()).unwrap_or_else(|_| self.store.root().to_path_buf());
        (default_store_dir().as_ref() != Some(&root)).then(|| format!(" --dir {}", shell_path(&root)))
    }

    /// Returns a line of skep's that holds in a new terminal and in any folder: `does`,
    /// with the board, the store where it is not in its own place, the key file where one
    /// is needed, and the principal.
    fn line(&self, does: &str, key: Option<&PathBuf>, principal: u64) -> Line {
        let mut text = format!("skep {does} --board {}", shell_word(&self.board.dialed().to_string()));
        let dir = self.dir();
        text.push_str(dir.as_deref().unwrap_or_default());
        if let Some(key) = key {
            text.push_str(&format!(" --key {}", shell_path(&std::path::absolute(key).unwrap_or_else(|_| key.clone()))));
        }
        text.push_str(&format!(" --principal {principal}"));
        Line { text, names_a_place: dir.is_some() || key.is_some() }
    }

    /// Returns the line that shows this list again, and asks nobody anything where no agent's
    /// account is at hand.
    fn again(&self) -> Option<Line> {
        if self.agents {
            return Some(self.line("recover", None, self.principal));
        }
        let key = self.retired.first().copied().or_else(|| self.before.retired.first().map(|key| key.fingerprint))?;
        Some(shows_again(self, &key))
    }
}

/// Returns the line that shows the list of `key`'s account again, once `key` is retired.
fn shows_again(after: &After<'_>, key: &Fingerprint) -> Line {
    after.line(&format!("retire --fingerprint {}", &key.to_hex()[..16]), None, after.principal)
}

/// Says by which line a list is shown of what stands, where a key of the account is retired
/// as the walk begins: one that stopped behind a retirement may have shown none.
pub(crate) fn says_where_it_is_shown(person: &mut dyn Person, after: &After<'_>, key: &Fingerprint) {
    let line = shows_again(after, key);
    says_with(person, &format!("The key {key} of {} is retired already. A share that it wrote may stand all the same: each that does is shown by", after.account), &line, ".");
}

/// Says `before`, `line` and `behind`; where the line names a place that is not for a page,
/// it is said by itself in the shell's own window.
fn says_with(person: &mut dyn Person, before: &str, line: &Line, behind: &str) {
    if line.names_a_place && !person.may_name_the_store() {
        say(person, "PUB-3028", format!("{before} a line that names where your keys stand, so skep says it in its own window{behind}"));
        say(person, "PUB-3028 (line)", format!("{before} `{}`{behind}", line.text));
    } else {
        say(person, "PUB-3028", format!("{before} `{}`{behind}", line.text));
    }
}

/// Shows each share that stands of each account that a retired key of `after.account`
/// opened.
pub(crate) fn show(person: &mut dyn Person, after: &After<'_>) -> Shown {
    let asking = Asking { board: after.board, unanswered: Cell::new(0) };
    let mut lacks = Lacks::default();
    say(
        person,
        "PUB-3028",
        format!(
            "WHAT IS STILL SHARED. {} A share outlives the key that wrote it, so skep now reads each share that stands, from each account that a retired key of {} opened. Where there are many accounts or shares this takes minutes, and skep counts them as it goes.",
            if after.retired.is_empty() { "This run has retired no key." } else { "The retirement is done, and nothing below changes it." },
            after.account
        ),
    );
    let now = match asking.once(|board| board.key_set(after.account)) {
        Ok(KeySetAnswer::Set(set)) => Some(Rc::new(set)),
        Ok(KeySetAnswer::NotAnAccount) => None,
        Err(why) => {
            lacks.put(after.account, "its keys as they stand now", why);
            None
        }
    };
    let mut followed: Vec<Fingerprint> = after.retired.to_vec();
    followed.extend(now.iter().flat_map(|set| &set.retired).chain(&after.before.retired).map(|key| key.fingerprint));
    let mut seen = HashSet::new();
    followed.retain(|key| seen.insert(*key));
    let reader = Reader::new(after.board, None).by_the_key_alone();
    let accounts = opened(person, &asking, &reader, after.account, now, &followed, &mut lacks);
    let found = shares(person, &asking, &reader, &accounts, &mut lacks);
    let rows = told(person, after, &asking, &reader, &accounts, found, &followed);
    let warning = tells(person, after, &accounts, &rows, &followed, &lacks);
    Shown { rows, warning }
}

/// Shows the list where a walk ends before its end, by a no of the person's or by a
/// refusal, once it has retired a key; `also` says whether one that was retired before
/// will do.
///
/// A retirement whose answer was lost is found in the account's keys as they stand now.
pub(crate) fn show_as_it_stops(person: &mut dyn Person, after: After<'_>, enrolled: &[Fingerprint], also: bool) {
    let mut retired = after.retired.to_vec();
    if let Ok(KeySetAnswer::Set(now)) = after.board.key_set(after.account) {
        retired.extend(now.retired.iter().map(|key| key.fingerprint).filter(|key| after.before.retired(key).is_none() && !after.retired.contains(key)));
    }
    if retired.is_empty() && !(also && !after.before.retired.is_empty()) {
        return;
    }
    let each = |keys: &[Fingerprint]| keys.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    if !retired.is_empty() {
        let besides = if enrolled.is_empty() { String::new() } else { format!("; enrolled: {}", each(enrolled)) };
        say(person, "PUB-3028", format!("This run stops here, and what it did at {} stands. Retired: {}{besides}.", after.account, each(&retired)));
    }
    show(person, &After { retired: &retired, ..after });
}

/// Finds the accounts that a key of `followed` opened, from `first` on, whose keys are
/// `keys` now.
fn opened(person: &mut dyn Person, asking: &Asking<'_>, reader: &Reader<'_>, first: &str, keys: Option<Rc<KeySet>>, followed: &[Fingerprint], lacks: &mut Lacks) -> Vec<Opened> {
    let held = |set: &KeySet| followed.iter().any(|key| set.enrolled(key).is_some() || set.retired(key).is_some());
    let head = asking.once(Board::health).map(|health| health.log_position()).unwrap_or(0);
    let mut out = vec![Opened { account: first.to_string(), how: How::Opens, keys, keys_of: first.to_string() }];
    let mut taken: HashSet<String> = HashSet::from([first.to_string()]);
    // The sets that were read of accounts which a record names and which are none of these:
    // one that lies beneath an account of the list is met again there.
    let mut sets: HashMap<String, Rc<KeySet>> = HashMap::new();
    let mut at = 0;
    while let Some(node) = out.get(at).cloned() {
        at += 1;
        if at.is_multiple_of(50) {
            say(person, "PUB-3028", format!("{at} accounts looked for so far."));
        }
        if matches!(node.how, How::Until(_)) {
            continue;
        }
        match asking.once(|board| enroll_links_homed(board, &doc_1_of(&node.account))) {
            Err(why) => lacks.put(&node.account, "the accounts that were given keys from it", why),
            Ok(links) => {
                for (_, subject) in links {
                    if taken.contains(&subject) || sets.contains_key(&subject) {
                        continue;
                    }
                    match asking.once(|board| board.key_set(&subject)) {
                        Err(why) => lacks.put(&subject, "whether a retired key opened it", why),
                        Ok(KeySetAnswer::NotAnAccount) => {}
                        Ok(KeySetAnswer::Set(set)) => {
                            let set = Rc::new(set);
                            if held(&set) {
                                taken.insert(subject.clone());
                                out.push(Opened { account: subject.clone(), how: How::InItsSet, keys: Some(set), keys_of: subject });
                            } else {
                                sets.insert(subject, set);
                            }
                        }
                    }
                }
            }
        }
        if node.account.split('.').count() >= MAX_PRINCIPAL_COMPONENTS {
            continue;
        }
        let frontier = asking.once(|board| board.next_account_prefix(&node.account)?.map_or(Ok(1), |frontier| frontier_children(&node.account, &frontier)));
        let next = match frontier {
            Ok(next) => next,
            Err(why) => {
                lacks.put(&node.account, "the accounts beneath it", why);
                continue;
            }
        };
        for k in 1..next {
            let child = format!("{}.{k}", node.account);
            if taken.contains(&child) {
                continue;
            }
            let set = match sets.get(&child) {
                Some(set) => Ok(KeySetAnswer::Set((**set).clone())),
                None => asking.once(|board| board.key_set(&child)),
            };
            let (how, keys, keys_of) = match set {
                Ok(KeySetAnswer::NotAnAccount) => continue,
                Ok(KeySetAnswer::Set(set)) if set.enrolled.is_empty() => (How::Opens, node.keys.clone(), node.keys_of.clone()),
                Ok(KeySetAnswer::Set(set)) => {
                    let how = if held(&set) { How::InItsSet } else { by_its_first_keys(asking, reader, &child, head, followed) };
                    (how, Some(Rc::new(set)), child.clone())
                }
                // Its shares are read all the same: it lies beneath one that the key opened.
                Err(why) => {
                    lacks.put(&child, "which keys open it", why);
                    (How::NotTold, None, child.clone())
                }
            };
            taken.insert(child.clone());
            out.push(Opened { account: child, how, keys, keys_of });
        }
    }
    out[1..].sort_by_cached_key(|one| parse_address(&one.account));
    out
}

/// Returns why an account with keys of its own, which lies beneath one that a key of
/// `followed` opened, is one that it opened too.
fn by_its_first_keys(asking: &Asking<'_>, reader: &Reader<'_>, account: &str, head: u64, followed: &[Fingerprint]) -> How {
    match asking.once(|_| reader.first_keys_of(account, head)) {
        Ok(Ok(Some(first))) if first.by.is_some_and(|by| followed.contains(&by)) => How::FirstKeys,
        Ok(Ok(Some(first))) => How::Until(first.at),
        _ => How::NotTold,
    }
}

/// Reads each share of `accounts` that stands, as far as the board answers.
fn shares(person: &mut dyn Person, asking: &Asking<'_>, reader: &Reader<'_>, accounts: &[Opened], lacks: &mut Lacks) -> Vec<(usize, Grant)> {
    let mut found = Vec::new();
    for (n, one) in accounts.iter().enumerate() {
        if n > 0 && n.is_multiple_of(50) {
            say(person, "PUB-3028", format!("the shares of {n} of {} accounts read so far: {} stand.", accounts.len(), found.len()));
        }
        let read = asking.once(|board| {
            let (grants, short) = share::standing(board, &one.account);
            match short {
                // With nothing read before it, it is a request that failed like any other.
                Some(Short::Page(halt)) if grants.is_empty() => Err(halt),
                short => Ok((grants, short)),
            }
        });
        let mut grants = match read {
            Ok((grants, short)) => {
                match short {
                    Some(Short::TooOld) => lacks.put(&one.account, "its shares", "the board cannot say what an account has shared: its skepd is older than this skep. Whoever runs the board brings it up to date".to_string()),
                    Some(Short::Page(halt)) => {
                        asking.counts(Some(&halt));
                        lacks.put(&one.account, "the rest of its shares, behind those shown", halt.in_a_line());
                    }
                    None => {}
                }
                grants
            }
            Err(why) => {
                lacks.put(&one.account, "its shares", why);
                continue;
            }
        };
        if let How::Until(given) = one.how {
            // Only what it shared while the key opened it. One whose position is not told is
            // shown.
            let links: Vec<String> = grants.iter().map(|grant| grant.at.to_string()).collect();
            if let Ok(Ok(links)) = asking.once(|_| reader.links_at(&links)) {
                let mut before = links.into_iter().map(|link| link.and_then(|link| link.at).is_none_or(|at| at < given));
                grants.retain(|_| before.next().unwrap_or(true));
            }
        }
        found.extend(grants.into_iter().map(|grant| (n, grant)));
    }
    found
}

/// Reads when and by which key each share was written, and how this person ends it, and
/// puts them in their order: those of a key that this run retired, those of one that was
/// retired at another time, those whose key cannot be told, and those of keys that count.
fn told(person: &mut dyn Person, after: &After<'_>, asking: &Asking<'_>, reader: &Reader<'_>, accounts: &[Opened], found: Vec<(usize, Grant)>, followed: &[Fingerprint]) -> Vec<Row> {
    let all = found.len();
    if all > A_GO {
        say(person, "PUB-3028", format!("{all} shares stand. Skep now reads when and by which key each was written."));
    }
    let mut ways: HashMap<usize, Way> = HashMap::new();
    let mut rows = Vec::with_capacity(all);
    let mut left = found.into_iter().peekable();
    while left.peek().is_some() {
        let some: Vec<(usize, Grant)> = left.by_ref().take(A_GO).collect();
        let _go = reader.one_go();
        if !asking.gave_up() {
            reader.reads_ahead(&some.iter().map(|(_, grant)| grant.at.to_string()).collect::<Vec<_>>());
        }
        for (n, grant) in some {
            let written = if asking.gave_up() {
                Written { time: None, word: Err(Halt::face(STOPPED, "no answer came to several requests in a row", "read the list again")), name: None }
            } else {
                let written = reader.written(&grant.at.to_string());
                asking.counts(written.word.as_ref().err());
                written
            };
            let group = match &written.word {
                Ok(Word::Signed(signed)) if after.retired.contains(&signed.key) => Group::ByThisRun,
                Ok(Word::Signed(signed)) if followed.contains(&signed.key) || matches!(signed.retired, Retired::Since(_)) => Group::ByAnother,
                Ok(Word::Signed(signed)) if signed.retired == Retired::No => Group::Counts,
                _ => Group::NotTold,
            };
            let way = ways.entry(n).or_insert_with(|| way_of(after, asking, &accounts[n])).clone();
            rows.push(Row { grant, account: accounts[n].account.clone(), group, written, way });
        }
        if all > A_GO && rows.len() < all {
            say(person, "PUB-3028", format!("{} of {all} shares read so far.", rows.len()));
        }
    }
    rows.sort_by_key(|row| row.group);
    rows
}

/// Returns how this person ends a share of `one`, by the keys that open it now and those
/// that the store holds.
fn way_of(after: &After<'_>, asking: &Asking<'_>, one: &Opened) -> Way {
    if matches!(one.how, How::Until(_)) {
        return Way::None(format!("{} was given keys of its own since, and only whoever holds those can end it", one.account));
    }
    let Some(keys) = &one.keys else { return Way::None("which keys open that account now could not be read, so skep gives no line for it".to_string()) };
    let principal = match asking.once(|board| principal_of(board, &one.account)) {
        Ok(Some(principal)) => principal,
        Ok(None) => return Way::None("the board names no principal for that account, and a line needs it".to_string()),
        Err(why) => return Way::None(format!("the principal of that account could not be read, and a line needs it: {why}")),
    };
    if after.paper.is_some_and(|paper| keys.enrolled(&paper).is_some()) {
        return Way::Offered;
    }
    let counts = |key: &Fingerprint| keys.enrolled(key).is_some_and(|key| !key.anchor);
    let selector = KeySelector::Board { origin: after.board.dialed(), principal: Some(principal) };
    if after.store.select(&selector, Purpose::Sign).is_ok_and(|key| counts(&key.fingerprint)) {
        return Way::Line { principal, key: None, first: None };
    }
    if let Some(key) = after.store.device_keys().unwrap_or_default().into_iter().find(|key| counts(&key.fingerprint)) {
        return Way::Line { principal, key: Some(key.path), first: None };
    }
    if !keys.has_anchor() {
        return Way::None(format!("no key in this store opens {}, and no paper key of it stands: only whoever holds one of its keys can end it", one.account));
    }
    // What a paper key opens by itself: an agent's account is never this device's.
    let agents = after.agents || asking.once(|board| hirer_of(board, &one.keys_of)).map_or(true, |hirer| hirer.is_some());
    if one.keys_of != after.account || agents {
        let as_whom = if one.keys_of == one.account { Ok(Some(principal)) } else { asking.once(|board| principal_of(board, &one.keys_of)) };
        return match as_whom {
            Ok(Some(as_whom)) => Way::Paper(after.line("recover --stolen", None, as_whom)),
            _ => Way::None(format!("no key in this store opens {}, and the principal of {}, whose keys do, could not be read", one.account, one.keys_of)),
        };
    }
    if one.account == after.account {
        return Way::Line { principal, key: None, first: Some(after.line("recover", None, after.principal)) };
    }
    Way::Again(after.line("recover --stolen", None, after.principal))
}

/// Says the list, and returns what the end of the run says once more.
fn tells(person: &mut dyn Person, after: &After<'_>, accounts: &[Opened], rows: &[Row], followed: &[Fingerprint], lacks: &Lacks) -> Option<String> {
    let whole = lacks.0.is_empty();
    if rows.is_empty() {
        let none = if whole {
            format!("NO SHARE STANDS from any account that skep found a retired key of {} to have opened: {}", after.account, names(accounts.iter()))
        } else {
            "No share was found in what could be read. Not everything could be read, so this does not say that none stands".to_string()
        };
        say(person, "PUB-3028", format!("{none}."));
    } else {
        let by_this_run = rows.iter().filter(|row| row.group == Group::ByThisRun).count();
        say(
            person,
            "PUB-3028",
            format!(
                "{} SHARE(S) STAND{}, {by_this_run} of them signed by a key that this run retired. Those come first. A key tells a key, and not whose hand held it: which of these are yours only you can tell, by the day, by the reader and by the key.",
                rows.len(),
                if whole { "" } else { " in what could be read" }
            ),
        );
    }
    let mut group = None;
    for (n, row) in rows.iter().enumerate() {
        if group.replace(row.group) != Some(row.group) {
            let count = rows.iter().filter(|other| other.group == row.group).count();
            say(person, "PUB-3028", format!("{} ({count}):", match row.group {
                Group::ByThisRun => "SIGNED BY A KEY THAT THIS RUN RETIRED",
                Group::ByAnother => "SIGNED BY A KEY THAT WAS RETIRED AT ANOTHER TIME",
                Group::NotTold => "BY WHICH KEY CANNOT BE TOLD, OR NOT WHETHER THAT KEY STILL COUNTS",
                Group::Counts => "SIGNED BY A KEY THAT STILL COUNTS",
            }));
        }
        says_row(person, after, n + 1, rows.len(), row);
    }
    // What the list is, and what it is not.
    let how = |how: fn(&How) -> bool| accounts.iter().filter(move |one| how(&one.how));
    let mut looked = vec![format!("Skep looked at {} account(s): {}", accounts.len(), names(accounts.iter()))];
    let mut more = |said: &str, of: Vec<&Opened>| {
        if !of.is_empty() {
            looked.push(format!("{said}: {}", names(of.into_iter())));
        }
    };
    more("The set of keys of these held a retired key too", how(|how| *how == How::InItsSet).collect());
    more("A retired key gave these their first keys, and whoever holds those can share more from there", how(|how| *how == How::FirstKeys).collect());
    more("These have keys of their own, and by which key they got them could not be told", accounts.iter().filter(|one| one.how == How::NotTold && one.keys.is_some()).collect());
    more("Another key gave these keys of their own, so only what they had shared before that was looked for, and nothing beneath them", how(|how| matches!(how, How::Until(_))).collect());
    let open: Vec<&Opened> = accounts.iter().filter(|one| one.keys_of == one.account && one.keys.as_ref().is_some_and(|keys| followed.iter().any(|key| keys.enrolled(key).is_some()))).collect();
    more("A KEY THAT IS RETIRED ELSEWHERE STILL COUNTS AT these, so whoever holds it can share more from there until it is retired there as well", open);
    looked.push("A retired key may have opened another account too, one that somebody else gave out: skep cannot find such a one".to_string());
    say(person, "PUB-3028", format!("{}.", looked.join(".\n  ")));
    if after.enrolling {
        say(person, "PUB-3028", format!("THIS LIST IS NOT THE LAST WORD: a hand goes on enrolling keys at {}, and each of those can share more.", after.account));
    }
    say(
        person,
        "PUB-3028",
        "This is of shares alone. With no share at all, each account above and beneath one of these reads its drafts, and so does whoever runs the board. What a reader has fetched they keep: ending a share stops what they would read later.",
    );
    if !rows.is_empty() {
        say(person, "PUB-3028", CUSTODY_NOTE);
    }
    if whole {
        return None;
    }
    let lacking: Vec<String> = lacks.0.iter().map(|((what, why), of)| format!("of {}: {what} ({why})", of.join(", "))).collect();
    let warning = format!("NOT EVERYTHING COULD BE READ of what is still shared, so a share may stand that is not shown. Not read:\n  {}", lacking.join("\n  "));
    say(person, "PUB-3028", warning.clone());
    if let Some(line) = after.again() {
        says_with(person, "The keys that were retired stay retired. To read what is shared once more:", &line, "");
    }
    Some(warning)
}

fn names<'o>(accounts: impl Iterator<Item = &'o Opened>) -> String {
    accounts.map(|one| one.account.as_str()).collect::<Vec<_>>().join(", ")
}

/// Returns who reads by `grant`.
fn reader_of(grant: &Grant) -> String {
    match &grant.grantee {
        Grantee::Account(reader) => reader.to_string(),
        Grantee::Privashed => "every account on this board, each that joins later too, and never a guest".to_string(),
    }
}

/// Says the share `n` of `all`.
fn says_row(person: &mut dyn Person, after: &After<'_>, n: usize, all: usize, row: &Row) {
    let Row { grant, account, written, way, .. } = row;
    let mut said = vec![format!("share {n} of {all}: {}", grant.at)];
    let mut what = match grant.prefix.level() {
        Level::Account if grant.prefix.to_string() == *account => format!("{}, everything of that account, and each draft written there later", grant.prefix),
        Level::Account => format!("the account {}", grant.prefix),
        _ => format!("the document {}, with whatever is written in it later", grant.prefix),
    };
    if let Some(opens) = &grant.opens {
        what.push_str(&format!(" — its giver owns less than that, so of it only what is {opens}'s"));
    }
    said.push(format!("opens: {what}"));
    said.push(format!("to: {}", reader_of(grant)));
    if grant.names_a_long_one() {
        said.push("an address here has a number too long for any account or document to have, so nothing is there".to_string());
    }
    said.push(match written.time {
        Some(time) => format!("written: {}", clock(time)),
        None => "written: the day cannot be told, since the board does not give it".to_string(),
    });
    match &written.word {
        Ok(Word::Signed(signed)) => {
            said.push(format!("signed by the key: {}", signed.key));
            said.push(match row.group {
                Group::ByThisRun => "that key: RETIRED BY THIS RUN".to_string(),
                Group::ByAnother => "that key: retired at another time".to_string(),
                Group::NotTold => "that key: whether it was retired since could not be read".to_string(),
                Group::Counts => "that key: still counts".to_string(),
            });
            said.push(written.name.as_deref().map_or_else(|| "whoever enrolled that key gave it no name".to_string(), |name| format!("whoever enrolled that key typed this name for it: {}", quoted(name))));
        }
        word => said.push(format!("signed by: it cannot be told, since {}", why_no_key(word))),
    }
    said.push(format!("written by the account: {account}"));
    let (text, line) = match way {
        Way::Line { principal, key, first } => {
            let ends = after.line(&format!("share --revoke {}", grant.at), key.as_ref(), *principal);
            let text = match first {
                Some(first) => format!(
                    "to end it: no key in this store opens the account any more. First let this device in again with a paper key: type `skep keygen{}`, and then `{}`. Then type: `{}`",
                    after.dir().unwrap_or_default(),
                    first.text,
                    ends.text
                ),
                None => format!("to end it: `{}`", ends.text),
            };
            (text, ends.names_a_place)
        }
        Way::Paper(line) => (format!("to end it: no key in this store opens that account, and a paper key of it does. Where you hold one, type `{}`, and say there whether the account is your own or an agent's. At an agent's that walk offers to end this share; at your own it shows it again, with the line that ends it. Where you hold none, only whoever holds its keys can end it", line.text), line.names_a_place),
        Way::Again(line) => (format!("to end it: no key in this store opens that account any more. First let this device in again with a paper key: type `skep keygen{}`, and then `{}`. That walk shows this share again, with the line that ends it", after.dir().unwrap_or_default(), line.text), line.names_a_place),
        Way::Offered => ("to end it: this walk offers that below".to_string(), false),
        Way::None(why) => (format!("to end it: skep has no line for you: {why}"), false),
    };
    if line && !person.may_name_the_store() {
        said.push("to end it: the line names where your keys stand, so skep says it in its own window".to_string());
        say(person, "PUB-3028", said.join("\n    "));
        say(person, "PUB-3028 (line)", format!("share {n} of {all}: {}\n    {text}", grant.at));
    } else {
        said.push(text);
        say(person, "PUB-3028", said.join("\n    "));
    }
}

/// Returns what somebody typed, in marks that nothing in it can close.
fn quoted(name: &str) -> String {
    format!("{:?}", render_inert(name))
}

/// Returns why the key of a share cannot be told, for a person.
fn why_no_key(word: &Result<Word, Halt>) -> String {
    match word {
        Err(halt) => format!("its record could not be read: {}", halt.in_a_line()),
        Ok(Word::BeforeAttestation) => "it was written before somebody claimed this board, when nothing was signed".to_string(),
        Ok(Word::Unsigned(WhatWasThere::Nothing)) => "it carries no signature".to_string(),
        Ok(Word::Unsigned(_)) => "its signature fits none of the keys that counted for the account when it was written".to_string(),
        Ok(Word::NotDeterminable(NotDeterminable { met, .. })) => match met {
            Met::NoRow(_) | Met::RowCut(_) | Met::SignatureLost(_) | Met::RecordLost(_) | Met::RecordLostAndUnfit(_) | Met::OperationLost(_) => "the board has lost its signature, or the record that holds it".to_string(),
            Met::RowsBeingMade => "the board is still making its index anew: read the list again later".to_string(),
            Met::KeysNotKnown { account, .. } => format!("a record of the keys of {account} could not be read"),
            Met::NothingThere(_) | Met::Refused { .. } | Met::Withheld(_) => "the board does not give its record".to_string(),
            Met::NoPosition(_) => "the board does not say when in its history it was written".to_string(),
            Met::UnknownAlgorithm(_) | Met::UnknownOperation(_) | Met::NotPutTogether(_) => "it was signed in a way that this skep does not know. A newer one may".to_string(),
            Met::TooMuch(_) => "its record names more, or a longer address, than skep reads".to_string(),
            _ => "what the board gives of it does not fit together".to_string(),
        },
        Ok(Word::Signed(_)) => "it was not looked at".to_string(),
    }
}

/// Offers to take each share back that the paper key `signer` opens the account of, and
/// does so for those that the person says yes to. Returns what stands all the same though
/// they said yes, where anything does.
///
/// Nothing is taken back without a yes to that share or to a set that it is in, which is
/// named once more. What it does is said before (PUB-1259). One that is refused, or whose
/// answer is lost, ends none of the others. Whatever the person answers, and where they
/// leave, the walk goes on: the account is contained by then.
pub(crate) fn offer(person: &mut dyn Person, after: &After<'_>, shown: &Shown, session: &Session<'_>, signer: &dyn Signer) -> Option<Halt> {
    let offered: Vec<usize> = shown.rows.iter().enumerate().filter(|(_, row)| matches!(row.way, Way::Offered)).map(|(n, _)| n + 1).collect();
    if offered.is_empty() {
        return None;
    }
    say(
        person,
        "PUB-1259",
        "TAKING A SHARE BACK. No key of this device opens this account, so this walk offers it now, under the paper key that it holds. It writes a second public record for each share, for good. That record names the share, and its reader too where that is one account whose address skep can hold; the share and its withdrawal both stay on the record. From then on the share opens nothing. What its reader has fetched they keep, and whatever they copied or published of it. Whatever links to or quotes what it opened then shows a dead reference to whoever it shuts out.",
    );
    let chosen = chosen(person, &offered);
    let agreed = !chosen.is_empty() && is_agreed(person, &chosen);
    let mut stands: BTreeMap<usize, String> = offered.iter().map(|n| (*n, "you did not say yes to ending it".to_string())).collect();
    let mut failed = None;
    let mut in_doubt = false;
    if agreed {
        let mut ended = Vec::new();
        let mut by_account: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for n in &chosen {
            by_account.entry(&shown.rows[n - 1].account).or_default().push(*n);
        }
        let mut done = 0;
        for (account, of) in by_account {
            // A session of its own for each account but the walk's.
            let opened = if account == session.account() { Ok(None) } else { opens(after.board, account, signer).map(Some) };
            for n in of {
                let at = &shown.rows[n - 1].grant.at;
                let left = match &opened {
                    Ok(own) => takes_back(after.board, &Issuer { token: own.as_ref().map_or(session.token(), Session::token), account, signer }, at),
                    Err(halt) => Some(Left::Stands(halt.in_a_line())),
                };
                match left {
                    None => {
                        stands.remove(&n);
                        ended.push(at.to_string());
                    }
                    Some(Left::Stands(why)) => {
                        stands.insert(n, format!("you said yes, and it was not ended: {why}"));
                        failed = Some(why);
                    }
                    Some(Left::NotKnown(why)) => {
                        in_doubt = true;
                        stands.insert(n, format!("you said yes, and whether it was ended is not known: {why}"));
                        failed = Some(why);
                    }
                }
                done += 1;
                if done % 50 == 0 && done < chosen.len() {
                    say(person, "PUB-3028", format!("{done} of {} shares done.", chosen.len()));
                }
            }
            if let Ok(Some(own)) = opened {
                let _ = own.close();
            }
        }
        if !ended.is_empty() {
            say(person, "PUB-3028", format!("TAKEN BACK: {} share(s): {}. Each opens nothing from now on. What its reader has fetched they keep.", ended.len(), ended.join(", ")));
        }
    }
    if stands.is_empty() {
        return None;
    }
    let each: Vec<String> = stands.iter().map(|(n, why)| format!("share {n}, {}, by which {} reads {}: {why}", shown.rows[n - 1].grant.at, reader_of(&shown.rows[n - 1].grant), shown.rows[n - 1].grant.prefix)).collect();
    let line = after.line("recover", None, after.principal);
    say(person, "PUB-3028", format!("STILL SHARED{}: {} share(s) of those that this walk can end.\n  {}", if in_doubt { ", OR NOT KNOWN TO BE ENDED" } else { "" }, each.len(), each.join("\n  ")));
    says_with(person, "To be offered each of them once more, now or later:", &line, "");
    failed.map(|why| {
        let still = stands.values().filter(|why| why.starts_with("you said yes")).count();
        Halt::face(format!("every key that this run retired stays retired, and {still} share(s) that you said yes to ending may still stand"), why, "type the same line again: it offers each share that stands")
    })
}

/// Opens a session as `account` by `signer`, a paper key that opens it.
fn opens<'b>(board: &'b Board, account: &str, signer: &dyn Signer) -> Result<Session<'b>, Halt> {
    let principal = principal_of(board, account)?.ok_or_else(|| Halt::face(format!("the board names no principal for {account}"), "a session needs one", "read the list again"))?;
    handshake(board, Scope::Content, signer, principal, Site::Recover)
}

/// How a share is left that the person said yes to ending, and why.
enum Left {
    /// This run did not end it.
    Stands(String),
    /// The record that ends it may stand, or still come in (PUB-1295).
    NotKnown(String),
}

/// Takes the share at `at` back, and returns how it is left where it is not known to be
/// over.
fn takes_back(board: &Board, issuer: &Issuer<'_>, at: &Address) -> Option<Left> {
    let refused = match share::revoke(board, issuer, at) {
        Ok(_) | Err(Refusal::AlreadyRevoked { .. }) => return None,
        // It was asked for twice by then, and the share was looked at behind that.
        Err(Refusal::NotKnown(what)) => {
            let on = if what.unanswered.is_halted() { "The board has halted: the record that ends it may stand once the board is started again, and nothing settles it before" } else { "The record that ends it may still come in" };
            return Some(Left::NotKnown(format!("{}. {on}", what.unanswered)));
        }
        Err(Refusal::Halt(halt)) => halt.in_a_line(),
        Err(refusal) => refusal.to_string(),
    };
    // This run wrote nothing. Another may have ended it, so it is looked at once more.
    match share::grant_at(board, None, at) {
        Ok(Some((_, GrantState::Live))) => Some(Left::Stands(format!("{refused}. It stands"))),
        Ok(Some(_)) => None,
        _ => Some(Left::Stands(format!("{refused}. Whether it stands is not known"))),
    }
}

/// Asks which of `offered` to take back: none where the person leaves.
fn chosen(person: &mut dyn Person, offered: &[usize]) -> BTreeSet<usize> {
    for _ in 0..3 {
        let question = Question { text: format!("WHICH SHARES DO YOU WANT TO END? Answer by their numbers above, as `1 3 5-9`; `all`; `all but 2 7`; or `none`. This walk can end {} of them: {}\n> ", offered.len(), ranges(offered.iter().copied())) };
        let Ok(answer) = person.ask(Public(question)) else { return BTreeSet::new() };
        match picked(&answer, offered) {
            Ok(picked) => return picked,
            // Never shown back: a seed can be pasted at any prompt (SP-15).
            Err(word) => say(person, "PUB-3028", format!("word {word} of the answer is no number of a share that this walk can end, and nothing was ended by it.")),
        }
    }
    say(person, "PUB-3028", "Three answers named no such share, so none is ended.");
    BTreeSet::new()
}

/// Returns the numbers that `answer` names of `offered`.
///
/// # Errors
///
/// The place of the first word that names none, counted from 1.
fn picked(answer: &str, offered: &[usize]) -> Result<BTreeSet<usize>, usize> {
    let answer = answer.to_lowercase();
    let words: Vec<&str> = answer.split(|c: char| c.is_whitespace() || c == ',').filter(|word| !word.is_empty()).collect();
    let all: BTreeSet<usize> = offered.iter().copied().collect();
    let (from, but) = match words.as_slice() {
        [] | ["none" | "no" | "n"] => return Ok(BTreeSet::new()),
        ["all"] => return Ok(all),
        ["all", "but", _, ..] => (2, true),
        _ => (0, false),
    };
    let mut named = BTreeSet::new();
    for (n, word) in words.iter().enumerate().skip(from) {
        let (first, last) = word.split_once('-').unwrap_or((word, word));
        let (Ok(first), Ok(last)) = (first.parse::<usize>(), last.parse::<usize>()) else { return Err(n + 1) };
        // Both ends are numbers of the list, so the range is no longer than it.
        if first > last || !all.contains(&first) || !all.contains(&last) || !(first..=last).all(|one| all.contains(&one)) {
            return Err(n + 1);
        }
        named.extend(first..=last);
    }
    Ok(if but { all.difference(&named).copied().collect() } else { named })
}

/// Returns `numbers`, which are in their order, with each row of them as `5-9`.
fn ranges(numbers: impl Iterator<Item = usize>) -> String {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for n in numbers {
        match runs.last_mut() {
            Some((_, last)) if *last + 1 == n => *last = n,
            _ => runs.push((n, n)),
        }
    }
    runs.into_iter().map(|(first, last)| if first == last { first.to_string() } else { format!("{first}-{last}") }).collect::<Vec<_>>().join(" ")
}

/// Asks the yes to ending `chosen`, which writes for good: in the person's own hands, and
/// never at a page alone.
fn is_agreed(person: &mut dyn Person, chosen: &BTreeSet<usize>) -> bool {
    let expected = format!("end {}", chosen.len());
    for _ in 0..3 {
        let text = format!("CONFIRM: END {} SHARE(S), for good: the numbers {} above. Type `{expected}`, or `no`", chosen.len(), ranges(chosen.iter().copied()));
        let Ok(typed) = person.confirm_typed(Consent(Confirmation { text, expected: expected.clone() })) else { return false };
        match typed.trim().to_lowercase().as_str() {
            yes if yes == expected => return true,
            "" | "no" | "n" => return false,
            _ => say(person, "PUB-3028", format!("that is not `{expected}`, so nothing was ended by it; type that, or `no`.")),
        }
    }
    false
}
