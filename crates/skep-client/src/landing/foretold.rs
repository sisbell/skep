//! What the board says beforehand that a landing would make, held to what was sealed and to what
//! the lander means to write (CHANGE-SETS-1299, CHANGE-SETS-1340, CODE-ORGANIZATION-1159).
//!
//! A landing is for good, so a wrong byte has to be met before it stands. The board answers
//! `land_preview` by the commit's own steps over its present state (wire.md §Landings). [`held`]
//! goes through that answer and holds each thing of it to the plan: each file's next version,
//! its length, and the address that each word around a changed place is quoted from; both ends,
//! the type and the home of each link; each word of the record; and the staging draft. Nothing
//! may be missing and nothing may be there once more, and a member or a thing that this build
//! does not know is a difference too: it would stand for good with nobody having compared it.
//!
//! **The new state is then walked** (CHANGE-SETS-1343), from the links that the board foretells
//! and, beneath a piece that is named again, from those of the state that the landing was
//! planned over, by the code that any reader of a state runs. Each path has to have the file
//! that it had, the version that the landing gives it or had before, and the right to be run
//! that was sealed.
//!
//! **The words are read by nobody in particular** ([`by_a_guest`], CHANGE-SETS-1339): at each
//! address that is sent, as somebody with no account reads it. The lander's own session reads
//! its private drafts too, and a word that is quoted from one would be a hole in the file for
//! everybody else.
//!
//! What differs is told by [`Differs`], with the file, the link or the thing.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use super::composed::{Landing, LinkIs, Names, Version};
use super::{Ground, Planned};
use crate::address::{account_of, own_document};
use crate::board::frames::T_REPLACES;
use crate::board::{LinkSpan, LinkValue};
use crate::change::rests::Changed;
use crate::publication::StoredIspan;
use crate::tree::names::Entry;
use crate::tree::read::{home_of, Reader, Refusal, BUDGET};
use crate::tree::state::{check, walk, Member, Text};

/// Something by which the board's word is another than the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Differs {
    /// What it is of.
    pub of: Of,
    /// What differs, as a clause.
    pub how: String,
}

/// Of what a difference is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Of {
    /// This file, by its path.
    File(String),
    /// A link: what it is for, as it is told.
    Link(String),
    /// The record of the landing.
    Record,
    /// The lander's document of links, or the private draft.
    Document(String),
    /// Something that the plan has nothing of, or the answer as a whole.
    Thing(String),
}

impl fmt::Display for Differs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.of {
            Of::File(path) => write!(f, "the file {}", crate::tree::source::shown(path.as_bytes()))?,
            Of::Link(what) => write!(f, "the link {what}")?,
            Of::Record => f.write_str("the record of the landing")?,
            Of::Document(what) | Of::Thing(what) => f.write_str(what)?,
        }
        write!(f, ": {}", self.how)
    }
}

fn differs<T>(of: Of, how: impl Into<String>) -> Result<T, Differs> {
    Err(Differs { of, how: how.into() })
}

/// Returns `text` cut to what an answer names of a stranger's word.
fn cut(text: &str) -> String {
    crate::tree::source::shown(text.chars().take(64).collect::<String>().as_bytes())
}

/// Returns the members of `value`, each of `names` and no other.
fn members<'v, const N: usize>(value: &'v Value, of: &Of, names: [&str; N]) -> Result<[&'v Value; N], Differs> {
    let Some(held) = value.as_object() else { return differs(of.clone(), "the board tells nothing of it that reads") };
    if let Some(more) = held.keys().find(|name| !names.contains(&name.as_str())) {
        return differs(of.clone(), format!("the board tells of `{}`, which this build does not know", cut(more)));
    }
    let mut out = [&Value::Null; N];
    for (at, name) in names.iter().enumerate() {
        let Some(value) = held.get(*name) else { return differs(of.clone(), format!("the board does not tell its `{name}`")) };
        out[at] = value;
    }
    Ok(out)
}

fn list<'v>(value: &'v Value, what: &str) -> Result<&'v Vec<Value>, Differs> {
    value.as_array().map_or_else(|| differs(Of::Thing("the board's word".to_string()), format!("its {what} are no list")), Ok)
}

/// Returns `runs`, those in one that follow one another.
fn joined(runs: impl IntoIterator<Item = StoredIspan>) -> Vec<StoredIspan> {
    let mut out: Vec<StoredIspan> = Vec::new();
    for run in runs.into_iter().filter(|run| run.width > 0) {
        match out.last_mut() {
            Some(last) if last.chain == run.chain && last.reach() == run.first => last.width += run.width,
            _ => out.push(run),
        }
    }
    out
}

/// Returns the addresses at `width` places of `runs` from the place `from` on, counted from 1.
fn places(runs: &[StoredIspan], from: u64, width: u64) -> Vec<StoredIspan> {
    let (mut at, until) = (1u64, from + width);
    let mut out = Vec::new();
    for run in runs {
        let (lo, hi) = (from.max(at), until.min(at + run.width));
        if lo < hi {
            out.push(StoredIspan { chain: run.chain.clone(), first: run.first + (lo - at), width: hi - lo });
        }
        at += run.width;
    }
    joined(out)
}

/// Returns the address of each word of the next version of a file, `stood` being those of the
/// version beneath.
fn next_words(version: &Version, stood: &[StoredIspan]) -> Vec<StoredIspan> {
    let (mut out, mut next, mut piece) = (Vec::new(), 1u64, 0usize);
    for cut in &version.stretches {
        out.extend(places(stood, next, cut.start - next));
        out.extend(version.pieces[piece..piece + cut.count].iter().cloned());
        (next, piece) = (cut.start + cut.width, piece + cut.count);
    }
    out.extend(places(stood, next, (version.extent + 1).saturating_sub(next)));
    joined(out)
}

/// What is quoted around each changed place of a file: the position from which on it is told,
/// and the addresses from the word ahead of the place as far as the one behind it.
fn around(version: &Version, stood: &[StoredIspan], extent: u64) -> Vec<(u64, Vec<StoredIspan>)> {
    let runs = next_words(version, stood);
    let (mut piece, mut put, mut taken) = (0usize, 0u64, 0u64);
    version.stretches.iter().map(|cut| {
        let comes: u64 = version.pieces[piece..piece + cut.count].iter().map(|run| run.width).sum();
        let first = cut.start + put - taken;
        (piece, put, taken) = (piece + cut.count, put + comes, taken + cut.width);
        let at = first.saturating_sub(1).max(1);
        let last = (first + comes).min(extent);
        (at, places(&runs, at, (last + 1).saturating_sub(at)))
    }).collect()
}

/// Reads the runs of addresses of `value`.
fn runs_of(value: &Value, of: &Of) -> Result<Vec<StoredIspan>, Differs> {
    let mut runs = Vec::new();
    for run in list(value, "addresses")? {
        let [start, width] = members(run, of, ["i_start", "width"])?;
        let read = || {
            let (chain, first) = start.as_str()?.rsplit_once('.')?;
            Some(StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: width.as_str()?.parse().ok()? })
        };
        let Some(run) = read() else { return differs(of.clone(), "the board names an address that does not read") };
        runs.push(run);
    }
    Ok(joined(runs))
}

fn spans_of(value: &Value, of: &Of) -> Result<Vec<LinkSpan>, Differs> {
    let mut spans = Vec::new();
    for span in list(value, "ends")? {
        let [start, width] = members(span, of, ["start", "width"])?;
        let (Some(start), Some(width)) = (start.as_str(), width.as_str()) else { return differs(of.clone(), "the board gives it an end that does not read") };
        spans.push(LinkSpan { start: start.to_string(), width: width.to_string() });
    }
    Ok(spans)
}

/// Returns what a link of a landing is for, as it is told.
fn told(is: &LinkIs) -> String {
    match is {
        LinkIs::LeadsToLinks => "from the project to your document of links".to_string(),
        LinkIs::Piece(of) => format!("that is written in the place of {of}, a part of the project's state"),
        LinkIs::State => "that is the project's new state".to_string(),
        LinkIs::SealedFor => "from the record to the seal".to_string(),
    }
}

/// What a landing makes by the board's word, each thing by the address that it would have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foretold {
    /// The project's new state.
    pub state: String,
    /// The record's document.
    pub record: String,
    /// The lander's document of links: the one that stands, or that the landing makes.
    pub links: String,
}

/// Holds `answer`, what the board says that the landing of `planned` would make, to that
/// landing, whose record's words stand in the private draft `draft`.
///
/// # Errors
///
/// The first thing that differs.
///
/// **Precondition.** `answer` is no refusal.
pub(super) fn held(answer: &Value, planned: &Planned, landing: &Landing, draft: &str) -> Result<Foretold, Differs> {
    let whole = Of::Thing("the board's word".to_string());
    let [resp, as_of, documents, versions, record, links, staged] = members(answer, &whole, ["resp", "as_of", "documents", "versions", "record", "links", "draft"])?;
    if resp != "land_preview" {
        return differs(whole, "it is no answer to what was asked");
    }
    let Some(as_of) = as_of.as_u64() else { return differs(whole, "it does not say the position that it holds for") };
    let (record, links_document) = the_documents(documents, record, landing)?;
    the_versions(versions, planned, landing)?;
    let (state, made) = the_links(links, landing, &record, &links_document)?;
    let of_the_draft = Of::Document("the private draft".to_string());
    let [document, count] = members(staged, &of_the_draft, ["doc", "links"])?;
    // One link for the one piece of the record's words, private for good.
    if document != draft || count.as_u64() != Some(1) {
        return differs(of_the_draft, "the board would write otherwise in it than one link for the record's words");
    }
    the_state(&state, &made, planned, landing, as_of)?;
    Ok(Foretold { state, record, links: links_document })
}

/// Holds the documents that would be made, and the record with its words. Returns the record's
/// document and the one that the lander's links stand in.
fn the_documents(documents: &Value, record: &Value, landing: &Landing) -> Result<(String, String), Differs> {
    let mut made: BTreeMap<u64, String> = BTreeMap::new();
    for document in list(documents, "documents")? {
        let of = Of::Document("a document that the landing would make".to_string());
        let [address, part] = members(document, &of, ["doc", "part"])?;
        let of_the_lander = address.as_str().filter(|address| own_document(address).as_deref() == Some(address) && account_of(address).as_ref() == Some(&landing.owner));
        let (Some(address), Some(part)) = (of_the_lander, part.as_u64()) else { return differs(of, "it would stand under another account than yours") };
        if part >= landing.first_version() as u64 || made.insert(part, address.to_string()).is_some() {
            return differs(Of::Document(format!("the document {}", cut(address))), "the landing asks for no such document");
        }
    }
    let Some(own) = made.get(&0) else { return differs(Of::Record, "the board would make no document for it") };
    let links = match (&landing.document_of_links, made.get(&1)) {
        (Some(links), None) => links.clone(),
        (None, Some(links)) if links != own => links.clone(),
        _ => return differs(Of::Document("your document of links".to_string()), "the board would not make it as it was asked for"),
    };
    let [document, part, version, words] = members(record, &Of::Record, ["doc", "part", "version", "words"])?;
    if document != own.as_str() || part.as_u64() != Some(0) || version != format!("{own}.1").as_str() {
        return differs(Of::Record, "it would stand elsewhere than in its own new document");
    }
    let [run] = &list(words, "words of the record")?[..] else { return differs(Of::Record, "it would hold other words than its one statement") };
    let [start, width, items] = members(run, &Of::Record, ["i_start", "width", "items"])?;
    let is_one = list(items, "words of the record")?.len() == 1;
    let word = crate::board::answers::first_atom(&serde_json::json!({"resp": "delivery", "items": items}));
    if start != format!("{own}.0.1.1").as_str() || width != "1" || !is_one || word.as_deref() != Some(&landing.statement[..]) {
        return differs(Of::Record, "it would hold another word than its statement");
    }
    Ok((own.clone(), links))
}

/// Holds each file's next version.
fn the_versions(versions: &Value, planned: &Planned, landing: &Landing) -> Result<(), Differs> {
    let mut left: BTreeMap<u64, &Version> = (landing.first_version() as u64..).zip(&landing.versions).collect();
    for version in list(versions, "versions")? {
        let part = version["part"].as_u64();
        let Some(own) = part.and_then(|part| left.remove(&part)) else {
            return differs(Of::Thing(format!("a version of {}", cut(version["doc"].as_str().unwrap_or("a document that is not named")))), "the landing asks for no such version");
        };
        let of = Of::File(own.path.clone());
        let [_, document, address, base, extent, changes] = members(version, &of, ["part", "doc", "version", "base", "extent", "changes"])?;
        if document != own.file.as_str() {
            return differs(of, format!("the board would give that version to another document, {}", cut(document.as_str().unwrap_or_default())));
        }
        if base != own.base.as_str() || own.next().is_none_or(|next| address != next.as_str()) {
            return differs(of, format!("its next version would be another than the one behind {}", own.base));
        }
        let Some(file) = planned.standing.rests.files.iter().find(|file| file.file == own.file) else { return differs(of, "nothing was read of it") };
        let (Some(stood), long) = (&file.stood, file.after.bytes.len() as u64) else { return differs(of, "where its words stand in the version beneath was not told") };
        if extent != long.to_string().as_str() {
            return differs(of, format!("it would be {} bytes long, and was sealed with {long}", cut(extent.as_str().unwrap_or("so many"))));
        }
        let expected = around(own, stood, long);
        let changes = list(changes, "changed places")?;
        if changes.len() != expected.len() {
            return differs(of, format!("it would be changed at another number of places, {} and not {}", changes.len(), expected.len()));
        }
        for (change, (at, words)) in changes.iter().zip(expected) {
            let [from, ispans] = members(change, &of, ["at", "ispans"])?;
            if from != at.to_string().as_str() || runs_of(ispans, &of)? != words {
                return differs(of, format!("the words at place {at} of it would come from other addresses than was asked for"));
            }
        }
    }
    match left.into_values().next() {
        Some(own) => differs(Of::File(own.path.clone()), "the board would give it no next version"),
        None => Ok(()),
    }
}

/// Holds each link. Returns the new state's address, and the links that the landing asks for by
/// theirs, each as the board would store it.
fn the_links(links: &Value, landing: &Landing, record: &str, links_document: &str) -> Result<(String, BTreeMap<String, LinkValue>), Differs> {
    let first = landing.first_link() as u64;
    let mut read: Vec<(u64, String, String, LinkValue)> = Vec::new();
    for link in list(links, "links")? {
        let of = Of::Link(cut(link["a"].as_str().unwrap_or("that has no address")));
        let [address, home, from, to, ty, part] = members(link, &of, ["a", "home", "from", "to", "ty", "part"])?;
        let (Some(address), Some(home), Some(part)) = (address.as_str(), home.as_str(), part.as_u64()) else { return differs(of, "the board does not say where it would stand") };
        if home_of(address) != Some(home) || read.iter().any(|(_, known, ..)| known == address) {
            return differs(of, "the board gives it an address that it cannot have");
        }
        let value = LinkValue { from: spans_of(from, &of)?, to: spans_of(to, &of)?, ty: spans_of(ty, &of)?, at: None, time: None, retracted_at: None };
        read.push((part, address.to_string(), home.to_string(), value));
    }
    let own = |at: usize| read.iter().filter(move |(part, .., value)| *part == first + at as u64 && !value.typed_exactly(T_REPLACES));
    let mut addresses: Vec<&str> = Vec::with_capacity(landing.links.len());
    for (at, link) in landing.links.iter().enumerate() {
        let mut of_it = own(at);
        match (of_it.next(), of_it.next()) {
            (Some((_, address, ..)), None) => addresses.push(address),
            (None, _) => return differs(Of::Link(told(&link.is)), "the board would not write it"),
            (Some(_), Some((_, second, ..))) => return differs(Of::Link(cut(second)), "the landing asks for no such link"),
        }
    }
    let is_unit = |span: &LinkSpan, address: &str| span.start == address && span.is_unit();
    let first_word = format!("{record}.0.1.1");
    let mut made = BTreeMap::new();
    let mut state = None;
    for (at, link) in landing.links.iter().enumerate() {
        let Some((_, address, home, value)) = own(at).next() else { continue };
        let of = || Of::Link(told(&link.is));
        if home != link.home.as_deref().unwrap_or(links_document) {
            return differs(of(), format!("it would stand in another document, {}", cut(home)));
        }
        if !value.typed_exactly(link.is.ty()) {
            return differs(of(), "it would have another type");
        }
        let from = match link.is {
            LinkIs::LeadsToLinks => vec![landing.tree.as_str()],
            LinkIs::Piece(_) => vec![],
            LinkIs::State | LinkIs::SealedFor => vec![first_word.as_str()],
        };
        if value.from.len() != from.len() || !value.from.iter().zip(from).all(|(span, from)| is_unit(span, from)) {
            return differs(of(), "it would lead from something else");
        }
        let leads_to = |name: &Names| match name {
            Names::Address(address) => Some(address.clone()),
            Names::Version(at) => landing.versions.get(*at).and_then(Version::next),
            Names::Link(at) => addresses.get(*at).map(|address| address.to_string()),
            Names::Links => Some(links_document.to_string()),
        };
        let wrong = value.to.len() != link.to.len() || !value.to.iter().zip(&link.to).all(|(span, name)| leads_to(name).is_some_and(|to| is_unit(span, &to)));
        if wrong {
            return differs(of(), "it would lead to something else");
        }
        if link.is == LinkIs::State {
            state = Some((first + at as u64, address.clone()));
        }
        made.insert(address.clone(), value.clone());
    }
    let Some((part, state)) = state else { return differs(Of::Link(told(&LinkIs::State)), "the board would not write it") };
    // What the new state says that it replaces is the board's own link, directly behind it.
    let behind = state.rsplit_once('.').and_then(|(list, number)| Some(format!("{list}.{}", number.parse::<u64>().ok()?.checked_add(1)?)));
    let of = || Of::Link("that says which state the new one replaces".to_string());
    let mut replaces = read.iter().filter(|(own, .., value)| *own == part && value.typed_exactly(T_REPLACES));
    let Some((_, address, _, value)) = replaces.next() else { return differs(of(), "the board would not write it") };
    let fits = behind.as_ref() == Some(address) && matches!((&value.from[..], &value.to[..]), ([from], [to]) if is_unit(from, &state) && is_unit(to, &landing.base));
    if !fits {
        return differs(of(), "it would say something else");
    }
    if read.len() != landing.links.len() + 1 {
        let known = |address: &str| addresses.contains(&address) || behind.as_deref() == Some(address);
        let more = read.iter().find(|(_, address, ..)| !known(address)).map_or("one more", |(_, address, ..)| address);
        return differs(Of::Link(cut(more)), "the landing asks for no such link");
    }
    Ok((state, made))
}

/// Walks the new state at `state` as a reader of it will, `made` the links that the landing
/// writes, and holds each path to what stood there and to what was sealed.
fn the_state(state: &str, made: &BTreeMap<String, LinkValue>, planned: &Planned, landing: &Landing, as_of: u64) -> Result<(), Differs> {
    let Ground { found, links } = &planned.ground;
    let of = || Of::Link(told(&LinkIs::State));
    let base = &found.state;
    let dated = |link: &LinkValue| LinkValue { at: Some(as_of), ..link.clone() };
    let Some(snapshot) = made.get(state).map(dated) else { return differs(of(), "the board would not write it") };
    let broken = |what: String| Differs { of: of(), how: format!("no reader would take it for a state: {what}") };
    let walked = walk(base.tree(), state, &snapshot, BUDGET, |addresses| Ok::<_, std::convert::Infallible>(addresses.iter().map(|address| made.get(address).or_else(|| links.get(address)).map(dated)).collect())).map_err(|stopped| broken(format!("{stopped:?}")))?;
    let next: BTreeMap<&str, String> = landing.versions.iter().filter_map(|version| Some((version.file.as_str(), version.next()?))).collect();
    let (mut members, mut texts) = (BTreeMap::new(), BTreeMap::new());
    for entry in base.names().iter() {
        match entry {
            Entry::File(file) => {
                let version = next.get(file.document.as_str()).cloned().or_else(|| file.version.clone()).unwrap_or_default();
                members.insert(version, Member { document: file.document.clone(), published: true, at: Some(as_of) });
                texts.insert(file.link.clone(), Text { name: file.path.clone().into_bytes(), target: Vec::new() });
            }
            Entry::Symlink(symlink) => {
                texts.insert(symlink.link.clone(), Text { name: symlink.path.clone().into_bytes(), target: symlink.target.clone() });
            }
        }
    }
    let after = check(walked, &members, &texts).map_err(|fault| broken(fault.to_string()))?;
    let sealed: BTreeMap<&str, &Changed> = planned.standing.rests.files.iter().map(|file| (file.file.as_str(), file)).collect();
    for entry in base.names().iter() {
        let (path, now) = (entry.path(), after.names().at(entry.path()));
        let of = || Of::File(path.to_string());
        let expected = match entry {
            Entry::File(file) => {
                if let Some(own) = sealed.get(file.document.as_str()) {
                    if own.path != *path || own.after.executable != file.executable.is_some() {
                        return differs(of(), "what was sealed of it is of another path, or of another right to be run, than the project has there");
                    }
                }
                let mut file = file.clone();
                if let Some(next) = next.get(file.document.as_str()) {
                    file.version = Some(next.clone());
                }
                Entry::File(file)
            }
            symlink => symlink.clone(),
        };
        match now {
            None => return differs(of(), "it would stand in the project no more"),
            Some(now) if *now != expected => return differs(of(), "the project would hold it otherwise: in its version, or in whether it may be run"),
            Some(_) => {}
        }
    }
    if let Some(more) = after.names().iter().find(|entry| base.names().at(entry.path()).is_none()) {
        return differs(Of::File(more.path().to_string()), "it would come into the project, and was never in the change");
    }
    Ok(())
}

/// Reads each word that the landing brings into a file at the address that is sent, as somebody
/// with no account, and holds it to the one that was sealed.
///
/// **Cost.** For each file the reads of its new words.
///
/// # Errors
///
/// The outer one is what fails of a read; the inner one the first file that differs.
pub(super) fn by_a_guest(board: &crate::board::Board, landing: &Landing) -> Result<Result<(), Differs>, Refusal> {
    let guest = Reader::new(board, None);
    for version in &landing.versions {
        let slots: Vec<&[StoredIspan]> = version.pieces.iter().map(std::slice::from_ref).collect();
        if slots.is_empty() {
            continue;
        }
        let of = || Of::File(version.path.clone());
        match guest.words(&version.path, 0, &slots) {
            Ok(words) if words == version.texts => {}
            Ok(_) => return Ok(differs(of(), "at an address from which a word of it would come, somebody with no account is given another word than was sealed")),
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(refusal) => return Ok(differs(of(), format!("a word that would come into it is read by nobody who has no account: {refusal}"))),
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publication::Stretch;

    fn run(chain: &str, first: u64, width: u64) -> StoredIspan {
        StoredIspan { chain: chain.to_string(), first, width }
    }

    fn version(extent: u64, stretches: &[(u64, u64, usize)], pieces: &[StoredIspan]) -> Version {
        let stretches = stretches.iter().map(|(start, width, count)| Stretch { start: *start, width: *width, count: *count }).collect();
        Version { path: "a".to_string(), file: "1.0.1.0.65".to_string(), base: "1.0.1.0.65.9".to_string(), extent, stretches, pieces: pieces.to_vec(), texts: vec![], words: (0, 0) }
    }

    /// Where the words around each changed place are quoted from is told as the board tells it
    /// (wire.md §Landings): from the word ahead of the place as far as the one behind it, and at
    /// an edge of the file from there.
    #[test]
    fn what_stands_around_a_changed_place_is_told_as_the_board_tells_it() {
        let stood = [run("o", 1, 12)];
        let of = |own: &Version, extent| around(own, &stood, extent);
        // The example of the wire: twelve places, of which the fourth and the fifth go.
        assert_eq!(of(&version(12, &[(4, 2, 1)], &[run("n", 1, 2)]), 12), [(3, vec![run("o", 3, 1), run("n", 1, 2), run("o", 6, 1)])]);
        assert_eq!(of(&version(12, &[(1, 12, 1)], &[run("n", 1, 3)]), 3), [(1, vec![run("n", 1, 3)])], "all of it");
        assert_eq!(of(&version(12, &[(1, 12, 0)], &[]), 0), [(1, vec![])], "nothing is left");
        assert_eq!(of(&version(12, &[(5, 2, 0)], &[]), 10), [(4, vec![run("o", 4, 1), run("o", 7, 1)])], "words go, and none come");
        assert_eq!(of(&version(12, &[(13, 0, 1)], &[run("o", 13, 2)]), 14), [(12, vec![run("o", 12, 3)])], "behind the last, by addresses that follow on");
        let two = version(12, &[(1, 1, 1), (4, 3, 2)], &[run("n", 1, 2), run("o", 9, 1), run("n", 7, 1)]);
        assert_eq!(of(&two, 12), [(1, vec![run("n", 1, 2), run("o", 2, 1)]), (4, vec![run("o", 3, 1), run("o", 9, 1), run("n", 7, 1), run("o", 7, 1)])]);
        assert_eq!(next_words(&two, &stood), [run("n", 1, 2), run("o", 2, 2), run("o", 9, 1), run("n", 7, 1), run("o", 7, 6)]);
    }

    /// The next version stands directly behind the one that it is made over.
    #[test]
    fn the_next_version_is_the_one_behind_the_base() {
        assert_eq!(version(1, &[], &[]).next().as_deref(), Some("1.0.1.0.65.10"));
    }

    /// A member that this build does not know is a difference, and so is one that is missing.
    #[test]
    fn a_member_more_or_less_is_a_difference() {
        let of = Of::Record;
        let held = |value: Value| members(&value, &of, ["a", "b"]).map(|[a, b]| (a.clone(), b.clone()));
        assert!(held(serde_json::json!({"a": 1, "b": null})).is_ok());
        assert!(held(serde_json::json!({"a": 1, "b": 2, "c\u{1b}": 3})).is_err_and(|differs| differs.how.contains("does not know") && !differs.how.contains('\u{1b}')));
        assert!(held(serde_json::json!({"a": 1})).is_err_and(|differs| differs.how.contains("`b`")));
        assert!(held(serde_json::json!([])).is_err());
    }
}
