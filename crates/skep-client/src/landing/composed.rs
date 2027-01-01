//! The one commit of a landing, composed: each version as its change alone, each link, and
//! the record (wire.md §Landings).
//!
//! **A file is never sent whole** (CHANGE-SETS-1336, CHANGE-SETS-1337). Its next version is the
//! stretches of the version beneath that go, each with what comes in its place; where the
//! change writes all of a file anew that is one stretch over the whole of it. A change of more
//! stretches than one list takes has the nearest of them joined, and the words between are
//! placed again by their own addresses (TREE-RECORD-1111), so a link on them stands.
//!
//! **Proven by its bytes** (CHANGE-SETS-1339). The stretches are applied to the version
//! beneath, each with the words that were read at the addresses it places, and what comes out
//! has to be the file that was sealed. Else nothing is composed.
//!
//! **The state** is written by as few links as it can be: each piece that leads to a changed
//! file's version is written again, with that version in the place of the one before and every
//! other address as it stood (TREE-RECORD-1264); then the state's own link, which replaces the
//! one beneath. Two links more lead from the record to the seal and, at the lander's first
//! landing here, from the project to their document of links.
//!
//! **The record** holds its statement and no other words: what the change is its maker says,
//! in the seal that the record leads to (CHANGE-SETS-1004).
//!
//! **How large it is** (`Landing::over`, CHANGE-SETS-1221) is counted here for what can be
//! counted without the board: the request, the pieces of text, the stretches of each file and
//! the ends of each link. The board reckons the rest when it is asked, and its figures are told
//! in the same form ([`Over::of`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

use serde_json::{json, Value};

use crate::board::frames::{shot_ispan, MAX_WIRE_LIST, T_PIECE, T_READ_WITH, T_SEALED_FOR, T_SNAPSHOT};
use crate::change::rests::{Changed, Rests, Stretch as Made};
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::price::REQUEST_BODY_BYTES;
use crate::publication::{Stretch, StoredIspan};
use crate::tree::landed::Landed;
use crate::tree::state::order;

/// The bytes that a board adds to a landing's request for the signature that will come with it
/// (wire.md §Landings, `request_bytes`).
const SIGNATURE_BYTES: u64 = 6791;

/// What a draft's address is taken to be at least, where the record's words are not staged yet:
/// its last component has this many digits. So what is counted here is never more than the
/// board counts, and nothing is refused that the board would take.
const DIGITS: usize = 1;

/// The next version of a file, as its change alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The file's path.
    pub path: String,
    /// Its document.
    pub file: String,
    /// The version that it is made over.
    pub base: String,
    /// How many places that one has.
    pub extent: u64,
    /// What goes of it, in order, each with how many of the pieces come in its place.
    pub stretches: Vec<Stretch>,
    /// The pieces that come, in order, by the addresses of their words.
    pub pieces: Vec<StoredIspan>,
    /// The words of each of them, as they were read for the file that was sealed.
    pub texts: Vec<Vec<u8>>,
    /// How many of its words go, and how many come.
    pub words: (u64, u64),
}

/// What a link that a landing writes is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkIs {
    /// It finds the lander's new document of links, which the landing makes, from the project.
    LeadsToLinks,
    /// A piece of the project's state, written again in the place of this one.
    Piece(String),
    /// The project's new state, which replaces the one beneath.
    State,
    /// It leads from the record to what was sealed for this landing.
    SealedFor,
}

impl LinkIs {
    /// Returns the type of the link.
    pub(super) fn ty(&self) -> &'static str {
        match self {
            LinkIs::LeadsToLinks => T_READ_WITH,
            LinkIs::Piece(_) => T_PIECE,
            LinkIs::State => T_SNAPSHOT,
            LinkIs::SealedFor => T_SEALED_FOR,
        }
    }
}

/// An address that a link names, or what the landing itself makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Names {
    /// This address.
    Address(String),
    /// The next version of a file: its place in [`Landing::versions`].
    Version(usize),
    /// A link of this landing: its place in [`Landing::links`].
    Link(usize),
    /// The lander's new document of links.
    Links,
}

/// A link that a landing writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// What it is for.
    pub is: LinkIs,
    /// The document that it stands in; `None` for the new document of links.
    pub home: Option<String>,
    /// What it leads to, in order.
    pub to: Vec<Names>,
}

/// A limit that a landing passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Over {
    /// What is counted, by the board's own name for it (wire.md §Landings).
    pub figure: Cow<'static, str>,
    /// How much there is of it.
    pub value: u64,
    /// The most that one landing may have.
    pub limit: u64,
    /// The file that it is counted of, by its path, where it is of one.
    pub path: Option<String>,
}

/// What a landing would write, all of it in one commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing {
    /// The project.
    pub tree: String,
    /// The account that lands.
    pub owner: String,
    /// The state that it goes over.
    pub base: String,
    /// The seal.
    pub seal: String,
    /// What its record says.
    pub record: Landed,
    /// The bytes of that: all that the record holds.
    pub statement: Vec<u8>,
    /// The next version of each file whose words change, by their paths.
    pub versions: Vec<Version>,
    /// The links, in the order in which they are written.
    pub links: Vec<Link>,
    /// The lander's document of links for the project; `None` where the landing makes one.
    pub document_of_links: Option<String>,
}

/// Why no landing was composed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NoLanding {
    /// It is past what one commit holds, and cannot be made to fit.
    TooLarge(Vec<Over>),
    /// What would be sent of this file does not make the one that was sealed.
    DoesNotFit(String),
}

/// Pieces of text that come, each with the bytes of its words.
type Pieces = Vec<(StoredIspan, Vec<u8>)>;

/// A stretch that goes, as places of the version beneath from 0, and what comes there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cut {
    goes: Range<u64>,
    comes: Pieces,
}

/// Adds `run` to `pieces`, in one with the last where its words stand right behind that.
fn add(pieces: &mut Pieces, run: StoredIspan, bytes: &[u8]) {
    match pieces.last_mut() {
        Some((last, held)) if last.chain == run.chain && last.reach() == run.first => {
            last.width += run.width;
            held.extend_from_slice(bytes);
        }
        _ => pieces.push((run, bytes.to_vec())),
    }
}

/// Returns what of the version beneath `file` goes, in order, with what comes there; `None`
/// where its parts do not make the file.
fn cuts(file: &Changed) -> Option<Vec<Cut>> {
    let (mut cuts, mut comes, mut next, mut into) = (Vec::new(), Pieces::new(), 0u64, 0usize);
    let extent = file.before.bytes.len() as u64;
    for part in &file.parts {
        let runs: Vec<&StoredIspan> = match part {
            Made::Stays(place) => {
                let at = place.at.checked_sub(1).filter(|at| *at >= next)?;
                if at > next || !comes.is_empty() {
                    cuts.push(Cut { goes: next..at, comes: std::mem::take(&mut comes) });
                }
                (next, into) = (at + place.width, into + place.width as usize);
                continue;
            }
            Made::Moved { words, .. } | Made::New { words } => words.iter().collect(),
            Made::Quoted { words } => vec![words],
        };
        for run in runs {
            let to = into + run.width as usize;
            add(&mut comes, run.clone(), file.after.bytes.get(into..to)?);
            into = to;
        }
    }
    if next < extent || !comes.is_empty() {
        cuts.push(Cut { goes: next..extent.max(next), comes });
    }
    Some(cuts)
}

/// Joins the nearest of `cuts` until there are no more than `most`, the words between two that
/// are joined placed again by the addresses in `stood`; `None` where those are not known.
fn joined(cuts: Vec<Cut>, most: usize, before: &[u8], stood: Option<&[StoredIspan]>) -> Option<Vec<Cut>> {
    if cuts.len() <= most {
        return Some(cuts);
    }
    let stood = stood?;
    // By the words between: of two gaps of one width the one nearer the start goes first.
    let mut gaps: Vec<(u64, usize)> = cuts.windows(2).enumerate().map(|(at, two)| (two[1].goes.start - two[0].goes.end, at)).collect();
    gaps.sort_unstable();
    let mut closes = vec![false; cuts.len()];
    for (_, at) in gaps.iter().take(cuts.len() - most) {
        closes[*at] = true;
    }
    let mut out: Vec<Cut> = Vec::with_capacity(most);
    let mut is_joined = false;
    for (cut, closes) in cuts.into_iter().zip(closes) {
        match out.last_mut().filter(|_| is_joined) {
            Some(last) => {
                let gap = last.goes.end..cut.goes.start;
                let mut from = 0u64;
                for run in stood {
                    let (lo, hi) = (gap.start.max(from), gap.end.min(from + run.width));
                    if lo < hi {
                        add(&mut last.comes, StoredIspan { chain: run.chain.clone(), first: run.first + (lo - from), width: hi - lo }, before.get(lo as usize..hi as usize)?);
                    }
                    from += run.width;
                }
                for (run, bytes) in cut.comes {
                    add(&mut last.comes, run, &bytes);
                }
                last.goes.end = cut.goes.end;
            }
            None => out.push(cut),
        }
        is_joined = closes;
    }
    Some(out)
}

/// Returns what `cuts` make of `before`.
fn applied(before: &[u8], cuts: &[Cut]) -> Option<Vec<u8>> {
    let (mut out, mut next) = (Vec::new(), 0usize);
    for Cut { goes, comes } in cuts {
        out.extend_from_slice(before.get(next..goes.start as usize)?);
        comes.iter().for_each(|(_, bytes)| out.extend_from_slice(bytes));
        next = goes.end as usize;
    }
    out.extend_from_slice(before.get(next..)?);
    Some(out)
}

/// Composes the next version of `file`.
fn version(file: &Changed) -> Result<Version, NoLanding> {
    let does_not_fit = || NoLanding::DoesNotFit(file.path.clone());
    let all = cuts(file).ok_or_else(does_not_fit)?;
    let (gone, come) = all.iter().fold((0, 0), |(gone, come), cut| (gone + (cut.goes.end - cut.goes.start), come + cut.comes.iter().map(|(run, _)| run.width).sum::<u64>()));
    let count = all.len() as u64;
    let over = || NoLanding::TooLarge(vec![Over { figure: "stretches".into(), value: count, limit: MAX_WIRE_LIST as u64, path: Some(file.path.clone()) }]);
    let all = joined(all, MAX_WIRE_LIST, &file.before.bytes, file.stood.as_deref()).ok_or_else(over)?;
    if applied(&file.before.bytes, &all).as_deref() != Some(&file.after.bytes[..]) {
        return Err(does_not_fit());
    }
    let stretches = all.iter().map(|cut| Stretch { start: cut.goes.start + 1, width: cut.goes.end - cut.goes.start, count: cut.comes.len() }).collect();
    let (pieces, texts) = all.into_iter().flat_map(|cut| cut.comes).unzip();
    Ok(Version { path: file.path.clone(), file: file.file.clone(), base: file.version.clone(), extent: file.before.bytes.len() as u64, stretches, pieces, texts, words: (gone, come) })
}

/// Composes the landing of `seal` by `owner` in `tree`: `record` what its record says, and
/// `links` the owner's document of links there.
///
/// # Errors
///
/// [`NoLanding`].
pub(super) fn composed(rests: &Rests, record: Landed, links: Option<String>, seal: &str, tree: &str, owner: &str) -> Result<Landing, NoLanding> {
    let mut changed: Vec<&Changed> = rests.files.iter().filter(|file| !super::stays_as_it_is(file)).collect();
    changed.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let versions = changed.into_iter().map(version).collect::<Result<Vec<_>, _>>()?;
    let in_tree = || Some(tree.to_string());
    let mut written: Vec<Link> = Vec::new();
    if links.is_none() {
        written.push(Link { is: LinkIs::LeadsToLinks, home: None, to: vec![Names::Links] });
    }
    // What stands in the place of each address that the new state names no more. A piece
    // stands below the one that names it, so each comes ahead of that.
    let mut anew: BTreeMap<&str, Names> = versions.iter().enumerate().map(|(at, version)| (version.base.as_str(), Names::Version(at))).collect();
    let mut pieces: Vec<_> = rests.pieces.iter().collect();
    pieces.sort_by(|a, b| order(&a.address, &b.address));
    for piece in pieces {
        let is_state = piece.address == rests.state;
        if !is_state && !piece.names.iter().any(|name| anew.contains_key(name.as_str())) {
            continue;
        }
        let to = piece.names.iter().map(|name| anew.get(name.as_str()).cloned().unwrap_or_else(|| Names::Address(name.clone()))).collect();
        anew.insert(&piece.address, Names::Link(written.len()));
        written.push(Link { is: if is_state { LinkIs::State } else { LinkIs::Piece(piece.address.clone()) }, home: in_tree(), to });
    }
    // Each version has to be named by the new state, by way of the pieces that were read.
    for (at, version) in versions.iter().enumerate() {
        let is_named = written.iter().any(|link| link.to.contains(&Names::Version(at)));
        if !is_named || !written.iter().any(|link| link.is == LinkIs::State) {
            return Err(NoLanding::DoesNotFit(version.path.clone()));
        }
    }
    written.push(Link { is: LinkIs::SealedFor, home: links.clone(), to: vec![Names::Address(seal.to_string())] });
    let statement = record.bytes();
    Ok(Landing { tree: tree.to_string(), owner: owner.to_string(), base: rests.state.clone(), seal: seal.to_string(), record, statement, versions, links: written, document_of_links: links })
}

impl Over {
    /// Reads each limit that the board says the landing passes, by its answer
    /// `landing_over_budget`: `None` where that names none. A figure that this build does not
    /// know is told by the board's own name for it.
    pub(super) fn of(answer: &Value, landing: &Landing) -> Option<Vec<Over>> {
        let of_a_file = |one: &Value| {
            let part = usize::try_from(one["part"].as_u64()?).ok()?;
            Some(landing.versions.get(part.checked_sub(landing.first_version())?)?.path.clone())
        };
        let over = |one: &Value| Some(Over { figure: one["figure"].as_str()?.to_string().into(), value: one["value"].as_u64()?, limit: one["limit"].as_u64()?, path: of_a_file(one) });
        let all: Vec<Over> = answer["over"].as_array()?.iter().map(over).collect::<Option<_>>()?;
        (!all.is_empty() && all.iter().all(|one| one.value > one.limit)).then_some(all)
    }
}

impl Version {
    /// Returns the address of the version that the landing makes: the one that stands behind
    /// its base.
    pub fn next(&self) -> Option<String> {
        let (document, number) = self.base.rsplit_once('.')?;
        Some(format!("{document}.{}", number.parse::<u64>().ok()?.checked_add(1)?))
    }
}

impl Landing {
    /// Returns the place of the first version among the parts of the request.
    pub(super) fn first_version(&self) -> usize {
        if self.document_of_links.is_none() { 2 } else { 1 }
    }

    /// Returns the place of the first link among them.
    pub(super) fn first_link(&self) -> usize {
        self.first_version() + self.versions.len()
    }

    /// Returns the parts of the request, in their order: the record, whose one value stands at
    /// the address `stands` in the private draft `draft`; the document of links, where the
    /// landing makes one; the versions; and the links.
    pub fn parts(&self, draft: &str, stands: &str) -> Vec<Value> {
        let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": [shot_ispan(draft, stands, 1)]})];
        if self.document_of_links.is_none() {
            parts.push(json!({"make": "links_document"}));
        }
        let first_version = self.first_version();
        for version in &self.versions {
            let stretches: Vec<Value> = version.stretches.iter().map(|cut| json!({"start": cut.start.to_string(), "width": cut.width.to_string(), "count": cut.count.to_string()})).collect();
            let ispans: Vec<Value> = version.pieces.iter().map(|run| shot_ispan(&run.document().unwrap_or_default(), &format!("{}.{}", run.chain, run.first), run.width)).collect();
            parts.push(json!({"make": "version", "doc": version.file, "base": version.base, "base_extent": version.extent.to_string(), "stretches": stretches, "ispans": ispans}));
        }
        let first_link = self.first_link();
        let of_the_record = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}});
        for link in &self.links {
            let name = |name: &Names| match name {
                Names::Address(address) => json!(address),
                Names::Version(at) => json!({"part": first_version + at}),
                Names::Link(at) => json!({"part": first_link + at}),
                Names::Links => json!({"part": 1}),
            };
            let from = match link.is {
                LinkIs::LeadsToLinks => json!({"addrs": [self.tree]}),
                LinkIs::Piece(_) => json!({"addrs": []}),
                LinkIs::State | LinkIs::SealedFor => of_the_record.clone(),
            };
            let home = link.home.as_ref().map_or_else(|| json!({"part": 1}), |home| json!(home));
            let mut part = json!({"make": "link", "home": home, "from": from, "to": {"addrs": link.to.iter().map(name).collect::<Vec<_>>()}, "ty": {"addrs": [link.is.ty()]}});
            if link.is == LinkIs::State {
                part["replaces"] = json!(self.base);
            }
            parts.push(part);
        }
        parts
    }

    /// Returns each limit that this passes, of those that can be counted without the board.
    pub(super) fn over(&self) -> Vec<Over> {
        let draft = format!("{}.0.{}", self.owner, "9".repeat(DIGITS));
        let request = json!({"op": "land", "tree": self.tree, "parts": self.parts(&draft, &format!("{draft}.0.1.{}", "9".repeat(DIGITS)))});
        let pieces = 1 + self.versions.iter().map(|version| version.pieces.len() as u64).sum::<u64>();
        let whole = [("request_bytes", request.to_string().len() as u64 + SIGNATURE_BYTES, REQUEST_BODY_BYTES as u64), ("pieces", pieces, MAX_WIRE_ISPANS as u64)];
        let of_links = self.links.iter().map(|link| ("end_spans", link.to.len() as u64, MAX_WIRE_LIST as u64));
        whole.into_iter().chain(of_links).filter(|(_, value, limit)| value > limit).map(|(figure, value, limit)| Over { figure: figure.into(), value, limit, path: None }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sealed::says::Place;
    use crate::change::sealed::Side;

    fn run(chain: &str, first: u64, width: u64) -> StoredIspan {
        StoredIspan { chain: format!("{chain}.0.1"), first, width }
    }

    fn stays(at: u64, width: u64) -> Made {
        Made::Stays(Place { at, width })
    }

    fn changed(before: &str, after: &str, parts: Vec<Made>) -> Changed {
        let side = |text: &str| Side { bytes: text.as_bytes().to_vec(), executable: false };
        Changed { path: "a".to_string(), file: "1.0.1.0.65".to_string(), version: "1.0.1.0.65.1".to_string(), before: side(before), after: side(after), parts, stood: Some(vec![run("1.0.1.0.65", 1, before.len() as u64)]) }
    }

    fn cut(start: u64, width: u64, count: usize) -> Stretch {
        Stretch { start, width, count }
    }

    /// A file is sent as its change alone, also where all of it is written anew, and words
    /// whose addresses follow one another are one piece.
    #[test]
    fn a_version_is_sent_as_its_change_alone() {
        let page = "1.0.2.0.70";
        let new = |first, width| Made::New { words: vec![run(page, first, width)] };
        let of = |before: &str, after: &str, parts| version(&changed(before, after, parts)).map(|version| (version.stretches, version.pieces, version.words));
        assert_eq!(of("abcdef", "abXYef", vec![stays(1, 2), new(9, 2), stays(5, 2)]), Ok((vec![cut(3, 2, 1)], vec![run(page, 9, 2)], (2, 2))));
        assert_eq!(of("abcdef", "XYZ", vec![new(9, 3)]), Ok((vec![cut(1, 6, 1)], vec![run(page, 9, 3)], (6, 3))), "all of it, and no whole form");
        assert_eq!(of("abcdef", "", vec![]), Ok((vec![cut(1, 6, 0)], vec![], (6, 0))));
        assert_eq!(of("", "XY", vec![new(9, 1), new(10, 1)]), Ok((vec![cut(1, 0, 1)], vec![run(page, 9, 2)], (0, 2))));
        assert_eq!(of("abcdef", "abcdefXY", vec![stays(1, 6), new(9, 1), new(20, 1)]), Ok((vec![cut(7, 0, 2)], vec![run(page, 9, 1), run(page, 20, 1)], (0, 2))));
        let moved = Made::Moved { from: Place { at: 1, width: 2 }, words: vec![run("1.0.1.0.65", 1, 2)] };
        assert_eq!(of("abcdef", "cdefab", vec![stays(3, 4), moved]), Ok((vec![cut(1, 2, 0), cut(7, 0, 1)], vec![run("1.0.1.0.65", 1, 2)], (2, 2))));
        for (after, parts) in [("abXYeg", vec![stays(1, 2), new(9, 2), stays(5, 2)]), ("efab", vec![stays(5, 2), stays(1, 2)]), ("abcdefX", vec![stays(1, 6), new(9, 2)])] {
            assert_eq!(of("abcdef", after, parts), Err(NoLanding::DoesNotFit("a".to_string())), "{after}");
        }
    }

    /// Of more stretches than one list takes the nearest are joined, the words between placed
    /// again by the addresses that they have, and the file comes out the same.
    #[test]
    fn too_many_stretches_are_joined_and_none_is_sent_whole() {
        let lines = MAX_WIRE_LIST as u64 + 5;
        let before = "ab\n".repeat(lines as usize);
        let after = "Xb\n".repeat(lines as usize);
        let parts: Vec<Made> = (0..lines).flat_map(|n| [Made::New { words: vec![run("1.0.2.0.70", 9 + 5 * n, 1)] }, stays(2 + 3 * n, 2)]).collect();
        let sent = version(&changed(&before, &after, parts.clone())).unwrap();
        assert_eq!((sent.stretches.len(), sent.stretches[0], sent.stretches[1]), (MAX_WIRE_LIST, cut(1, 16, 11), cut(19, 1, 1)));
        assert_eq!(&sent.pieces[..4], [run("1.0.2.0.70", 9, 1), run("1.0.1.0.65", 2, 2), run("1.0.2.0.70", 14, 1), run("1.0.1.0.65", 5, 2)]);
        assert_eq!(sent.words, (lines, lines), "what stays is not told as written");
        let unknown = Changed { stood: None, ..changed(&before, &after, parts) };
        assert!(matches!(version(&unknown), Err(NoLanding::TooLarge(over)) if over[0].figure == "stretches" && over[0].value == lines));
    }
}
