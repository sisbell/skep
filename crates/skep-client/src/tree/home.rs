//! The two links that say whose a tree is and what it is called, and the list
//! of the trees an account has.
//!
//! **The two links** ([`designation`], [`title`]). A private tree is
//! designated in itself: the link stands in the tree's own list and leads from
//! its owner's document 1 to it (TREE-RECORD-1198). In that document, which is
//! published, it would tell everyone that the tree is there and whose it is. A
//! title leads from the label's words, where the tree's record holds them, to
//! the tree (TREE-RECORD-1204).
//!
//! **The list** ([`trees`]). A tree of an account is one its designation
//! names, and both kinds are answered by one query: every designation that
//! leads from the account's document 1. A row counts where it stands in a
//! document of that account and names a tree of it, since anyone may write a
//! link that leads from a published document. A private tree's row is answered
//! to no one who may not read the tree, so the list a stranger is given has no
//! gap in it and no count of what was kept back. A tree whose designation was
//! taken back is not on it.
//!
//! **What the list costs.** One query for the designations; and, where there
//! are any, one list of `doc_metadata` for all the trees, one query for all
//! their snapshots, titles and `replaces` links, and one `retrieve_i` for
//! their labels. Each tree with no state costs up to four requests more, which
//! say how far its import came. [`Listed::newest`] is another question
//! ([`newest_writes`]), whose cost grows with what the account has written
//! since the oldest of the trees asked about.

use std::collections::{BTreeMap, BTreeSet};

use crate::address::{account_of, doc_1_of};
use crate::board::answers::{metadata, testimony};
use crate::board::frames::{self, T_PATH, T_REPLACES, T_SNAPSHOT, T_TITLE, T_TREE_DESIGNATION};
use crate::board::{read_list, ChangesQuery, LinkValue, Rejection, Walked};
use crate::meta::{self, content, own_document, End, Form, FormFault};
use crate::publication::StoredIspan;

use super::read::{home_of, record_of, too_large, Asked, Folded, Reached, Reader, Refusal, Statement, StatementFault};
use super::state::Tree;

/// The word a tree with a state is listed under, in the place of how far an
/// import of it came.
pub const FINISHED: &str = "finished";

// ── the two links ─────────────────────────────────────────────────────────

/// Composes the designation of the private tree `tree` of the account `owner`:
/// homed in the tree, from the owner's document 1 to the tree
/// (TREE-RECORD-1198).
///
/// # Errors
///
/// In this order: [`FormFault::Home`] where `tree` is no document's own
/// address, [`FormFault::Document`] where `owner` is no account.
pub fn designation(tree: &str, owner: &str, id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::document(&doc_1_of(owner))?;
    let to = End::document(&home)?;
    Ok(meta::form(&home, from, to, T_TREE_DESIGNATION, id))
}

/// Composes the title of the tree `tree`: homed in the tree, from the label's
/// words, by address, to the tree (TREE-RECORD-1204).
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::NoWords`],
/// [`FormFault::Span`].
pub fn title(tree: &str, words: &[StoredIspan], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::words(words, FormFault::NoWords)?;
    let to = End::document(&home)?;
    Ok(meta::form(&home, from, to, T_TITLE, id))
}

/// Returns the link that designates the private tree `tree`, the first where
/// there are several; `None` where none stands.
///
/// # Errors
///
/// What fails of a read.
pub(in crate::tree) fn designated_by(reader: &Reader<'_>, tree: &str) -> Result<Option<String>, Refusal> {
    let links = reader.every_in(&[tree.to_string()], &[T_TREE_DESIGNATION])?;
    Ok(links.into_iter().find(|(_, value)| one_document(&value.to).as_deref() == Some(tree)).map(|(link, _)| link))
}

// ── the list ──────────────────────────────────────────────────────────────

/// A position of a board, and when it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    /// The position.
    pub at: u64,
    /// The time the board gives it, in milliseconds since the Unix epoch;
    /// `None` where it has none.
    pub time: Option<u64>,
}

/// The state a listed tree has, or why it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Came {
    /// The tree has a state.
    Finished {
        /// Its current snapshot.
        snapshot: String,
        /// That snapshot's position, where the board gives one.
        at: Option<u64>,
    },
    /// It has none.
    Short(Reached),
}

impl Came {
    /// Returns the one word the step is listed under.
    pub fn word(&self) -> &'static str {
        match self {
            Came::Finished { .. } => FINISHED,
            Came::Short(Reached::Tree) => "tree",
            Came::Short(Reached::Label) => "label",
            Came::Short(Reached::Names) => "names",
            Came::Short(Reached::Pieces) => "pieces",
            Came::Short(Reached::Snapshots) => "snapshots",
            Came::Short(Reached::TakenBack { .. }) => "taken_back",
        }
    }

    /// Returns the current snapshot and its position.
    pub fn snapshot(&self) -> Option<(&str, Option<u64>)> {
        match self {
            Came::Finished { snapshot, at } => Some((snapshot, *at)),
            Came::Short(_) => None,
        }
    }

    /// Returns whether an import of the tree stopped, to be gone on with or
    /// given up.
    pub fn is_stopped(&self) -> bool {
        matches!(self, Came::Short(reached) if reached.is_stopped())
    }
}

/// A tree of an account, as the board describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The tree.
    pub tree: Tree,
    /// Its label's bytes; `None` where it has no title.
    pub label: Option<Vec<u8>>,
    /// The words its title leads from, by address.
    pub(in crate::tree) title: Vec<StoredIspan>,
    /// Its state, or how far its import came.
    pub came: Came,
    /// The words its current snapshot leads from, by address.
    pub(in crate::tree) from: Vec<StoredIspan>,
    /// The document its record's words stand in: the one its current snapshot
    /// names, or, where it has none, the one its title's words stand in.
    pub record: Option<String>,
    /// When the tree was made, its first write.
    pub started: Option<Moment>,
    /// The newest write of it that the board's feed tells; `None` until
    /// [`newest_writes`] is asked, and where the feed tells none.
    pub newest: Option<Moment>,
}

/// Lists the trees of `account` that `reader` may read, in address order.
///
/// # Errors
///
/// What fails of a read. No tree is left out for a read of it that failed.
pub fn trees(reader: &Reader<'_>, account: &str) -> Result<Vec<Listed>, Refusal> {
    let owner = doc_1_of(account);
    let of_the_account = |address: &str| account_of(address).as_deref() == Some(account);
    let rows = reader.every(Asked { from: Some(&owner), ty: &[T_TREE_DESIGNATION], ..Asked::default() }, |link, value| {
        value.typed_exactly(T_TREE_DESIGNATION) && home_of(link).is_some_and(of_the_account) && one_document(&value.from).as_deref() == Some(&owner)
    })?;
    // By the tree, in the order of the designations: one named twice is one.
    let mut named: Vec<String> = Vec::new();
    for (link, value) in &rows {
        let Some(tree) = one_document(&value.to).filter(|tree| of_the_account(tree) && home_of(link).is_some_and(|home| home == owner || home == tree)) else { continue };
        if !named.contains(&tree) {
            named.push(tree);
        }
    }
    if named.is_empty() {
        return Ok(Vec::new());
    }

    let mut described: Vec<Option<(Tree, Option<Moment>)>> = named.iter().map(|_| None).collect();
    let mut refused = None;
    read_list(&named, frames::doc_metadata, |frame| reader.list(frame), too_large, |index, entry, _| {
        if let Some(rejection) = Rejection::of_entry(entry, "doc_metadata") {
            refused.get_or_insert_with(|| Refusal::of(&rejection, &named[index], entry));
            return true;
        }
        let Some(meta) = metadata(entry) else { return false };
        let started = meta.at.map(|at| Moment { at, time: testimony(entry).map(|testimony| testimony.time) });
        described[index] = Some((Tree { address: named[index].clone(), owner: meta.owner, published: meta.published }, started));
        true
    })?;
    if let Some(refused) = refused {
        return Err(refused);
    }

    let mut links: BTreeMap<String, Vec<(String, LinkValue)>> = BTreeMap::new();
    for (link, value) in reader.every_in(&named, &[T_SNAPSHOT, T_TITLE, T_REPLACES])? {
        if let Some(home) = home_of(&link).map(str::to_string) {
            links.entry(home).or_default().push((link, value));
        }
    }
    let mut listed = Vec::with_capacity(named.len());
    for (address, described) in named.into_iter().zip(described) {
        let (tree, started) = described.ok_or_else(|| Refusal::shape("doc_metadata"))?;
        let links = links.remove(&address).unwrap_or_default();
        let of = |kind: &str| links.iter().filter(|(_, value)| value.typed_exactly(kind)).cloned().collect::<Vec<(String, LinkValue)>>();
        let follows = of(T_REPLACES);
        let titles = Folded::of(of(T_TITLE).into_iter().filter(|(_, value)| value.to_exactly(&address)).collect(), &follows);
        let snapshots = Folded::of(of(T_SNAPSHOT), &follows);
        let title = titles.current().and_then(|(_, value)| content(&value.from)).unwrap_or_default();
        let (came, from, named_by) = match snapshots.current() {
            Some((snapshot, value)) => (Came::Finished { snapshot: snapshot.clone(), at: value.at }, content(&value.from).unwrap_or_default(), record_of(value)),
            None if !snapshots.links.is_empty() => (Came::Short(Reached::Snapshots), Vec::new(), None),
            None => (Came::Short(reader.stopped_at(&tree)?), Vec::new(), None),
        };
        let record = named_by.or_else(|| title.first().and_then(StoredIspan::document));
        listed.push(Listed { tree, label: None, title, came, from, record, started, newest: None });
    }

    let titled: Vec<usize> = (0..listed.len()).filter(|k| !listed[*k].title.is_empty()).collect();
    let labels = reader.words(&owner, 0, &titled.iter().map(|k| listed[*k].title.as_slice()).collect::<Vec<_>>())?;
    for (k, label) in titled.into_iter().zip(labels) {
        listed[k].label = Some(label);
    }
    Ok(listed)
}

impl Listed {
    /// Returns the address of the tree's statement, one position: the first
    /// that its current snapshot leads from, or, while it has none, the one
    /// ahead of its label (TREE-RECORD-1718). `None` where nothing leads to
    /// one.
    fn statement(&self) -> Option<StoredIspan> {
        match self.from.first() {
            Some(first) => Some(StoredIspan { width: 1, ..first.clone() }),
            None => {
                let label = self.title.first().filter(|_| self.came.is_stopped())?;
                Some(StoredIspan { first: label.first.checked_sub(1).filter(|first| *first > 0)?, width: 1, ..label.clone() })
            }
        }
    }
}

/// A private tree in which a document is one file, and the draft that holds
/// the file's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The tree.
    pub tree: String,
    /// The tree's record, one private draft with the words of every file.
    pub record: String,
}

/// Returns where the words of the document at `document` stand, where it is
/// one file's draft in a private tree of its own account (TREE-RECORD-1753);
/// `None` where it is none.
///
/// Such a draft holds its words by reference, so a grant on it alone opens
/// nothing.
///
/// **Cost.** One query; and, where a path link leads to the document, one
/// `doc_metadata` for each tree such a link stands in until a private one is
/// met.
///
/// # Errors
///
/// What fails of a read.
pub fn words_of(reader: &mut Reader<'_>, document: &str) -> Result<Option<Kept>, Refusal> {
    let whose = account_of(document);
    let rows = reader.every(Asked { to: Some(document), ty: &[T_PATH], ..Asked::default() }, |link, value| {
        value.to_exactly(document) && home_of(link).and_then(account_of) == whose
    })?;
    for (link, value) in &rows {
        let (Some(home), Some(record)) = (home_of(link).and_then(own_document), record_of(value)) else { continue };
        if !reader.tree(&home)?.published {
            return Ok(Some(Kept { tree: home, record }));
        }
    }
    Ok(None)
}

/// Returns what the record of each of `listed` states, in their order: `None`
/// where nothing leads to a statement.
///
/// **Cost.** One `retrieve_i` for all of them, and no request where none has
/// one. A list that meets one the reader may not read, or that is not there,
/// is asked again a tree at a time, so that one fault hides no other tree's.
///
/// # Errors
///
/// What fails of a read, but for a statement that is withheld or missing,
/// which is said of its own tree.
pub fn stated(reader: &Reader<'_>, listed: &[Listed]) -> Result<Vec<Option<Result<Statement, StatementFault>>>, Refusal> {
    let asked: Vec<Option<StoredIspan>> = listed.iter().map(Listed::statement).collect();
    let spans: Vec<&StoredIspan> = asked.iter().flatten().collect();
    let read = |spans: &[&StoredIspan]| reader.words("a tree's statement", 0, &spans.iter().map(|span| std::slice::from_ref(*span)).collect::<Vec<_>>());
    let of = |bytes: &Vec<u8>| Statement::of(bytes);
    let mut read_all: Vec<Result<Statement, StatementFault>> = Vec::with_capacity(spans.len());
    match read(&spans) {
        Ok(values) => read_all.extend(values.iter().map(of)),
        Err(Refusal::Withheld { .. } | Refusal::NoWords { .. }) => {
            for span in &spans {
                read_all.push(match read(&[span]) {
                    Ok(values) => values.first().map_or(Err(StatementFault::NotAnObject), of),
                    Err(Refusal::Withheld { address }) => Err(StatementFault::Withheld { record: address }),
                    Err(Refusal::NoWords { address }) => Err(StatementFault::Nothing { address }),
                    Err(refusal) => return Err(refusal),
                });
            }
        }
        Err(refusal) => return Err(refusal),
    }
    let mut read_all = read_all.into_iter();
    Ok(asked.iter().map(|span| span.as_ref().and_then(|_| read_all.next())).collect())
}

/// Fills in the newest write of each of `listed` that the board's feed tells
/// (TREE-RECORD-1425): of the tree, of its record, and, while it has no state,
/// of a document that holds words of its record.
///
/// It is for a person to judge by, whether an import that has no snapshot has
/// stopped or is still going on, and says nothing of what counts.
///
/// **Cost.** One page of the feed for each 4,096 rows the account has written
/// since the oldest of the trees was made, and one query more for each tree
/// with a record and no state.
///
/// # Errors
///
/// What fails of a read. A feed that reaches back no further than its own
/// memory is read from there, and a tree whose writes all stand before it is
/// left with none.
pub fn newest_writes(reader: &Reader<'_>, account: &str, listed: &mut [Listed]) -> Result<(), Refusal> {
    let Some(first) = listed.iter().map(|listed| listed.started.map_or(0, |started| started.at)).min() else { return Ok(()) };
    let mut whose: BTreeMap<String, usize> = BTreeMap::new();
    for (k, listed) in listed.iter().enumerate() {
        whose.insert(listed.tree.address.clone(), k);
        let Some(record) = &listed.record else { continue };
        whose.insert(record.clone(), k);
        if listed.came.is_stopped() {
            whose.extend(reader.holding(record)?.into_iter().map(|document| (document, k)));
        }
    }
    let mut since = first.saturating_sub(1);
    loop {
        let query = ChangesQuery { since, under: Some(account), limit: Some(MOST_ROWS), ..ChangesQuery::default() };
        let walked = reader.feed_after(&query, |row| {
            let Some(at) = row["at"].as_u64() else { return };
            let docs: BTreeSet<&str> = row["docs"].as_array().into_iter().flatten().filter_map(|doc| doc.as_str()).collect();
            for k in docs.iter().filter_map(|doc| whose.get(*doc)) {
                listed[*k].newest = Some(Moment { at, time: row["time"].as_u64() });
            }
        })?;
        match walked {
            Walked::Reclaimed { floor: Some(floor) } if floor > since => since = floor,
            Walked::Reclaimed { .. } => return Err(Refusal::shape("`/changes`")),
            Walked::Stopped(()) | Walked::End { .. } | Walked::Closed => return Ok(()),
        }
    }
}

/// The most rows one page of the feed may be asked for (wire.md §The change
/// feed, Paging).
const MOST_ROWS: u64 = 4096;

/// Returns the one document a slot names by its own unit span.
fn one_document(slot: &[crate::board::LinkSpan]) -> Option<String> {
    match slot {
        [span] if span.is_unit() => own_document(&span.start),
        _ => None,
    }
}
