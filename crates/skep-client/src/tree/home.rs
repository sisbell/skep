//! The two links that say whose a tree is and what it is called, and the list
//! of the trees an account has.
//!
//! **The two links** ([`designation`], [`title`]). A published tree is
//! designated from its owner's document 1, where the link stands
//! (TREE-RECORD-1197). A private tree is designated in itself: the link stands
//! in the tree's own list and leads from that document to it
//! (TREE-RECORD-1198), since in a published one it would tell everyone that the
//! tree is there and whose it is. A title leads from the label's words, where
//! the tree's record holds them, to the tree (TREE-RECORD-1204).
//!
//! **The list** ([`trees`]). A tree of an account is one its designation
//! names, and both kinds are answered by one query: every designation that
//! leads from the account's document 1. A row counts where it stands in a
//! document of that account and names a tree of it, since anyone may write a
//! link that leads from a published document. A private tree's row is answered
//! to no one who may not read the tree, so the list a stranger is given has no
//! gap in it and no count of what was kept back. A tree whose designation was
//! taken back is not on it; the published ones among those are found by what
//! took them back (`taken_back`).
//!
//! **What the list costs.** One query for the designations; and, where there
//! are any, one list of `doc_metadata` for all the trees, one query for all
//! their snapshots, titles and `replaces` links, and one `retrieve_i` for
//! their labels. Each tree with no state costs up to four requests more, which
//! say how far its import came. [`Listed::newest`] is another question
//! ([`newest_writes`]), whose cost grows with what the account has written
//! since the oldest of the trees asked about.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::address::{account_of, doc_1_of, document_of};
use crate::board::answers::{metadata, testimony};
use crate::halt::Halt;
use crate::board::frames::{self, T_CORRESPONDENCE, T_EXECUTABLE, T_PATH, T_PIECE, T_REPLACES, T_SNAPSHOT, T_SYMLINK, T_TITLE, T_TREE_DESIGNATION};
use crate::board::{link_values, read_list, whole_image, whole_image_read, Answer, Board, ChangesQuery, LinkValue, Rejection, Token, Walked};
use crate::meta::{self, content, own_document, End, Form, FormFault};
use crate::publication::{tree_records, Door, Fault, StoredIspan};

use super::read::{home_of, record_of, too_large, Asked, Folded, OutsideKey, Reached, Reader, Refusal, Statement, StatementFault};
use super::state::Tree;
use super::typed::{Settings, Typed};

/// The word a tree with a state is listed under, in the place of how far an
/// import of it came.
pub const FINISHED: &str = "finished";

// ── the two links ─────────────────────────────────────────────────────────

/// Composes the designation of the tree `tree` of the account `owner`, from the
/// owner's document 1 to the tree: homed in that document where the tree is
/// `published`, and in the tree itself where it is not (TREE-RECORD-1197,
/// TREE-RECORD-1198).
///
/// # Errors
///
/// In this order: [`FormFault::Home`] where `tree` is no document's own
/// address, [`FormFault::Document`] where `owner` is no account.
pub fn designation(tree: &str, owner: &str, published: bool, id: Option<&str>) -> Result<Form, FormFault> {
    let tree = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let owner = doc_1_of(owner);
    let from = End::document(&owner)?;
    let to = End::document(&tree)?;
    Ok(meta::form(if published { &owner } else { &tree }, from, to, T_TREE_DESIGNATION, id))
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

/// Returns the links that designate the tree `tree`, in their order: none where
/// none stands.
///
/// # Errors
///
/// What fails of a read.
pub(in crate::tree) fn designated_by(reader: &Reader<'_>, tree: &Tree) -> Result<Vec<String>, Refusal> {
    let home = if tree.published { doc_1_of(&tree.owner) } else { tree.address.clone() };
    let links = reader.every(Asked { home: Some(&home), to: Some(&tree.address), ty: &[T_TREE_DESIGNATION], ..Asked::default() }, |link, value| {
        value.typed_exactly(T_TREE_DESIGNATION) && home_of(link) == Some(&home) && one_document(&value.to).as_deref() == Some(&tree.address)
    })?;
    Ok(links.into_iter().map(|(link, _)| link).collect())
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

    /// Returns where an import of the tree stopped, as it is told; `None` where
    /// none did.
    pub fn stopped(&self) -> Option<&'static str> {
        match self {
            Came::Short(reached) if reached.is_stopped() => reached.stopped(),
            _ => None,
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
    /// Its first state, where a later one stands: what the tree was made of, the record
    /// of that one says and no later one (TREE-RECORD-1837).
    pub first: Option<FirstState>,
    /// When the tree was made, its first write.
    pub started: Option<Moment>,
    /// The newest write of it that the board's feed tells; `None` until
    /// [`newest_writes`] is asked, and where the feed tells none.
    pub newest: Option<Moment>,
}

/// The first state of a tree that has come to a later one since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstState {
    /// Its snapshot, the first honored one.
    pub snapshot: String,
    /// That snapshot's position, where the board gives one.
    pub at: Option<u64>,
    /// The words it leads from, by address.
    pub(in crate::tree) from: Vec<StoredIspan>,
    /// The document its record's words stand in.
    pub record: Option<String>,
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
    described(reader, &owner, named)
}

/// Lists the published trees of `account` whose designation was taken back and
/// that no other one names, in the order of those retractions: each was given
/// up before it had a state, or taken off the list since (TREE-RECORD-1956).
///
/// They are found by the retractions in the account's document 1, where a
/// published tree is designated: that read finds every one, whatever the
/// document holds and however old it is, and no stranger's link makes it longer.
/// `listed` are the trees that are on the list.
///
/// **Cost.** One query for the retractions, whose links come with it; one list
/// of links for what each took back; and [`trees`]' own reads for those found.
///
/// # Errors
///
/// What fails of a read.
pub(in crate::tree) fn taken_back(reader: &Reader<'_>, account: &str, listed: &[Listed]) -> Result<Vec<Listed>, Refusal> {
    let owner = doc_1_of(account);
    let mut named: Vec<String> = Vec::new();
    for value in reader.taken_back_in(&owner)? {
        let Some(tree) = one_document(&value.to).filter(|_| value.typed_exactly(T_TREE_DESIGNATION)) else { continue };
        let of_the_account = account_of(&tree).as_deref() == Some(account);
        if of_the_account && !named.contains(&tree) && listed.iter().all(|listed| listed.tree.address != tree) {
            named.push(tree);
        }
    }
    Ok(described(reader, &owner, named)?.into_iter().filter(|listed| listed.tree.published).collect())
}

/// Reads the trees at `named`, documents of one account: its state, its label
/// and how far its import came, of each. `owner` is that account's document 1.
fn described(reader: &Reader<'_>, owner: &str, named: Vec<String>) -> Result<Vec<Listed>, Refusal> {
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
        let titles = Folded::of(T_TITLE, of(T_TITLE).into_iter().filter(|(_, value)| value.to_exactly(&address)).collect(), &follows);
        let snapshots = Folded::of(T_SNAPSHOT, of(T_SNAPSHOT), &follows);
        let title = titles.current().and_then(|(_, value)| content(&value.from)).unwrap_or_default();
        let (came, from, named_by) = match snapshots.current() {
            Some((snapshot, value)) => (Came::Finished { snapshot: snapshot.clone(), at: value.at }, content(&value.from).unwrap_or_default(), record_of(value)),
            None if !snapshots.links.is_empty() => (Came::Short(Reached::Snapshots), Vec::new(), None),
            None => (Came::Short(reader.stopped_at(&tree)?), Vec::new(), None),
        };
        let record = named_by.or_else(|| title.first().and_then(StoredIspan::document));
        let first = snapshots.first().filter(|_| snapshots.honored.len() > 1).map(|(snapshot, value)| FirstState { snapshot: snapshot.clone(), at: value.at, from: content(&value.from).unwrap_or_default(), record: record_of(value) });
        listed.push(Listed { tree, label: None, title, came, from, record, first, started, newest: None });
    }

    let titled: Vec<usize> = (0..listed.len()).filter(|k| !listed[*k].title.is_empty()).collect();
    let labels = reader.words(owner, 0, &titled.iter().map(|k| listed[*k].title.as_slice()).collect::<Vec<_>>())?;
    for (k, label) in titled.into_iter().zip(labels) {
        listed[k].label = Some(label);
    }
    Ok(listed)
}

impl Listed {
    /// Returns the tree's first snapshot and its position: the one that its import made,
    /// whatever has landed since. `None` where it has no state.
    pub fn first_snapshot(&self) -> Option<(&str, Option<u64>)> {
        self.first.as_ref().map_or_else(|| self.came.snapshot(), |first| Some((&first.snapshot, first.at)))
    }

    /// Returns the document that the tree's first record stands in, the one that its
    /// import wrote.
    pub fn first_record(&self) -> Option<&String> {
        self.first.as_ref().map_or(&self.record, |first| &first.record).as_ref()
    }

    /// Returns the address of the statement of the tree's first record
    /// (TREE-RECORD-1837), one position: the first that its first snapshot leads from, or,
    /// while it has none, the one ahead of its label (TREE-RECORD-1718). `None` where
    /// nothing leads to one.
    fn statement(&self) -> Option<StoredIspan> {
        match self.first.as_ref().map_or(&self.from, |first| &first.from).first() {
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

/// A statement that does not read, with what can be told of it all the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unstated {
    /// What is wrong with it.
    pub fault: StatementFault,
    /// What it says that the tree was made of, where that much reads.
    pub key: Option<OutsideKey>,
    /// The build that wrote it, where that reads.
    pub by: Option<String>,
}

impl From<StatementFault> for Unstated {
    fn from(fault: StatementFault) -> Unstated {
        Unstated { fault, key: None, by: None }
    }
}

/// Returns what the first record of each of `listed` states, in their order: `None`
/// where nothing leads to a statement.
///
/// **The first**, whatever has landed in a tree since (TREE-RECORD-1837): it says what the
/// tree was made of and by which options, and a landing's says neither
/// (TREE-RECORD-1729).
///
/// **Cost.** One `retrieve_i` for all of them, and no request where none has one: where a first
/// record stands the list of the trees has told. A list that meets one the reader may not read,
/// or that is not there, is asked again a tree at a time, so that one fault hides no other
/// tree's.
///
/// # Errors
///
/// What fails of a read, but for a statement that is withheld or missing,
/// which is said of its own tree.
pub fn stated(reader: &Reader<'_>, listed: &[Listed]) -> Result<Vec<Option<Result<Statement, Unstated>>>, Refusal> {
    let asked: Vec<Option<StoredIspan>> = listed.iter().map(Listed::statement).collect();
    let spans: Vec<&StoredIspan> = asked.iter().flatten().collect();
    let read = |spans: &[&StoredIspan]| reader.words("a tree's statement", 0, &spans.iter().map(|span| std::slice::from_ref(*span)).collect::<Vec<_>>());
    let of = |bytes: &Vec<u8>| {
        Statement::of(bytes).map_err(|fault| {
            let (key, by) = Statement::key_alone(bytes);
            Unstated { fault, key, by }
        })
    };
    let mut read_all: Vec<Result<Statement, Unstated>> = Vec::with_capacity(spans.len());
    match read(&spans) {
        Ok(values) => read_all.extend(values.iter().map(of)),
        Err(Refusal::Withheld { .. } | Refusal::NoWords { .. }) => {
            for span in &spans {
                read_all.push(match read(&[span]) {
                    Ok(values) => values.first().map_or(Err(StatementFault::NotAnObject.into()), of),
                    Err(Refusal::Withheld { address }) => Err(StatementFault::Withheld { record: address }.into()),
                    Err(Refusal::NoWords { address }) => Err(StatementFault::Nothing { address }.into()),
                    Err(refusal) => return Err(refusal),
                });
            }
        }
        Err(refusal) => return Err(refusal),
    }
    let mut read_all = read_all.into_iter();
    Ok(asked.iter().map(|span| span.as_ref().and_then(|_| read_all.next())).collect())
}

/// Finds the draft that the published record `record` of `account`'s goes out from:
/// the home of the correspondence link whose end holds the record's first position
/// (TREE-RECORD-1365). `None` where none is found.
///
/// # Errors
///
/// What fails of a read.
pub(in crate::tree) fn staging_draft(reader: &Reader<'_>, account: &str, record: &str) -> Result<Option<String>, Refusal> {
    let first = format!("{record}.0.1.1");
    let own = |link: &str| home_of(link).and_then(account_of).as_deref() == Some(account);
    let holds_the_first = |span: &StoredIspan| span.document().as_deref() == Some(record) && span.first <= 1 && 1 < span.reach();
    let links = reader.every(Asked { to: Some(&first), ty: &[T_CORRESPONDENCE], ..Asked::default() }, |link, value| own(link) && value.typed_exactly(T_CORRESPONDENCE) && value.to.iter().filter_map(StoredIspan::of).any(|span| holds_the_first(&span)))?;
    Ok(links.into_iter().next().and_then(|(link, _)| home_of(&link).map(str::to_string)))
}

/// Puts into each of `stated`, the statements of `listed`, which folder a published
/// tree was made of: its public record says that it was one and no more, and the
/// first words of its private draft say which (TREE-RECORD-1771, TREE-RECORD-1837).
/// One whose draft does not say it is told as a tree whose record does not read
/// (TREE-RECORD-1838).
///
/// **Precondition.** The reader reads as `account`, whose trees these are.
///
/// **Cost.** Three reads for each such tree, and none where there is none.
///
/// # Errors
///
/// What fails of a read.
pub fn with_their_folders(reader: &Reader<'_>, account: &str, listed: &[Listed], stated: &mut [Option<Result<Statement, Unstated>>]) -> Result<(), Refusal> {
    for (tree, stated) in listed.iter().zip(stated) {
        let Some(Ok(statement)) = stated else { continue };
        let (true, true, None, Some(record)) = (tree.tree.published, statement.from_a_folder, &statement.key, tree.first_record()) else { continue };
        let draft = staging_draft(reader, account, record)?;
        let first = match &draft {
            Some(draft) => match reader.words("a project's private draft", 0, &[&[StoredIspan { chain: format!("{draft}.0.1"), first: 1, width: 1 }]]) {
                Ok(values) => values.into_iter().next(),
                Err(Refusal::Withheld { .. } | Refusal::NoWords { .. }) => None,
                Err(refusal) => return Err(refusal),
            },
            None => None,
        };
        match first.and_then(|first| OutsideKey::in_a_list(&first)) {
            Some(key) => statement.key = Some(key),
            None => *stated = Some(Err(Unstated { fault: StatementFault::Folder { draft }, key: None, by: statement.by.clone() })),
        }
    }
    Ok(())
}

/// What its owner can do with a tree whose import stopped, each as a line to
/// type (TREE-RECORD-1338, SOURCE-CLIENT-1307).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaysOn {
    /// The line that goes on with it, and where it is typed: no record holds a
    /// path, so the folder is told by its name, and of a commit any clone that
    /// holds it does. `None` where nothing ties the tree to a source, or its
    /// record does not read.
    pub goes_on: Option<(TypedIn, String)>,
    /// The line that gives it up.
    pub gives_up: String,
}

/// Where a line is to be typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedIn {
    /// In the folder of this name that the import was made of, which stood at
    /// the commit whose id this is where one is given.
    Folder {
        /// Its own name.
        name: Vec<u8>,
        /// The commit.
        commit: Option<String>,
    },
    /// In a clone that holds the commit of this id.
    Clone(String),
}

/// Returns the ways on from the stopped tree `listed`, by what its record
/// states; `settings` stand behind each line. `None` where its import did not
/// stop.
pub fn ways_on(listed: &Listed, stated: Option<&Result<Statement, Unstated>>, settings: &Settings) -> Option<WaysOn> {
    if !listed.came.is_stopped() {
        return None;
    }
    let here = |commit: Option<&str>| Typed::over(Path::new("."), commit, settings.clone());
    let goes_on = match stated {
        Some(Ok(statement)) if statement.unknown.is_empty() => statement.key.as_ref().map(|key| match key {
            OutsideKey::Folder { name, .. } => (TypedIn::Folder { name: name.clone(), commit: statement.commit.clone() }, here(None).goes_on()),
            OutsideKey::Commit { id } => (TypedIn::Clone(id.clone()), here(Some(id)).goes_on()),
        }),
        _ => None,
    };
    Some(WaysOn { goes_on, gives_up: here(None).gives_up_tree(&listed.tree.address) })
}

/// What a document is of a look, in which no act writes (TREE-RECORD-1749).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfALook {
    /// It is the look's own tree.
    Tree,
    /// It is the draft that holds every word of one; the tree where a link says
    /// which.
    Record(Option<String>),
    /// It is no look's: the words of a published project were gathered in it, and what
    /// stands in it is an import's all the same.
    Gathered,
    /// It is the draft of one file of the look at this address.
    File(String),
    /// It holds nothing but words of the record of a look whose import stopped,
    /// at this address: what that left of a file, with no name yet.
    Unnamed(String),
}

/// Returns what the draft `document` is of a look, given up or not; `None`
/// where it is of none.
///
/// **Cost.** Up to four queries; one page of the draft's arrangement and those
/// again for the document its words are of, where it holds words of one other
/// alone; and, of that one's tree, the reads that say whether it has a state.
///
/// # Errors
///
/// What fails of a read: none is taken for a draft of no look (SP-14).
pub fn of_a_look(board: &Board, token: &Token, document: &str) -> Result<Option<OfALook>, Refusal> {
    let mut reader = Reader::new(board, Some(token));
    // A look's own designation is the first link that is homed in it, and says
    // so once it was taken back too.
    let first = format!("{document}.0.2.1");
    let designated = link_values(&[first], |frame| reader.list(frame), too_large)?.pop().flatten();
    if designated.is_some_and(|value| value.typed_exactly(T_TREE_DESIGNATION) && value.to_exactly(document)) && !reader.tree(document)?.published {
        return Ok(Some(OfALook::Tree));
    }
    if let Some(tree) = record_of_a_tree(board, token, document)? {
        return Ok(Some(if gathers_a_project(&reader, document)? { OfALook::Gathered } else { OfALook::Record(tree) }));
    }
    if let Some(Kept { tree, .. }) = words_of(&mut reader, document)? {
        return Ok(Some(OfALook::File(tree)));
    }
    let entry = reader.metadata(document)?.ok_or_else(|| Refusal::NoDocument { address: document.to_string() })?;
    let count = metadata(&entry).and_then(|meta| meta.own_count).ok_or_else(|| Refusal::shape("doc_metadata"))?;
    if count == 0 {
        return Ok(None);
    }
    let answer = match whole_image_read(board, Some(token), &frames::image(document, 1, count)).map_err(Refusal::Halt)? {
        Answer::Document(answer) => answer,
        Answer::Closed => return Err(Refusal::SessionEnded),
    };
    if let Some(rejection) = Rejection::of(&answer) {
        return Err(Refusal::of(&rejection, document, &answer));
    }
    let image = whole_image(&answer).ok_or_else(|| Refusal::shape("image"))?;
    let held: BTreeSet<Option<String>> = image.ispans().iter().map(|ispan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document()).collect();
    let mut held = held.into_iter();
    let (Some(Some(of)), None) = (held.next(), held.next()) else { return Ok(None) };
    if of == document || account_of(&of) != account_of(document) {
        return Ok(None);
    }
    let Some(Some(tree)) = record_of_a_tree(board, token, &of)? else { return Ok(None) };
    let of_it = reader.tree(&tree)?;
    let stands = !reader.every_in(std::slice::from_ref(&tree), &[T_SNAPSHOT])?.is_empty();
    Ok((!of_it.published && !stands).then_some(OfALook::Unnamed(tree)))
}

/// Returns whether the words of a published project were gathered in the draft
/// `document`, which begins as a record does: its first word is the statement of one that
/// is published, or the list of a folder's files with the folder's own key, which stands
/// in no look's list (TREE-RECORD-1771).
fn gathers_a_project(reader: &Reader<'_>, document: &str) -> Result<bool, Refusal> {
    let first = [StoredIspan { chain: format!("{document}.0.1"), first: 1, width: 1 }];
    let Some(first) = reader.words("the draft's first word", 0, &[&first[..]])?.into_iter().next() else { return Ok(false) };
    let states_it = || Statement::of(&first).is_ok_and(|statement| statement.options.published == Some(true));
    Ok(OutsideKey::in_a_list(&first).is_some() || states_it())
}

/// Returns whether `document` is a tree's record, and of which where a link
/// says so.
fn record_of_a_tree(board: &Board, token: &Token, document: &str) -> Result<Option<Option<String>>, Refusal> {
    let door = Door::new(board, token);
    let asked = BTreeSet::from([document.to_string()]);
    let mut records = tree_records(&door, &asked).map_err(|fault| match fault {
        Fault::Halt(halt) => Refusal::Halt(halt),
        Fault::SessionEnded => Refusal::SessionEnded,
        fault => Refusal::Halt(Halt::face("whether the draft is a file tree's record was not read", fault.to_string(), "nothing was written; run the same line again")),
    })?;
    Ok(records.remove(document))
}

/// Fills in the newest write of each of `listed` that the board's feed tells
/// (TREE-RECORD-1425): of the tree, of its record in any version of it, of the draft
/// that a published record's words are gathered in, and, while the tree has no state,
/// of a document that holds words of its record.
///
/// It is for a person to judge by, whether an import that has no snapshot has
/// stopped or is still going on, and says nothing of what counts. So it is the
/// newest there is, whatever the import was at: one whose words go out writes its
/// record and its draft alone, and one that gathers them the draft alone.
///
/// The feed is read from the newest link of the tree on, and never from before
/// it: a link is a write of its own, so what is older says nothing here. **The draft
/// of a published record is told by the feed itself**: each part of the record is
/// published out of it, in a write that names both, and the first of those is the
/// one that gave the tree its title, which is a link.
///
/// **Cost.** One page of the trees' links for each 4,096; one page of the feed
/// for each 4,096 rows the account has written since the earliest of their
/// newest links; and one query more for each tree with a record and no state.
///
/// # Errors
///
/// What fails of a read. A feed that reaches back no further than its own
/// memory is read from there, and a tree whose writes all stand before it is
/// left with none.
pub fn newest_writes(reader: &Reader<'_>, account: &str, listed: &mut [Listed]) -> Result<(), Refusal> {
    if listed.is_empty() {
        return Ok(());
    }
    let homes: Vec<String> = listed.iter().map(|listed| listed.tree.address.clone()).collect();
    let mut last: BTreeMap<String, u64> = BTreeMap::new();
    for (link, value) in reader.every_in(&homes, &[T_TREE_DESIGNATION, T_TITLE, T_PATH, T_EXECUTABLE, T_SYMLINK, T_PIECE, T_SNAPSHOT])? {
        if let (Some(home), Some(at)) = (home_of(&link), value.at) {
            let last = last.entry(home.to_string()).or_default();
            *last = at.max(*last);
        }
    }
    let of_tree = |listed: &Listed| last.get(&listed.tree.address).copied().or(listed.started.map(|started| started.at)).unwrap_or_default();
    let first = listed.iter().map(of_tree).min().unwrap_or_default();
    let mut whose: BTreeMap<String, usize> = BTreeMap::new();
    let mut records: BTreeMap<String, usize> = BTreeMap::new();
    for (k, listed) in listed.iter().enumerate() {
        whose.insert(listed.tree.address.clone(), k);
        let Some(record) = &listed.record else { continue };
        whose.insert(record.clone(), k);
        if listed.tree.published {
            records.insert(record.clone(), k);
        }
        if listed.came.is_stopped() {
            whose.extend(reader.holding(record)?.into_iter().map(|document| (document, k)));
        }
    }
    let owner = doc_1_of(account);
    let mut since = first.saturating_sub(1);
    loop {
        let query = ChangesQuery { since, under: Some(account), limit: Some(MOST_ROWS), ..ChangesQuery::default() };
        let walked = reader.feed_after(&query, |row| {
            let Some(at) = row["at"].as_u64() else { return };
            // A row names a new version by its own address.
            let docs: BTreeSet<String> = row["docs"].as_array().into_iter().flatten().filter_map(|doc| doc.as_str()).map(|doc| document_of(doc).unwrap_or_else(|| doc.to_string())).collect();
            // What a part of a record was published out of: of the documents that
            // such a write names, the one that is no tree, no record and not the
            // owner's page.
            if let Some(k) = docs.iter().find_map(|doc| records.get(doc)).copied().filter(|_| row["op"] == "publish") {
                for doc in docs.iter().filter(|doc| **doc != owner) {
                    whose.entry(doc.clone()).or_insert(k);
                }
            }
            for k in docs.iter().filter_map(|doc| whose.get(doc)) {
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
