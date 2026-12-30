//! A state of a file tree as a value: walked, checked, folded, compared.
//!
//! A state is what one snapshot names, through pieces cut however its writer
//! cut them (`tree-and-states.md`, *Reading a state*). [`walk`] follows every
//! piece from the snapshot down and answers what they name; [`check`] asks of
//! that whether it is well formed and is the one maker of a [`State`], so a
//! state in hand is one no two readers read as two trees. [`honored`] folds a
//! chain of links, a tree's snapshots or its labels, into the ones that
//! count, and [`State::difference`] compares two states. How a writer cuts a
//! state into pieces is [`divide`]'s, and nothing here depends on it.
//!
//! Nothing here reads a board. The walk is handed the links it asks for, by
//! whatever its caller holds them in, so a reader asks a board and a writer
//! may ask what it is about to write.
//!
//! **The order of the faults.** A state that breaks several conditions is
//! refused by the first of these it breaks, and by none after it:
//!
//! 1. Down the walk, a level at a time from the snapshot. In a level, each
//!    link that names in address order, its slot in its own order: a span
//!    that is the address of no link and no document ([`Fault::Stray`]), a
//!    link of another home ([`Fault::Elsewhere`]), a link not below the one
//!    that names it ([`Fault::NotBelow`]). Then each link newly named, in
//!    address order: one that is not there, or is none of the four kinds in
//!    its shape ([`Fault::Stray`]).
//! 2. Each document or version named, in address order: one that is not the
//!    form the tree names ([`Fault::Stray`]), a version of a document that is
//!    not published ([`Fault::Private`]), one minted after the snapshot
//!    ([`Fault::Future`]) or that cannot be shown to be older
//!    ([`Fault::Undated`]).
//! 3. The files: two versions of one document ([`Fault::TwoVersions`]), two
//!    path links to one ([`Fault::TwoPaths`]), a version with no path
//!    ([`Fault::NoPath`]), a path with no version ([`Fault::NoVersion`]);
//!    then each executable link in address order, one to a document with no
//!    version ([`Fault::NoFile`]) or to one that has another
//!    ([`Fault::TwoExecutables`]).
//! 4. The names: each one's form, in the address order of their links
//!    ([`Fault::Name`]); two alike ([`Fault::Alike`]); then, by path, part
//!    by part, one inside another ([`Fault::Inside`]).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::address::{document_of, is_address_text, parse_address};
use crate::board::frames::T_PIECE;
use crate::board::{LinkSpan, LinkValue};
use crate::meta::Link;

use super::names::{Entry, File, Names, Symlink};

pub mod divide;
#[cfg(test)]
mod tests;

// ── a tree and what it names ──────────────────────────────────────────────

/// A tree, as the board describes its document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// The tree's address, which is its identity (TREE-RECORD-1195).
    pub address: String,
    /// The account that owns it.
    pub owner: String,
    /// Whether it is published. A private tree's state names documents and
    /// pins nothing (TREE-RECORD-1755).
    pub published: bool,
}

/// A document or a version a state names, as the board describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The document the address projects to: the address itself for a
    /// document, another for a version of one.
    pub document: String,
    /// Whether the document is published.
    pub published: bool,
    /// The position the address was minted at; `None` where the board gives
    /// none.
    pub at: Option<u64>,
}

/// The words of a name link.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Text {
    /// The path its `from` holds.
    pub name: Vec<u8>,
    /// A symlink's target, which its `to` holds; none for any other link.
    pub target: Vec<u8>,
}

/// Compares two addresses by their numbers, as a home mints them.
///
/// A text's own order puts `…0.2.10` before `…0.2.9`; this one does not. A
/// shorter address stands before every one beneath it.
pub(crate) fn order(a: &str, b: &str) -> Ordering {
    a.split('.').map(|n| (n.len(), n)).cmp(b.split('.').map(|n| (n.len(), n)))
}

/// An address that sorts by [`order`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InOrder(pub(crate) String);

impl Ord for InOrder {
    fn cmp(&self, other: &InOrder) -> Ordering {
        order(&self.0, &other.0)
    }
}

impl PartialOrd for InOrder {
    fn partial_cmp(&self, other: &InOrder) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// ── the faults ────────────────────────────────────────────────────────────

/// The one condition a state broke, with the address it was found at.
///
/// The module's doc gives the order they are asked in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// An address that is neither a version nor one of the four links a state
    /// names, in its shape (TREE-RECORD-1244 to TREE-RECORD-1246): a bare
    /// document in a published tree or a version in a private one, an address
    /// nothing is at, a link of another type, typed wider than its kind, or
    /// with other ends.
    Stray {
        /// The address named.
        address: String,
    },
    /// A link homed in another document than the tree (TREE-RECORD-1237).
    Elsewhere {
        /// The link named.
        address: String,
        /// The snapshot or piece that names it.
        named_by: String,
    },
    /// A link that does not stand below the one that names it
    /// (TREE-RECORD-1237).
    NotBelow {
        /// The link named.
        address: String,
        /// The snapshot or piece that names it.
        named_by: String,
    },
    /// A version of a document that is not published, in a published tree
    /// (TREE-RECORD-1241).
    Private {
        /// The version named.
        address: String,
    },
    /// A version minted after the snapshot (TREE-RECORD-1238).
    Future {
        /// The version named.
        address: String,
        /// The position it was minted at.
        at: u64,
        /// The snapshot's own position.
        snapshot_at: u64,
    },
    /// A version that cannot be shown to be older than the snapshot, the
    /// board giving no position for one of the two.
    Undated {
        /// The address the board gives no position for: the version's, or the
        /// snapshot's.
        address: String,
    },
    /// Two versions of one document (TREE-RECORD-1234).
    TwoVersions {
        /// The document.
        document: String,
        /// The two versions, in address order.
        versions: [String; 2],
    },
    /// Two path links to one document (TREE-RECORD-1234, TREE-RECORD-1287).
    TwoPaths {
        /// The document.
        document: String,
        /// The two links, in address order.
        links: [String; 2],
    },
    /// A version with no path link to its document (TREE-RECORD-1234).
    NoPath {
        /// The version named.
        address: String,
    },
    /// A path link to a document of which no version is named
    /// (TREE-RECORD-1234).
    NoVersion {
        /// The path link.
        link: String,
        /// The document it names.
        document: String,
    },
    /// An executable link to a document of which no version is named
    /// (TREE-RECORD-1239).
    NoFile {
        /// The executable link.
        link: String,
        /// The document it names.
        document: String,
    },
    /// Two executable links to one document (TREE-RECORD-1240).
    TwoExecutables {
        /// The document.
        document: String,
        /// The two links, in address order.
        links: [String; 2],
    },
    /// A name git would not check out (TREE-RECORD-1242).
    Name {
        /// The path or symlink link.
        link: String,
        /// The path's bytes.
        path: Vec<u8>,
        /// What of its form is refused.
        form: NameFault,
    },
    /// Two names that are the same bytes (TREE-RECORD-1235).
    Alike {
        /// The path.
        path: String,
        /// The two links, in address order.
        links: [String; 2],
    },
    /// A name inside another, which would have to be a file and a folder
    /// (TREE-RECORD-1236).
    Inside {
        /// The path inside.
        path: String,
        /// The name it stands in.
        folder: String,
    },
}

/// What of a name's form git refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameFault {
    /// The name is empty.
    Empty,
    /// It holds a NUL.
    Nul,
    /// Its bytes are no UTF-8.
    NotUtf8,
    /// One of its parts is empty: two slashes together, or one that leads or
    /// trails.
    EmptyPart,
    /// One of its parts is `.` or `..`.
    DotPart,
    /// One of its parts is git's own folder, `.git`, or a spelling some
    /// filesystem reads as it.
    GitFolder,
    /// A symlink stands at `.gitmodules`, or at a spelling some filesystem
    /// reads as it.
    Gitmodules,
}

impl fmt::Display for NameFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameFault::Empty => "is empty",
            NameFault::Nul => "holds a NUL",
            NameFault::NotUtf8 => "is not UTF-8",
            NameFault::EmptyPart => "has an empty part",
            NameFault::DotPart => "has a part that is `.` or `..`",
            NameFault::GitFolder => "has a part that is git's own folder on some filesystem",
            NameFault::Gitmodules => "is a symlink where git reads `.gitmodules`",
        })
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Stray { address } => write!(f, "{address} is neither a file's version nor a name or a piece of this tree"),
            Fault::Elsewhere { address, named_by } => write!(f, "{named_by} names {address}, a link of another document"),
            Fault::NotBelow { address, named_by } => write!(f, "{named_by} names {address}, which does not stand below it"),
            Fault::Private { address } => write!(f, "{address} is a version of a document that is not published"),
            Fault::Future { address, at, snapshot_at } => write!(f, "{address} was minted at {at}, after the snapshot at {snapshot_at}"),
            Fault::Undated { address } => write!(f, "the board gives no position for {address}"),
            Fault::TwoVersions { document, versions: [a, b] } => write!(f, "{document} has two versions, {a} and {b}"),
            Fault::TwoPaths { document, links: [a, b] } => write!(f, "{document} has two paths, {a} and {b}"),
            Fault::NoPath { address } => write!(f, "{address} has no path"),
            Fault::NoVersion { link, document } => write!(f, "{link} gives {document} a path, and no version of it is named"),
            Fault::NoFile { link, document } => write!(f, "{link} makes {document} executable, and no version of it is named"),
            Fault::TwoExecutables { document, links: [a, b] } => write!(f, "{document} is made executable twice, by {a} and {b}"),
            Fault::Name { link, path, form } => write!(f, "the name `{}` ({link}) {form}", path.escape_ascii()),
            Fault::Alike { path, links: [a, b] } => write!(f, "`{path}` is named twice, by {a} and {b}"),
            Fault::Inside { path, folder } => write!(f, "`{path}` stands inside `{folder}`, which is a name itself"),
        }
    }
}

impl std::error::Error for Fault {}

// ── the walk down ─────────────────────────────────────────────────────────

/// Why a walk stopped before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped<E> {
    /// The links could not be read.
    Read(E),
    /// The snapshot and its pieces name more addresses than the budget.
    PastBudget {
        /// The addresses named where the walk stopped, each counted every time
        /// it is named.
        named: u64,
        /// The budget.
        budget: u64,
    },
    /// The state is not well formed.
    Fault(Fault),
}

impl<E> From<Fault> for Stopped<E> {
    fn from(fault: Fault) -> Stopped<E> {
        Stopped::Fault(fault)
    }
}

/// What a snapshot names, all of it, and not yet whether it is well formed.
///
/// It is [`check`]'s input and no state: nothing but that check reads names
/// or files out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    tree: Tree,
    snapshot: String,
    at: Option<u64>,
    named: u64,
    namers: BTreeMap<String, Vec<String>>,
    links: Vec<(String, Link)>,
    documents: Vec<String>,
}

impl Walked {
    /// Returns the name links the state names, each once, in address order.
    ///
    /// Their words are what [`check`] is handed as texts.
    pub fn links(&self) -> &[(String, Link)] {
        &self.links
    }

    /// Returns the versions the state names, or in a private tree the
    /// documents, each once, in address order.
    ///
    /// They are what [`check`] is handed members of.
    pub fn documents(&self) -> &[String] {
        &self.documents
    }
}

/// Walks everything the snapshot at `snapshot` names (TREE-RECORD-1230).
///
/// It takes the addresses `value`, the snapshot, names, asks `read` for every
/// link among them, and goes on through every one typed `piece` until none is
/// new. It expects no number of pieces, no order and no depth. `read` is
/// handed addresses in address order and answers one value for each, `None`
/// where no link is there; a link is asked for once, however many name it.
///
/// Each address is counted every time it is named, before what it names is
/// read, and a walk past `budget` stops there: 4,096 pieces may each name
/// 4,096 versions, so the number of links read bounds nothing
/// (TREE-RECORD-1232). A link is asked for only where it stands in the tree
/// below the link that names it, so a walk ends whatever was written
/// (TREE-RECORD-1237).
///
/// # Errors
///
/// [`Stopped::PastBudget`] at the first link whose names pass the budget,
/// whatever is wrong with them; [`Stopped::Fault`] with the first fault of
/// the walk's own, in the order the module's doc gives; [`Stopped::Read`] with
/// `read`'s error.
pub fn walk<E>(tree: &Tree, snapshot: &str, value: &LinkValue, budget: u64, mut read: impl FnMut(&[String]) -> Result<Vec<Option<LinkValue>>, E>) -> Result<Walked, Stopped<E>> {
    let mut named = 0u64;
    let mut namers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut links: Vec<(String, Link)> = Vec::new();
    let mut documents: BTreeSet<InOrder> = BTreeSet::new();
    let mut asked: BTreeSet<InOrder> = BTreeSet::new();
    // The snapshot or pieces whose names are still to be taken.
    let mut level: Vec<(String, Vec<LinkSpan>)> = vec![(snapshot.to_string(), value.to.clone())];
    while !level.is_empty() {
        let mut wanted: BTreeSet<InOrder> = BTreeSet::new();
        for (namer, slot) in std::mem::take(&mut level) {
            named = named.saturating_add(slot.len() as u64);
            if named > budget {
                return Err(Stopped::PastBudget { named, budget });
            }
            for span in &slot {
                let address = InOrder(span.start.clone());
                match place_of(span) {
                    None => return Err(Fault::Stray { address: address.0 }.into()),
                    Some(Place::Document) => {
                        documents.insert(address);
                    }
                    Some(Place::Link { home }) if home != tree.address => return Err(Fault::Elsewhere { address: address.0, named_by: namer }.into()),
                    Some(Place::Link { .. }) if order(&address.0, &namer) != Ordering::Less => return Err(Fault::NotBelow { address: address.0, named_by: namer }.into()),
                    Some(Place::Link { .. }) => {
                        if !asked.contains(&address) {
                            wanted.insert(address);
                        }
                    }
                }
            }
            namers.insert(namer, slot.into_iter().map(|span| span.start).collect());
        }
        if wanted.is_empty() {
            break;
        }
        let addresses: Vec<String> = wanted.iter().map(|address| address.0.clone()).collect();
        let mut values = read(&addresses).map_err(Stopped::Read)?.into_iter();
        for address in addresses {
            let value = values.next().flatten().ok_or_else(|| Fault::Stray { address: address.clone() })?;
            if value.typed_exactly(T_PIECE) && value.from.is_empty() {
                level.push((address, value.to));
            } else {
                let link = Link::of(&value).ok_or_else(|| Fault::Stray { address: address.clone() })?;
                links.push((address, link));
            }
        }
        asked.append(&mut wanted);
    }
    links.sort_by(|(a, _), (b, _)| order(a, b));
    Ok(Walked { tree: tree.clone(), snapshot: snapshot.to_string(), at: value.at, named, namers, links, documents: documents.into_iter().map(|address| address.0).collect() })
}

/// What kind of place an address a state names is, told by its form.
enum Place {
    /// A link's address, in the link list of `home`.
    Link { home: String },
    /// A document's own address, or a version's.
    Document,
}

/// Returns the place `span` names, or `None` where it is no one address's own
/// span or the address of no link and no document.
fn place_of(span: &LinkSpan) -> Option<Place> {
    if !span.is_unit() || !is_address_text(&span.start) {
        return None;
    }
    let address = parse_address(&span.start)?;
    if address.level() == skep_address::Level::Document {
        return Some(Place::Document);
    }
    let in_links = address.subspace() == Some(&skep_address::link_subspace()) && address.element_field()?.len() == 2;
    in_links.then(|| span.start.rsplit_once(".0.2.")).flatten().map(|(home, _)| Place::Link { home: home.to_string() })
}

// ── the check ─────────────────────────────────────────────────────────────

/// Returns the state `walked` is, where it is well formed.
///
/// `members` holds how the board describes each of [`Walked::documents`], an
/// address it holds no document at left out; `texts` the words of each of
/// [`Walked::links`] that has any. It is the one maker of a [`State`]: a
/// state that breaks a condition is refused and never mended
/// (TREE-RECORD-1247).
///
/// **What it does not promise.** A version may hold a window onto a document
/// its reader may not read (TREE-RECORD-1241). A writer asks that of every
/// version before its snapshot; a reader meets it when it reads the file, and a
/// file that holds such a window is refused there (TREE-RECORD-1251). So a
/// well-formed state may hold a file whose bytes cannot be read.
///
/// # Errors
///
/// The first fault, in the order the module's doc gives.
pub fn check(walked: Walked, members: &BTreeMap<String, Member>, texts: &BTreeMap<String, Text>) -> Result<State, Fault> {
    let Walked { tree, snapshot, at, named, namers, links, documents } = walked;
    let member_of = |address: &String| members.get(address).ok_or_else(|| Fault::Stray { address: address.clone() });
    for address in &documents {
        let member = member_of(address)?;
        let version = member.document != *address;
        if version != tree.published {
            return Err(Fault::Stray { address: address.clone() });
        }
        if version && !member.published {
            return Err(Fault::Private { address: address.clone() });
        }
        match (member.at, at) {
            (Some(at), Some(snapshot_at)) if at <= snapshot_at => {}
            (Some(at), Some(snapshot_at)) => return Err(Fault::Future { address: address.clone(), at, snapshot_at }),
            (None, _) => return Err(Fault::Undated { address: address.clone() }),
            (Some(_), None) => return Err(Fault::Undated { address: snapshot }),
        }
    }

    let mut versions: BTreeMap<String, String> = BTreeMap::new();
    for address in &documents {
        let document = member_of(address)?.document.clone();
        if let Some(first) = versions.insert(document.clone(), address.clone()) {
            return Err(Fault::TwoVersions { document, versions: [first, address.clone()] });
        }
    }
    let (mut paths, mut executables): (BTreeMap<String, String>, BTreeMap<String, String>) = Default::default();
    for (address, link) in &links {
        let Link::Path { document, .. } = link else { continue };
        if let Some(first) = paths.insert(document.clone(), address.clone()) {
            return Err(Fault::TwoPaths { document: document.clone(), links: [first, address.clone()] });
        }
    }
    if let Some(address) = documents.iter().find(|address| member_of(address).is_ok_and(|member| !paths.contains_key(&member.document))) {
        return Err(Fault::NoPath { address: address.clone() });
    }
    for (address, link) in &links {
        match link {
            Link::Path { document, .. } if !versions.contains_key(document) => return Err(Fault::NoVersion { link: address.clone(), document: document.clone() }),
            _ => {}
        }
    }
    for (address, link) in &links {
        let Link::Executable { document } = link else { continue };
        if !versions.contains_key(document) {
            return Err(Fault::NoFile { link: address.clone(), document: document.clone() });
        }
        if let Some(first) = executables.insert(document.clone(), address.clone()) {
            return Err(Fault::TwoExecutables { document: document.clone(), links: [first, address.clone()] });
        }
    }

    let nothing = Text::default();
    let mut entries: Vec<Entry> = Vec::with_capacity(paths.len());
    for (address, link) in &links {
        let text = texts.get(address).unwrap_or(&nothing);
        let symlink = match link {
            Link::Path { .. } => false,
            Link::Symlink { .. } => true,
            Link::Executable { .. } => continue,
        };
        let path = name_form(&text.name, symlink).map_err(|form| Fault::Name { link: address.clone(), path: text.name.clone(), form })?.to_string();
        entries.push(match link.document() {
            Some(document) => Entry::File(File {
                path,
                link: address.clone(),
                document: document.to_string(),
                version: tree.published.then(|| versions.get(document).cloned()).flatten(),
                executable: executables.get(document).cloned(),
            }),
            None => Entry::Symlink(Symlink { path, link: address.clone(), target: text.target.clone() }),
        });
    }
    let mut taken: BTreeMap<&str, &Entry> = BTreeMap::new();
    for entry in &entries {
        if let Some(first) = taken.insert(entry.path(), entry) {
            return Err(Fault::Alike { path: entry.path().to_string(), links: [link_of(first), link_of(entry)] });
        }
    }
    // Part by part, what is inside a name stands right after it, so each name
    // is held to the one before it alone: a path of many parts, a stranger's
    // to write, costs no look-up for each.
    let mut by_part: Vec<&str> = taken.into_keys().collect();
    by_part.sort_by(|a, b| a.split('/').cmp(b.split('/')));
    for pair in by_part.windows(2) {
        let [folder, path] = [pair[0], pair[1]];
        if path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/')) {
            return Err(Fault::Inside { path: path.to_string(), folder: folder.to_string() });
        }
    }
    Ok(State { tree, snapshot, at, named, namers, names: Names::over(entries) })
}

/// Returns the address of the link that gives an entry its path.
fn link_of(entry: &Entry) -> String {
    match entry {
        Entry::File(file) => file.link.clone(),
        Entry::Symlink(symlink) => symlink.link.clone(),
    }
}

// ── the form of a name ────────────────────────────────────────────────────

/// Returns `name` as text where git would check a file out at it, else what
/// of its form git refuses (TREE-RECORD-1242).
///
/// It is what git's `verify_path` refuses with the protections of both HFS+
/// and NTFS on, whatever the machine: a relative path of parts joined by `/`,
/// UTF-8 with no NUL, no part empty, `.` or `..`, and none that is `.git` in
/// any case or that one of the two filesystems would open as `.git`. A name
/// past a backslash is asked too, since NTFS reads a backslash as a slash;
/// not past one that opens a part, which git does not read past either.
/// Where `symlink` is set the name is a symlink's own path, and git's module
/// file is refused it: git would follow the link out of the folder. A
/// symlink's target is no name, and is held to none of this.
///
/// A writer asks it of every name before the link is written, as a reader
/// does of every name it reads.
///
/// # Errors
///
/// The first of: [`NameFault::Empty`], [`NameFault::Nul`],
/// [`NameFault::NotUtf8`], then part by part [`NameFault::EmptyPart`] or
/// [`NameFault::DotPart`], then part by part [`NameFault::GitFolder`] or
/// [`NameFault::Gitmodules`].
pub fn name_form(name: &[u8], symlink: bool) -> Result<&str, NameFault> {
    if name.is_empty() {
        return Err(NameFault::Empty);
    }
    if name.contains(&0) {
        return Err(NameFault::Nul);
    }
    let text = std::str::from_utf8(name).map_err(|_| NameFault::NotUtf8)?;
    for part in text.split('/') {
        match part {
            "" => return Err(NameFault::EmptyPart),
            "." | ".." => return Err(NameFault::DotPart),
            _ => {}
        }
    }
    // Git looks at the start of each part, and past each backslash too for
    // NTFS, one that is the part's own first character left out.
    let within = |k: usize| k > 0 && !text[..k].ends_with('/');
    let starts = std::iter::once((0, true)).chain(text.match_indices(['/', '\\']).filter(|(k, separator)| *separator == "/" || within(*k)).map(|(k, separator)| (k + 1, separator == "/")));
    for (start, of_part) in starts {
        let rest = &text[start..];
        if ntfs_git_folder(rest.as_bytes()) || (of_part && hfs_dot(rest, "git")) {
            return Err(NameFault::GitFolder);
        }
        if symlink && (ntfs_gitmodules(rest.as_bytes()) || (of_part && hfs_dot(rest, "gitmodules"))) {
            return Err(NameFault::Gitmodules);
        }
    }
    Ok(text)
}

/// Returns whether `rest` opens with a part HFS+ reads as `.` and `name`, in
/// any case: the filesystem drops sixteen code points from a name it opens.
fn hfs_dot(rest: &str, name: &str) -> bool {
    let dropped = |c: &char| matches!(*c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}');
    let mut read = rest.chars().filter(|c| !dropped(c));
    if read.next() != Some('.') || !name.chars().all(|letter| read.next().is_some_and(|c| c.eq_ignore_ascii_case(&letter))) {
        return false;
    }
    // Git reads the two noncharacters as no character at all, a name's end.
    matches!(read.next(), None | Some('/' | '\u{fffe}' | '\u{ffff}'))
}

/// Returns whether `rest` opens with a name NTFS opens as `.git`: that name
/// or its short one, `git~1`, in any case, then dots and spaces alone up to
/// the part's end or a stream's name.
fn ntfs_git_folder(rest: &[u8]) -> bool {
    let after = |name: &[u8]| rest.split_at_checked(name.len()).filter(|(head, _)| head.eq_ignore_ascii_case(name)).map(|(_, tail)| tail);
    let Some(tail) = after(b".git").or_else(|| after(b"git~1")) else { return false };
    matches!(tail.iter().find(|b| !matches!(b, b'.' | b' ')), None | Some(b'\\' | b'/' | b':'))
}

/// Returns whether `rest` is a name NTFS opens as `.gitmodules`: that name,
/// one of its four short ones, or the hashed short name it falls back to,
/// then dots and spaces alone up to the end or a stream's name.
fn ntfs_gitmodules(rest: &[u8]) -> bool {
    const NAME: &[u8] = b"gitmodules";
    const HASHED: &[u8] = b"gi7eba";
    let at = |k: usize| rest.get(k).copied();
    let opens = |from: usize, name: &[u8]| rest.get(from..from + name.len()).is_some_and(|head| head.eq_ignore_ascii_case(name));
    let ends = |from: usize| matches!(rest.iter().skip(from).find(|b| !matches!(b, b'.' | b' ')), None | Some(b':'));
    if at(0) == Some(b'.') && opens(1, NAME) {
        return ends(1 + NAME.len());
    }
    if opens(0, &NAME[..6]) && at(6) == Some(b'~') && matches!(at(7), Some(b'1'..=b'4')) {
        return ends(8);
    }
    // Six letters of the hashed name at most, a tilde, then digits, eight
    // characters in all.
    let (mut k, mut past_tilde) = (0, false);
    while k < 8 {
        match at(k) {
            Some(b'0'..=b'9') if past_tilde => {}
            Some(b'~') if !past_tilde && matches!(at(k + 1), Some(b'1'..=b'9')) => {
                past_tilde = true;
                k += 1;
            }
            Some(c) if !past_tilde && HASHED.get(k).is_some_and(|letter| c.eq_ignore_ascii_case(letter)) => {}
            _ => return false,
        }
        k += 1;
    }
    ends(k)
}

// ── a chain, folded ───────────────────────────────────────────────────────

/// Returns the honored links of a chain, in order: the last is the current
/// one (TREE-RECORD-1256).
///
/// `links` are one tree's links of one kind, its snapshots or its labels, in
/// address order, each with the one it replaces. The first honored is the
/// earliest that names none. A later one is honored only where it replaces
/// the one honored just before it, so of two that follow one link the first by
/// address stands, and the other's writer lost a race and changed nothing
/// (TREE-RECORD-1258).
///
/// **Precondition.** `links` stand in address order.
pub fn honored<'a>(links: impl IntoIterator<Item = (&'a str, Option<&'a str>)>) -> Vec<&'a str> {
    let mut chain: Vec<&str> = Vec::new();
    for (address, replaces) in links {
        if replaces == chain.last().copied() {
            chain.push(address);
        }
    }
    chain
}

// ── a state ───────────────────────────────────────────────────────────────

/// A state of a tree, whole and well formed.
///
/// [`check`] is its one maker. It keeps which snapshot or piece named what,
/// so that two states are compared without what both name through one piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    tree: Tree,
    snapshot: String,
    at: Option<u64>,
    named: u64,
    namers: BTreeMap<String, Vec<String>>,
    names: Names,
}

impl State {
    /// Returns the tree.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Returns the same state with each file whose document `drafts` names read from the
    /// draft beside it ([`Names::laid_over`]).
    pub(super) fn laid_over(self, drafts: &BTreeMap<String, String>) -> State {
        State { names: self.names.laid_over(drafts), ..self }
    }

    /// Returns the address of the snapshot the state is named by.
    pub fn snapshot(&self) -> &str {
        &self.snapshot
    }

    /// Returns the position the snapshot was minted at, `None` where the
    /// board gives none.
    pub fn at(&self) -> Option<u64> {
        self.at
    }

    /// Returns whether the state stays what it is. A private tree's does not:
    /// its files are what their documents hold when they are read
    /// (TREE-RECORD-1755).
    pub fn pins(&self) -> bool {
        self.tree.published
    }

    /// Returns how many addresses the snapshot and its pieces name, each
    /// counted every time: what a reader's budget is held to.
    pub fn named(&self) -> u64 {
        self.named
    }

    /// Returns the state's names.
    pub fn names(&self) -> &Names {
        &self.names
    }

    /// Returns what each of the snapshot and its pieces names, by address.
    pub fn namers(&self) -> &BTreeMap<String, Vec<String>> {
        &self.namers
    }

    /// Returns how `later` differs from this state.
    ///
    /// A piece both states name by one address is passed over, with all
    /// beneath it: a link never changes. What lies beneath two pieces of
    /// unequal addresses is compared by what it holds, since equal pieces that
    /// two acts wrote have two addresses (TREE-RECORD-1229). A file is one
    /// document in both states, so a new path for it is a rename; a symlink is
    /// what stands at its path. A private tree's states pin no version, so
    /// between two of them no change of a file's words is told.
    ///
    /// **Precondition.** Both are states of one tree.
    pub fn difference(&self, later: &State) -> Difference {
        let mut touched: BTreeSet<&str> = BTreeSet::new();
        let mut symlinks: BTreeSet<&str> = BTreeSet::new();
        for (state, other) in [(self, later), (later, self)] {
            for address in state.beneath(other) {
                match state.names.by_link(address) {
                    Some(Entry::File(file)) => touched.insert(&file.document),
                    Some(Entry::Symlink(symlink)) => symlinks.insert(&symlink.path),
                    None => document_of(address).and_then(|document| state.names.of(&document)).is_some_and(|file| touched.insert(&file.document)),
                };
            }
        }
        let symlink_at = |state: &State, path: &str| state.names.at(path).filter(|entry| matches!(entry, Entry::Symlink(_))).cloned();
        let files = touched.iter().map(|document| (self.names.of(document).cloned().map(Entry::File), later.names.of(document).cloned().map(Entry::File)));
        let links = symlinks.iter().map(|path| (symlink_at(self, path), symlink_at(later, path)));
        let mut difference = Difference::default();
        for pair in files.chain(links) {
            match pair {
                (Some(before), Some(after)) if !same(&before, &after) => difference.changed.push(Change { before, after }),
                (Some(removed), None) => difference.removed.push(removed),
                (None, Some(added)) => difference.added.push(added),
                (Some(_), Some(_)) | (None, None) => {}
            }
        }
        difference.added.sort_by(|a, b| a.path().cmp(b.path()));
        difference.removed.sort_by(|a, b| a.path().cmp(b.path()));
        difference.changed.sort_by(|a, b| a.after.path().cmp(b.after.path()));
        difference
    }

    /// Returns the versions and name links this state reaches by a way
    /// `other` does not share: past every piece both name.
    fn beneath(&self, other: &State) -> BTreeSet<&str> {
        let mut reached: BTreeSet<&str> = BTreeSet::new();
        let mut namers: Vec<&str> = vec![&self.snapshot];
        while let Some(namer) = namers.pop() {
            if other.namers.contains_key(namer) {
                continue;
            }
            for address in self.namers.get(namer).into_iter().flatten() {
                if reached.insert(address) && self.namers.contains_key(address) {
                    namers.push(address);
                }
            }
        }
        reached.retain(|address| !self.namers.contains_key(*address));
        reached
    }
}

/// Returns whether two entries say the same of what stands there, whatever
/// links say it.
fn same(a: &Entry, b: &Entry) -> bool {
    match (a, b) {
        (Entry::File(a), Entry::File(b)) => (&a.path, &a.document, &a.version, a.executable.is_some()) == (&b.path, &b.document, &b.version, b.executable.is_some()),
        (Entry::Symlink(a), Entry::Symlink(b)) => (&a.path, &a.target) == (&b.path, &b.target),
        _ => false,
    }
}

/// How one state differs from an earlier one, each list by path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Difference {
    /// What the later state holds and the earlier does not: a file by its
    /// document, a symlink by its path.
    pub added: Vec<Entry>,
    /// What the earlier state holds and the later does not.
    pub removed: Vec<Entry>,
    /// What both hold, otherwise.
    pub changed: Vec<Change>,
}

impl Difference {
    /// Returns whether the two states hold the same files under the same
    /// names.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// One file or symlink two states hold otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// It as the earlier state holds it.
    pub before: Entry,
    /// It as the later one does.
    pub after: Entry,
}

impl Change {
    /// Returns whether the file has another path.
    pub fn renamed(&self) -> bool {
        self.before.path() != self.after.path()
    }

    /// Returns whether the file is at another version, or the symlink points
    /// elsewhere.
    pub fn rewritten(&self) -> bool {
        match (&self.before, &self.after) {
            (Entry::File(a), Entry::File(b)) => a.version != b.version,
            (Entry::Symlink(a), Entry::Symlink(b)) => a.target != b.target,
            _ => false,
        }
    }

    /// Returns whether the file became executable, or stopped being so.
    pub fn mode_changed(&self) -> bool {
        match (&self.before, &self.after) {
            (Entry::File(a), Entry::File(b)) => a.executable.is_some() != b.executable.is_some(),
            _ => false,
        }
    }
}
