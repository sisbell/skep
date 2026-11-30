//! The node table: the lists of a slice written as one table of nodes (§1).
//!
//! The lists a slice holds share nodes — a version's list with its source's,
//! a named list with the arrangement it was named from, an edited list with
//! the list before the edit — and a list written as its ispans is written
//! whole, so what two lists share in memory would be written twice and be
//! apart after every open. Here every list of one slice is a *root* of one
//! table: the table holds each node once, a leaf as its ispans and an inner
//! node as the ids of its children, and a list is written as the id of its
//! root. Two lists that share a subtree share it in the bytes, and after a
//! decode share it in memory.
//!
//! **A leaf's row is the leaf as it is held** (`tree`): a leaf of places as
//! its places — each its origin's handle, its first ordinal and its width,
//! three words — and a leaf of whole ispans as its ispans, each through `Ispan`'s
//! own form. Which row a leaf writes follows its ispans, as which leaf it is
//! does. A handle is the origin's place in the slice's table of origins,
//! which the slice writes ahead of this table, as it stands (`origins`); a
//! handle is written as the leaf holds it, and nothing here numbers an
//! origin.
//!
//! **The bytes are canonical.** M2 names a checkpoint by the hash of its
//! body, so two writes of one slice must be one byte string, on any process
//! and after any history. Three rules hold it. *The order is the walk's*:
//! the roots are taken in the order their owner names them
//! ([`Writer::root`]), each node is written after its children and at its
//! first meeting, and its id is its place in that order. *Identity is
//! content*: a node is one with a node already written exactly where their
//! contents are equal — a leaf's ispans, an inner node's child ids — compared
//! in full, so a node content-equal to an earlier one at another address in
//! memory, as a change and its reversal leave, is one entry; the leaves of
//! one slice name their origins in one table, so two of them hold equal
//! places exactly where they hold equal ispans. *Nothing else
//! reaches a byte*: a pointer, a hash value and a map's iteration order
//! each only find a candidate — a pointer met already names its node
//! without a comparison, a node being never changed once built; a hash is a
//! bucket key — and none orders or decides anything. The tree's shape, which
//! the table does write, follows the fold's operations alone (`tree`), and
//! so do the handles its places carry (`origins`), so a
//! body written after an open is the body written after a replay.
//!
//! **What a write costs** is the distinct nodes, never the sum of the roots'
//! ispans: a node met by pointer is not opened again, so a subtree a thousand
//! roots share is walked once.
//!
//! **The decode door** ([`Decoded`]) reads the table a node at a time,
//! reserving nothing from a count the bytes declare, rebuilds each node
//! once — recomputing its sums, of which the bytes carry none — and shares
//! it wherever the table names it. It is read beside the origins the slice
//! read ahead of it ([`Within`]), and holds every ispan of every row to
//! them: a place whose handle the origins do not hold, whose ordinal or
//! width is zero, or whose two numbers pass a machine word between them,
//! and a whole ispan whose origin is not among them, are no fold's and are
//! refused before a node is built of them. It refuses what it cannot mend
//! ([`Refused`]) and mends what it can: a row of whole ispans every one of
//! which fits a place, which is read back as the leaf of places a fold
//! holds them as, each origin looked up and none added; and an unmerged
//! seam, between two ispans in either form, by building the
//! nodes above it again through the tree's builder, each once however many
//! lists and nodes name it, every subtree no such seam lies in kept shared.
//! So reading a table costs its entries, whatever they repeat: a table's
//! lists may hold more ispans than the table has entries for — content-equal
//! nodes are one entry — and neither the read nor the mend walks those ispans.
//! How many ispans a list may hold is capped all the same
//! ([`MAX_LIST_ISPANS`](super::MAX_LIST_ISPANS)): a list of more is refused as
//! it is taken off the table, on the count its root carries, so no table
//! hands the slice a list longer than the writes are held to, and the reads
//! that walk every ispan of a list walk no more than the cap whatever a body
//! names.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::sync::Arc;

use num_traits::Zero;
use serde::de::{DeserializeSeed, Error as _, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use skep_address::Nat;

use super::origins::Origins;
use super::place::{Held, Place, Words};
use super::tree::{Builder, Node, View, MAX, MAX_HEIGHT, MIN};
use super::{i_adjacent, past_cap, IspanList};
use crate::ispan::Ispan;

/// A list as the table form writes it: the id of its root in the table.
///
/// `None` is the empty list, which has no node. An id is a node's place in
/// the table, counted from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Root(Option<u64>);

/// One node as the table writes it.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename = "Node")]
enum Written<'l> {
    /// A leaf of places: its places in V-order, each its origin's handle,
    /// its first ordinal and its width.
    Places(&'l [Place]),
    /// A leaf of whole ispans: its ispans in V-order, each through `Ispan`'s
    /// own form.
    Whole(&'l [Ispan]),
    /// An inner node: the ids of its children in V-order, each written
    /// before it.
    Inner(Vec<u64>),
}

/// Returns the bucket key of a node's content: a hash of what it writes.
///
/// A key finds the nodes a new one may be equal to and decides nothing: the
/// contents are compared in full. Fixed keys, so the buckets are the same
/// on every process, though no byte depends on that.
fn content_key(node: &Written<'_>) -> u64 {
    let mut hasher = DefaultHasher::new();
    match node {
        Written::Places(places) => {
            0u8.hash(&mut hasher);
            places.hash(&mut hasher);
        }
        Written::Whole(ispans) => {
            1u8.hash(&mut hasher);
            ispans.hash(&mut hasher);
        }
        Written::Inner(children) => {
            2u8.hash(&mut hasher);
            children.hash(&mut hasher);
        }
    }
    hasher.finish()
}

/// The table being written: the nodes of every root taken so far, each
/// once, in the order of the canonical walk.
///
/// Built by taking each list of a slice as a [`root`](Writer::root), in the
/// order the slice's form names them, and then serialized as the table: a
/// sequence of nodes. Its `Serialize` and the [`Root`]s it answered are the
/// whole of what a slice writes for its lists.
pub(crate) struct Writer<'l> {
    /// The nodes in the order written: a node's id is its index.
    nodes: Vec<Written<'l>>,
    /// For each node, the node written before it under the same bucket key.
    earlier: Vec<Option<u64>>,
    /// The last node written under each bucket key.
    buckets: HashMap<u64, u64>,
    /// The id of every node met, by its address in memory.
    met: HashMap<*const Node, u64>,
    /// The bucket key of a node's content, asked once of every node the
    /// walk opens.
    bucket: fn(&Written<'_>) -> u64,
}

impl<'l> Writer<'l> {
    /// Returns a table that has taken no root.
    pub(crate) fn new() -> Writer<'l> {
        Writer::keyed_by(content_key)
    }

    /// Returns [`new`](Writer::new) with `bucket` as its bucket key.
    fn keyed_by(bucket: fn(&Written<'_>) -> u64) -> Writer<'l> {
        Writer { nodes: Vec::new(), earlier: Vec::new(), buckets: HashMap::new(), met: HashMap::new(), bucket }
    }

    /// Takes `list` as the next root and returns the id it is written as.
    ///
    /// Every node under the root not yet in the table joins it, children
    /// before their parent and left before right. A node met before by its
    /// address is not opened again, and one whose content equals a node
    /// already written takes that node's id, so the walk opens each node
    /// in memory once and the table holds each distinct content once.
    pub(crate) fn root(&mut self, list: &'l IspanList) -> Root {
        Root(list.root.as_ref().map(|root| self.node(root)))
    }

    /// Returns the id of `node`, writing it and what stands under it where
    /// the table does not hold them.
    fn node(&mut self, node: &'l Arc<Node>) -> u64 {
        let address = Arc::as_ptr(node);
        if let Some(&id) = self.met.get(&address) {
            return id;
        }
        let written = match node.view() {
            View::Places(places) => Written::Places(places),
            View::Ispans(ispans) => Written::Whole(ispans),
            View::Nodes(children) => Written::Inner(children.iter().map(|child| self.node(child)).collect()),
        };
        let key = (self.bucket)(&written);
        let mut candidate = self.buckets.get(&key).copied();
        while let Some(id) = candidate {
            let at = id as usize;
            if self.nodes[at] == written {
                self.met.insert(address, id);
                return id;
            }
            candidate = self.earlier[at];
        }
        let id = self.nodes.len() as u64;
        self.earlier.push(self.buckets.insert(key, id));
        self.nodes.push(written);
        self.met.insert(address, id);
        id
    }
}

/// Writes the table: its nodes in order, as a sequence.
impl Serialize for Writer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.nodes)
    }
}

/// A map in the table form: a map's keys, each beside the value the table
/// form writes for it.
///
/// The keys are the map's own, in its order, and the values stand in that
/// order: what a slice writes where a map of lists stood, each list now the
/// [`Root`] the table answered for it.
pub(crate) struct Keyed<'l, K, T, V> {
    keys: &'l im::OrdMap<K, T>,
    values: Vec<V>,
}

impl<'l, K, T, V> Keyed<'l, K, T, V> {
    /// Returns `keys`' keys, each beside `value` of its entry.
    pub(crate) fn of(keys: &'l im::OrdMap<K, T>, value: impl FnMut(&'l T) -> V) -> Keyed<'l, K, T, V>
    where
        K: Ord,
    {
        Keyed { keys, values: keys.values().map(value).collect() }
    }
}

/// Writes the map: its length, then each key and its value, in key order.
impl<K: Ord + Serialize, T, V: Serialize> Serialize for Keyed<'_, K, T, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.values.len()))?;
        for (key, value) in self.keys.keys().zip(&self.values) {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Why a decode door refused a table, the origins it is read beside, or a
/// place read against them.
///
/// Each is a body no fold wrote and no repair can mend; M2 reads the
/// refusal as a base that will not decode and falls back to an older one.
/// The three doors that read a place or an origin share it: the origins'
/// own (`origins`), this table's, and R's for its recorded spans
/// (`provenance`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A node of no entry: no node is empty.
    EmptyNode,
    /// A node of more than [`MAX`] entries.
    OverfullNode,
    /// A child id at or past its node's own.
    ///
    /// A node is written after its children, so every cycle is one of
    /// these.
    ForwardId,
    /// An inner node whose children stand at two heights.
    UnevenChildren,
    /// A node taller than a list a machine word counts ([`MAX_HEIGHT`]).
    TooDeep,
    /// A node holding more ispans than a machine word counts.
    TooManyIspans,
    /// A root id at or past the table's length.
    RootPastTheTable,
    /// An inner root of one child: a root holds two or more.
    LoneChild,
    /// A node of fewer than [`MIN`] entries that is not a root alone.
    ShortNode,
    /// A list of more ispans than a list may hold
    /// ([`MAX_LIST_ISPANS`](super::MAX_LIST_ISPANS)).
    ///
    /// No write leaves a list longer, so no fold wrote the body: a table
    /// may name such a list in a handful of entries, each node naming one
    /// child many times.
    ListTooLong,
    /// An entry of the origins that is no ispan's origin: not a full element
    /// position less its ordinal.
    NotAnOrigin,
    /// An origin the origins hold twice: a handle names one origin, and an
    /// origin has one handle.
    RepeatedOrigin,
    /// A place whose handle the origins do not hold.
    HandlePastTheOrigins,
    /// Three words that are no place: an ordinal of zero, a width of zero,
    /// or an ordinal and a width whose sum passes a machine word.
    ///
    /// A fold holds an ispan of such numbers whole, or holds no such ispan at
    /// all: no ispan starts at ordinal 0, and none is of no width.
    NotAPlace,
    /// A whole ispan whose origin is not among the origins.
    ///
    /// A fold mints an ispan's origin as it places the ispan, whether the ispan
    /// fits a place or not.
    OriginNotHeld,
    /// A document's recorded spans whose markers do not name its whole
    /// spans each once, in order.
    MarkerAstray,
    /// A whole recorded span that a place holds: the extent of an ispan that
    /// fits one. A fold records it as its place.
    SpanFitsAPlace,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::EmptyNode => "node table: a node holds no entry",
            Refused::OverfullNode => "node table: a node holds more than sixteen entries",
            Refused::ForwardId => "node table: a child id is at or past its node's own",
            Refused::UnevenChildren => "node table: a node's children stand at two heights",
            Refused::TooDeep => "node table: a node is taller than a list a machine word counts",
            Refused::TooManyIspans => "node table: a node holds more ispans than a machine word counts",
            Refused::RootPastTheTable => "node table: a root id is past the table",
            Refused::LoneChild => "node table: a root holds one child",
            Refused::ShortNode => "node table: a node that is not a root holds fewer than eight entries",
            Refused::ListTooLong => "node table: a list holds more ispans than an ispan-list may",
            Refused::NotAnOrigin => "origins: an entry is no ispan's origin",
            Refused::RepeatedOrigin => "origins: an origin stands twice",
            Refused::HandlePastTheOrigins => "place: a handle is past the origins",
            Refused::NotAPlace => "place: an ordinal or a width of zero, or the two past a machine word",
            Refused::OriginNotHeld => "node table: a whole ispan's origin is not among the origins",
            Refused::MarkerAstray => "provenance: a document's markers do not name its whole spans each once, in order",
            Refused::SpanFitsAPlace => "provenance: a whole span is the extent of an ispan that fits a place",
        })
    }
}

impl std::error::Error for Refused {}

/// One node as the decode door reads it: [`Written`]'s form, its entries
/// read through the bounded door.
///
/// A place is read as its three words and nothing more ([`Words`]): it is
/// a place only once [`Decoded::admit`] has held it to the origins.
#[derive(Deserialize)]
#[serde(rename = "Node")]
enum Read {
    Places(#[serde(deserialize_with = "a_nodes_entries")] Vec<Words>),
    Whole(#[serde(deserialize_with = "a_nodes_entries")] Vec<Ispan>),
    Inner(#[serde(deserialize_with = "a_nodes_entries")] Vec<u64>),
}

/// Decodes one node's entries, one at a time, refusing the seventeenth.
///
/// The room is a node's [`MAX`] and never the count the bytes declare, so a
/// count the body does not carry reserves nothing and reads at most one
/// entry past a node's bound before it is refused.
///
/// # Errors
///
/// Returns `D::Error` where an entry does not decode, including where the
/// input runs out before the count its bytes declare, and
/// [`Refused::OverfullNode`] at an entry past `MAX`.
fn a_nodes_entries<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Entries<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a node's entries")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut entries = Vec::with_capacity(MAX);
            while let Some(entry) = seq.next_element()? {
                if entries.len() == MAX {
                    return Err(A::Error::custom(Refused::OverfullNode));
                }
                entries.push(entry);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_seq(Entries(PhantomData))
}

/// One decoded node, and what the door learned of it.
struct Entry {
    node: Arc<Node>,
    /// The ids of the node's children where a seam of the node, or of a
    /// node under it, was read unmerged — none for a leaf — and `None`
    /// where every seam under the node holds.
    unmerged: Option<Box<[u64]>>,
    /// Whether another node names this one as a child.
    child: bool,
    /// Whether a list names this node as its root.
    root: bool,
}

/// The table as decoded: every node rebuilt once, in the order written.
///
/// Reading it is the first half of the door: each node is rebuilt as one
/// `Arc`, its sums recounted, its own seams tested once — between two ispans
/// of a leaf, and between the last ispan of a child and the first of the
/// next — which tests every seam of every list that holds the node, each
/// seam of a list lying inside exactly one node. The second half is the
/// roots: each list is taken by its [`Root`] ([`list`](Decoded::list)),
/// and once every root is taken the nodes are held to the balance rule
/// ([`balanced`](Decoded::balanced)), which only then knows which nodes are
/// roots.
///
/// It is read beside the origins of its slice ([`Within`]) and keeps a
/// handle on them: a row's places are held to them as it is read, a whole
/// ispan's origin looked up in them, and the mend builds through them.
/// Nothing is added to them here.
pub(crate) struct Decoded {
    /// The origins the table's places name: the slice's, read ahead of it.
    origins: Origins,
    nodes: Vec<Entry>,
    /// The trees mended so far, by the place of the node each was read as:
    /// a node holding an unmerged seam is built again once, however many
    /// lists and nodes name it, and every one of them shares the result.
    mended: HashMap<usize, Arc<Node>>,
    /// How many nodes have been built again: the tests' count of the mend's
    /// work.
    #[cfg(test)]
    mends: u64,
}

impl Decoded {
    /// Rebuilds one node as read and adds it to the table.
    ///
    /// # Errors
    ///
    /// In the order the checks run: [`Refused::EmptyNode`]; then, for a
    /// leaf of places, place by place and at the first that breaks one,
    /// [`Refused::HandlePastTheOrigins`] and [`Refused::NotAPlace`]; for a
    /// leaf of whole ispans, [`Refused::OriginNotHeld`] at the first ispan
    /// whose origin the origins do not hold; for an
    /// inner node, child by child and at the first child that breaks one,
    /// [`Refused::ForwardId`], [`Refused::TooDeep`],
    /// [`Refused::UnevenChildren`] and [`Refused::TooManyIspans`]. Each is
    /// judged before the node is built, so no table holds a node taller
    /// than the bound, or a place the origins do not answer for, whether
    /// its read ends in a refusal or not.
    ///
    /// **A row of whole ispans every one of which fits a place is mended**:
    /// a fold holds such ispans as a leaf of places, so the row is read back
    /// as that leaf — each ispan's handle looked up, which the check above
    /// has found — and the list that holds it writes the row a fold's
    /// writes. A row holding one ispan that fits no place stands whole, as
    /// written.
    fn admit(&mut self, read: Read) -> Result<(), Refused> {
        let id = self.nodes.len();
        let (node, unmerged) = match read {
            Read::Places(words) => {
                if words.is_empty() {
                    return Err(Refused::EmptyNode);
                }
                let mut places = Vec::with_capacity(words.len());
                for word in words {
                    places.push(word.admitted(&self.origins)?);
                }
                let unmerged = places.windows(2).any(|pair| pair[0].joins(&pair[1]));
                (Node::of_places(places), unmerged.then(|| Box::from([])))
            }
            Read::Whole(ispans) => {
                if ispans.is_empty() {
                    return Err(Refused::EmptyNode);
                }
                if ispans.iter().any(|ispan| self.origins.handle_of(ispan.i_start.leading()).is_none()) {
                    return Err(Refused::OriginNotHeld);
                }
                let unmerged = ispans.windows(2).any(|pair| i_adjacent(&pair[0], &pair[1].i_start));
                // The leaf in the form its ispans take: of places where
                // every ispan fits one, as a fold holds them.
                let held = ispans.into_iter().map(|ispan| Held::of(ispan, &self.origins)).collect();
                (Node::leaf(held, &self.origins), unmerged.then(|| Box::from([])))
            }
            Read::Inner(ids) => {
                if ids.is_empty() {
                    return Err(Refused::EmptyNode);
                }
                let mut children = Vec::with_capacity(ids.len());
                let mut height = None;
                let mut ispans = 0usize;
                let mut unmerged = false;
                for &child in &ids {
                    let entry = usize::try_from(child)
                        .ok()
                        .filter(|child| *child < id)
                        .and_then(|child| self.nodes.get_mut(child))
                        .ok_or(Refused::ForwardId)?;
                    if entry.node.height() >= MAX_HEIGHT {
                        return Err(Refused::TooDeep);
                    }
                    if *height.get_or_insert(entry.node.height()) != entry.node.height() {
                        return Err(Refused::UnevenChildren);
                    }
                    ispans = ispans.checked_add(entry.node.count()).ok_or(Refused::TooManyIspans)?;
                    unmerged |= entry.unmerged.is_some();
                    entry.child = true;
                    children.push(Arc::clone(&entry.node));
                }
                unmerged |= children.windows(2).any(|pair| match (pair[0].last_ispan(), pair[1].first_ispan()) {
                    (Some(last), Some(first)) => last.joins(&first, &self.origins),
                    _ => false,
                });
                (Node::inner(children), unmerged.then(|| ids.into_boxed_slice()))
            }
        };
        self.nodes.push(Entry { node, unmerged, child: false, root: false });
        Ok(())
    }

    /// Returns the list written as `root`.
    ///
    /// Its tree is the table's own node, shared with every other list and
    /// node that names it, where every seam under it holds, and the node's
    /// mended tree where one does not ([`mended`](Decoded::mended)). Two
    /// roots of one id answer one tree either way.
    ///
    /// **The list cap.** The list answered holds at most
    /// [`MAX_LIST_ISPANS`](super::MAX_LIST_ISPANS) ispans, judged
    /// ([`past_cap`]) on the count its root carries — its mended tree's,
    /// where a seam was mended, the count the list is then held at — so the
    /// judgment reads no ispan and opens no node: a table naming a list of
    /// `2^61` ispans in twenty-one entries is refused for the price of those
    /// entries.
    ///
    /// # Errors
    ///
    /// [`Refused::RootPastTheTable`] where the table holds no such node,
    /// [`Refused::LoneChild`] where the node is an inner node of one child,
    /// and [`Refused::ListTooLong`] where the list holds more ispans than the
    /// cap.
    pub(crate) fn list(&mut self, root: Root) -> Result<IspanList, Refused> {
        let Root(Some(id)) = root else {
            return Ok(IspanList::default());
        };
        let at = usize::try_from(id).ok().filter(|at| *at < self.nodes.len()).ok_or(Refused::RootPastTheTable)?;
        let entry = &mut self.nodes[at];
        if entry.node.children().is_some_and(|children| children.len() < 2) {
            return Err(Refused::LoneChild);
        }
        entry.root = true;
        let list = IspanList { root: self.mended(at) };
        if past_cap(list.ispan_count()).is_some() {
            return Err(Refused::ListTooLong);
        }
        Ok(list)
    }

    /// Returns the tree read as the node at `at`, every seam under it
    /// merged: `None` only for a node that holds no ispan, which no table
    /// admits.
    ///
    /// The table's own node where every seam under it holds. Else a tree
    /// built again through the tree's builder, ONCE for the node however
    /// many lists and nodes name it: the ispans of a leaf holding an unmerged
    /// seam are placed one by one, each merged into the ispan before it; the
    /// children of an inner node are taken in order, each as its own mended
    /// tree, kept whole and tested where it opens. So the nodes on the
    /// paths to the unmerged seams are made anew and every subtree no such
    /// seam lies in is shared still, with every other list that names it.
    ///
    /// What it costs is the nodes that hold a seam, each once, and for each
    /// its entries — never the ispans under them, which a table that names
    /// one child many times may hold in any number.
    fn mended(&mut self, at: usize) -> Option<Arc<Node>> {
        let entry = &self.nodes[at];
        let Some(children) = entry.unmerged.clone() else {
            return Some(Arc::clone(&entry.node));
        };
        if let Some(tree) = self.mended.get(&at) {
            return Some(Arc::clone(tree));
        }
        let node = Arc::clone(&entry.node);
        let origins = self.origins.clone();
        let mut out = Builder::new(&origins);
        match node.view() {
            View::Places(places) => {
                for place in places {
                    out.place(Held::Place(*place), &mut |_| {});
                }
            }
            View::Ispans(ispans) => {
                for ispan in ispans {
                    out.place(Held::of(ispan.clone(), &origins), &mut |_| {});
                }
            }
            View::Nodes(_) => {
                for &child in children.iter() {
                    // Held under the node's own id when it was admitted.
                    if let Some(tree) = self.mended(child as usize) {
                        out.keep(&tree, &Nat::zero(), None, &mut |_| {});
                    }
                }
            }
        }
        let tree = out.finish(&mut |_| {})?;
        #[cfg(test)]
        {
            self.mends += 1;
        }
        self.mended.insert(at, Arc::clone(&tree));
        Some(tree)
    }

    /// Holds every node to the balance rule, once every root is taken.
    ///
    /// A node a list names as its root, and no node names as a child, may
    /// hold fewer than [`MIN`] entries; every other node holds `MIN` or
    /// more. No node holds more than [`MAX`]: the entries' own door refused
    /// it.
    ///
    /// # Errors
    ///
    /// [`Refused::ShortNode`] at the first node that breaks the rule.
    pub(crate) fn balanced(&self) -> Result<(), Refused> {
        let short = |entry: &Entry| (entry.child || !entry.root) && entry.node.len() < MIN;
        if self.nodes.iter().any(short) {
            return Err(Refused::ShortNode);
        }
        Ok(())
    }
}

/// The node table's door, handed the origins its places name.
///
/// The slice reads its origins first and the table after them, beside
/// them: a row's places are held to these origins as the row is read.
pub(crate) struct Within<'o>(pub(crate) &'o Origins);

/// Reads the table a node at a time, reserving nothing by its count.
impl<'de> DeserializeSeed<'de> for Within<'_> {
    type Value = Decoded;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Decoded, D::Error> {
        struct Nodes<'o>(&'o Origins);

        impl<'de> Visitor<'de> for Nodes<'_> {
            type Value = Decoded;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a node table")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut nodes: A) -> Result<Decoded, A::Error> {
                let mut table = Decoded {
                    origins: self.0.clone(),
                    nodes: Vec::new(),
                    mended: HashMap::new(),
                    #[cfg(test)]
                    mends: 0,
                };
                while let Some(read) = nodes.next_element()? {
                    table.admit(read).map_err(A::Error::custom)?;
                }
                Ok(table)
            }
        }

        deserializer.deserialize_seq(Nodes(self.0))
    }
}

/// Drops the nodes last first.
///
/// A node's children were read before it, so dropped in that order each
/// node goes while the table still holds its children, and no drop
/// recurses down a chain of them — whatever the table held when a refusal
/// ended its read.
impl Drop for Decoded {
    fn drop(&mut self) {
        while self.nodes.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests;
