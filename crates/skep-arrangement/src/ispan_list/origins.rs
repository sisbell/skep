//! The table of origins: each origin a slice's ispans name, held once (§1).
//!
//! An *origin* is an ispan start's leading components, `doc·0·subspace`: a
//! full element position less its ordinal ([`Address::leading`]). A slice
//! holds every origin its ispans name once, here, each under a *handle* — its
//! place in the table, counted from 0 — and an ispan that fits two machine
//! words is held as that handle and the two words (`place`), in a list's
//! leaves and among R's recorded spans alike. The table is one field of
//! the slice ([`M5State`](crate::M5State)): the lists and the relation hold
//! no table of their own and are read beside the one of the state that
//! holds them.
//!
//! **A persistent value.** The table is never changed in place: adding an
//! origin answers a new table that shares every entry of the old one — the
//! origins themselves behind shared pointers, the vector and the index by
//! their own structure — and a table nothing was added to is the very
//! value it came from. So a state made from another shares its table as it
//! shares its lists, a reader on an older snapshot reads the table that
//! snapshot was built with, and nothing here needs a lock.
//!
//! **Only the fold adds an origin**, and in the record stream's own order.
//! A handle is minted the first time a record places an ispan of its origin —
//! the next integer — by the placing arms of the fold
//! ([`Origins::placing`]), which take a record's ispans in the record's
//! order. So a handle's number is its origin's rank among first placements
//! in journal order: a function of the records folded and nothing else, the
//! same on the live path, at a replay and in a state rebuilt at a past
//! position. Every read that must learn whether a list holds an ispan of some
//! origin looks it up ([`Origins::handle_of`]) and takes an absent origin
//! for one no list holds; no read, no staging check and no decode adds one.
//! The two decode doors rebuild a table: the checkpoint's reads the table
//! back as written ([`Origins`]' `Deserialize`), and the ispan-sequence
//! form's places the ispans it reads in the order it reads them.
//!
//! **Nothing is freed, and no handle moves.** An entry stands for as long
//! as its table does. What bounds the table is the origins committed
//! records have placed: one entry for each, and each is a chain M3 already
//! keeps a frontier for and never drops, so the table grows no faster than
//! a map the world holds for good.
//!
//! **A checkpoint writes the table as it stands** ([`Section`]): its origins
//! in handle order, each as a tumbler of its components is written. The
//! order is the stream's, so two
//! writes of one slice are one byte string with nothing renumbered and
//! nothing walked for the table's sake, and a body written after an open is
//! the body written after a replay. The index below is never written: it
//! finds a candidate and decides nothing, an origin being one with another
//! exactly where their components are equal, compared in full.
//!
//! **What a lookup and a mint cost.** A lookup is one fixed-key hash of the
//! origin's components, a search of an ordered map of 64-bit keys, and a
//! comparison in full with each origin under that key — one, but for a
//! collision of the hash. A mint adds the origin, one chunk of the vector
//! and the map's path to the key. Neither grows with the table but by the
//! map's depth: the suite counts one origin compared a lookup at 1, 256
//! and 65,536 origins (`origins/tests.rs`), and the bytes a new origin
//! keeps, which rise by a node of the map for sixty-four times the origins
//! (`tests/it/heap.rs`).

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, LazyLock};

use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use skep_address::written::Sequence;
use skep_address::{ordinal, Address, Nat};

use super::place::{Handle, Held, Place};
use super::table::Refused;
use crate::ispan::Ispan;

#[cfg(test)]
thread_local! {
    /// How many ispans this thread has asked a table to place or to judge:
    /// the tests' count of the lookups an arm of the fold makes.
    pub(crate) static ASKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How many held origins this thread's lookups have compared in full:
    /// the tests' count of what one lookup probes.
    pub(crate) static PROBED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How many origins this thread has written into a section: the tests'
    /// count of what a checkpoint's encode reads of the table.
    pub(crate) static WRITTEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Notes one ispan asked of a table, for the tests' count.
#[inline]
fn asked() {
    #[cfg(test)]
    ASKED.with(|count| count.set(count.get() + 1));
}

/// Notes one held origin compared in full, for the tests' count.
#[inline]
fn probed() {
    #[cfg(test)]
    PROBED.with(|count| count.set(count.get() + 1));
}

/// Notes one origin written into a section, for the tests' count.
#[inline]
fn written() {
    #[cfg(test)]
    WRITTEN.with(|count| count.set(count.get() + 1));
}

/// Returns the bucket key of an origin: a hash of its components.
///
/// A key finds the origins a new one may be equal to and decides nothing:
/// the components are compared in full. Fixed keys, so the buckets are the
/// same on every process, though no byte depends on that.
fn component_key(origin: &[Nat]) -> u64 {
    let mut hasher = DefaultHasher::new();
    origin.hash(&mut hasher);
    hasher.finish()
}

/// The handles minted under one bucket key, in the order minted.
///
/// One, but for a collision of the key: two different origins under one
/// key stand as two handles, each found by its own components.
#[derive(Clone)]
enum Bucket {
    One(Handle),
    Many(Arc<[Handle]>),
}

impl Bucket {
    /// Returns the bucket's handles, in the order minted.
    fn handles(&self) -> &[Handle] {
        match self {
            Bucket::One(handle) => std::slice::from_ref(handle),
            Bucket::Many(handles) => handles,
        }
    }

    /// Returns the bucket with `handle` after the handles it holds.
    fn with(&self, handle: Handle) -> Bucket {
        Bucket::Many(self.handles().iter().copied().chain([handle]).collect())
    }
}

/// What a table holds: the origins by handle, and the index that finds
/// one.
#[derive(Clone)]
struct Table {
    /// Each handle's origin, by handle.
    ///
    /// Behind a shared pointer each: a persistent vector copies the chunk
    /// it appends to wherever another table still holds that chunk,
    /// cloning the chunk's elements, and an element here is a pointer, not
    /// an origin's components.
    entries: im::Vector<Arc<[Nat]>>,
    /// For each bucket key, the handles minted under it.
    index: im::OrdMap<u64, Bucket>,
    /// The bucket key of an origin.
    key: fn(&[Nat]) -> u64,
}

/// The table holding nothing, which every table that has minted nothing
/// is a handle on.
static EMPTY: LazyLock<Arc<Table>> =
    LazyLock::new(|| Arc::new(Table { entries: im::Vector::new(), index: im::OrdMap::new(), key: component_key }));

/// The origins a slice's ispans name, each once, by handle.
///
/// A handle on a persistent value (the module's card): a clone is one more
/// handle, and [`placing`](Origins::placing), the one way an origin is
/// added by a fold, answers a new table and leaves its receiver as it
/// stood.
///
/// **What every entry is**: a full element position less its ordinal —
/// the components of a T4-valid address whose element field is one
/// component, the subspace. A mint takes it from an ispan's start
/// ([`Ispan::admits_start`]) and the decode door checks it
/// ([`Refused::NotAnOrigin`]), so an address built from an entry and an
/// ordinal of 1 or more is a full element position by construction.
#[derive(Clone)]
pub(crate) struct Origins {
    table: Arc<Table>,
}

impl Default for Origins {
    fn default() -> Origins {
        Origins { table: Arc::clone(&EMPTY) }
    }
}

/// Formats the origins in handle order, each as its dotted components.
impl fmt::Debug for Origins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Dotted<'o>(&'o [Nat]);
        impl fmt::Debug for Dotted<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for (at, component) in self.0.iter().enumerate() {
                    if at > 0 {
                        f.write_str(".")?;
                    }
                    write!(f, "{component}")?;
                }
                Ok(())
            }
        }
        f.debug_list().entries(self.table.entries.iter().map(|origin| Dotted(origin))).finish()
    }
}

impl Origins {
    /// Returns how many origins the table holds: one more than its last
    /// handle.
    pub(crate) fn len(&self) -> usize {
        self.table.entries.len()
    }

    /// Returns whether `other` is this very table: one value, held twice.
    ///
    /// A table nothing was added to is the value it was cloned from, so
    /// two states either side of a record that placed no new origin
    /// answer `true`, and two places read beside tables that answer `true`
    /// compare as they stand. `false` says only that the two are not known
    /// to be one: tables of equal content built apart answer it.
    pub(crate) fn same_as(&self, other: &Origins) -> bool {
        Arc::ptr_eq(&self.table, &other.table)
    }

    /// Returns the origin `handle` names, lent: its components.
    ///
    /// # Panics
    ///
    /// Panics where the table holds no such handle. Every place of a list
    /// or a recorded span of a state names a handle of that state's table —
    /// the fold mints the handle before it holds a place of it, and the
    /// decode doors refuse a place past the table — so a miss is a place
    /// read beside another state's table.
    pub(crate) fn origin(&self, handle: Handle) -> &[Nat] {
        usize::try_from(handle)
            .ok()
            .and_then(|at| self.table.entries.get(at))
            .expect("a place names an origin of the table it is read beside")
    }

    /// Returns whether the table holds `handle`.
    pub(crate) fn holds(&self, handle: Handle) -> bool {
        usize::try_from(handle).is_ok_and(|at| at < self.len())
    }

    /// Returns the handle of `origin`, where the table holds it.
    ///
    /// A lookup, which adds nothing: `None` is the answer for an origin no
    /// record has placed an ispan of, and every read takes it for "no list of
    /// this state holds an ispan of it". One hash of the components, one
    /// search of the index, and the origins under the key compared in
    /// full.
    pub(crate) fn handle_of(&self, origin: &[Nat]) -> Option<Handle> {
        asked();
        self.found(origin)
    }

    /// Returns the handle of `origin`, where the table holds it: the
    /// search [`handle_of`](Origins::handle_of) and the mint share.
    fn found(&self, origin: &[Nat]) -> Option<Handle> {
        let bucket = self.table.index.get(&(self.table.key)(origin))?;
        bucket.handles().iter().copied().find(|&handle| {
            probed();
            self.origin(handle) == origin
        })
    }

    /// Returns the handle of `origin`, adding it where the table does not
    /// hold it: the mint.
    ///
    /// Private to this module, and reached only through
    /// [`placing`](Origins::placing) and the section's door, so nothing
    /// outside a fold's placing and a decode adds an origin. A new origin
    /// takes the next integer: the vector's own length, which the vector
    /// adds to by a checked add, widened to the handle's word.
    fn minted(&mut self, origin: &[Nat]) -> Handle {
        if let Some(held) = self.found(origin) {
            return held;
        }
        let table = Arc::make_mut(&mut self.table);
        let handle = table.entries.len() as Handle;
        let key = (table.key)(origin);
        let bucket = table.index.get(&key).map_or(Bucket::One(handle), |bucket| bucket.with(handle));
        table.index.insert(key, bucket);
        table.entries.push_back(Arc::from(origin));
        handle
    }

    /// Returns the table with every origin `ispans` name held, and each ispan
    /// as a list of that table's state holds it: the placing fold's one
    /// lookup an ispan, and the mint.
    ///
    /// The ispans are taken in the order given — a record's own — and an
    /// origin not yet held is minted where its first ispan stands, so the
    /// handles a record mints are numbered by that order and by nothing
    /// else. Each ispan is then a place where it fits two words and whole
    /// where it does not, its origin held either way: an ispan that does not
    /// fit mints its origin too, so every ispan a list holds names an origin
    /// of its state's table, and a part later cut from a wide ispan is
    /// placed by a lookup alone ([`Held::of`]).
    ///
    /// An ispan whose origin is the one the ispan before it named is placed on
    /// one comparison of the two starts' leading components, with no
    /// search: a record's ispans mostly share an origin. Where no origin is
    /// new the table answered is the receiver itself
    /// ([`same_as`](Origins::same_as)).
    ///
    /// It is what the four placing arms of the fold call, what the
    /// ispan-sequence form's decode calls for the ispans it reads, and what a
    /// suite that holds lists and no state builds them through. Nothing
    /// else adds an origin.
    #[must_use = "placing returns the table the ispans are placed in; the receiver is untouched"]
    pub(crate) fn placing<'r>(&self, ispans: impl IntoIterator<Item = &'r Ispan>) -> (Origins, Vec<Held>) {
        let mut table = self.clone();
        // The origin the last ispan named, and its handle.
        let mut last: Option<(&'r [Nat], Handle)> = None;
        let placed = ispans
            .into_iter()
            .map(|ispan| {
                asked();
                let origin = ispan.i_start.leading();
                let handle = match last {
                    Some((same, handle)) if same == origin => handle,
                    _ => {
                        let handle = table.minted(origin);
                        last = Some((origin, handle));
                        handle
                    }
                };
                match Place::fitting(handle, ordinal(ispan.i_start.tumbler()), &ispan.width) {
                    Some(place) => Held::Place(place),
                    None => Held::Whole(ispan.clone()),
                }
            })
            .collect();
        (table, placed)
    }

    /// Returns the table as a checkpoint writes it.
    pub(crate) fn section(&self) -> Section<'_> {
        Section(self)
    }

    /// Takes `origin` as the next handle, as the section's door reads the
    /// table back.
    ///
    /// # Errors
    ///
    /// [`Refused::NotAnOrigin`] where `origin` is no full element position
    /// less its ordinal — its element field is not exactly one component —
    /// and [`Refused::RepeatedOrigin`] where the table holds it already.
    fn adopt(&mut self, origin: &Address) -> Result<Handle, Refused> {
        if origin.element_field().map(<[Nat]>::len) != Some(1) {
            return Err(Refused::NotAnOrigin);
        }
        let components: Vec<Nat> = origin.tumbler().iter().cloned().collect();
        let before = self.len();
        let handle = self.minted(&components);
        if self.len() == before {
            return Err(Refused::RepeatedOrigin);
        }
        Ok(handle)
    }
}

/// The table as a checkpoint writes it: a sequence of its origins in
/// handle order, each as its address writes itself.
///
/// The section leads the slice's checkpoint form, ahead of the node table
/// whose leaves name its handles. An origin's components are an address's —
/// a subspace base — and are written as M1 writes an address, through the
/// one form M1 has for a component sequence (`skep_address::written`'s
/// `Sequence`): the count of components and then each, the bytes the same
/// components write as a tumbler. The door below reads each back as an
/// address, so the write and the read are one spelling's two halves.
pub(crate) struct Section<'o>(&'o Origins);

/// Writes the origins in handle order, each as its component sequence.
///
/// # Panics
///
/// Panics where the table holds an origin of no component, which neither a
/// mint nor the door admits: an origin is a full element position less its
/// ordinal ([`Origins`]' card).
impl Serialize for Section<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.table.entries.iter().map(|origin| {
            written();
            Sequence::new(origin).expect("an origin holds an ispan start's components but its ordinal: never none")
        }))
    }
}

/// Reads the table back from its section, an origin at a time.
///
/// The decode door of the table: each entry is decoded as an address,
/// through M1's own door, and taken as the next handle, so the table read
/// holds the origins written under the handles they were written at.
/// Nothing is reserved by the count the bytes declare — an origin is added
/// as it arrives, and a count the body does not carry runs out of input —
/// and no origin is added that the bytes do not carry.
///
/// What the door cannot see is whether the origins stand in the order a
/// fold minted them: a body whose section is ordered otherwise decodes to
/// a slice equal to the one a fold builds, as a table whose tree is
/// grouped otherwise does (`table`), and writes other bytes.
///
/// # Errors
///
/// Returns `D::Error` where an entry does not decode as an address,
/// including where the input runs out before the count its bytes declare;
/// [`Refused::NotAnOrigin`] at an entry no ispan's start could have; and
/// [`Refused::RepeatedOrigin`] at an origin the section holds twice.
impl<'de> Deserialize<'de> for Origins {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Origins, D::Error> {
        struct InOrder;

        impl<'de> Visitor<'de> for InOrder {
            type Value = Origins;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the origins a slice's ispans name")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut origins: A) -> Result<Origins, A::Error> {
                let mut table = Origins::default();
                while let Some(origin) = origins.next_element::<Address>()? {
                    table.adopt(&origin).map_err(A::Error::custom)?;
                }
                Ok(table)
            }
        }

        deserializer.deserialize_seq(InOrder)
    }
}

/// What the suites read of a table, and the seam they collide its keys by.
#[cfg(test)]
impl Origins {
    /// Returns an empty table whose bucket key is `key`.
    ///
    /// For the suites that hold two different origins under one key.
    pub(crate) fn keyed_by(key: fn(&[Nat]) -> u64) -> Origins {
        Origins { table: Arc::new(Table { entries: im::Vector::new(), index: im::OrdMap::new(), key }) }
    }

    /// Returns the table's origins in handle order, each as its
    /// components.
    pub(crate) fn listed(&self) -> Vec<Vec<Nat>> {
        self.table.entries.iter().map(|origin| origin.to_vec()).collect()
    }

    /// Returns how many of this table's origins `other` holds by the same
    /// pointer, under the same handle.
    pub(crate) fn shared_with(&self, other: &Origins) -> usize {
        self.table.entries.iter().zip(other.table.entries.iter()).filter(|(mine, theirs)| Arc::ptr_eq(mine, theirs)).count()
    }
}

#[cfg(test)]
mod tests;
