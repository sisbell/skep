//! Collections decoded one entry at a time: the doors of a body's maps,
//! sets and sequences.
//!
//! A store's slice is decoded from a checkpoint body and a record from a
//! journal frame, bytes the decoder does not trust: a checksum and a hash
//! prove they are the bytes that were written, and nothing about whether
//! decoding them is safe. Every collection in them opens with a count, which
//! M2's codec reads as a bare `u64` bounded by nothing, and a visitor that
//! reserves room from that count before it has read one entry — `im`'s own
//! reserve the whole of it, serde's `Vec` up to a mebibyte — asks the heap
//! for what the bytes do not carry: past `isize::MAX` bytes the reservation
//! panics, and short of it the allocator may abort the process, where the
//! decode owed a refusal. So a count the body does not carry — a
//! writer/reader skew reading another field's bytes as this length, or a
//! crafted file — must cost what the body carries and no more.
//!
//! The four doors here read a collection one entry at a time:
//! [`entry_by_entry`] an `im::OrdMap`, [`member_by_member`] an
//! `im::OrdSet`, [`element_by_element`] an `im::Vector`, and [`one_by_one`]
//! a `Vec`. The first three reserve nothing from the count; the `Vec`'s
//! reserves room for the count it is told up to a few elements
//! (`RESERVED`) and no further, so an ordinary sequence is one block of
//! its length and a count the bytes do not carry costs that constant. Each
//! entry is decoded by its own `Deserialize`, door and all, and added as it
//! arrives, so a short body runs out of input and the decode refuses it.
//! The bytes are untouched: each door reads what the collection's own
//! `Serialize` writes, a count and then the entries in order.
//!
//! What bounds a door's loop is the element: each must consume at least one
//! byte, so a count larger than the entries that follow costs at most one
//! pass over the body. An element that decoded from no byte would turn a
//! lying count into an unbounded loop; a field whose elements can is not
//! one to read through these doors.
//!
//! A field names its door, `#[serde(deserialize_with =
//! "skep_address::decode::entry_by_entry")]`, beside the derive that writes
//! it.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// The most elements [`one_by_one`] reserves room for before it has read
/// one: what a declared count can ask of the heap on its own word.
const RESERVED: usize = 32;

/// Decodes an `im::OrdMap` one entry at a time.
///
/// Reserves nothing; each key and value is decoded by its own
/// `Deserialize`, and a repeated key keeps the later value, as `im`'s
/// insert-in-order does.
///
/// # Errors
///
/// Returns `D::Error` where a key or a value does not decode, including
/// where the input runs out before the count its bytes declare.
pub fn entry_by_entry<'de, D, K, V>(deserializer: D) -> Result<im::OrdMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord + Clone,
    V: Deserialize<'de> + Clone,
{
    struct Entries<K, V>(PhantomData<(K, V)>);

    impl<'de, K, V> Visitor<'de> for Entries<K, V>
    where
        K: Deserialize<'de> + Ord + Clone,
        V: Deserialize<'de> + Clone,
    {
        type Value = im::OrdMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
            let mut map = im::OrdMap::new();
            while let Some((key, value)) = entries.next_entry()? {
                map.insert(key, value);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(Entries(PhantomData))
}

/// Decodes an `im::OrdSet` one member at a time.
///
/// Reserves nothing; each member is decoded by its own `Deserialize`, and a
/// member named twice stands once.
///
/// # Errors
///
/// Returns `D::Error` where a member does not decode, including where the
/// input runs out before the count its bytes declare.
pub fn member_by_member<'de, D, T>(deserializer: D) -> Result<im::OrdSet<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Ord + Clone,
{
    struct Members<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de> + Ord + Clone> Visitor<'de> for Members<T> {
        type Value = im::OrdSet<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a set")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut members: A) -> Result<Self::Value, A::Error> {
            let mut set = im::OrdSet::new();
            while let Some(member) = members.next_element()? {
                set.insert(member);
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(Members(PhantomData))
}

/// Decodes an `im::Vector` one element at a time, in order.
///
/// Reserves nothing; each element is decoded by its own `Deserialize`.
///
/// # Errors
///
/// Returns `D::Error` where an element does not decode, including where the
/// input runs out before the count its bytes declare.
pub fn element_by_element<'de, D, T>(deserializer: D) -> Result<im::Vector<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Clone,
{
    struct Elements<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de> + Clone> Visitor<'de> for Elements<T> {
        type Value = im::Vector<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Self::Value, A::Error> {
            let mut vector = im::Vector::new();
            while let Some(element) = elements.next_element()? {
                vector.push_back(element);
            }
            Ok(vector)
        }
    }

    deserializer.deserialize_seq(Elements(PhantomData))
}

/// Decodes a `Vec` one element at a time, in order.
///
/// Reserves room for the declared count up to thirty-two elements
/// (`RESERVED`) and grows past that as the elements arrive, so a sequence
/// that short is one block of exactly its length and what a longer count
/// asks of the heap follows what the bytes carried. Each element is decoded
/// by its own `Deserialize`.
///
/// # Errors
///
/// Returns `D::Error` where an element does not decode, including where the
/// input runs out before the count its bytes declare.
pub fn one_by_one<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Each<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Each<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Self::Value, A::Error> {
            let declared = elements.size_hint().unwrap_or(0);
            let mut read = Vec::with_capacity(declared.min(RESERVED));
            while let Some(element) = elements.next_element()? {
                read.push(element);
            }
            Ok(read)
        }
    }

    deserializer.deserialize_seq(Each(PhantomData))
}
