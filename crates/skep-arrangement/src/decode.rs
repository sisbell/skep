//! The slice's collections decoded entry by entry.
//!
//! The two doors are [`entry_by_entry`] and [`element_by_element`]: an
//! `im::OrdMap` or `im::Vector` read one entry at a time, reserving nothing
//! from the count its bytes declare.
//!
//! M2 decodes [`M5State`](crate::M5State) from a checkpoint body, bytes it
//! does not trust (its hostile-input obligation on `WorldState`): the header's
//! checksum and hash prove the bytes are the ones that were written, and
//! nothing about whether decoding them is safe, and its load refuses a body
//! that will not decode and falls back to an older base. `im`'s own visitors
//! reserve room for the count a collection's bytes declare before they have
//! read one entry, and M2's codec reads that count as a bare `u64` bounded by
//! nothing. So a count the body does not carry — a writer/reader skew reading
//! another field's bytes as this length, or a crafted file — makes that
//! reservation panic past `isize::MAX` bytes and, short of it, abort the
//! process on a count the allocator cannot grant: where the load must refuse,
//! the process dies, and dies again at every open of that checkpoint.
//! Inserting each entry as it arrives reserves nothing the bytes have not
//! carried, so a short body runs out of input and the decode refuses it. M4's
//! content map decodes entry by entry for the same reason, and parts from
//! this door at a repeated key (below).
//!
//! The decode is otherwise `im`'s own. The bytes are the ones `im`'s
//! `Serialize` writes — a count, then the entries in order — so the encoding
//! is untouched; each entry is decoded by its own `Deserialize`, door and all
//! (a key re-enters M1's `Address` door, a run [`Run::new`](crate::Run::new),
//! a span T12); a map's later entry under a repeated key replaces the
//! earlier, as `im`'s insert-in-order does (M4's door refuses a body naming
//! one key twice instead, leaving no tie to break); and nothing `im`'s
//! visitor admits is refused. What bounds the loop is the *element*: each
//! must consume at least one byte, so a count larger than the entries that
//! follow costs at most one pass over the body. Every element the slice holds
//! does — an address, a run, a span, a natural, the shot terms and a
//! document's recorded spans each open with a count of their own, a node of
//! the run-lists' table with its kind and a list's root with its presence —
//! and an element that decoded from zero bytes would turn a lying
//! count into an unbounded loop (M2's obligation states that hazard on
//! `Record`).
//!
//! Every map and vector the slice decodes comes through here: `M5State`'s
//! maps, in its checkpoint form and in its run-sequence form, and R's maps
//! and each document's spans — its places and the spans held whole beside
//! them — behind their shadows. A run-list and the origins its places name
//! come through neither door and are read by the same rule: the origins
//! that lead the checkpoint form an origin at a time
//! (`run_list/origins.rs`), the node table a node at a time, each node a
//! place, a run or a child id at a time (`run_list/table.rs`), and a list
//! written as its run sequence a run at a time (`run_list.rs`'s
//! `RunsRead`).
//! `the_slice_decodes_or_refuses_whatever_count_its_bytes_declare`
//! (`state/tests.rs`) writes `u64::MAX` over every eight bytes of a slice
//! holding all of them, so a collection decoded by `im`'s own visitor — a
//! field added without its door — fails there;
//! `a_count_the_body_does_not_carry_reserves_nothing`
//! (`run_list/table/tests.rs`) holds the table's door to the same sweep,
//! and
//! `the_door_refuses_an_origin_no_fold_minted_and_reserves_nothing_by_a_count`
//! (`run_list/origins/tests.rs`) the origins'.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// Decodes an `im::OrdMap` one entry at a time.
///
/// It is the door every map the slice holds decodes through, named in its
/// field's `#[serde(deserialize_with = …)]`. Reserves nothing; each key and
/// value is decoded by its own `Deserialize`, and a repeated key keeps the
/// later value.
///
/// # Errors
///
/// Returns `D::Error` where a key or a value does not decode, including
/// where the input runs out before the count its bytes declare.
pub(crate) fn entry_by_entry<'de, D, K, V>(deserializer: D) -> Result<im::OrdMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord + Clone,
    V: Deserialize<'de> + Clone,
{
    struct MapVisitor<K, V>(PhantomData<(K, V)>);

    impl<'de, K, V> Visitor<'de> for MapVisitor<K, V>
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

    deserializer.deserialize_map(MapVisitor(PhantomData))
}

/// Decodes an `im::Vector` one element at a time, in order.
///
/// It is the door every vector the slice holds decodes through, as
/// [`entry_by_entry`] is every map's. Reserves nothing; each element is
/// decoded by its own `Deserialize`.
///
/// # Errors
///
/// Returns `D::Error` where an element does not decode, including where the
/// input runs out before the count its bytes declare.
pub(crate) fn element_by_element<'de, D, T>(deserializer: D) -> Result<im::Vector<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Clone,
{
    struct SeqVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de> + Clone> Visitor<'de> for SeqVisitor<T> {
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

    deserializer.deserialize_seq(SeqVisitor(PhantomData))
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    /// A map and a vector behind the two doors, as the slice's types hold them.
    ///
    /// Each is written by `im`'s own `Serialize`.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Held {
        #[serde(deserialize_with = "entry_by_entry")]
        map: im::OrdMap<u32, u64>,
        #[serde(deserialize_with = "element_by_element")]
        vector: im::Vector<u64>,
    }

    /// Returns `bytes` decoded as a `Held`, the panic caught.
    ///
    /// `None` where the decode panicked — as a reservation sized by a count
    /// the bytes do not carry does once it passes `isize::MAX` bytes.
    fn decoded(bytes: &[u8]) -> Option<bincode::Result<Held>> {
        std::panic::catch_unwind(|| bincode::deserialize::<Held>(bytes)).ok()
    }

    #[test]
    fn each_door_decodes_what_im_writes_and_refuses_a_count_its_bytes_do_not_carry() {
        // The doors are `im`'s decode without the reservation: what `im`'s
        // `Serialize` writes comes back as the collections that wrote it; a
        // map naming one key twice keeps the later value, as `im`'s own
        // visitor does; and a count of `u64::MAX` at either door is refused
        // where the input runs out, never reserved for. A count is eight
        // bytes, as M2's codec writes it: the map's opens the body, and the
        // vector's follows the map's three entries of twelve bytes each.
        let held = Held {
            map: im::OrdMap::from(vec![(3u32, 30u64), (1, 10), (2, 20)]),
            vector: im::Vector::from(vec![7, 8, 9]),
        };
        let bytes = bincode::serialize(&held).expect("the collections serialize");
        assert_eq!(
            decoded(&bytes).expect("no panic").expect("they decode"),
            held
        );
        // A map's bytes are its pairs' bytes: one naming key 1 twice.
        let mut repeated =
            bincode::serialize(&vec![(1u32, 10u64), (1, 11)]).expect("the pairs serialize");
        repeated.extend(bincode::serialize(&held.vector).expect("the vector serializes"));
        let later = decoded(&repeated)
            .expect("no panic")
            .expect("a repeated key decodes");
        assert_eq!(later.map, im::OrdMap::unit(1, 11), "the later value stands");
        let vector_count_at = 8 + 3 * (4 + 8);
        assert_eq!(
            bytes[vector_count_at..vector_count_at + 8],
            3u64.to_le_bytes(),
            "the premise: the vector's count follows the map's entries"
        );
        for (door, at) in [("the map's", 0), ("the vector's", vector_count_at)] {
            let mut lying = bytes.clone();
            lying[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            let outcome = decoded(&lying).unwrap_or_else(|| {
                panic!(
                    "{door} count of u64::MAX panicked the decode: a reservation sized by a \
                     count the bytes do not carry"
                )
            });
            assert!(outcome.is_err(), "{door} count of u64::MAX decoded");
        }
    }
}
