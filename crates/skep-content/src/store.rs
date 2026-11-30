//! §A/§B and the pure half of §C — the slice, its records and its steps.
//!
//! That is the slice and its serialized form, the two records, the two
//! folds, the two point queries, the one run read, the two line reads and
//! the one enumeration, and the two composable write steps. The line-break
//! counts the slice keeps beside its entries are `lines`'.

// The line-break counts: what a line break is, the two derived maps, and the
// count each fold and the decode take of an entry.
mod lines;

use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use skep_address::{ordinal, shift, Address, Nat, Tumbler};

use crate::error::ContentError;
use crate::routing::debug_assert_content_address_routing;
use crate::value::Val;

use lines::Lines;

/// M4's authoritative folded slice: `dom(C) ↦ Val` (§A; §Core data model).
///
/// It is the only state M4 owns. The journal of [`ContentWrite`] and
/// [`ContentStretch`] records (held by M2) is ground truth; this map is its
/// fold, and the whole of what a checkpoint carries of the slice. An entry
/// holds one value, or one stretch — N consecutive single-byte values
/// written by one insert, held under the first's address; a read inside a
/// stretch finds the entry just below the address and indexes into its
/// bytes, so every address still answers by itself.
///
/// Beside the map the slice keeps its line-break counts (`lines`): for each
/// entry that holds a line break — a position whose value is the single
/// byte `0x0A` — the entry's own count and its chain's running sum. They are
/// derived from the map and never serialized: each fold counts the entry it
/// adds, and the decode counts every entry of the map it has read, so a
/// decoded slice equals the folded one, the engine's `rebuild_derived` is
/// identity for M4, and no checkpoint or journal byte states a count the
/// content beside it could contradict.
///
/// Two invariants are kept of the keys, each at a named gate — the first of
/// every key, the second of every key a correct caller stages:
///
/// * **T4-valid** (ASN-0093 StoreT4Validity, one premise of SD) — every key
///   is an `Address`, held as one, so the walk lends it as one and no reader
///   validates a key again. Gates: [`stage_write`] and [`stage_stretch`],
///   which take an `Address` on every build, so nothing a build journals or
///   checkpoints holds a key the decode door refuses; and the decode paths, a
///   record's and a slice's, which decode each address through M1's
///   `Address` door (`validate`), so a journal frame or a checkpoint body
///   carrying any other key is refused, never folded.
/// * **A content-subspace element address** (ASN-0093 C1 and L0 — M4's half
///   of SD, `dom(C) ∩ dom(L) = ∅`). Gate: the two stage doors, whose caller
///   owes it — M3 mints only such addresses for content, and M5 hands only
///   those to the doors — and whose routing assertion checks it in debug
///   builds; release trusts it and stages a violator as given. The decode
///   paths take it on journal and checkpoint integrity: a release build can
///   journal what its stage door did not check, and a decode that refused it
///   would leave that build unable to replay its own journal. So no reader of
///   the keys may assume it: a key a release build staged past its caller's
///   routing bug, or one decoded from a body no build serialized, may be
///   T4-valid at any level and in any subspace; the walk and a record lend
///   each as it was admitted, and a key's `document_of` and `subspace` are
///   answers its reader handles, never ones it unwraps.
///
/// Cheap to keep many of: `clone` is O(1), and the two folds,
/// [`apply_write`](ContentStore::apply_write) and
/// [`apply_stretch`](ContentStore::apply_stretch), cost O(log n) in the size
/// of the slice, however long the addresses already stored, and for a
/// stretch one pass over its bytes, which counts their line breaks — a pass
/// that runs twice where M2 folds a composite's records twice. An entry that
/// holds a line break, folded below others of its chain that hold one, also
/// moves each of those, one O(log n) step apiece: none on a chain minted in
/// order. Each fold returns a new slice that shares everything the write
/// left alone with the old one, which stays as it was; so a snapshot pinning
/// an old `World` costs next to nothing. Its serialized form is canonical, a
/// function of the contents alone (`in_tumbler_order` below, the field's
/// emitting half, says who reads it).
///
/// Equality is the contents': two slices are equal exactly when they store
/// the same entries, since the counts are a function of the map.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoreShadow")]
pub struct ContentStore {
    // A persistent ordered map — `im::OrdMap`, a B-tree in its keys' `Tumbler`
    // order — not `im::HashMap`. The writes are single inserts, O(log n) here
    // against the HAMT's O(log₃₂ n), and the point queries and the run read
    // stand on the key order: they find the greatest key at or below an
    // address (`at_or_below`, the one primitive) and index into the stretch
    // they find there, so a stretch's interior addresses are never
    // materialized as keys. No prefix scan is built on it (the allocator's
    // max-under-prefix reads M3's own frontier, never M4: Conflicts #3), and
    // `ContentStore::iter`, the one enumeration, promises no order. The order
    // also serves the checkpoint: a whole-store reader that needs every entry
    // in `Tumbler` order at every cadence crossing (the canonical bytes,
    // `in_tumbler_order` below), which the ordered map's walk gives for free
    // where a hash map's would have to be collected and sorted at every
    // checkpoint. Its serde form is this crate's, never `im`'s:
    // `in_tumbler_order` emits it, named in the attribute below, and
    // `entry_by_entry` decodes it, named on `StoreShadow`'s field.
    #[serde(serialize_with = "in_tumbler_order")]
    map: im::OrdMap<Key, Stored>,
    // The line-break counts of `map`'s entries: a function of the map, kept
    // so by the one step that adds an entry (`with`) and by the decode
    // (`StoreShadow`), and skipped by the serializer, so it occupies no byte
    // of a checkpoint and the slice serializes as its map alone.
    #[serde(skip)]
    lines: Lines,
}

/// `ContentStore { map: {..} }`: the entries, never the counts.
///
/// Each entry renders as its address and its kind and length, never a byte.
/// The line-break counts are a function of the entries shown, and render
/// nothing.
impl fmt::Debug for ContentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentStore").field("map", &self.map).finish()
    }
}

/// The decode path of [`ContentStore`]: its serde `from` shadow.
///
/// It reads exactly what a `ContentStore` writes — the one field, `map`,
/// through [`entry_by_entry`] — and the slice is then built from the map it
/// decoded: the line-break counts are counted from the entries, never read.
/// So every refusal of a body is `entry_by_entry`'s, and a body it admits
/// decodes to the slice a fold of its entries builds (SP-19: the count
/// reads what the decode has admitted, and refuses and panics on nothing).
#[derive(Deserialize)]
#[serde(rename = "ContentStore")]
struct StoreShadow {
    #[serde(deserialize_with = "entry_by_entry")]
    map: im::OrdMap<Key, Stored>,
}

impl From<StoreShadow> for ContentStore {
    /// Builds the slice of a decoded map, counting its line breaks.
    ///
    /// The entries are counted in the map's own order, each chain from its
    /// lowest key up, so no count moves an entry counted before it: one pass
    /// over the bytes, and O(log n) for each entry that holds a line break,
    /// whatever order the body's entries arrived in.
    fn from(shadow: StoreShadow) -> ContentStore {
        let mut lines = Lines::default();
        for (key, stored) in &shadow.map {
            lines.count(key, stored);
        }
        ContentStore { map: shadow.map, lines }
    }
}

/// An address as this crate holds it in memory.
///
/// It is the key of the slice's map, and the address a record carries. It
/// holds the [`Address`] a write door was handed or a decode door admitted,
/// whole, so every key keeps the T4 validity it was admitted with
/// ([`ContentStore`]'s first key invariant), and the walk lends it as that
/// `Address`, never as a tumbler for its reader to validate again. A
/// stretch's key is its first address; the addresses inside it are reached
/// by the ordinal arithmetic every reader of a run already owns (`shift`),
/// and an address inside a stretch is T4-valid by the argument M5's
/// `Ispan::addr_at` makes: an ordinal shift of a valid element address is
/// valid by construction.
///
/// Behind an `Arc`, as each value's bytes are: a write copies the tree nodes
/// on its path, up to 64 entries each, and a copy clones one `Arc` per address
/// where an owned address would be cloned component by component — a cost
/// set by the longest addresses stored near the write, which an INSERT
/// multiplies by its entry count under M2's applier lock and every replay
/// pays again. The stage doors move the address they are handed into the
/// record's `Arc`, and the folds put the record's `Arc` into the map — on
/// commit and on every replay — so neither staging a record nor folding it
/// clones its address component by component.
///
/// Ordered and compared as its `Address`, which orders as its tumbler, and
/// borrowed as that tumbler, so the point queries take a `&Tumbler`; shown and
/// serialized as the tumbler too — `Debug` as `Tumbler([..])`, the bytes the
/// bare tumbler an `Address` journals as — and decoded only through M1's
/// `Address` door (`validate`). So an address has one codec in this crate,
/// the records' and the slice's alike.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key(Arc<Address>);

impl Key {
    /// Returns the key's tumbler: the form the map is ordered and probed by.
    fn tumbler(&self) -> &Tumbler {
        self.0.tumbler()
    }
}

impl Borrow<Tumbler> for Key {
    fn borrow(&self) -> &Tumbler {
        self.0.tumbler()
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0.tumbler(), f)
    }
}

impl Serialize for Key {
    // The tumbler itself: `Address`'s own form is the same bytes, reached
    // through a clone of the address.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.tumbler().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Key, D::Error> {
        Address::deserialize(deserializer).map(|addr| Key(Arc::new(addr)))
    }
}

/// What one map entry holds at its key: one value or one stretch.
///
/// The value is an atom, or any value a `ContentWrite` wrote; the stretch is
/// N consecutive single-byte values, the value at `key ⊕ k` being
/// `bytes[k]`. Variant order is checkpoint format (bincode writes the
/// index): Value = 0, Stretch = 1; a variant is appended, never inserted.
///
/// Crate-private: every read that lends content — `value_at`, `pieces` and
/// `iter` — lends an entry or a part of one as the one borrowed [`Piece`], so
/// no crate but this one names the map's value. A one-byte `Value` is a shape
/// this build never writes (every one-byte value the codec hands in joins a
/// stretch, a stretch of one included, and the shot's re-insert takes a
/// one-byte value into its pending byte-run) yet reads: a board whose journal
/// holds per-byte `ContentWrite` frames — the form a build without stretches
/// writes — folds them into one-byte values, which each read that lends
/// content serves by the `Value` arm with no second branch, and whose byte
/// the line-break counts take as they take a stretch's (`lines`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Stored {
    Value(Val),
    Stretch(Arc<[u8]>),
}

impl Stored {
    /// Returns the number of addresses the entry holds.
    ///
    /// That is one for a value, the byte count for a stretch.
    fn width(&self) -> usize {
        match self {
            Stored::Value(_) => 1,
            Stored::Stretch(bytes) => bytes.len(),
        }
    }

    /// Returns the first address past the entry keyed `key`: `key ⊕ width`.
    ///
    /// It is the exclusive end of the entry's reach, which the entry has no
    /// claim about.
    fn reach(&self, key: &Tumbler) -> Tumbler {
        shift(key, &Nat::from(self.width()))
    }

    /// Returns whether the entry keyed `key` covers `t`.
    ///
    /// This is the definition of "inside a stretch": the key itself, or for a
    /// stretch of N any tumbler `t` with `key ≤ t < key ⊕ N` by tumbler
    /// order, whatever `t`'s length or chain (tumbler-interval containment,
    /// the shape M5's `IspanList::holds` gives the same question of a run). A
    /// value covers its own key alone.
    fn covers(&self, key: &Tumbler, t: &Tumbler) -> bool {
        key == t || (matches!(self, Stored::Stretch(_)) && key < t && *t < self.reach(key))
    }

    /// Returns the entry lent whole as a [`Piece`].
    fn piece(&self) -> Piece<'_> {
        match self {
            Stored::Value(v) => Piece::Value(v),
            Stored::Stretch(bytes) => Piece::Bytes(bytes),
        }
    }
}

/// `Value(3 bytes)` or `Stretch(3 bytes)`: the kind and the length.
///
/// It never shows a byte; the slice's `Debug` renders each entry through
/// this.
impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stored::Value(v) => write!(f, "Value({v:?})"),
            Stored::Stretch(bytes) => write!(f, "Stretch({} bytes)", bytes.len()),
        }
    }
}

/// Returns whether `t` lies on the chain of `key`.
///
/// That is equal component counts, every component but the last equal — the
/// test that keeps a stretch from answering for the next document's
/// addresses, O(#components) compares.
fn same_chain(key: &Tumbler, t: &Tumbler) -> bool {
    key.len() == t.len() && key.iter().zip(t.iter()).take(key.len() - 1).all(|(a, b)| a == b)
}

/// Returns the offset of `t` inside the stretch of `len` bytes keyed `key`.
///
/// It answers where `t` is on the stretch's chain at or past its key and
/// short of its reach — the point read inside a stretch:
/// `ordinal(t) − ordinal(key)`, an index into the bytes. `None` for a
/// tumbler off the chain (another chain's address whose predecessor is this
/// stretch, or a longer tumbler inside its reach), short of its key, or past
/// its bytes.
fn offset_in(key: &Tumbler, len: usize, t: &Tumbler) -> Option<usize> {
    if !same_chain(key, t) || ordinal(t) < ordinal(key) {
        return None;
    }
    let k = usize::try_from(ordinal(t) - ordinal(key)).ok()?;
    (k < len).then_some(k)
}

/// Emits the `map` field's serde form: a serde map with its length.
///
/// Its entries come in the map's own walk — `Tumbler` order, the map being
/// ordered by its key's `Ord` — so the bytes are a function of the contents
/// alone, and one slice serialized twice, on two processes or two machines,
/// yields one byte string that M2's checkpoint header can commit to by hash.
/// Each entry is its key, the bare tumbler, then its `Stored` — the
/// variant's index as a `u32` tag, then the value's or the stretch's bytes
/// as their length and the raw bytes. Spelled by this crate rather than left
/// to `im`'s own impl, because the form is a format (below) and what a
/// dependency emits is its choice; the struct around the field is the
/// derive's, as every store slice's is, which emits this one field and
/// skips the line-break counts beside it; and the decoding half is
/// [`entry_by_entry`]. Cost: the O(n) walk the checkpoint already pays, and
/// no sort.
///
/// **The form is a format**, read by three collaborators that no compiler
/// check ties to it. M2's checkpoint hashes it (above), and decodes it from
/// bytes it does not trust — so the map's key and value types stay free of
/// recursion and of sequence elements that decode from zero bytes (M2's
/// hostile-input obligation on `WorldState`, which `Key`, decoded as a
/// tumbler, and `Stored` meet), the map's own declared count is never
/// trusted with a reservation, and a body naming one address twice, or
/// holding a key inside a stretch's reach, is refused, so the bytes a hash
/// commits to never leave a decoder a tie to break ([`entry_by_entry`]). The
/// engine's `World` lays these bytes down as one slice of its checkpoint
/// layout, so a change to them — a serialized field added to or removed
/// from [`ContentStore`], an entry encoded differently — owes the engine's
/// `WORLD_FORMAT` bump; the engine's pin
/// (`each_slice_serializes_the_fields_the_format_count_names`) sees only the
/// top-level field set, `map`, and a change beneath it owes the bump by hand
/// — or, where no served board exists, the no-stamp exception the engine's
/// `WORLD_FORMAT` doc records. And the engine's world dump renders the form
/// as M4's authoritative section, where the daemon's per-reader `/dump`
/// keeps or drops each `map` entry by its key's document — a stretch's first
/// address, whose document, for an element address, is every byte's
/// document; a serialized field added to [`ContentStore`] would reach every
/// reader class whole, which
/// `every_entry_at_each_level_of_the_tree_is_reduced_or_kept_by_name`
/// refuses until the engine's filter is given a disposition for it. A field
/// the serializer skips, as it skips the line-break counts, moves none of
/// these bytes and reaches none of the three readers. This crate's suite
/// pins the bytes themselves
/// (`the_slice_serializes_as_its_map_alone_in_tumbler_order`), so a change
/// to them fails here first. The field's serialized name is the derive's,
/// its Rust name, which bincode never emits: a rename of `map` leaves the
/// bytes alone and unhooks the dump filter's path, which ends in that name;
/// only the engine's tests that name the field see it.
///
/// # Errors
///
/// The serializer's own error, where it refuses the map or an entry.
fn in_tumbler_order<S: serde::Serializer>(
    map: &im::OrdMap<Key, Stored>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_map(map.iter())
}

/// Decodes the content map one entry at a time.
///
/// It is the decoding half of [`ContentStore`]'s serde form, beside
/// [`in_tumbler_order`]: the one field of `StoreShadow`, which builds the
/// slice, its line-break counts included, from the map this returns. `im`'s
/// own map visitor reserves room for the entry
/// count the bytes declare before it has read one entry, and a checkpoint
/// body is bytes M2 does not trust: a count they do not carry — a
/// writer/reader skew reading another slice's bytes as this length, or a
/// crafted file — makes that reservation panic or abort the process, where
/// M2's load must refuse the base and fall back. Inserting each entry as it
/// arrives reserves nothing the bytes have not carried, so a short body runs
/// out of input and the decode refuses it; each key re-enters M1's `Address`
/// door (`validate`), so a body carrying a key no stage door could have
/// staged is refused the same way ([`ContentStore`]'s first key invariant;
/// the second, a key's routing, it admits as given); it takes the entries in
/// whatever order they arrive; and it refuses a body naming one address
/// twice. No build serializes one — its encoder walks a map whose keys are
/// unique — and admitting one would mean choosing which value stands:
/// `OrdMap::insert` keeps the later, where the fold keeps the one already
/// stored (S0(b)). Refusing it leaves no tie to break, so every body this
/// decode admits names one state, whatever order its entries take.
/// Addresses are compared as decoded, and a component's digits decode to
/// one number however they are spelled, so two spellings of one address are
/// one address. The refusal names no address: a key can be as long as the
/// body that carries it, and M2 keeps a refused base's reason.
///
/// Then one ordered pass over the finished map checks every consecutive pair
/// of entries by tumbler order: where an entry is a stretch of N bytes, the
/// next key must be at or past `key ⊕ N` — so a body in which any key lies
/// inside a stretch's reach, whatever that key's chain or length, or in
/// which a stretch overlaps its neighbour, is refused ("a content stretch
/// overlapping its neighbour") — and a stretch of zero bytes is refused
/// wherever it stands. Linear after the inserts, no sort. A release build's
/// fold refuses the same shapes by dropping the record (the stored entry
/// wins); the decoder refuses them by position — a checkpoint body skipped
/// as a base.
///
/// # Errors
///
/// Several of these refusals can hold of one body, and the first fault met
/// in reading order speaks, ahead of any the ordered pass would find. Within
/// an entry, the key is read first and refused at M1's `Address` door, then
/// the value, and only then is the key checked against the entries before
/// it; across entries, the earlier entry's fault speaks; and a declared count
/// the body does not carry is no fault of its own — the body is refused where
/// it runs out, after any fault the entries before that point hold. The
/// ordered pass runs last, so it names a fault only when every entry decoded,
/// and then the first in tumbler order. So the reason M2 keeps for a refused
/// base names the earliest fault met in reading order, or, where reading
/// meets none, the ordered pass's first.
fn entry_by_entry<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<im::OrdMap<Key, Stored>, D::Error> {
    use serde::de::{Error, MapAccess, Visitor};

    struct MapVisitor;

    impl<'de> Visitor<'de> for MapVisitor {
        type Value = im::OrdMap<Key, Stored>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map from content address to value or stretch")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
            let mut map = im::OrdMap::new();
            while let Some((key, stored)) = entries.next_entry::<Key, Stored>()? {
                if map.insert(key, stored).is_some() {
                    return Err(Error::custom("a content address named twice in one slice"));
                }
            }
            // The ordered pass: each entry against the one after it.
            let mut walk = map.iter().peekable();
            while let Some((key, stored)) = walk.next() {
                if let Stored::Stretch(bytes) = stored {
                    if bytes.is_empty() {
                        return Err(Error::custom("a content stretch of zero bytes in one slice"));
                    }
                    if let Some((next, _)) = walk.peek() {
                        if *next.tumbler() < stored.reach(key.tumbler()) {
                            return Err(Error::custom(
                                "a content stretch overlapping its neighbour in one slice",
                            ));
                        }
                    }
                }
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(MapVisitor)
}

impl ContentStore {
    /// Returns the entry at the greatest key at or below `t`, with its key.
    ///
    /// It is the one primitive beneath the point queries and the run read:
    /// `self.map.range(..=t).next_back()`, which `im` answers by `path_prev`,
    /// a descent that climbs back to the parent's separator when the child it
    /// reached holds no key below the probe, so it is sound across leaves.
    /// Never `get_prev`, whose `lookup_prev` returns a child's `None` as-is
    /// once the map outgrows one 64-key leaf (the false `None`
    /// skep-namespace's `query.rs` warns of). O(log n), as a point `get` is,
    /// plus two small path allocations.
    fn at_or_below(&self, t: &Tumbler) -> Option<(&Key, &Stored)> {
        self.map.range::<_, Tumbler>(..=t).next_back()
    }

    /// Returns whether the first key at or past `from` lies below `reach`.
    ///
    /// That is, a stored key lies inside a would-be stretch's window
    /// `[from, reach)`.
    fn holds_a_key_in(&self, from: &Tumbler, reach: &Tumbler) -> bool {
        self.map.range::<_, Tumbler>(from..).next().is_some_and(|(key, _)| key.tumbler() < reach)
    }

    /// Returns the slice with `stored` added at `key`: the folds' one step.
    ///
    /// The entry joins the map by its one insert (SP-21), and its line
    /// breaks join the counts in the same step, so no fold can add an entry
    /// the counts have not seen.
    ///
    /// **Precondition.** The receiver covers no address of the entry and
    /// holds no key inside its reach: each fold has checked its own domain
    /// before it calls this.
    fn with(&self, key: Key, stored: Stored) -> ContentStore {
        let mut lines = self.lines.clone();
        lines.count(&key, &stored);
        ContentStore { map: self.map.update(key, stored), lines }
    }

    /// Folds a value record into a new slice; the receiver stays as it was.
    ///
    /// The fold is pure, deterministic and insert-only (§A), on live commit
    /// and on M2's replay alike (the engine's `World::apply` dispatches its
    /// `Record::Content` variant here).
    ///
    /// **Totality domain** (M2's total-apply obligation, stated here at the
    /// seam the engine wires): total — deterministic, side-effect-free,
    /// panic-free — over every record whose address is not covered by the
    /// receiver, which is every record [`stage_write`] admitted against this
    /// very slice, folded once, in whatever order the addresses come. There
    /// the result is the receiver's contents with `r.addr ↦ r.val` added,
    /// and with it one line break counted where the value is the single
    /// byte `0x0A`.
    ///
    /// Outside the domain — a record staged against another slice, or folded
    /// twice: a caller's bug, met live or on replaying the journal a release
    /// build wrote past it — a debug build fail-stops on the `debug_assert!`,
    /// and a release build returns a slice equal to the receiver: the stored
    /// entry wins and the record's write is lost. "Already stored" is the
    /// predecessor read, the same test as its door ([`contains`]): a record
    /// at an address inside a stored stretch is dropped as a duplicate is, so
    /// no value can land at an interior key of a stretch and shadow the bytes
    /// above it. So no record overwrites the permascroll, inside the domain or
    /// out of it, on any build: S0(b), and with it S0(a)/S1/C0 — `dom(C) ⊆
    /// dom(C')`, and every value in `C` is in `C'` unchanged.
    ///
    /// # Panics
    ///
    /// Panics in a debug build on a record whose address is already stored or
    /// lies inside a stored stretch.
    ///
    /// [`contains`]: ContentStore::contains
    #[must_use = "apply_write returns the folded slice; it does not modify the receiver"]
    pub fn apply_write(&self, r: &ContentWrite) -> ContentStore {
        let already_stored = self.contains(r.addr.tumbler());
        debug_assert!(
            !already_stored,
            "S0(b): this record's address is already stored in the slice it is folded \
             into, or inside a stored stretch — it was staged against another slice, or \
             folded twice"
        );
        if already_stored {
            // S0(b): the stored entry wins.
            return self.clone();
        }
        self.with(r.addr.clone(), Stored::Value(r.val.clone()))
    }

    /// Folds a stretch record into a new slice; the receiver stays as it was.
    ///
    /// It is the twin of [`apply_write`] for [`ContentStretch`], which the
    /// engine's `World::apply` dispatches its `Record::ContentStretch` variant
    /// to. Pure, insert-only.
    ///
    /// **Totality domain**: every record whose first address is not covered by
    /// the receiver and whose reach holds no stored key — every record
    /// [`stage_stretch`] admitted against this very slice, folded once, in
    /// whatever order the addresses come. There the result is the receiver's
    /// contents with the stretch at its first address, the value at
    /// `first ⊕ k` being `bytes[k]`, and with it the stretch's line breaks
    /// counted, each `0x0A` among its bytes.
    ///
    /// Outside the domain a debug build fail-stops on the `debug_assert!`,
    /// and a release build returns a slice equal to the receiver — a record
    /// whose first address is stored or inside a stretch, or whose range
    /// overlaps a neighbour, is dropped whole, the stored entry winning: S0(b)
    /// generalized, no stored byte changes on any build.
    ///
    /// # Panics
    ///
    /// Panics in a debug build on a record whose first address is covered by
    /// the receiver or whose reach holds a stored key.
    ///
    /// [`apply_write`]: ContentStore::apply_write
    #[must_use = "apply_stretch returns the folded slice; it does not modify the receiver"]
    pub fn apply_stretch(&self, r: &ContentStretch) -> ContentStore {
        let first = r.first.tumbler();
        let stored_or_overlapping = self.contains(first) || self.holds_a_key_in(first, &r.reach());
        debug_assert!(
            !stored_or_overlapping,
            "S0(b): this stretch's first address is already stored in the slice it is folded \
             into, or inside a stored stretch, or its reach holds a stored entry — it was \
             staged against another slice, or folded twice"
        );
        if stored_or_overlapping {
            // S0(b): the stored entry wins.
            return self.clone();
        }
        self.with(r.first.clone(), Stored::Stretch(r.bytes.clone()))
    }

    /// Returns whether a stored entry covers `a` (§B).
    ///
    /// It is the referential-integrity oracle of S3★'s content clause —
    /// content-presence (ASN-0047 S3★, which supersedes ASN-0036 S3).
    /// Coverage by tumbler-interval containment: the greatest key at or below
    /// `a`, and either that key is `a` or the entry there is a stretch whose
    /// reach holds `a` — `key ≤ a < key ⊕ N` by tumbler order, whatever `a`'s
    /// length or chain. Not "allocated" (M3) and not "registered" (M3): an
    /// allocated address with nothing stored is a ghost element (ASN-0034 T8;
    /// ASN-0040 B3), and this answers `false` for it. The one predicate the
    /// two stage doors and the two folds share, and the test the slice's
    /// decoder makes in its ordered pass, so no write can land at any tumbler
    /// inside a stretch's reach. M5 calls this on the content side of
    /// placement; S3★ maps an arranged link position into the link store,
    /// never this one.
    ///
    /// Coverage and a value's presence part on one class: a tumbler inside a
    /// stretch's reach but off its chain — a longer tumbler under one of its
    /// addresses — is covered and holds no value ([`value_at`] answers `None`
    /// for it). Arranged positions are chain addresses, where the two agree.
    ///
    /// [`value_at`]: ContentStore::value_at
    pub fn contains(&self, a: &Tumbler) -> bool {
        self.at_or_below(a).is_some_and(|(key, stored)| stored.covers(key.tumbler(), a))
    }

    /// Returns `C(a)`: the immutable value at `a`, else `None` (§B).
    ///
    /// It is lent as a [`Piece`]: `Value` for an entry of its own, a `Bytes`
    /// of width one for an address inside a stretch. The returned borrow
    /// lives through the pinning `Snapshot` — bind the snapshot first
    /// (`let s = k.snapshot(); s.world().content().value_at(a)`); chaining
    /// off the temporary won't compile. The design's readers are RETRIEVEV
    /// (M6, ASN-0115) and predicate-def read-back (M9); any holder of a slice
    /// may ask it, and the last paragraph below says what its answer means.
    ///
    /// **A point read inside a stretch.** The greatest key at or below `a`
    /// (`at_or_below`); if the key equals `a`, the entry — a value, or a
    /// stretch's first byte; else, if the entry is a stretch and `a` lies on
    /// its chain (equal component counts, every component but the last equal)
    /// with `ordinal(a) − ordinal(key)` short of its length, that byte; else
    /// `None`. The chain test keeps a stretch from answering for another
    /// chain's addresses whose predecessor it happens to be. O(log n), as a
    /// point `get` is.
    ///
    /// What a `None` means depends on where `a` came from, which the caller
    /// knows and M4 does not. M4 promises only that a stored value is in
    /// every later slice, unchanged (S0) — of a world's `content()` as well
    /// as of the fold's own results, by [`HasContent`](crate::HasContent)'s
    /// implementor obligation — so an address the caller has seen hold a
    /// value, in this slice or in one it descends from, holds that value
    /// here. The address at an arranged content position — a V-position in
    /// the content subspace, read off a V→I resolve against the same
    /// `Snapshot` — holds a value too (S3★, kept on M5's write path). A
    /// `None` for either is an internal invariant violation to report or
    /// halt on, never a domain-level "not found". Any other address carries
    /// no promise from M4: one a request names verbatim; the address at an
    /// arranged link position, which S3★ maps into the link store, never
    /// this one; or one a link's endset names — a predicate-def
    /// registration's start included, since an endset can name an address
    /// before anything is stored there. Such an address may be unallocated, a
    /// ghost element, or a link, and the caller holding it decides what that
    /// absence means to it: a refusal of its own, an absence it reports, or an
    /// address it passes over.
    pub fn value_at(&self, a: &Tumbler) -> Option<Piece<'_>> {
        let (key, stored) = self.at_or_below(a)?;
        match stored {
            Stored::Value(v) => (key.tumbler() == a).then_some(Piece::Value(v)),
            Stored::Stretch(bytes) => {
                let k = offset_in(key.tumbler(), bytes.len(), a)?;
                Some(Piece::Bytes(&bytes[k..=k]))
            }
        }
    }

    /// Returns the maximal pieces of the I-extent `[start, start ⊕ width)`.
    ///
    /// This is the one range read. The pieces come in I-order, each piece one
    /// stored entry clipped to the window, a run of single-byte values inside
    /// one stretch or one value. Stops at the first address of the window no
    /// entry holds; [`Pieces::covered`] drains what remains and says whether
    /// the width was reached, which it is exactly where
    /// [`value_at`](ContentStore::value_at) answers `Some` at every
    /// `start ⊕ k`, `k < width`. The shape every run-walking reader needs —
    /// RETRIEVEV's delivery, the shot's existence check and re-insert,
    /// REINSTATE's existence check, the attested entry's body — and the only
    /// range read offered: one predecessor lookup at `start`, then a forward
    /// walk from that key, each piece beginning where the last reached,
    /// O(log n + pieces) and one step for each key it passes over (below),
    /// borrowing every byte. A caller that wants the pieces walks them
    /// `by_ref()` and asks `covered` after; an existence check asks it of the
    /// fresh walk. A zero `width` yields nothing and is reached at once.
    ///
    /// **A key off the window's chain.** A key that extends an address of the
    /// window by a component or more — `D·0·1·3·7` beside the value at
    /// `D·0·1·3` — sorts between that address and the next,
    /// `D·0·1·3 < D·0·1·3·7 < D·0·1·4`, and holds no address of the window.
    /// Inside a stretch's reach no door, fold or decode admits one
    /// ([`contains`](ContentStore::contains) is coverage); beside a value each
    /// admits it, since it is T4-valid and a content-subspace element
    /// address, the two things M4 holds a key to — that every content key lies
    /// on its document's chain is ASN-0093 ChainMembershipForOrigin, kept by
    /// M3's mint. So the walk passes over a key below its cursor that does not
    /// hold the cursor, and stops only at a key past it; a slice built from
    /// M3's mints alone holds no key to pass over but the predecessor of a
    /// start nothing holds.
    pub fn pieces(&self, start: &Tumbler, width: &Nat) -> Pieces<'_> {
        let walk =
            self.at_or_below(start).map(|(key, _)| self.map.range::<_, Tumbler>(key.tumbler()..));
        Pieces { walk, cursor: start.clone(), remaining: width.clone() }
    }

    /// Returns the line breaks on `a`'s chain below `a`.
    ///
    /// A line break is a position whose value is the single byte `0x0A`:
    /// an address where [`value_at`](ContentStore::value_at) answers exactly
    /// that byte, a byte of a stretch or a one-byte value. Neither `\r` nor
    /// U+2028 is one, and a value of any other length is an atom, which
    /// holds none whatever its bytes. `a`'s chain is the addresses of its
    /// component count that agree with it in all but the last component —
    /// for a content address, those M3 mints its document's content at —
    /// and this counts the line breaks at the ones below `a`.
    ///
    /// Total: `0` where the chain holds none below `a`, and answered at any
    /// tumbler, one that nothing is stored at included, as an ispan's reach is.
    /// So the line breaks of the I-extent `[start, reach)` are
    /// `line_breaks_before(reach) − line_breaks_before(start)`, two lookups
    /// however many entries the extent spans and wherever its ends fall
    /// inside a stretch; and an arrangement's are the sum over its runs,
    /// since a line break is one byte at one address and no seam between two
    /// runs splits or makes one. The count is a `u64` that cannot overflow:
    /// each line break counted is a byte the slice holds in memory.
    ///
    /// **Cost** (SP-23). One predecessor lookup among the entries that hold
    /// a line break, O(log n) as a point read is, and a scan of less than
    /// one block of the stretch `a` falls inside — a longer stretch keeps
    /// its running count at each whole block (`BLOCK`, in `lines`). One
    /// further lookup for each address below `a` on its chain that a counted
    /// key off the chain extends: none in a slice built from M3's mints.
    pub fn line_breaks_before(&self, a: &Tumbler) -> u64 {
        self.lines.before(a)
    }

    /// Returns the address of the `n`-th line break at or above `a`.
    ///
    /// Of the line breaks on `a`'s chain at or above `a`, taken in address
    /// order, it is the one at index `n`: `n` counts from zero, as
    /// `Iterator::nth` does, so `0` asks for the first. What a line break
    /// and a chain are is
    /// [`line_breaks_before`](ContentStore::line_breaks_before)'s to say.
    /// `None` where the chain holds no more than `n` line breaks at or above
    /// `a`, whatever `n`.
    ///
    /// The search is the chain's, never a run's: it crosses every entry
    /// boundary and every address nothing is stored at. A caller that means
    /// the I-extent `[start, reach)` asks from `start` and keeps the answer
    /// only where it lies below `reach`.
    ///
    /// **Cost** (SP-23). `line_breaks_before`'s at `a`, then one lookup by
    /// the chain's running sum, O(log n), and a scan of at most one block of
    /// the entry that holds the answer: a search, never a walk of the
    /// chain's entries.
    pub fn nth_line_break_from(&self, a: &Tumbler, n: u64) -> Option<Tumbler> {
        self.lines.nth_from(a, n)
    }

    /// Returns the number of entries: one per value or per stretch.
    ///
    /// So it is fewer than the addresses that answer where a stretch of more
    /// than one byte stands. Diagnostics only (§B).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns whether `dom(C) = ∅`: diagnostics only (§B).
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Enumerates every entry the slice holds, each exactly once.
    ///
    /// It is the slice's one enumeration: each entry as its address and a
    /// [`Piece`] — a stretch lent whole as one `Bytes`, a value as `Value` —
    /// the whole of its promise. Exact-size; `&ContentStore` yields the same
    /// [`Iter`], so a `for` loop over `&store` reads it too. Its order is no
    /// part of the promise: the order the checkpoint's bytes need is the
    /// serializer's to keep (`in_tumbler_order` above, which walks the map
    /// itself), and a reader that wants an order sorts what it reads. Nor is
    /// an address's routing: every address it yields is T4-valid, as its type
    /// says, and may be of any level and in any subspace ([`ContentStore`]'s
    /// second key invariant is not checked at decode), so a reader handles a
    /// key's `document_of` and `subspace`, never unwraps them.
    ///
    /// A walk of the whole store, for whole-store work over a pinned
    /// snapshot such as the cell index's walk (`skep-media`); the slice it
    /// walks stays as it was while commits proceed, since every fold returns
    /// a new slice and leaves its receiver alone. A request path asks the
    /// point queries, the one run read, [`pieces`](ContentStore::pieces),
    /// and the two line reads; no prefix read is offered beside them.
    pub fn iter(&self) -> Iter<'_> {
        Iter(self.map.iter())
    }
}

/// The one borrowed answer of every read that lends content.
///
/// A piece is a part of a stretch (one byte under `value_at`, a window's
/// worth under `pieces`, a whole entry under `iter`) or one value.
///
/// Borrowed, never built: a byte inside a stretch is a one-byte slice into
/// the stretch's own allocation, and a value is lent as the `Val` the slice
/// holds. A caller that must own a `Val` asks [`to_val`](Piece::to_val) —
/// a refcount bump for a value, one allocation for a run of bytes — and one
/// that only looks at bytes asks [`as_bytes`](Piece::as_bytes). `Debug`
/// renders the kind and the length, never a byte, as `Val`'s does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    /// A run of consecutive single-byte values inside one stretch.
    ///
    /// `bytes[k]` is the value at the piece's first address `⊕ k`. Never
    /// empty.
    Bytes(&'a [u8]),
    /// One value, an entry of its own.
    ///
    /// It is an atom, or any value a [`ContentWrite`] wrote.
    Value(&'a Val),
}

impl<'a> Piece<'a> {
    /// Returns the piece's bytes: the run itself, or the value's bytes.
    ///
    /// They are borrowed from the slice, so the borrow lives as long as the
    /// piece's.
    pub fn as_bytes(&self) -> &'a [u8] {
        match self {
            Piece::Bytes(bytes) => bytes,
            Piece::Value(v) => v.as_bytes(),
        }
    }

    /// Returns an owned value of the piece's bytes.
    ///
    /// That is a clone of the value's `Arc` (a refcount bump) or a new `Val`
    /// of the run's bytes (one allocation).
    pub fn to_val(&self) -> Val {
        match self {
            Piece::Bytes(bytes) => Val::new(*bytes),
            Piece::Value(v) => (*v).clone(),
        }
    }
}

/// `Bytes(3 bytes)` or `Value(3 bytes)`: the kind and the length.
///
/// It never shows a byte.
impl fmt::Debug for Piece<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Piece::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Piece::Value(v) => write!(f, "Value({v:?})"),
        }
    }
}

/// The pieces of one I-extent, in I-order.
///
/// It is what [`ContentStore::pieces`] lends. Opaque, as [`Iter`] is, so the
/// map behind the slice stays this crate's choice; neither `Clone` nor
/// fused, and no walk from the far end.
///
/// The walk ends at the window's reach or at the first address of the window
/// no entry holds, whichever comes first, and [`covered`](Pieces::covered)
/// says which; it passes over a key off the window's chain
/// ([`ContentStore::pieces`]). The seam between entry kinds inside one run —
/// a value between two stretches — is where a stop condition's off-by-one
/// would hide: each piece must begin exactly where the last reached, and a
/// stretch's piece is clipped to what the window still wants.
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct Pieces<'a> {
    // The forward walk from the predecessor of the window's start; `None`
    // where no entry lies at or below it, or once the walk stopped short of
    // the width.
    walk: Option<im::ordmap::Iter<'a, Key, Stored>>,
    // Where the next piece must begin: the start, then each piece's reach.
    cursor: Tumbler,
    // The positions the window still wants.
    remaining: Nat,
}

impl<'a> Pieces<'a> {
    /// Returns whether the walk lends every address of the window.
    ///
    /// It drains the walk, and covered means the width reached: an entry
    /// holds each of the window's addresses, so
    /// [`value_at`](ContentStore::value_at) answers `Some` at each. It
    /// consumes the walk: a caller that wants the pieces too walks them
    /// `by_ref()` first.
    pub fn covered(mut self) -> bool {
        while self.next().is_some() {}
        self.remaining == Nat::default()
    }
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        if self.remaining == Nat::default() {
            return None;
        }
        loop {
            let Some((key, stored)) = self.walk.as_mut().and_then(Iterator::next) else {
                self.walk = None;
                return None;
            };
            let covering = match stored {
                Stored::Value(v) => (key.tumbler() == &self.cursor).then_some((Piece::Value(v), 1)),
                Stored::Stretch(bytes) => {
                    offset_in(key.tumbler(), bytes.len(), &self.cursor).map(|k| {
                        let available = bytes.len() - k;
                        let take = usize::try_from(&self.remaining)
                            .map_or(available, |n| n.min(available));
                        (Piece::Bytes(&bytes[k..k + take]), take)
                    })
                }
            };
            let Some((piece, taken)) = covering else {
                if key.tumbler() < &self.cursor {
                    // A key below the cursor that does not hold it holds no
                    // address of the window: the start's predecessor where
                    // nothing holds the start, or a key off the window's chain
                    // that extends the address just lent — a longer key beside
                    // a value, since no key lies inside a stretch's reach. The
                    // walk passes over it.
                    continue;
                }
                // Any other key lies past the cursor, since a key equal to it
                // holds it, and no entry past the cursor holds it: nothing
                // holds the cursor, and the walk stops here, short of the
                // width.
                self.walk = None;
                return None;
            };
            let taken = Nat::from(taken);
            self.cursor = shift(&self.cursor, &taken);
            self.remaining -= taken;
            return Some(piece);
        }
    }
}

/// `Pieces { .. }`: the walk, never a piece.
///
/// What is left cannot be shown without spending it.
impl fmt::Debug for Pieces<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pieces").finish_non_exhaustive()
    }
}

/// Every entry of one slice, each once, as its address and a [`Piece`].
///
/// It is what [`ContentStore::iter`] lends and what `&ContentStore` yields to
/// a `for` loop. Opaque, as M1's `Spans` and M5's `Runs` are, so the
/// persistent map behind the slice stays this crate's own choice.
///
/// Opacity hides the container, never what the walk promises: it knows its
/// exact length at every step. It offers no walk from the far end — the
/// order is no part of the promise ([`ContentStore::iter`]), and a reverse
/// walk would make one — and it is neither `Clone` nor fused: a caller
/// wanting two walks asks the slice for two, and one that polls past the end
/// wraps the walk in `fuse()`.
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct Iter<'a>(
    // `im`'s map walk: it has a reverse walk, withheld above, and no `Clone`,
    // fused end or `Debug` to forward — so `Iter` forwards the exact length
    // alone.
    im::ordmap::Iter<'a, Key, Stored>,
);

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Address, Piece<'a>);
    fn next(&mut self) -> Option<(&'a Address, Piece<'a>)> {
        self.0.next().map(|(key, stored)| (&*key.0, stored.piece()))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Iter<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// `Iter { .. }`: the walk, never an entry.
///
/// What is left cannot be shown without spending it, and the slice it was
/// lent from is `Debug` already.
impl fmt::Debug for Iter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Iter").finish_non_exhaustive()
    }
}

impl<'a> IntoIterator for &'a ContentStore {
    type Item = (&'a Address, Piece<'a>);
    type IntoIter = Iter<'a>;
    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

/// M4's journal delta for one value (§A).
///
/// It carries the [`Address`] it writes at, journaled as its flat tumbler
/// (M1: the flat tumbler is the storage/journal key form). The atom's
/// record: every value of two bytes or more the codec hands in is written
/// through it, and a run of single-byte values through [`ContentStretch`]
/// instead.
///
/// Its fields are private, so [`stage_write`] is its one producer; serde's
/// `Deserialize` — public, as M2's `Record: DeserializeOwned` bound requires —
/// is M2's replay of records already staged. That decode takes the address
/// through M1's `Address` door (`validate`), so a replayed record holds an
/// `Address` as a staged one does ([`ContentStore`]'s first key invariant),
/// and holds it routed or not, as it was journaled (the second).
/// It reads the address before the value, so a record whose address and
/// value both fail to decode is refused for its address, and that refusal is
/// the cause M2's `Corruption` carries for it. Read access is full:
/// [`addr`](ContentWrite::addr)/[`val`](ContentWrite::val), and its derived
/// `Debug`, which the engine's `Record: Debug` renders for this variant and
/// which shows the value as its length, never a byte. The engine only
/// `From`-lifts and folds a record; it never builds one.
///
/// **The form is a format**, as the slice's is (`in_tumbler_order`): a record
/// serializes as its address, then its value, and every content record M2
/// has journaled is in that form, inside the engine's `Record::Content`. M2
/// decodes each back through this type wherever a replay meets it — at
/// open, and at each historical reconstruction — with no compiler edge to
/// this crate. So a change to those bytes — a field added, removed or
/// reordered, the address or the value encoded differently — leaves every
/// content record already journaled unreadable: a committed record that does
/// not decode is `Corruption`, which M2 must not skip. It is a format event
/// by M2's rule (`ARCHITECTURE.md` §The kernel, "The formats are pinned"),
/// owed the bump of M2's `SKJ` and `SKC` stamps, so that a journal written
/// before the change is refused by name at open, never replayed into
/// `Corruption`. M2's golden journal holds content records, so its pin fails
/// by name when these bytes move; this crate's suite pins the form a record
/// decodes from (`raw_record`'s control) and replays records through M2's
/// own codec (`content_survives_durable_recovery_by_checkpoint_and_replay`).
///
/// `#[must_use]`, as the fold is: a record stores nothing until it is
/// pushed, so one dropped after `stage_write(…)?` — a write that never
/// happens, while its caller goes on to place the address — is a warning at
/// that line, where unflagged it would surface only on a later read, as an
/// S3★ `assert!` tripped by an arranged content position with nothing
/// stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "a record stores nothing until it is pushed: `stg.push(rec.into())`"]
pub struct ContentWrite {
    addr: Key,
    val: Val,
}

impl ContentWrite {
    /// Returns the address the record writes at.
    ///
    /// It is an `Address` whether the record was staged or decoded, journaled
    /// as its flat tumbler. Read-only.
    pub fn addr(&self) -> &Address {
        &self.addr.0
    }

    /// Returns the value the record writes at [`addr`](ContentWrite::addr).
    ///
    /// Read-only.
    pub fn val(&self) -> &Val {
        &self.val
    }
}

/// M4's journal delta for a stretch (§A).
///
/// A stretch is N consecutive single-byte values written by one insert under
/// one document's content chain, held as one record and one map entry. It
/// carries the first address, journaled as its flat tumbler, then the bytes
/// in order, the value at `first ⊕ k` being `bytes[k]`; the count is the
/// byte length, so no count rides the record, and the one M3's range mint
/// carries is the same number by construction — the one staging site stages
/// both from one `bytes.len()`, and checks it where it is discharged.
///
/// Its fields are private, so [`stage_stretch`] is its one producer; serde's
/// `Deserialize` is M2's replay, taking the address through M1's `Address`
/// door as [`ContentWrite`]'s does and refusing a stretch of zero bytes, the
/// shape the door refuses too. Read access: [`addr`](ContentStretch::addr),
/// [`bytes`](ContentStretch::bytes) and [`len`](ContentStretch::len); its
/// `Debug` renders the length, never a byte.
///
/// **The form is a format**, as [`ContentWrite`]'s is: the address, then the
/// bytes as their length and the raw bytes, inside the engine's
/// `Record::ContentStretch`, and what a change to those bytes owes is what
/// that record's doc says. `#[must_use]` for the same reason: a record stores
/// nothing until it is pushed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StretchShadow")]
#[must_use = "a record stores nothing until it is pushed: `stg.push(rec.into())`"]
pub struct ContentStretch {
    first: Key,
    bytes: Arc<[u8]>,
}

/// The decode path of [`ContentStretch`]: its serde `try_from` shadow.
///
/// M5's `Run` carries one too. It is decoded field by field, then re-entered
/// through the zero-length check, so a stretch of no bytes in a journal
/// frame is a decode failure M2 reports as corruption rather than an entry
/// the slice's own decoder would refuse at the next checkpoint. It reads
/// exactly what a `ContentStretch` writes: the same two fields in the same
/// order.
#[derive(Deserialize)]
struct StretchShadow {
    first: Key,
    bytes: Arc<[u8]>,
}

impl TryFrom<StretchShadow> for ContentStretch {
    type Error = ContentError;

    fn try_from(shadow: StretchShadow) -> Result<ContentStretch, ContentError> {
        if shadow.bytes.is_empty() {
            return Err(ContentError::EmptyStretch);
        }
        Ok(ContentStretch { first: shadow.first, bytes: shadow.bytes })
    }
}

impl ContentStretch {
    /// Returns the first address the record writes at.
    ///
    /// It is an `Address` whether the record was staged or decoded, journaled
    /// as its flat tumbler. Read-only.
    pub fn addr(&self) -> &Address {
        &self.first.0
    }

    /// Returns the bytes the record writes, in order.
    ///
    /// They run from [`addr`](ContentStretch::addr). Read-only.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of addresses the record writes: its byte count.
    ///
    /// It is at least one — the door and the decode refuse a stretch of no
    /// bytes, so there is no `is_empty` to ask.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns the first address past the stretch, `first ⊕ len`.
    fn reach(&self) -> Tumbler {
        shift(self.first.tumbler(), &Nat::from(self.bytes.len()))
    }
}

/// The address and the length, never a byte.
///
/// It reads `ContentStretch { first: Tumbler([..]), bytes: 3 bytes }`.
impl fmt::Debug for ContentStretch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentStretch")
            .field("first", &self.first)
            .field("bytes", &format_args!("{} bytes", self.bytes.len()))
            .finish()
    }
}

/// Returns the record that writes `val` at `addr`: a pure step (§C).
///
/// It is the storage half of K.α for one value (M2 contract 3). It reads the
/// slice it is handed and nothing else, returns the record, commits nothing.
/// M5's placement composite (and, via M5, M9's predicate-def creation) calls
/// it for an atom and lifts the result with `stg.push(rec.into())`; a run of
/// single-byte values goes through [`stage_stretch`].
///
/// Takes the address by value, as it takes the value: the record keeps both,
/// whole. A caller done with its address hands it over, and nothing is
/// cloned; a caller that still needs it clones it at its own call, where the
/// cost is in view and in its power to avoid (C-CALLER-CONTROL).
///
/// It sees only `c`, so hand it the slice the record will be folded into —
/// `stg.working().content()`, read after every `push`; staged against an
/// older slice, a second write at one address gets through and the fold
/// keeps the stored value (a debug build panics there). Beyond that check
/// the address is trusted: minted and validated upstream (M3), T4-valid by
/// M1's standing invariant.
///
/// # Errors
///
/// `AlreadyStored(t)`, `t` being `addr`'s tumbler, where `c` covers `addr` —
/// stored as a key, or inside a stored stretch ([`ContentStore::contains`]):
/// a second write at one address. M3 mints fresh and M5 writes once, so this
/// never fires in correct operation; when an upstream bug does hand it an
/// address already stored, the caller gets a typed rejection to refuse its
/// transaction with, instead of a write a release build's fold would
/// silently drop, leaving the caller with an address that holds another
/// write's value.
///
/// # Panics
///
/// Panics in a debug build on a mis-routed address: a routing assertion
/// (`level == Element ∧ subspace == s_C`; Open build decision #4) runs
/// before the already-stored check, so a mis-routed address panics on its
/// own terms — at the caller's line, this function being `#[track_caller]` —
/// never masked by a value that happens to be stored there; release compiles
/// it out. The routing is the caller's to guarantee — M3's mint, M5's
/// routing — and is [`ContentStore`]'s second key invariant: a release build
/// stages a mis-routed address as given.
#[track_caller]
pub fn stage_write(
    c: &ContentStore,
    addr: Address,
    val: Val,
) -> Result<ContentWrite, ContentError> {
    debug_assert_content_address_routing(&addr, "stage_write");
    if c.contains(addr.tumbler()) {
        return Err(ContentError::AlreadyStored(Tumbler::from(addr)));
    }
    Ok(ContentWrite {
        addr: Key(Arc::new(addr)),
        val,
    })
}

/// Returns the record that writes `bytes` from `first` as one stretch (§C).
///
/// It is a pure step, the storage half of K.α for a run of single-byte
/// values: the twin of [`stage_write`] that stages one [`ContentStretch`]
/// for the N bytes at `first`, `first ⊕ 1`, …, `first ⊕ (N − 1)`. It reads
/// the slice it is handed and nothing else, returns the record, commits
/// nothing; M5's insert and its publish shot call it per maximal byte-run
/// beside the range mint that issued the N addresses, and lift the result
/// with `stg.push(rec.into())`.
///
/// Takes the first address by value and the bytes as the `Arc` the record
/// keeps, so nothing is copied: a caller with a `Vec` hands `Arc::from(run)`.
/// Hand it the slice the record will be folded into,
/// `stg.working().content()` read after every push, for the reason
/// [`stage_write`] gives.
///
/// # Errors
///
/// In this order:
///
/// 1. `EmptyStretch` — zero bytes: a stretch of nothing.
/// 2. `AlreadyStored(first)` — `c` covers `first`
///    ([`ContentStore::contains`]): a key at it, or a stretch reaching past
///    it.
/// 3. `Overlap { first, reach }` — a stored key lies inside the window
///    `[first, first ⊕ N)` by tumbler order, whatever its chain or length:
///    the first key at or past `first` is below the reach.
///
/// Two O(log n) lookups where [`stage_write`]'s door is one; "M3 mints fresh
/// and M5 writes once, so this never fires in correct operation" holds of
/// both doors.
///
/// # Panics
///
/// Panics in a debug build where `first` fails the routing assertion, which
/// runs after the zero-length check and before the two stored checks, at the
/// caller's line (`#[track_caller]`); release compiles it out.
#[track_caller]
pub fn stage_stretch(
    c: &ContentStore,
    first: Address,
    bytes: Arc<[u8]>,
) -> Result<ContentStretch, ContentError> {
    if bytes.is_empty() {
        return Err(ContentError::EmptyStretch);
    }
    debug_assert_content_address_routing(&first, "stage_stretch");
    if c.contains(first.tumbler()) {
        return Err(ContentError::AlreadyStored(Tumbler::from(first)));
    }
    let reach = shift(first.tumbler(), &Nat::from(bytes.len()));
    if c.holds_a_key_in(first.tumbler(), &reach) {
        return Err(ContentError::Overlap { first: Tumbler::from(first), reach });
    }
    Ok(ContentStretch { first: Key(Arc::new(first)), bytes })
}
