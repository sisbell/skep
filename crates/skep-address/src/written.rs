//! A number's written form: the one spelling of a natural and of a tumbler.
//!
//! Every journal record and every checkpoint section writes its numbers
//! through this module, and nothing else lays a number's bytes or restates
//! how many they are: a natural a record or a slice holds on its own as
//! [`natural`] writes it, and a tumbler — and so an
//! [`Address`](crate::Address), a [`Span`](crate::Span) and every key built
//! of them — as the [`Sequence`] of its components.
//!
//! **The spelling.** A natural is written seven bits a byte, low group
//! first, the high bit set on every byte but the last, for as long as the
//! number needs. There is no width at which it stops and no second form past
//! one: a component past a machine word (T0(a)) is the same loop run longer.
//! A tumbler is its count of components, written the same way, and then its
//! components in order. So 0 is `00`, 127 is `7F`, 128 is `80 01`, 2⁶⁴ is
//! nine `80` and then `02`, and `1.1.0.1.0.1.0.2` is
//! `08 01 01 00 01 00 01 00 02`.
//!
//! **One byte string a value.** A spelling longer than one byte never ends
//! in a zero byte: that one rule makes the spelling a function of the value,
//! and the read holds it. The read admits exactly the byte strings the write
//! makes and refuses every other by name where it reads it — a number ending
//! in a zero group, a number its bytes stop inside, a count of components
//! written long, a count the bytes do not carry, and a count of zero (T0,
//! at [`Tumbler`]'s own door). Bytes past a value are the codec's to
//! refuse: a value's end is all this module sees.
//!
//! **Through serde, adding nothing.** A spelling is handed to a serializer
//! as a tuple of bytes, so a codec that writes a tuple's elements and no
//! count of them (M2's) writes the spelling's bytes and nothing beside them,
//! and a rendering of the data model shows a number as the sequence of its
//! stored bytes: `1.0.1.0.300` as `[5, 1, 0, 1, 0, 172, 2]`. There is one
//! spelling under every serializer: nothing here asks whether a format is
//! human-readable. The read takes the bytes one at a time and is told no
//! length, so it reserves from none; of a tumbler's count it reserves room
//! for thirty-two components at most (`PARTS_RESERVED`) before one is read,
//! and a count the bytes do not carry runs out of input and is refused. The
//! write computes its length by arithmetic ([`natural_len`],
//! [`sequence_len`]) and asks the heap for nothing.
//!
//! **What commits to it.** M2's commit chain hashes every record as it is
//! framed, and a checkpoint's header carries a hash of its body, so both
//! commit to this spelling byte for byte: a second writer of a board's
//! history — a replica checking a published base — reproduces the two only
//! by writing every number as this module does.

use std::fmt;

use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::{SerializeTuple, Serializer};
use serde::{Deserialize, Deserializer, Serialize};

use crate::tumbler::{EmptySequence, Nat, Tumbler};

/// The most components a tumbler's read reserves room for ahead of them.
///
/// A tumbler of this many components or fewer is read into one block of
/// exactly its length, as a built one holds. A longer one grows as its
/// components arrive, to exactly its length, and one whose count the bytes
/// do not carry is refused having asked for this much room and no more.
const PARTS_RESERVED: usize = 32;

/// The bits of a natural one byte of its spelling carries.
const GROUP_BITS: u32 = 7;

/// The bit of a byte that says another byte of the number follows.
const MORE: u8 = 0x80;

/// Returns how many bytes `n` is written as.
///
/// One byte for each seven bits the number holds, and one for zero.
#[inline]
pub fn natural_len(n: &Nat) -> u64 {
    n.bits().div_ceil(u64::from(GROUP_BITS)).max(1)
}

/// Returns how many bytes a tumbler of `parts` is written as.
///
/// Its count of components as a natural, then each component: what
/// [`Sequence`] hands a serializer, and so what a [`Tumbler`] of the same
/// components does.
pub fn sequence_len<'p>(parts: impl IntoIterator<Item = &'p Nat>) -> u64 {
    let (count, bytes) = parts
        .into_iter()
        .fold((0u64, 0u64), |(count, bytes), part| (count + 1, bytes + natural_len(part)));
    word_len(count) + bytes
}

/// Returns how many bytes the machine word `word` is written as.
#[inline]
fn word_len(word: u64) -> u64 {
    u64::from((u64::BITS - word.leading_zeros()).div_ceil(GROUP_BITS).max(1))
}

/// Hands each byte of `word`'s spelling to `put`, in order.
fn put_word<E>(mut word: u64, put: &mut impl FnMut(u8) -> Result<(), E>) -> Result<(), E> {
    while word >= u64::from(MORE) {
        put(word as u8 | MORE)?;
        word >>= GROUP_BITS;
    }
    put(word as u8)
}

/// Hands each byte of `n`'s spelling to `put`, in order.
///
/// A number of one machine word is spelled off the word. A wider one is
/// spelled off its words as they stand, low word first, seven bits taken at
/// a time: nothing is copied and nothing asked of the heap.
fn put_natural<E>(n: &Nat, put: &mut impl FnMut(u8) -> Result<(), E>) -> Result<(), E> {
    let mut words = n.iter_u64_digits();
    let low = words.next().unwrap_or(0);
    if words.len() == 0 {
        return put_word(low, put);
    }
    // The bits taken off the words and not yet written, and how many.
    let (mut held, mut holding) = (u128::from(low), u64::BITS);
    for left in (0..natural_len(n)).rev() {
        if holding < GROUP_BITS {
            if let Some(word) = words.next() {
                held |= u128::from(word) << holding;
                holding += u64::BITS;
            }
        }
        let group = held as u8 & !MORE;
        held >>= GROUP_BITS;
        holding = holding.saturating_sub(GROUP_BITS);
        put(if left == 0 { group } else { group | MORE })?;
    }
    Ok(())
}

/// Which number of a spelling a refusal is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reading {
    /// A natural written on its own.
    Natural,
    /// A tumbler's count of components.
    Count,
    /// One component of a tumbler.
    Component,
}

impl fmt::Display for Reading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reading::Natural => "a natural",
            Reading::Count => "a tumbler's count of components",
            Reading::Component => "a tumbler's component",
        })
    }
}

/// What a spelling's read refused, in words a decoder's error carries.
///
/// One refusal is of the spelling's form — a number ending in a zero group —
/// and the rest of its extent: bytes that end where a number begins or
/// inside one, a count of components the bytes do not carry, and a count no
/// machine word holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// A number of more than one byte whose last byte is zero.
    EndsInZero(Reading),
    /// The bytes end where the number's first byte would stand.
    Absent(Reading),
    /// The bytes end while the last one read says another follows.
    StopsInside(Reading),
    /// The bytes end with fewer components read than the count declares.
    Short {
        /// The components the count declares.
        declared: u64,
        /// The components the bytes carried.
        carried: usize,
    },
    /// A count of components past a machine word.
    CountPastAWord,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::EndsInZero(reading) => write!(
                f,
                "{reading} is written long: its spelling ends in a zero byte past its first, and a number has one \
                 spelling, the shortest"
            ),
            Refused::Absent(reading) => write!(f, "the bytes end where {reading} begins"),
            Refused::StopsInside(reading) => {
                write!(f, "the bytes end inside {reading}: its last byte says another follows")
            }
            Refused::Short { declared, carried } => write!(
                f,
                "a tumbler's count declares {declared} components and its bytes carry {carried}: the bytes end where \
                 the next begins"
            ),
            Refused::CountPastAWord => {
                f.write_str("a tumbler's count of components is past a machine word: no bytes carry that many")
            }
        }
    }
}

/// Returns the next byte of a spelling, or `refused` where there is none.
///
/// # Errors
///
/// `refused`, in its own words where the bytes end, and with the decoder's
/// words after them where the decoder refused the byte itself — which for a
/// codec that reads a tuple's elements off a body is where the body ends.
fn next_byte<'de, A: SeqAccess<'de>>(bytes: &mut A, refused: Refused) -> Result<u8, A::Error> {
    match bytes.next_element::<u8>() {
        Ok(Some(byte)) => Ok(byte),
        Ok(None) => Err(A::Error::custom(refused)),
        Err(decoder) => {
            Err(A::Error::custom(format_args!("{refused} (the decoder's words: {decoder})")))
        }
    }
}

/// A number as read: in a machine word where it fits one.
enum Number {
    /// A number of one machine word.
    Word(u64),
    /// A number past a machine word.
    Wide(Nat),
}

/// Reads the number whose first byte is `first` off `bytes`.
///
/// Its spelling's bytes and no byte more: the byte with no continuation bit
/// ends it.
///
/// # Errors
///
/// [`Refused::StopsInside`] where the bytes end inside the number,
/// [`Refused::EndsInZero`] where its last byte is a zero past its first, and
/// [`Refused::CountPastAWord`] where a count passes a machine word.
fn read_number<'de, A: SeqAccess<'de>>(
    first: u8,
    bytes: &mut A,
    reading: Reading,
) -> Result<Number, A::Error> {
    let mut byte = first;
    let mut word = u64::from(byte & !MORE);
    // How many bits of the number `word` holds.
    let mut read = GROUP_BITS;
    while byte & MORE != 0 {
        byte = next_byte(bytes, Refused::StopsInside(reading))?;
        if byte == 0 {
            return Err(A::Error::custom(Refused::EndsInZero(reading)));
        }
        let group = u64::from(byte & !MORE);
        if read >= u64::BITS || (group << read) >> read != group {
            return read_wide(word, read, byte, bytes, reading);
        }
        word |= group << read;
        read += GROUP_BITS;
    }
    Ok(Number::Word(word))
}

/// Reads on a number that has passed a machine word.
///
/// `word` holds its low `read` bits, the bits of `word` past its top being
/// zeros read as such, and `byte` is the byte that did not fit. The number
/// is gathered as its bytes, low byte first, and built from them, so its
/// digits are sized to it exactly, as a built number's are.
///
/// # Errors
///
/// [`read_number`]'s refusals; a count is refused here, before another byte
/// of it is read.
fn read_wide<'de, A: SeqAccess<'de>>(
    word: u64,
    read: u32,
    mut byte: u8,
    bytes: &mut A,
    reading: Reading,
) -> Result<Number, A::Error> {
    if reading == Reading::Count {
        return Err(A::Error::custom(Refused::CountPastAWord));
    }
    const WORD_BYTES: usize = std::mem::size_of::<u64>();
    // The whole bytes read so far, then the bits read past them and how
    // many: fewer than a byte's.
    let whole = (read.min(u64::BITS) / u8::BITS) as usize;
    let mut gathered: Vec<u8> = Vec::with_capacity(2 * WORD_BYTES);
    gathered.extend_from_slice(&word.to_le_bytes()[..whole]);
    let mut above = if whole < WORD_BYTES { (word >> (whole as u32 * u8::BITS)) as u16 } else { 0 };
    let mut holding = read - whole as u32 * u8::BITS;
    loop {
        above |= u16::from(byte & !MORE) << holding;
        holding += GROUP_BITS;
        if holding >= u8::BITS {
            gathered.push(above as u8);
            above >>= u8::BITS;
            holding -= u8::BITS;
        }
        if byte & MORE == 0 {
            break;
        }
        byte = next_byte(bytes, Refused::StopsInside(reading))?;
        if byte == 0 {
            return Err(A::Error::custom(Refused::EndsInZero(reading)));
        }
    }
    // The last byte read is not zero, so neither is the top byte gathered:
    // the bytes are the number's own, none past its top.
    if above != 0 {
        gathered.push(above as u8);
    }
    Ok(Number::Wide(Nat::from_bytes_le(&gathered)))
}

/// Reads one natural written on its own off `bytes`.
///
/// # Errors
///
/// [`Refused::Absent`] where the bytes end before it, and [`read_number`]'s
/// refusals.
fn read_natural<'de, A: SeqAccess<'de>>(bytes: &mut A) -> Result<Nat, A::Error> {
    let first = next_byte(bytes, Refused::Absent(Reading::Natural))?;
    Ok(held(read_number(first, bytes, Reading::Natural)?))
}

/// Returns `number` held as a built natural of its value is.
///
/// One of a machine word is built from the word, its digit inside it; a
/// wider one stands as read, its digits sized to it.
fn held(number: Number) -> Nat {
    match number {
        Number::Word(word) => Nat::from(word),
        Number::Wide(wide) => wide,
    }
}

/// Reads a component sequence off `bytes`: a count, then that many naturals.
///
/// The sequence as read, of any count, zero among them: admission is the
/// caller's, [`Tumbler`]'s own door (T0). Room for `PARTS_RESERVED`
/// components at most is reserved before one is read; past that the room
/// grows as components arrive, never past the count, so a sequence read
/// whole stands in a block of exactly its length.
///
/// # Errors
///
/// [`Refused::Absent`] where the bytes end before the count,
/// [`Refused::Short`] where they end before a component the count declares,
/// and [`read_number`]'s refusals of the count and of each component.
pub(crate) fn read_sequence<'de, A: SeqAccess<'de>>(bytes: &mut A) -> Result<Vec<Nat>, A::Error> {
    let first = next_byte(bytes, Refused::Absent(Reading::Count))?;
    let declared = match read_number(first, bytes, Reading::Count)? {
        Number::Word(count) => count,
        Number::Wide(_) => return Err(A::Error::custom(Refused::CountPastAWord)),
    };
    // A count past the address space is one no bytes carry: it is read
    // toward, and refused where the bytes end.
    let count = usize::try_from(declared).unwrap_or(usize::MAX);
    let mut parts: Vec<Nat> = Vec::with_capacity(count.min(PARTS_RESERVED));
    while parts.len() < count {
        let first = next_byte(bytes, Refused::Short { declared, carried: parts.len() })?;
        let part = held(read_number(first, bytes, Reading::Component)?);
        if parts.len() == parts.capacity() {
            parts.reserve_exact((count - parts.len()).min(parts.len()));
        }
        parts.push(part);
    }
    Ok(parts)
}

/// Reads a spelling's bytes through `visitor`: a tuple of no stated length.
///
/// A spelling says where it ends, so its read asks for a tuple as long as
/// any. A codec that reads a tuple's elements one at a time hands over each
/// byte asked for and no more; a self-describing format holds the read to
/// the elements it has, and refuses one left unread.
///
/// # Errors
///
/// The visitor's refusals, as the deserializer's error.
pub(crate) fn read_through<'de, D: Deserializer<'de>, V: Visitor<'de>>(
    deserializer: D,
    visitor: V,
) -> Result<V::Value, D::Error> {
    deserializer.deserialize_tuple(usize::MAX, visitor)
}

/// A component sequence in a tumbler's written form: its count, then each.
///
/// It is what a [`Tumbler`] writes itself as, lent over components held
/// elsewhere: a writer that holds a tumbler's components and no tumbler — a
/// table of address prefixes, each a shared slice — writes each through
/// this, and a read of those bytes as a `Tumbler` or an
/// [`Address`](crate::Address) reads them back. Nonempty, as a tumbler is
/// (T0).
#[derive(Clone, Copy, Debug)]
pub struct Sequence<'p>(&'p [Nat]);

impl<'p> Sequence<'p> {
    /// Admits `parts` as a sequence a tumbler could hold (T0).
    ///
    /// # Errors
    ///
    /// Returns [`EmptySequence`] when `parts` is empty: no tumbler has no
    /// component, and the read refuses a count of zero.
    pub fn new(parts: &'p [Nat]) -> Result<Sequence<'p>, EmptySequence> {
        if parts.is_empty() {
            Err(EmptySequence)
        } else {
            Ok(Sequence(parts))
        }
    }
}

/// A tumbler's components, as the sequence it writes itself as.
impl<'p> From<&'p Tumbler> for Sequence<'p> {
    fn from(tumbler: &'p Tumbler) -> Sequence<'p> {
        Sequence(tumbler.comps())
    }
}

/// Writes the sequence as a tuple of its spelling's bytes.
///
/// The tuple's length is the spelling's ([`sequence_len`]), computed before
/// a byte is handed over, and each byte is handed over as it is spelled:
/// nothing is gathered first.
impl Serialize for Sequence<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut bytes = serializer.serialize_tuple(sequence_len(self.0) as usize)?;
        let mut put = |byte: u8| bytes.serialize_element(&byte);
        put_word(self.0.len() as u64, &mut put)?;
        for part in self.0 {
            put_natural(part, &mut put)?;
        }
        bytes.end()
    }
}

/// A natural lent in its written form: a tuple of its spelling's bytes.
///
/// It is what [`natural`] writes for a field, as a value: a writer that
/// lays a natural where no field stands — an element of a tuple, a value
/// a record's bytes are built from — writes it through this.
#[derive(Clone, Copy, Debug)]
pub struct Natural<'n>(pub &'n Nat);

impl Serialize for Natural<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut bytes = serializer.serialize_tuple(natural_len(self.0) as usize)?;
        put_natural(self.0, &mut |byte| bytes.serialize_element(&byte))?;
        bytes.end()
    }
}

/// A natural read from its written form, held as a built one is.
struct Decoded(Nat);

impl<'de> Deserialize<'de> for Decoded {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Decoded, D::Error> {
        struct Spelled;

        impl<'de> Visitor<'de> for Spelled {
            type Value = Decoded;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a natural in its written form")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut bytes: A) -> Result<Decoded, A::Error> {
                read_natural(&mut bytes).map(Decoded)
            }
        }

        read_through(deserializer, Spelled)
    }
}

/// The written form of a natural a record or a slice holds on its own.
///
/// A field names it, `#[serde(with = "skep_address::written::natural")]`,
/// so a count, a width or an ordinal that stands outside a tumbler is
/// written as a tumbler's component is.
pub mod natural {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Decoded, Nat, Natural};

    /// Writes `n` in its written form.
    ///
    /// # Errors
    ///
    /// Answers the serializer's own refusal of a byte.
    pub fn serialize<S: Serializer>(n: &Nat, serializer: S) -> Result<S::Ok, S::Error> {
        Natural(n).serialize(serializer)
    }

    /// Reads a natural from its written form, held as a built one is.
    ///
    /// # Errors
    ///
    /// Refuses, by name, a number written long and one the bytes end before
    /// or inside, as the deserializer's error.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Nat, D::Error> {
        Decoded::deserialize(deserializer).map(|Decoded(n)| n)
    }
}

/// The written form of a natural that may be absent.
///
/// The option's own mark, then the natural as [`natural`] writes one.
pub mod optional_natural {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Decoded, Nat, Natural};

    /// Writes the option's mark and, where it holds one, the natural.
    ///
    /// # Errors
    ///
    /// Answers the serializer's own refusal.
    pub fn serialize<S: Serializer>(n: &Option<Nat>, serializer: S) -> Result<S::Ok, S::Error> {
        n.as_ref().map(Natural).serialize(serializer)
    }

    /// Reads the option's mark and, where it says one follows, the natural.
    ///
    /// # Errors
    ///
    /// Refuses what [`natural`](super::natural)'s read refuses, and a mark
    /// that is no option's.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Nat>, D::Error> {
        Ok(Option::<Decoded>::deserialize(deserializer)?.map(|Decoded(n)| n))
    }
}

/// The written form of a sequence of naturals.
///
/// The sequence's count as the serializer writes one, then each natural as
/// [`natural`] writes one.
pub mod naturals {
    use std::fmt;

    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    use super::{Decoded, Nat, Natural};

    /// Writes the sequence's count and each natural.
    ///
    /// # Errors
    ///
    /// Answers the serializer's own refusal.
    pub fn serialize<S: Serializer>(naturals: &[Nat], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(naturals.iter().map(Natural))
    }

    /// Reads the sequence one natural at a time.
    ///
    /// Nothing is reserved from the count the bytes declare.
    ///
    /// # Errors
    ///
    /// Refuses what [`natural`](super::natural)'s read refuses, including
    /// where the input runs out before the count its bytes declare.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Nat>, D::Error> {
        struct Each;

        impl<'de> Visitor<'de> for Each {
            type Value = Vec<Nat>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of naturals")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut naturals: A) -> Result<Vec<Nat>, A::Error> {
                let mut read = Vec::new();
                while let Some(Decoded(n)) = naturals.next_element()? {
                    read.push(n);
                }
                Ok(read)
            }
        }

        deserializer.deserialize_seq(Each)
    }
}

/// The written form of an ordered map whose values are naturals.
///
/// The map as the serializer writes one — its count, then each key and
/// value in key order — each value as [`natural`] writes a natural.
pub mod natural_values {
    use std::fmt;
    use std::marker::PhantomData;

    use serde::de::{MapAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Decoded, Nat, Natural};

    /// Writes the map's count and each key with its natural, in key order.
    ///
    /// # Errors
    ///
    /// Answers the serializer's own refusal.
    pub fn serialize<K, S>(map: &im::OrdMap<K, Nat>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize + Ord,
        S: Serializer,
    {
        serializer.collect_map(map.iter().map(|(key, n)| (key, Natural(n))))
    }

    /// Reads the map one entry at a time.
    ///
    /// Nothing is reserved from the count the bytes declare, and a repeated
    /// key keeps the later natural.
    ///
    /// # Errors
    ///
    /// Refuses a key its own decode refuses and what
    /// [`natural`](super::natural)'s read refuses, including where the input
    /// runs out before the count its bytes declare.
    pub fn deserialize<'de, K, D>(deserializer: D) -> Result<im::OrdMap<K, Nat>, D::Error>
    where
        K: Deserialize<'de> + Ord + Clone,
        D: Deserializer<'de>,
    {
        struct Entries<K>(PhantomData<K>);

        impl<'de, K: Deserialize<'de> + Ord + Clone> Visitor<'de> for Entries<K> {
            type Value = im::OrdMap<K, Nat>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map whose values are naturals")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
                let mut map = im::OrdMap::new();
                while let Some((key, Decoded(n))) = entries.next_entry()? {
                    map.insert(key, n);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_map(Entries(PhantomData))
    }
}
