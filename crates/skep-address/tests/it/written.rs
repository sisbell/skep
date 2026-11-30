//! A number's written form, held byte for byte: every natural and every
//! tumbler round-trips in one spelling, every other spelling is refused by
//! name, the written length is the bytes written, a write asks the heap for
//! nothing, and a count the bytes do not carry is refused in work the bytes
//! bound.
//!
//! The bytes are read here as a self-describing format shows them: a
//! spelling is a tuple of bytes, so its elements are its bytes, which a
//! codec that writes a tuple's elements and nothing beside them writes as
//! they stand.

use serde::de::value::{Error as Refused, SeqDeserializer};
use serde::{Deserialize, Serialize};
use skep_address::written::{natural_len, sequence_len, Sequence};
use skep_address::{Address, Nat, Span, Tumbler};

use crate::common::*;
use crate::heap::asked;

/// A natural as a record's field holds one outside a tumbler.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
struct Bare(#[serde(with = "skep_address::written::natural")] Nat);

/// The bytes `value` is written as: the elements of the tuples it hands a
/// serializer, in order.
fn written<T: Serialize>(value: &T) -> Vec<u8> {
    fn flat(node: &serde_json::Value, bytes: &mut Vec<u8>) {
        match node {
            serde_json::Value::Array(elements) => elements.iter().for_each(|element| flat(element, bytes)),
            other => bytes.push(u8::try_from(other.as_u64().expect("a byte")).expect("a byte")),
        }
    }
    let mut bytes = Vec::new();
    flat(&serde_json::to_value(value).expect("a spelling serializes"), &mut bytes);
    bytes
}

/// `bytes` read as a `T`: every byte must be read, and none past them asked
/// for.
fn read<'de, T: Deserialize<'de>>(bytes: &[u8]) -> Result<T, Refused> {
    T::deserialize(SeqDeserializer::<_, Refused>::new(bytes.iter().copied()))
}

/// The words `bytes` are refused in, read as a `T`.
fn refusal<'de, T: Deserialize<'de> + std::fmt::Debug>(bytes: &[u8]) -> String {
    read::<T>(bytes).expect_err("a spelling the write never makes").to_string()
}

/// 2 to the `bits`, plus `more`.
fn two_to(bits: u32, more: u32) -> Nat {
    (Nat::from(1u32) << bits) + Nat::from(more)
}

/// The naturals every cell here is held at: zero, the one-byte edge, a
/// machine word's edge on both sides, and numbers far past a word.
fn edge_values() -> Vec<Nat> {
    vec![
        n(0),
        n(1),
        n(127),
        n(128),
        n(300),
        Nat::from(u64::MAX),
        two_to(64, 0),
        two_to(64, 7),
        two_to(128, 9),
        two_to(12_288, 1),
    ]
}

#[test]
fn a_number_round_trips_in_its_one_spelling() {
    // The spelling, spelled out: seven bits a byte, low group first, the
    // high bit on every byte but the last.
    let nine_then = |last: u8| [vec![0x80; 9], vec![last]].concat();
    for (value, bytes) in [
        (n(0), vec![0x00]),
        (n(1), vec![0x01]),
        (n(127), vec![0x7F]),
        (n(128), vec![0x80, 0x01]),
        (n(300), vec![0xAC, 0x02]),
        (Nat::from(u64::MAX), [vec![0xFF; 9], vec![0x01]].concat()),
        (two_to(64, 0), nine_then(0x02)),
        (two_to(64, 7), [vec![0x87], vec![0x80; 8], vec![0x02]].concat()),
    ] {
        assert_eq!(written(&Bare(value.clone())), bytes, "{value} as a natural");
    }
    // Every edge value, as a natural on its own and as a component of a
    // tumbler: written, read back equal, written again to the same bytes,
    // and as long as the written length says.
    for value in edge_values() {
        let bytes = written(&Bare(value.clone()));
        assert_eq!(bytes.len() as u64, natural_len(&value), "{} bits: the written length is the bytes written", value.bits());
        let back: Bare = read(&bytes).expect("a natural reads back");
        assert_eq!(back.0, value);
        assert_eq!(written(&back), bytes, "written again to the same bytes");
        let whole = tumbler([n(1), value.clone(), n(5)]);
        let spelled = written(&whole);
        assert_eq!(spelled, [vec![3, 1], bytes.clone(), vec![5]].concat(), "a tumbler is its count and then its components");
        assert_eq!(spelled.len() as u64, sequence_len(&whole));
        let back: Tumbler = read(&spelled).expect("a tumbler reads back");
        assert_eq!(back, whole);
        assert_eq!(written(&back), spelled);
    }
    // The zero tumbler, a span's sentinel: one component, zero.
    assert_eq!(written(&t(&[0])), [1, 0]);
    assert_eq!(read::<Tumbler>(&[1, 0]).expect("the zero tumbler"), t(&[0]));
    // A link's address of eight components is nine bytes.
    let link = t(&[1, 1, 0, 1, 0, 1, 0, 2]);
    assert_eq!(written(&link), [8, 1, 1, 0, 1, 0, 1, 0, 2]);
    // An address is its tumbler, a span its start and then its width, and a
    // sequence lent over a tumbler's components is the tumbler.
    let element = addr(&[1, 0, 2, 0, 67, 0, 1, 300]);
    assert_eq!(written(&element), written(element.tumbler()));
    assert_eq!(read::<Address>(&written(&element)).expect("an address reads back"), element);
    let span = sp(&[1, 0, 2, 0, 67, 0, 1, 9], &[1, 0, 2, 0, 67, 0, 1, 300]);
    assert_eq!(written(&span), [written(span.start()), written(span.width())].concat());
    let parts: Vec<Nat> = link.iter().cloned().collect();
    assert_eq!(written(&Sequence::new(&parts).expect("a nonempty sequence")), written(&link));
    assert!(Sequence::new(&[]).is_err(), "no tumbler has no component");
    // A tumbler of more components than one byte counts: its count is two.
    let long = tumbler(std::iter::repeat_n(n(1), 300));
    let spelled = written(&long);
    assert_eq!((spelled.len(), &spelled[..2]), (302, &[0xAC, 0x02][..]));
    assert_eq!(read::<Tumbler>(&spelled).expect("a long tumbler reads back"), long);
    let _: Span = read_pair(&span);
}

/// `span` read back from its two tumblers' bytes, as a pair.
fn read_pair(span: &Span) -> Span {
    let pair = vec![written(span.start()), written(span.width())];
    let nested = SeqDeserializer::<_, Refused>::new(pair.into_iter().map(|bytes| SeqDeserializer::<_, Refused>::new(bytes.into_iter())));
    let back = Span::deserialize(nested).expect("a span reads back");
    assert_eq!(&back, span);
    back
}

#[test]
fn writing_a_tumbler_into_a_sized_buffer_asks_the_heap_for_nothing() {
    // The length is arithmetic and each byte is handed over as it is
    // spelled, so a write gathers nothing: into a buffer already as long as
    // the text it takes, a tumbler of small components and one of
    // components past a word are written with no request of the heap.
    let mut buffer: Vec<u8> = Vec::with_capacity(64 * 1024);
    for whole in [t(&[1, 1, 0, 1, 0, 1, 0, 2]), tumbler([n(1), two_to(64, 7), two_to(128, 9), two_to(12_288, 1)])] {
        buffer.clear();
        let ((), requests, _) = asked(|| serde_json::to_writer(&mut buffer, &whole).expect("the tumbler serializes"));
        assert_eq!(requests, 0, "a write of {} components asked the heap", whole.len());
        assert_eq!(serde_json::from_slice::<Tumbler>(&buffer).expect("what was written reads back"), whole);
    }
    for bare in [Bare(n(300)), Bare(two_to(12_288, 1))] {
        buffer.clear();
        let ((), requests, _) = asked(|| serde_json::to_writer(&mut buffer, &bare).expect("a natural serializes"));
        assert_eq!(requests, 0, "a write of a natural of {} bits asked the heap", bare.0.bits());
    }
}

#[test]
fn every_other_spelling_is_refused_by_name() {
    // One byte string a value. The forms a looser reader would take for a
    // number it already has a spelling of are each refused where they are
    // read, in words that say which. (A natural as a count of digits and
    // then its digits, whose zero top digit a reader could admit, has no
    // spelling here at all: there is no count to pad.)
    let long = "is written long: its spelling ends in a zero byte past its first";
    // A trailing zero group: 5 and 0 each written in two bytes.
    assert!(refusal::<Bare>(&[0x85, 0x00]).contains(&format!("a natural {long}")));
    assert!(refusal::<Bare>(&[0x80, 0x00]).contains(&format!("a natural {long}")));
    // A number of twelve bytes ending in a zero group.
    let twelve = [vec![0x81; 11], vec![0x00]].concat();
    assert!(refusal::<Bare>(&twelve).contains(&format!("a natural {long}")));
    // A number the bytes end inside, and no number at all.
    assert!(refusal::<Bare>(&[0x85]).contains("the bytes end inside a natural"));
    assert!(refusal::<Bare>(&[0x80; 11]).contains("the bytes end inside a natural"));
    assert!(refusal::<Bare>(&[]).contains("the bytes end where a natural begins"));
    // A tumbler: its count written long, a count of zero, a component
    // written long, bytes that end before a component and inside one, and
    // a count no machine word holds.
    assert!(refusal::<Tumbler>(&[0x82, 0x00, 1, 1]).contains(&format!("a tumbler's count of components {long}")));
    assert!(refusal::<Tumbler>(&[0x00]).contains("T0 admits only nonempty tumblers"));
    assert!(refusal::<Tumbler>(&[]).contains("the bytes end where a tumbler's count of components begins"));
    assert!(refusal::<Tumbler>(&[2, 1, 0x85, 0x00]).contains(&format!("a tumbler's component {long}")));
    assert!(refusal::<Tumbler>(&[3, 1, 2]).contains("a tumbler's count declares 3 components and its bytes carry 2"));
    assert!(refusal::<Tumbler>(&[2, 1, 0x85]).contains("the bytes end inside a tumbler's component"));
    let past_a_word = [vec![0x80; 10], vec![0x01]].concat();
    assert!(refusal::<Tumbler>(&past_a_word).contains("a tumbler's count of components is past a machine word"));
    // Bytes past the value are the reader's to refuse: a self-describing
    // format holds the read to the elements it has.
    assert!(read::<Bare>(&[0x05, 0x00]).is_err(), "a byte past a natural");
    assert!(read::<Tumbler>(&[1, 5, 0]).is_err(), "a byte past a tumbler");
    // An address and a span are refused through their own doors over the
    // tumbler's: T4, and T12.
    assert!(read::<Address>(&[4, 1, 0, 0, 2]).is_err(), "a tumbler that is no address");
}

#[test]
fn a_count_the_bytes_do_not_carry_is_refused_in_work_the_bytes_bound() {
    // A tumbler claiming 2^60 components over twelve bytes: its count is
    // nine of them, three components follow, and the read is refused where
    // the bytes end, having reserved room for a bounded number of components
    // and no more — never the count's.
    let claimed: Vec<u8> = [vec![0x80; 8], vec![0x10], vec![1, 2, 3]].concat();
    assert_eq!(claimed.len(), 12);
    let (outcome, requests, bytes) = asked(|| read::<Tumbler>(&claimed));
    let refused = outcome.expect_err("a count of 2^60 over twelve bytes").to_string();
    assert!(refused.contains("a tumbler's count declares 1152921504606846976 components and its bytes carry 3"), "{refused}");
    assert!(bytes <= 2_048 && requests <= 8, "a refused count asked {bytes} B in {requests} requests");
    // A megabyte of continuation bytes and a last byte is a number, and is
    // admitted as the number it is, in room a constant times its bytes.
    let megabyte: Vec<u8> = [vec![0x80; 1 << 20], vec![0x01]].concat();
    let (outcome, requests, bytes) = asked(|| read::<Bare>(&megabyte));
    assert_eq!(outcome.expect("a long number reads").0, two_to(7 * (1 << 20), 0));
    assert!(bytes <= 4 * megabyte.len() as u64 && requests <= 64, "a number of a megabyte asked {bytes} B in {requests} requests");
    // The same number as a tumbler's component.
    let inside: Vec<u8> = [vec![1], megabyte.clone()].concat();
    let (outcome, _, bytes) = asked(|| read::<Tumbler>(&inside));
    assert_eq!(outcome.expect("a long component reads").len(), 1);
    assert!(bytes <= 4 * megabyte.len() as u64);
}
