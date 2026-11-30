//! Three signed frames, spelled out byte for byte: an entry frame over a
//! link deposit, one over a publish shot, and a record frame over a claim.
//!
//! A signature is made over the frame's bytes, so the frame is a format of
//! its own: every address in it is the address's dotted-decimal text and
//! every position and width a fixed eight bytes, whatever form a journal or
//! a checkpoint writes an address in. Each frame here is composed by the
//! crate's own builders from fixed values and held to the bytes it must be,
//! as hex, so a change that moved one byte a signer signs — an address row
//! spelled by another form among them — fails here by name.

use std::num::NonZeroU64;

use skep_address::{Nat, Span, Tumbler};
use skep_identity::{
    entry_body_make_link, entry_body_publish, entry_frame, unit_span, BoardTerm, DocTerm, LinkSlots, RecordFrame,
    RecordRows, ShotBase, ShotSegmentPiece,
};

use crate::common::*;

/// The signing algorithm's token every frame here is framed under.
const ALG: &str = "mldsa65-ed25519";

/// The board term every frame here names: a position and a chain.
fn board() -> BoardTerm {
    BoardTerm { log_position: 41_207, chain: [0x5A; 32] }
}

/// `bytes` as hex digits, thirty-two bytes a line.
fn hex(bytes: &[u8]) -> String {
    bytes.chunks(32).map(|line| line.iter().map(|b| format!("{b:02x}")).collect::<String>()).collect::<Vec<_>>().join("\n")
}

/// `text`'s hex digits, its line breaks and spaces apart.
fn unspaced(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join("\n")
}

/// An entry frame over a link deposit: a `make_link` whose `from` is a
/// content span holding a component past a machine word, whose `to` is two
/// documents by address and whose type is one commons address.
fn a_link_deposit() -> Vec<u8> {
    let (account, home) = (addr(&[1, 0, 1]), addr(&[1, 0, 1, 0, 65]));
    let past_a_word = (Nat::from(1u32) << 64u32) + Nat::from(7u32);
    let start = Tumbler::new([1u32, 0, 1, 0, 65, 0, 1].map(Nat::from).into_iter().chain([past_a_word])).expect("nonempty");
    let width = Tumbler::new([0u32, 0, 0, 0, 0, 0, 0, 300].map(Nat::from)).expect("nonempty");
    let from = [Span::new(start, width).expect("a content span")];
    let to = [unit_span(&addr(&[1, 0, 1, 0, 66])), unit_span(&addr(&[1, 0, 2, 0, 128]))];
    let ty = [unit_span(&addr(&[1, 1, 0, 1, 0, 1, 0, 3, 23]))];
    let body = entry_body_make_link(LinkSlots { from: from.iter(), to: to.iter(), ty: ty.iter() });
    entry_frame(ALG, board(), &account, DocTerm::One(&home), &body)
}

/// An entry frame over a publish shot: two values, a window of three
/// positions onto a published document, one more value, a stretch of the
/// base and the base itself, a member at an extent.
fn a_publish_shot() -> Vec<u8> {
    let (account, trunk) = (addr(&[1, 0, 1]), addr(&[1, 0, 1, 0, 65]));
    let window = addr(&[1, 0, 2, 0, 128, 0, 1, 16_384]);
    let base = addr(&[1, 0, 1, 0, 65, 2]);
    let body = entry_body_publish(
        [
            ShotSegmentPiece::Value(b"a"),
            ShotSegmentPiece::Value(b"b"),
            ShotSegmentPiece::Window { start: &window, width: NonZeroU64::new(3).expect("a width") },
            ShotSegmentPiece::Value(b"c"),
            ShotSegmentPiece::Stretch { start: 2, width: 300 },
        ],
        Some(ShotBase { member: &base, extent: 70_000 }),
    );
    entry_frame(ALG, board(), &account, DocTerm::One(&trunk), &body)
}

/// A record frame over a claim: the claim's type, the account it claims
/// for, no record replaced and no fork point, and its canonical record.
fn a_claim() -> Vec<u8> {
    let (home_account, home) = (addr(&[1, 0, 1]), addr(&[1, 0, 1, 0, 1]));
    let (ty, to) = (addr(&[1, 1, 0, 1, 0, 1, 0, 3, 1]), [addr(&[1, 0, 300])]);
    let rows = RecordRows { ty: &ty, to: &to, replaces: None, lineage_fork_point: None, sigless_canonical_record: br#"{"v":1}"# };
    RecordFrame { board: board(), home_account: &home_account, home: &home, rows }.to_bytes(ALG)
}

/// The bytes [`a_link_deposit`] is.
const A_LINK_DEPOSIT: &str = "\
    736b65702d656e7472792d76310000000f6d6c64736136352d65643235353139 \
    00000028000000000000a0f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a \
    5a5a5a5a5a5a5a5a5a5a5a5a00000005312e302e310000000a312e302e312e30 \
    2e3635000000096d616b655f6c696e6b000000bd030000000000000001000000 \
    12312e312e302e312e302e312e302e332e323300000011302e302e302e302e30 \
    2e302e302e302e3103000000000000000100000023312e302e312e302e36352e \
    302e312e313834343637343430373337303935353136323300000011302e302e \
    302e302e302e302e302e3330300300000000000000020000000a312e302e312e \
    302e363600000009302e302e302e302e310000000b312e302e322e302e313238 \
    00000009302e302e302e302e3100000000";

/// The bytes [`a_publish_shot`] is.
const A_PUBLISH_SHOT: &str = "\
    736b65702d656e7472792d76310000000f6d6c64736136352d65643235353139 \
    00000028000000000000a0f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a \
    5a5a5a5a5a5a5a5a5a5a5a5a00000005312e302e310000000a312e302e312e30 \
    2e3635000000077075626c6973680000009d0000000000000006020000000000 \
    000002000000016100000001620100000015312e302e322e302e3132382e302e \
    312e313633383400000000000000030200000000000000010000000163000000 \
    210100000000000000010000000c312e302e312e302e36352e32000000000001 \
    1170000000097374726574636865730000000000000001000000000000000200 \
    0000000000012c0000000000000006";

/// The bytes [`a_claim`] is.
const A_CLAIM: &str = "\
    736b65702d656e7472792d76310000000f6d6c64736136352d65643235353139 \
    00000028000000000000a0f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a \
    5a5a5a5a5a5a5a5a5a5a5a5a00000005312e302e3100000009312e302e312e30 \
    2e31000000067265636f72640000004501000000000000000100000011312e31 \
    2e302e312e302e312e302e332e3101000000000000000100000007312e302e33 \
    30300000000000000000000000077b2276223a317d";

#[test]
fn a_signed_frame_is_the_bytes_it_was_whatever_form_an_address_is_stored_in() {
    for (what, frame, pinned) in [
        ("an entry frame over a link deposit", a_link_deposit(), A_LINK_DEPOSIT),
        ("an entry frame over a publish shot", a_publish_shot(), A_PUBLISH_SHOT),
        ("a record frame over a claim", a_claim(), A_CLAIM),
    ] {
        assert_eq!(hex(&frame), unspaced(pinned), "{what}: the bytes a signature is made over");
    }
    // The address rows are text: the link deposit's frame holds its home in
    // dotted decimal, and its span's start with the component past a word
    // spelled out in digits.
    let frame = a_link_deposit();
    let holds = |text: &str| frame.windows(text.len()).any(|window| window == text.as_bytes());
    assert!(holds("1.0.1.0.65") && holds("1.0.1.0.65.0.1.18446744073709551623"), "an address row is the address's dotted-decimal text");
}
