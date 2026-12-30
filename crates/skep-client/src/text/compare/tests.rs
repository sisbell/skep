//! The unit suite of a comparison: the parts that its gone spans are read in.
//!
//! The comparison against a scripted board is held in the shell's suite of
//! `text.diff`.

use super::*;
use crate::board::frames::{MAX_DELIVERY_ITEMS, MAX_WIRE_LIST};
use crate::dial::MAX_ANSWER_BYTES;

/// The gone spans are read in parts no larger than their bounds.
///
/// A part asks no more positions than the delivery budget, no more spans
/// than a wire list, and no more positions than the dialer's answer cap
/// holds at the most room one takes under its span's addresses — an item
/// of its own a position, which the cap holds a little under the budget's
/// positions of even at a short address; a span past a
/// part goes on in the next, from where the last left it; and a span marked
/// withheld, or read to its end, is in none (the mutant that sizes a part by
/// the delivery budget alone asks an answer that may pass the cap).
#[test]
fn the_gone_spans_are_read_in_parts_no_larger_than_their_bounds() {
    let span = |prefix: &str, width: u64| Gone { before: 1, prefix: prefix.to_string(), first: 1, width };
    let short = "1.0.1.0.65.0.1";
    // The room a position takes under a span's longest address, its last.
    let room = |gone: &Gone| (frames::I_ITEM_ROOM + format!("{}.{}", gone.prefix, gone.first + gone.width).len()) as u64;
    let budget = (MAX_ANSWER_BYTES - frames::I_DELIVERY_ENVELOPE) as u64;
    // One long span under a short address: the answer cap bounds a part, a
    // little under the delivery budget's positions.
    let long = [span(short, 3 * MAX_DELIVERY_ITEMS + 5)];
    let asked = parts(&long, &[0], &[false]);
    let fits = budget / room(&long[0]);
    assert!(fits < MAX_DELIVERY_ITEMS && 10 * fits >= 8 * MAX_DELIVERY_ITEMS, "premise: at the most room a position takes, the cap holds a little under the budget's positions: {fits}");
    assert_eq!(
        asked.iter().map(|part| (part.len(), part[0].into, part[0].width)).collect::<Vec<_>>(),
        [(1, 0, fits), (1, fits, fits), (1, 2 * fits, fits), (1, 3 * fits, 3 * MAX_DELIVERY_ITEMS + 5 - 3 * fits)]
    );
    assert_eq!(parts(&long, &[MAX_DELIVERY_ITEMS + 7], &[false])[0][0], Stretch { span: 0, into: MAX_DELIVERY_ITEMS + 7, width: fits }, "from where the last read left it");
    // Under a long address the answer cap bounds a part first.
    let deep = format!("1.0.1{}.0.1", ".1".repeat(60));
    let fits = budget / room(&span(&deep, MAX_DELIVERY_ITEMS));
    assert!(fits < MAX_DELIVERY_ITEMS, "premise: at this room the cap holds fewer positions than the budget");
    let asked = parts(&[span(&deep, MAX_DELIVERY_ITEMS)], &[0], &[false]);
    assert_eq!(asked.iter().map(|part| (part[0].into, part[0].width)).collect::<Vec<_>>(), [(0, fits), (fits, fits), (2 * fits, MAX_DELIVERY_ITEMS - 2 * fits)], "each part within the cap");
    // Many short spans: a wire list's spans bound a part, and every bound holds.
    let many: Vec<Gone> = (0..2 * MAX_WIRE_LIST as u64 + 3).map(|k| Gone { before: k + 1, prefix: short.to_string(), first: 2 * k + 1, width: 1 }).collect();
    let asked = parts(&many, &vec![0; many.len()], &vec![false; many.len()]);
    assert_eq!(asked.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_WIRE_LIST, MAX_WIRE_LIST, 3]);
    let mixed = [span(short, 100_000), span(&deep, 50_000), span(short, 90_000)];
    for part in parts(&mixed, &[0, 0, 0], &[false, false, false]) {
        let positions: u64 = part.iter().map(|asked| asked.width).sum();
        let bytes: u64 = part.iter().map(|asked| asked.width * room(&mixed[asked.span])).sum();
        assert!(positions <= MAX_DELIVERY_ITEMS && bytes <= budget && part.len() <= MAX_WIRE_LIST, "{part:?}");
    }
    assert_eq!(parts(&mixed, &[100_000, 0, 90_000], &[false, true, false]), Vec::<Vec<Stretch>>::new(), "read to its end, or withheld: in no part");
}
