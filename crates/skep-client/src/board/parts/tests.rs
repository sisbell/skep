//! The cut of a read into parts, and the requests a read refused for its size
//! goes on by, over a board that answers no more than it is told to.

use std::cell::RefCell;

use serde_json::json;

use super::*;

/// The error of a read past the client's own cap.
#[derive(Debug, PartialEq)]
struct TooLong;

/// What a board says of a read past what it answers.
#[derive(Clone, Copy, Debug)]
enum Says {
    /// `too_many_items`, with this many positions said to fit.
    Fits(u64),
    /// `too_many_items`, with as many said to fit as were asked and this many
    /// more.
    Asked(u64),
    /// `too_many_items` with no count.
    Nothing,
    /// An answer longer than the client reads.
    TooLong,
}

/// A part's stretches: each its span, where it begins in it and its width.
type Plain = Vec<(usize, u64, u64)>;

/// Reads `widths` in parts at a board that answers `most` positions a read,
/// `says` its word on a longer one, and returns the requests in order, each
/// its stretches, with the stretches `take` was handed.
///
/// A board that says what fits says no more than `most`: the count is
/// `most` for [`Says::Fits`] of anything above it.
fn read(widths: &[u64], most: u64, says: Says) -> (Vec<Plain>, Result<Plain, Box<ListFault<TooLong>>>) {
    let plain = |part: &[Stretch]| part.iter().map(|s| (s.span, s.into, s.width)).collect::<Plain>();
    let asked = RefCell::new(Vec::new());
    let mut taken = Vec::new();
    let whole = vec![widths.iter().enumerate().map(|(span, &width)| Stretch { span, into: 0, width }).collect()];
    let read = read_parts(
        whole,
        |part| {
            // No read of `n` positions makes more than `2n - 1` requests, so a
            // reader that goes round is stopped here.
            assert!((asked.borrow().len() as u64) < 2 * widths.iter().sum::<u64>() - 1, "{says:?}: more requests than two a position less one");
            asked.borrow_mut().push(plain(part));
            json!(positions(part))
        },
        |s| format!("{}+{}", s.span, s.into),
        |frame| {
            let width = frame.as_u64().unwrap();
            let refused = |site: Value| Ok(json!({"resp": "rejected", "code": "too_many_items", "op": "retrieve_v", "site": site}));
            match says {
                _ if width <= most => Ok(json!({"resp": "delivery"})),
                Says::Fits(fits) => refused(json!({"budget": 8_454_144, "fits": fits.min(most)})),
                Says::Asked(more) => refused(json!({"budget": 131_072, "fits": width + more})),
                Says::Nothing => Ok(json!({"resp": "rejected", "code": "too_many_items", "op": "retrieve_v"})),
                Says::TooLong => Err(TooLong),
            }
        },
        |_| true,
        |part, _| {
            taken.extend(plain(part));
            Ok::<bool, Box<ListFault<TooLong>>>(true)
        },
    );
    (asked.into_inner(), read.map(|()| taken))
}

#[test]
fn a_read_in_parts_holds_the_boards_budget_and_the_dialers_cap() {
    let shape = |parts: Vec<Vec<Stretch>>| parts.into_iter().map(|part| part.into_iter().map(|s| (s.span, s.into, s.width)).collect::<Vec<_>>()).collect::<Vec<_>>();
    assert_eq!(shape(cut(&[], |_| 0)), Vec::<Vec<_>>::new());
    assert_eq!(shape(cut(&[0], |_| 0)), Vec::<Vec<_>>::new(), "no position is asked for nothing");
    assert_eq!(shape(cut(&[131_072], |_| 0)), [[(0, 0, 131_072)]]);
    assert_eq!(shape(cut(&[131_073], |_| 0)), [[(0, 0, 131_072)], [(0, 131_072, 1)]]);
    assert_eq!(shape(cut(&[3, 0, 131_071], |_| 0)), [vec![(0, 0, 3), (2, 0, 131_069)], vec![(2, 131_069, 2)]]);
    // No more positions than an answer within the cap has room for, and one
    // at least.
    let room = (MAX_ANSWER_BYTES - frames::I_DELIVERY_ENVELOPE) as u64;
    assert_eq!(shape(cut(&[5], |_| room / 2)), [[(0, 0, 2)], [(0, 2, 2)], [(0, 4, 1)]]);
    assert_eq!(shape(cut(&[2], |_| u64::MAX)), [[(0, 0, 1)], [(0, 1, 1)]]);
}

/// A refusal that says what fits is gone on by that many, and the rest after.
///
/// The parts are asked in the order of the positions, across spans too, and
/// one request is refused for each part but the last.
#[test]
fn a_refused_read_is_asked_again_for_what_fits_and_then_the_rest() {
    let (asked, taken) = read(&[10], 4, Says::Fits(4));
    assert_eq!(asked, [[(0, 0, 10)], [(0, 0, 4)], [(0, 4, 6)], [(0, 4, 4)], [(0, 8, 2)]]);
    assert_eq!(taken.unwrap(), [(0, 0, 4), (0, 4, 4), (0, 8, 2)], "each position once, in order");

    // Three spans of three: what fits ends inside the second, and the rest
    // begins there.
    let (asked, taken) = read(&[3, 3, 3], 4, Says::Fits(4));
    assert_eq!(asked[..3], [vec![(0, 0, 3), (1, 0, 3), (2, 0, 3)], vec![(0, 0, 3), (1, 0, 1)], vec![(1, 1, 2), (2, 0, 3)]]);
    assert_eq!(taken.unwrap(), [(0, 0, 3), (1, 0, 1), (1, 1, 2), (2, 0, 2), (2, 2, 1)]);
}

/// A count of none, or of as many as were asked or more, says nothing, and
/// so does an answer too long: the part is read as its halves.
///
/// The requests are those of a refusal with no count, one for one, and no
/// more than two a position less one.
#[test]
fn a_count_that_shrinks_nothing_is_read_as_no_count_and_the_part_as_its_halves() {
    let halved = [[(0, 0, 5)], [(0, 0, 2)], [(0, 2, 3)], [(0, 2, 1)], [(0, 3, 2)]];
    for says in [Says::Nothing, Says::Fits(0), Says::Asked(0), Says::Asked(1), Says::Asked(1 << 40), Says::TooLong] {
        let (asked, taken) = read(&[5], 2, says);
        assert_eq!(asked, halved, "{says:?}");
        assert_eq!(taken.unwrap(), [(0, 0, 2), (0, 2, 1), (0, 3, 2)], "{says:?}");
    }
    for says in [Says::Nothing, Says::Fits(0), Says::Fits(1), Says::Asked(0), Says::TooLong] {
        let (asked, taken) = read(&[64], 1, says);
        assert_eq!((asked.len(), taken.unwrap().len()), (127, 64), "{says:?}: down to one position, two requests a position less one");
    }
}

/// One position refused alone is the read's refusal, whatever it says fits,
/// and no part after it is asked.
#[test]
fn one_position_refused_alone_ends_the_read() {
    for says in [Says::Nothing, Says::Fits(0), Says::Asked(0), Says::Asked(1)] {
        let (asked, taken) = read(&[1, 1], 0, says);
        assert_eq!(asked.last().unwrap(), &[(0, 0, 1)], "{says:?}: {asked:?}");
        assert!(matches!(taken, Err(ref fault) if matches!(&**fault, ListFault::Refused { about, rejection, .. } if about == "0+0" && rejection.code() == "too_many_items")), "{says:?}: {taken:?}");
    }
    let (asked, taken) = read(&[1, 1], 0, Says::TooLong);
    assert_eq!((asked.len(), taken), (2, Err(Box::new(ListFault::Read(TooLong)))), "an answer too long at one position is the read's own error");
}
