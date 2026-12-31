//! Stretches of content addresses, each with the place that it stands at.
//!
//! A version's page is a list of runs, a run some addresses in a row. Two questions
//! are asked of many runs together: whether an address stands among them, and at which
//! place it stands first. [`Places`] answers both by its runs cut apart, so that no two
//! of them share an address, and never word by word.

use std::collections::{BTreeMap, HashMap};

/// A stretch of addresses in a row: `width` of them, from `prefix` and the number
/// `first` on, the first of them at `place`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stretch {
    /// The addresses' components before their last.
    pub(super) prefix: String,
    /// The first address's last component.
    pub(super) first: u64,
    /// How many there are.
    pub(super) width: u64,
    /// The place of the first of them.
    pub(super) place: u64,
}

impl Stretch {
    /// Returns the number past the last.
    pub(super) fn end(&self) -> u64 {
        self.first.saturating_add(self.width)
    }

    /// Returns the first address.
    pub(super) fn address(&self) -> String {
        format!("{}.{}", self.prefix, self.first)
    }
}

/// Addresses, each with the lowest place at which it was put.
#[derive(Debug, Clone, Default)]
pub(super) struct Places {
    /// By prefix, each stretch by its first number: the number past its last, and the
    /// place of its first. No two overlap.
    by_prefix: HashMap<String, BTreeMap<u64, (u64, u64)>>,
}

impl Places {
    /// Puts `stretch` in, where nothing stands yet: an address that stands keeps its
    /// place, so runs put in by the order of their places keep the lowest.
    pub(super) fn put(&mut self, stretch: &Stretch) {
        let held = self.by_prefix.entry(stretch.prefix.clone()).or_default();
        let (mut at, end) = (stretch.first, stretch.end());
        while at < end {
            if let Some((_, (past, _))) = held.range(..=at).next_back().filter(|(_, (past, _))| *past > at) {
                at = *past;
                continue;
            }
            let until = held.range(at..).next().map_or(end, |(next, _)| end.min(*next));
            held.insert(at, (until, stretch.place + (at - stretch.first)));
            at = until;
        }
    }

    /// Returns the stretch that holds `prefix` and `number`, from that number on.
    pub(super) fn at(&self, prefix: &str, number: u64) -> Option<Stretch> {
        let (first, (past, place)) = self.by_prefix.get(prefix)?.range(..=number).next_back().filter(|(_, (past, _))| *past > number)?;
        Some(Stretch { prefix: prefix.to_string(), first: number, width: past - number, place: place + (number - first) })
    }

    /// Returns the first number past `number` that stands here behind `prefix`.
    pub(super) fn next(&self, prefix: &str, number: u64) -> Option<u64> {
        self.by_prefix.get(prefix)?.range(number + 1..).next().map(|(first, _)| *first)
    }

    /// Returns what of `stretch` stands nowhere here, in its order.
    pub(super) fn lacks(&self, stretch: &Stretch) -> Vec<Stretch> {
        let Some(held) = self.by_prefix.get(&stretch.prefix) else { return vec![stretch.clone()] };
        let (mut at, end, mut out) = (stretch.first, stretch.end(), Vec::new());
        while at < end {
            if let Some((_, (past, _))) = held.range(..=at).next_back().filter(|(_, (past, _))| *past > at) {
                at = *past;
                continue;
            }
            let until = held.range(at..).next().map_or(end, |(next, _)| end.min(*next));
            out.push(Stretch { prefix: stretch.prefix.clone(), first: at, width: until - at, place: stretch.place + (at - stretch.first) });
            at = until;
        }
        out
    }

    /// Returns whether an address of `stretch` stands here.
    pub(super) fn touches(&self, stretch: &Stretch) -> bool {
        self.by_prefix.get(&stretch.prefix).is_some_and(|held| held.range(..stretch.end()).next_back().is_some_and(|(_, (past, _))| *past > stretch.first))
    }

    /// Returns every stretch, by its place.
    pub(super) fn by_place(&self) -> Vec<Stretch> {
        let mut all: Vec<Stretch> = self.by_prefix.iter().flat_map(|(prefix, held)| held.iter().map(|(first, (past, place))| Stretch { prefix: prefix.clone(), first: *first, width: past - first, place: *place })).collect();
        all.sort_by_key(|stretch| stretch.place);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(first: u64, width: u64, place: u64) -> Stretch {
        Stretch { prefix: "1.0.1.0.64.0.1".to_string(), first, width, place }
    }

    /// An address that is put in twice keeps the lower place, also where a later run
    /// lies about an earlier one, and what is lacked is told in pieces.
    #[test]
    fn an_address_keeps_the_place_it_was_first_put_at() {
        let mut places = Places::default();
        places.put(&run(5, 3, 1));
        places.put(&run(3, 8, 4));
        let at = |number| places.at("1.0.1.0.64.0.1", number).map(|found| found.place);
        assert_eq!([3, 4, 5, 7, 8, 10, 11, 2].map(at), [Some(4), Some(5), Some(1), Some(3), Some(9), Some(11), None, None]);
        assert_eq!(places.by_place().iter().map(|s| (s.first, s.width, s.place)).collect::<Vec<_>>(), [(5, 3, 1), (3, 2, 4), (8, 3, 9)]);
        assert_eq!(places.lacks(&run(1, 12, 1)).iter().map(|s| (s.first, s.width, s.place)).collect::<Vec<_>>(), [(1, 2, 1), (11, 2, 11)]);
        assert_eq!((places.next("1.0.1.0.64.0.1", 1), places.next("1.0.1.0.64.0.1", 8)), (Some(3), None));
        assert!(places.touches(&run(10, 5, 1)) && !places.touches(&run(11, 5, 1)) && !places.touches(&run(1, 2, 1)));
    }
}
