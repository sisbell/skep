//! What is shared with every account, from a place on: the addresses at which
//! the any-principal index has something to answer, in the order of the
//! address answered (PUB-3073, PUB-3076, PUB-3078).
//!
//! A share is stored at the address it names and answered there, or, where that
//! is wider than its giver's own account, at that account, which lies beneath
//! it (PUB-2081). So two things stand at an address: a share stored there, and
//! a share stored above it by the account that the address is. The index is in
//! the order of the first, and this walk is in the order of both together: it
//! goes along the stored addresses, and at each that an account beneath it has
//! shared over it opens those givers, whose addresses follow, before the next
//! stored address that is past them all.
//!
//! What lies past a place is so found in two: the index from that place on, and
//! the shares stored at the place itself and at each account above it, whose
//! givers may lie further on.
//!
//! The walk decides nothing. Whether the owner of an address is one of those
//! who shared over it is asked when the answer is made, by M10, which ends the
//! page too. And the givers at one address are never gone through, since
//! anybody may add to them: those beneath it stand together and are sought, and
//! so is the one that may own it ([`World::nearest_who_shared_with_all`]).

use std::iter::Peekable;
use std::ops::Bound::{Excluded, Unbounded};

use im::{ordmap, ordset, OrdMap, OrdSet};
use skep_address::{validate, Address, Level, Tumbler};
use skep_febe::UniversalPlace;
use skep_namespace::prefix_contains;

use crate::world::World;

impl World {
    /// Returns each address past `past` at which the any-principal index has
    /// something to answer, in address order, each once.
    ///
    /// `past` is cut at and never looked up. An address is handed over whether
    /// or not its owner is among those who shared there, since a page is ended
    /// by the addresses it looked at, and anybody may share over what is not
    /// theirs (PUB-3074).
    ///
    /// **Cost.** At the most one look in the index for each account above `past`
    /// ([`down_to`]), the seek, and for each address taken one step of the index, one seek among the
    /// givers stored there, and one comparison for each stored account above it
    /// that has givers left. Nothing of it grows with what is shared besides,
    /// nor with how many have shared over one address, but by the logarithm of
    /// a seek.
    pub fn universal_places<'w>(&'w self, past: Option<&Address>) -> impl Iterator<Item = UniversalPlace<'w>> + 'w {
        Places::past(&self.grants.universal, past)
    }

    /// Returns, of the accounts that share exactly `prefix` with every account,
    /// the nearest that `prefix` is or lies in; `None` where none of them is
    /// one.
    ///
    /// Each of them is a seat, so where the owner of `prefix`, which is its
    /// nearest seat, is among them, it is this one. Whether it is the owner is
    /// not asked here: an account nearer still may hold a seat.
    ///
    /// **Cost.** A few looks among those who shared it ([`down_to`]), however
    /// many they are.
    pub fn nearest_who_shared_with_all(&self, prefix: &Address) -> Option<&Address> {
        let issuers = self.grants.universal.get(prefix)?;
        down_to(prefix, move |account| issuers.range::<_, Address>(..=account).next_back(), |issuer| *issuer).next()
    }
}

/// The givers of one stored address whose accounts lie beneath it, from a
/// place on.
struct Beneath<'w> {
    /// The stored address.
    prefix: &'w Address,
    givers: Peekable<ordset::RangedIter<'w, Address>>,
}

impl<'w> Beneath<'w> {
    /// Returns the givers of `prefix` beneath it and past `past`, which is
    /// `prefix` or an address beneath it; `None` where there is none, as at a
    /// document, beneath which no account lies.
    fn past(prefix: &'w Address, givers: &'w OrdSet<Address>, past: &Address) -> Option<Beneath<'w>> {
        if prefix.level() != Level::Account {
            return None;
        }
        // What lies beneath an address follows it directly, so the first giver
        // that does not ends them.
        let mut beneath = Beneath { prefix, givers: givers.range::<_, Address>((Excluded(past), Unbounded)).peekable() };
        beneath.next().is_some().then_some(beneath)
    }

    /// Returns the next giver beneath, without taking it.
    fn next(&mut self) -> Option<&'w Address> {
        let prefix = self.prefix;
        self.givers.peek().copied().filter(|giver| prefix_contains(prefix, giver))
    }
}

/// The walk of [`World::universal_places`].
struct Places<'w> {
    stored: Peekable<ordmap::Iter<'w, Address, OrdSet<Address>>>,
    /// The stored addresses above where the walk stands that have givers left,
    /// so no more than an account has accounts above it.
    above: Vec<Beneath<'w>>,
}

impl<'w> Places<'w> {
    fn past(index: &'w OrdMap<Address, OrdSet<Address>>, past: Option<&Address>) -> Places<'w> {
        let Some(past) = past else {
            return Places { stored: index.range::<_, Address>(..).peekable(), above: Vec::new() };
        };
        let stored_at_or_before = |account: &Address| index.range::<_, Address>(..=account).next_back();
        let above = down_to(past, stored_at_or_before, |(prefix, _)| *prefix).filter_map(|(prefix, givers)| Beneath::past(prefix, givers, past)).collect();
        Places { stored: index.range::<_, Address>((Excluded(past), Unbounded)).peekable(), above }
    }
}

impl<'w> Iterator for Places<'w> {
    type Item = UniversalPlace<'w>;

    fn next(&mut self) -> Option<UniversalPlace<'w>> {
        let stored = self.stored.peek().map(|(prefix, _)| *prefix);
        let giver = self.above.iter_mut().filter_map(Beneath::next).min();
        let at = match (stored, giver) {
            (Some(stored), Some(giver)) => stored.min(giver),
            (stored, giver) => stored.or(giver)?,
        };
        self.above.retain_mut(|beneath| {
            if beneath.next() == Some(at) {
                beneath.givers.next();
            }
            beneath.next().is_some()
        });
        if stored == Some(at) {
            let (prefix, givers) = self.stored.next()?;
            self.above.extend(Beneath::past(prefix, givers, prefix));
        }
        Some(UniversalPlace { at, from_above: giver == Some(at) })
    }
}

/// Returns what an ordered store holds at the account that `address` is or lies
/// in and at each account above that one, the nearest first; nothing for a
/// node's address.
///
/// `at_or_before` is the store's last entry at or before an account, and
/// `address_of` the address an entry stands at. Only accounts are looked for: a
/// node shares nothing and is shared by nobody, and no account lies beneath a
/// document.
///
/// Whatever is stored above an account lies above the entry found for it too,
/// since all that is between an address and one beneath it is beneath it. So
/// the next look is as far up as the two have in common, and an address of 256
/// numbers with little stored near it takes a few looks, each at a shorter
/// copy, and not one for each of its numbers.
fn down_to<'w, Entry>(address: &Address, at_or_before: impl Fn(&Address) -> Option<Entry>, address_of: impl Fn(&Entry) -> &'w Address) -> impl Iterator<Item = Entry> {
    let node = address.node_field().len() + 1; // with its separator
    let cut = move |address: &Address, numbers: usize| {
        (numbers > node).then(|| {
            let prefix = Tumbler::new(address.tumbler().iter().take(numbers).cloned()).expect("a node field, its separator and a number");
            validate(prefix).expect("an account's address cut within its account field is an account's")
        })
    };
    let mut below = address.account_field().and_then(|user| cut(address, node + user.len()));
    std::iter::from_fn(move || loop {
        let account = below.take()?;
        let found = at_or_before(&account)?;
        let stored = address_of(&found).tumbler();
        let common = stored.iter().zip(account.tumbler().iter()).take_while(|(one, other)| one == other).count();
        if common == stored.len() {
            below = cut(&account, common - 1);
            return Some(found);
        }
        below = cut(&account, common);
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use skep_address::Nat;

    use super::*;

    type Index = OrdMap<Address, OrdSet<Address>>;

    fn below(rng: &mut u64, n: u64) -> u64 {
        *rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (*rng >> 33) % n
    }

    fn address(numbers: impl IntoIterator<Item = u64>) -> Address {
        validate(Tumbler::new(numbers.into_iter().map(Nat::from)).expect("nonempty")).expect("an address")
    }

    /// An account up to four deep beneath the node, each of its numbers small, so that one is
    /// often above another.
    fn account(rng: &mut u64, wide: u64) -> Vec<u64> {
        let depth = 1 + below(rng, 4);
        [1, 0].into_iter().chain((0..depth).map(|_| 1 + below(rng, wide)).collect::<Vec<_>>()).collect()
    }

    /// What the walk past `past` has to give, worked out from every stored pair.
    fn by_every_pair(index: &Index, past: Option<&Address>) -> Vec<(Address, bool)> {
        let mut places: BTreeMap<Address, bool> = BTreeMap::new();
        for (prefix, givers) in index {
            places.entry(prefix.clone()).or_default();
            for giver in givers.iter().filter(|giver| *giver != prefix && prefix_contains(prefix, giver)) {
                places.insert(giver.clone(), true);
            }
        }
        places.into_iter().filter(|(at, _)| past.is_none_or(|past| at > past)).collect()
    }

    /// The nearest giver of each stored prefix is the longest of its givers that it is or
    /// lies in, as it is found by looking at them all.
    fn nearest_is_the_longest(index: &Index) {
        for (prefix, givers) in index {
            let found = down_to(prefix, |account| givers.range::<_, Address>(..=account).next_back(), |giver| *giver).next();
            let longest = givers.iter().filter(|giver| prefix_contains(giver, prefix)).max_by_key(|giver| giver.tumbler().len());
            assert_eq!(found, longest, "{prefix} of {givers:?}");
        }
    }

    fn walked(index: &Index, past: Option<&Address>) -> Vec<(Address, bool)> {
        Places::past(index, past).map(|place| (place.at.clone(), place.from_above)).collect()
    }

    /// From every place of it, from none, and from addresses at which nothing stands, the walk
    /// gives each address once and in order: on small indexes, where one account is often
    /// above another, and on large ones, where a prefix has givers by the hundred.
    #[test]
    fn the_walk_is_every_address_once_from_wherever_it_begins() {
        let mut rng = 0xE7E7;
        let (mut from_above, mut nested) = (0, 0);
        for (boards, shares, wide, every) in [(400, 12, 2, 1), (30, 300, 6, 7), (2, 6_000, 30, 401)] {
            for _ in 0..boards {
                let mut index = Index::new();
                for _ in 0..shares {
                    let giver = account(&mut rng, wide);
                    let prefix = match below(&mut rng, 4) {
                        0 => giver.clone(),
                        1 => giver[..3 + below(&mut rng, giver.len() as u64 - 2) as usize].to_vec(),
                        2 => account(&mut rng, wide),
                        _ => [account(&mut rng, wide), vec![0, 1 + below(&mut rng, 3)]].concat(),
                    };
                    index.entry(address(prefix)).or_default().insert(address(giver));
                }
                let whole = by_every_pair(&index, None);
                assert_eq!(walked(&index, None), whole);
                nearest_is_the_longest(&index);
                from_above += whole.iter().filter(|(_, above)| *above).count();
                let nowhere = [address([1]), address([1, 0, 9_999]), address([1, 0, 1, 1, 0, 2, 0, 2, 7])];
                let beside = address([account(&mut rng, wide), vec![5]].concat());
                for past in whole.iter().map(|(at, _)| at).step_by(every).chain(&nowhere).chain([&beside]) {
                    assert_eq!(walked(&index, Some(past)), by_every_pair(&index, Some(past)), "past {past} of {index:?}");
                    nested = nested.max(Places::past(&index, Some(past)).above.len());
                }
            }
        }
        assert!(from_above > 1_000 && nested >= 3, "{from_above} from above, {nested} open at once");
    }
}
