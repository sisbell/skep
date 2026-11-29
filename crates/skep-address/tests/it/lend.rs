//! §B — the leading components an address lends ([`Address::leading`]):
//! every component but the last, a borrow of the address's own storage.

use crate::common;

use common::*;
use skep_address::*;

/// Every T4-valid address over a small alphabet, up to nine components:
/// element fields of one, two and more components under documents at every
/// depth that length reaches, and every level above them.
fn addresses() -> Vec<Address> {
    tumblers_upto(&[0, 1, 2], 9).into_iter().filter_map(|t| validate(t).ok()).collect()
}

#[test]
fn an_address_lends_every_component_but_its_last() {
    // The slice lent is the address's components but the last, at every
    // level and every depth: for a full element position
    // `doc·0·subspace·ordinal` its `doc·0·subspace`, and for any other
    // address the same cut, which its card says names no chain — a
    // subspace base lends `doc·0`, its separator last, and an address of
    // one component the empty slice.
    let all = addresses();
    let positions = all.iter().filter(|a| a.element_field().is_some_and(|e| e.len() == 2)).count();
    let elsewhere = all.len() - positions;
    assert!(positions > 100 && elsewhere > 100, "the premise: both kinds are met, {positions} and {elsewhere}");
    for address in &all {
        let comps: Vec<&Nat> = address.tumbler().iter().collect();
        let lent: Vec<&Nat> = address.leading().iter().collect();
        assert_eq!(lent, comps[..comps.len() - 1], "{address}");
        // With the last component it is the address again.
        let again: Vec<Nat> = address.leading().iter().cloned().chain([ordinal(address.tumbler()).clone()]).collect();
        assert_eq!(validate(tumbler(again)).as_ref(), Ok(address), "{address}");
    }
    // The shapes by name. A full element position, at two depths of
    // document: the chain its ordinal counts within.
    assert_eq!(addr(&[1, 0, 1, 0, 3, 0, 1, 7]).leading(), [1u32, 0, 1, 0, 3, 0, 1].map(n));
    assert_eq!(addr(&[1, 0, 1, 0, 3, 2, 0, 2, 9]).leading(), [1u32, 0, 1, 0, 3, 2, 0, 2].map(n));
    // A subspace base, an element field of three components, a document,
    // an account and a node: the same cut, and no chain.
    assert_eq!(addr(&[1, 0, 1, 0, 3, 0, 1]).leading(), [1u32, 0, 1, 0, 3, 0].map(n));
    assert_eq!(addr(&[1, 0, 1, 0, 3, 0, 1, 7, 4]).leading(), [1u32, 0, 1, 0, 3, 0, 1, 7].map(n));
    assert_eq!(addr(&[1, 0, 1, 0, 3]).leading(), [1u32, 0, 1, 0].map(n));
    assert_eq!(addr(&[1, 0, 2]).leading(), [1u32, 0].map(n));
    assert_eq!(addr(&[5]).leading(), [0u32; 0].map(n));
    // A component past a machine word is lent as it stands.
    let wide = validate(tumbler([n(1), n(0), beyond_u64(), n(0), n(2), n(0), n(1), beyond_u64()])).expect("a valid address");
    assert_eq!(wide.leading(), [n(1), n(0), beyond_u64(), n(0), n(2), n(0), n(1)]);
}

#[test]
fn two_full_element_positions_share_a_chain_exactly_when_their_leading_components_are_equal() {
    // What a caller keeps the slice for: positions of one document's one
    // subspace lend equal slices whatever their ordinals, and positions of
    // two documents, two subspaces or two depths lend unequal ones.
    let same = [addr(&[1, 0, 1, 0, 3, 0, 1, 1]), addr(&[1, 0, 1, 0, 3, 0, 1, 2]), addr(&[1, 0, 1, 0, 3, 0, 1, 900])];
    assert!(same.windows(2).all(|pair| pair[0].leading() == pair[1].leading()));
    let apart = [
        addr(&[1, 0, 1, 0, 3, 0, 1, 1]),
        addr(&[1, 0, 1, 0, 3, 0, 2, 1]),
        addr(&[1, 0, 1, 0, 4, 0, 1, 1]),
        addr(&[1, 0, 1, 0, 3, 1, 0, 1, 1]),
        addr(&[1, 0, 2, 0, 3, 0, 1, 1]),
    ];
    for (i, a) in apart.iter().enumerate() {
        for b in &apart[i + 1..] {
            assert_ne!(a.leading(), b.leading(), "{a} and {b}");
        }
    }
}

#[test]
fn the_slice_lent_is_the_address_s_own_storage() {
    // A borrow, as every field projection is: the slice opens at the
    // address's own first component and runs to its last but one, so the
    // read builds nothing and holds nothing of its own.
    for address in addresses() {
        let first: *const Nat = address.tumbler().iter().next().expect("T0: nonempty");
        let lent = address.leading();
        assert_eq!(lent.len(), address.tumbler().len() - 1, "{address}");
        assert!(std::ptr::eq(lent.as_ptr(), first), "{address}: the slice is another block than the address's components");
        assert_eq!(address.node_field().as_ptr(), lent.as_ptr(), "{address}: where the node field opens too");
    }
}
