//! Which links of a chain count: a file tree's states, and its labels.
//!
//! A file tree's snapshots are links homed in the tree, each naming the one
//! it was made over by a `replaces` link beside it, and its labels are a
//! second chain of the same form. Anyone who writes a tree may lose a race,
//! and a tree may hold a link that is no snapshot, so which of them count is
//! a rule and not a listing: [`honored_links`] tells it, and the last link it
//! answers is the current one (TREE-RECORD-1256, TREE-RECORD-1346).
//!
//! **One function, for the board and for its readers** (CHANGE-SETS-1346).
//! The board holds a landing to the tree's newest state, and every reader
//! reads that state. Told by two rules that had come to differ, a landing
//! could go in as a state nobody reads, or be kept out for good by a link
//! nobody counts. So the rule stands here, below both, and is written over
//! whatever each spells an address by: a reader its text, the board its
//! tumbler.
//!
//! **What the caller sees to.** It reads the links and hands each over as a
//! [`ChainLink`]: the active ones, of one tree, in address order. This module
//! reads no board, and judges no home and no retraction.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use skep_address::Address;

use crate::rows::commons_type;

/// Returns the type of a file tree's snapshot: `1.1.0.1.0.1.0.3.31.1`.
pub fn t_snapshot() -> &'static Address {
    static ADDR: LazyLock<Address> = LazyLock::new(|| commons_type(&[31, 1]));
    &ADDR
}

/// A link as the rule reads it: its address, and what each end names alone.
///
/// An end names an address alone where it holds one span and that span is the
/// address's own unit span. An end of no span, of a wider one or of several,
/// the same address twice among them, is `None`: a link typed as a snapshot
/// and as something else beside it is no snapshot (TREE-RECORD-1257).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink<A> {
    /// The link's own address.
    pub address: A,
    /// What its `from` names alone.
    pub from: Option<A>,
    /// What its `to` names alone.
    pub to: Option<A>,
    /// What its type slot names alone.
    pub ty: Option<A>,
}

/// The two types a chain is told by, spelled as its links' addresses are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTypes<A> {
    /// The type of the chain's own links: a snapshot's, or a title's.
    pub kind: A,
    /// The type of the link that says which one a link of the chain replaces.
    pub replaces: A,
}

/// Returns the links of a chain that count, in order: the last is current.
///
/// Of the links typed exactly `types.kind`, the first that counts is the
/// earliest that replaces none. A later one counts only where it replaces the
/// one that counted just before it (TREE-RECORD-1256). So of two that replace
/// one link the first by address stands, and the other's writer lost a race
/// and changed nothing (TREE-RECORD-1258). A link replaces what the first
/// link typed exactly `types.replaces` that leads from it leads to. A link of
/// `links` of any other type, or typed wider, is passed over.
///
/// `after` is for a caller that holds the chain so far: its last link. The
/// answer is then the links that count past it, and `links` need hold nothing
/// from before it.
///
/// **Precondition.** `links` are active links homed in one tree. Those of
/// each of the two types stand in address order, and with `after` those of
/// `types.kind` all stand past it.
pub fn honored_links<A: Ord + Clone>(
    types: &ChainTypes<A>,
    after: Option<A>,
    links: impl IntoIterator<Item = ChainLink<A>>,
) -> Vec<A> {
    let (mut chain, mut replaced) = (Vec::new(), BTreeMap::new());
    for link in links {
        if link.ty.as_ref() == Some(&types.kind) {
            chain.push(link.address);
        } else if link.ty.as_ref() == Some(&types.replaces) {
            if let (Some(from), Some(to)) = (link.from, link.to) {
                replaced.entry(from).or_insert(to);
            }
        }
    }
    let held = usize::from(after.is_some());
    let past = chain.into_iter().map(|address| {
        let replaces = replaced.get(&address).cloned();
        (address, replaces)
    });
    // The one held opens the fold as a first link does, whatever it replaced.
    let mut honored = honored(after.map(|last| (last, None)).into_iter().chain(past));
    honored.split_off(held)
}

/// Returns those of `links` that count, each given with the one it replaces.
fn honored<A: PartialEq + Clone>(links: impl IntoIterator<Item = (A, Option<A>)>) -> Vec<A> {
    let mut chain: Vec<A> = Vec::new();
    for (address, replaces) in links {
        if replaces.as_ref() == chain.last() {
            chain.push(address);
        }
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_two_links_on_one_predecessor_the_first_by_address_is_honored() {
        let fold = |links: &[(&'static str, Option<&'static str>)]| honored(links.iter().copied());
        assert_eq!(fold(&[]), Vec::<&str>::new());
        assert_eq!(fold(&[("a", None), ("b", None)]), ["a"], "two first ones");
        assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a"))]), ["a", "b"], "two on one");
        assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a")), ("d", Some("c"))]), ["a", "b"], "one on the loser");
        assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a")), ("d", Some("c")), ("e", Some("b"))]), ["a", "b", "e"], "and the chain goes on from the winner");
        assert_eq!(fold(&[("a", Some("x")), ("b", Some("a"))]), Vec::<&str>::new(), "none follows nothing");
    }

    const TYPES: ChainTypes<&str> = ChainTypes { kind: "snapshot", replaces: "replaces" };

    /// A link of the chain's kind.
    fn of_kind(address: &'static str) -> ChainLink<&'static str> {
        ChainLink { address, from: None, to: None, ty: Some(TYPES.kind) }
    }

    /// A link that says `from` replaces `to`.
    fn replaces(from: &'static str, to: &'static str) -> ChainLink<&'static str> {
        ChainLink { address: "r", from: Some(from), to: Some(to), ty: Some(TYPES.replaces) }
    }

    #[test]
    fn a_link_counts_by_its_exact_type_and_by_the_first_link_that_says_what_it_replaces() {
        let fold = |links: &[ChainLink<&'static str>]| honored_links(&TYPES, None, links.iter().cloned());
        let (a, b, c) = (of_kind("a"), of_kind("b"), of_kind("c"));
        assert_eq!(fold(&[a.clone(), b.clone(), replaces("b", "a"), c.clone(), replaces("c", "b")]), ["a", "b", "c"]);
        assert_eq!(fold(&[a.clone(), b.clone(), c.clone(), replaces("b", "a"), replaces("c", "b")]), ["a", "b", "c"], "the two kinds in two lists");
        for ty in [None, Some("another")] {
            let odd = ChainLink { ty, ..b.clone() };
            assert_eq!(fold(&[a.clone(), odd, replaces("b", "a"), c.clone(), replaces("c", "b")]), ["a"], "typed {ty:?}, and one that replaces it");
            let odd = ChainLink { ty, ..replaces("b", "a") };
            assert_eq!(fold(&[a.clone(), b.clone(), odd]), ["a"], "what says it replaces is typed {ty:?}");
        }
        for odd in [ChainLink { from: None, ..replaces("b", "a") }, ChainLink { to: None, ..replaces("b", "a") }] {
            assert_eq!(fold(&[a.clone(), b.clone(), odd]), ["a"], "an end that names no one address says nothing");
        }
        assert_eq!(fold(&[a.clone(), b.clone(), replaces("b", "a"), c.clone(), replaces("c", "a"), replaces("c", "b")]), ["a", "b"], "the first that says it");
    }

    #[test]
    fn the_links_past_one_held_are_those_the_whole_chain_ends_in() {
        let all = [of_kind("a"), of_kind("b"), replaces("b", "a"), of_kind("c"), replaces("c", "a"), of_kind("d"), replaces("d", "b")];
        let whole = honored_links(&TYPES, None, all.clone());
        assert_eq!(whole, ["a", "b", "d"]);
        for (k, last) in whole.iter().enumerate() {
            let past = all.iter().filter(|link| link.ty != Some(TYPES.kind) || link.address > *last).cloned();
            assert_eq!(honored_links(&TYPES, Some(*last), past), whole[k + 1..], "past {last}");
        }
        assert_eq!(honored_links(&TYPES, Some("d"), [replaces("d", "b")]), Vec::<&str>::new());
        assert_eq!(honored_links(&TYPES, Some("d"), [of_kind("e")]), Vec::<&str>::new(), "a second first one");
    }
}
