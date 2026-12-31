//! A file tree's states, as the board holds them: which count, which is newest.
//!
//! A tree's state is a snapshot, a link homed in the tree, and a snapshot
//! says by a `replaces` link which one it was made over. Which of them count
//! is the readers' rule and is not told here: this module reads the links off
//! the link store and hands them to
//! [`skep_registry::honored_links`], the one function that skep's own client
//! calls too (CHANGE-SETS-1346). What it adds is the store's side of that
//! rule, as a reader over the wire has it: the tree's own links and no other
//! document's, the active ones, in address order, each end read as one
//! address only where it holds one span and no more.
//!
//! It is a method of the world, so a write asks it of the world it is about
//! to change, and nothing is kept between two calls.

use skep_address::{document_of, Address, Tumbler};
use skep_links::{enc, EndView, LinkState, View, TYPE};
use skep_registry::{honored_links, t_snapshot, ChainLink, ChainTypes};

use crate::types::t_replaces;
use crate::world::World;

impl World {
    /// Returns the snapshots of `tree` that count, in order: the last is the
    /// tree's newest state (TREE-RECORD-1256).
    ///
    /// Empty where none counts: `tree` is no document's address, holds no
    /// snapshot, or holds none that opens a chain. Unfiltered by reader, as
    /// every read of the world is: who may ask is the caller's to judge.
    ///
    /// **Cost.** One walk of the links homed in `tree`, every kind of them,
    /// retracted ones included, and a step for each snapshot and each
    /// `replaces` link among them. Nothing is kept.
    ///
    /// # Panics
    ///
    /// Panics on a store that breaks its own postcondition, that an address
    /// it answers is a link's.
    pub fn honored_snapshots(&self, tree: &Address) -> Vec<Address> {
        if document_of(tree).as_ref() != Some(tree) {
            return Vec::new();
        }
        let types = ChainTypes {
            kind: t_snapshot().tumbler().clone(),
            replaces: t_replaces().tumbler().clone(),
        };
        // Matched by overlap, so a link typed wider is among them; the rule
        // passes over it.
        let either = enc([t_snapshot(), t_replaces()]);
        let links = self.links.homed_in(tree, &[(TYPE, &either)], View::Active);
        let links = links.iter().map(|address| {
            let link = self
                .links
                .readlink(address)
                .expect("a homed_in key names a resident link (M7's postcondition)");
            ChainLink {
                address: address.tumbler().clone(),
                from: named_alone(link.from_slot()),
                to: named_alone(link.to_slot()),
                ty: named_alone(link.slot(TYPE).expect("a stored link has a type slot")),
            }
        });
        let honored = honored_links(&types, None, links);
        LinkState::lifted(&honored).collect()
    }

    /// Returns the snapshot that is the newest state of `tree`.
    ///
    /// `None` where no snapshot of it counts. The cost and the panic are
    /// [`World::honored_snapshots`]'s.
    pub fn current_snapshot(&self, tree: &Address) -> Option<Address> {
        self.honored_snapshots(tree).pop()
    }
}

/// Returns the address `end` names alone: its one span's, a unit span.
///
/// `None` for an end of several spans, one address named twice among them,
/// which the store's own `single_denoted` would answer.
fn named_alone(end: EndView<'_>) -> Option<Tumbler> {
    (end.len() == 1).then(|| end.single_denoted()).flatten()
}
