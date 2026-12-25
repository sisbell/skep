//! A state of a private tree, written: its pieces and its snapshot, each as a
//! link.
//!
//! [`divide`](super::state::divide) says which addresses each piece names; this
//! module makes the links of them ([`piece`], [`snapshot`]), and reads a state
//! back before its snapshot is written (`read_back`).
//!
//! **What a private tree's state names** is the files' documents and never a
//! version of one (TREE-RECORD-1755): a draft has no versions, and a state that
//! named one would be refused by every reader. So an address that is neither a
//! document's own nor a link of the tree itself composes no link here.
//!
//! **Nothing is sent.** A form is a value, as the name links' are
//! ([`meta`]), and the reading back is reads alone.
//!
//! **The reading back** takes the snapshot that is about to be written as if it
//! stood, and reads it as any reader would: the walk through its pieces, the
//! check that the state is well formed, and the words of every name
//! (TREE-RECORD-1249, TREE-RECORD-1135). So a state that a reader would refuse
//! is never written, and a folder left out of its parent's piece, which a state
//! without it would hide, is met by the comparison with the source.

use crate::board::frames::{T_PIECE, T_SNAPSHOT};
use crate::board::{LinkSpan, LinkValue};
use crate::meta::{self, own_document, End, Form, FormFault};
use crate::publication::StoredIspan;

use super::read::{home_of, next_link, Reader, Refusal};
use super::state::{order, State, Tree};

/// Composes a piece of the private tree `tree`, which names `names`, in their
/// order: documents, name links of the tree and pieces of it.
///
/// # Errors
///
/// In this order: [`FormFault::Home`] where `tree` is no document's own
/// address; [`FormFault::Document`] for the first of `names` that is a version
/// of a document, a link of another, or no address.
pub fn piece(tree: &str, names: &[String], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let to = named(&home, names)?;
    Ok(meta::form(&home, End::empty(), to, T_PIECE, id))
}

/// Composes the snapshot of the private tree `tree`: from its record's
/// `words`, the statement's position first, to `names` (TREE-RECORD-1222).
///
/// It follows no other: a look has one state (TREE-RECORD-1749).
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::NoWords`],
/// [`FormFault::Span`], and [`FormFault::Document`] as [`piece`] gives it.
pub fn snapshot(tree: &str, words: &[StoredIspan], names: &[String], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::words(words, FormFault::NoWords)?;
    let to = named(&home, names)?;
    Ok(meta::form(&home, from, to, T_SNAPSHOT, id))
}

/// Returns the end over `names`, each a document's own address or a link of
/// `home`.
fn named(home: &str, names: &[String]) -> Result<End, FormFault> {
    let stray = names.iter().find(|name| home_of(name) != Some(home) && own_document(name).as_deref() != Some(name.as_str()));
    match stray {
        Some(stray) => Err(FormFault::Document(stray.clone())),
        None => End::addresses(names),
    }
}

/// Reads the state that a snapshot over `words` and `names` would be, before
/// it is written, as a reader reads one (TREE-RECORD-1135).
///
/// Every link and every word is read of the board, by a reader that has read
/// nothing before, and judged by the reader's own walk and check
/// (TREE-RECORD-1249). The state's address is the least one the snapshot may
/// yet take, above everything it names.
///
/// # Errors
///
/// [`Refusal::PastBudget`] and [`Refusal::Broken`] for a state that no reader
/// would take; what fails of a read.
pub(in crate::tree) fn read_back(reader: &mut Reader<'_>, tree: &Tree, names: &[String]) -> Result<State, Refusal> {
    let above = names.iter().filter(|name| home_of(name).is_some()).max_by(|a, b| order(a, b)).and_then(|last| next_link(last));
    let address = above.unwrap_or_else(|| format!("{}.0.2.1", tree.address));
    // It stands above everything that is written, as its own commit will.
    let value = LinkValue { from: Vec::new(), to: names.iter().map(|name| unit(name)).collect(), ty: vec![unit(T_SNAPSHOT)], at: Some(u64::MAX), retracted_at: None };
    reader.state(tree, &address, &value)
}

/// Returns the unit span at `address`, as the board stores it.
fn unit(address: &str) -> LinkSpan {
    LinkSpan { start: address.to_string(), width: format!("{}1", "0.".repeat(address.split('.').count() - 1)) }
}
