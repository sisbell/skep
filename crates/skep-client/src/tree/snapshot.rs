//! A state of a tree, written: its pieces and its snapshot, each as a link.
//!
//! [`divide`](super::state::divide) says which addresses each piece names; this
//! module makes the links of them ([`piece`], [`snapshot`]), and reads a state
//! back before its snapshot is written (`read_back`).
//!
//! **What a state names of its files** is, in a private tree, their documents and
//! never a version of one (TREE-RECORD-1755), since a draft has none; and in a
//! published tree the version of each and never the document alone, which would
//! read as whatever is published there next. A state that named the other would
//! be refused by every reader. So an address that is neither that nor a link of
//! the tree itself composes no link here.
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

use crate::address::document_of;
use crate::board::frames::{T_PIECE, T_SNAPSHOT};
use crate::board::{LinkSpan, LinkValue};
use crate::meta::{self, own_document, End, Form, FormFault};
use crate::publication::StoredIspan;

use super::read::{home_of, next_link, Reader, Refusal};
use super::state::{order, State, Tree};

/// Composes a piece of the tree `tree`, which names `names`, in their order: its
/// files, name links of the tree and pieces of it.
///
/// `published` says which a file is named by, its version or its document.
///
/// # Errors
///
/// In this order: [`FormFault::Home`] where `tree` is no document's own
/// address; [`FormFault::Document`] for the first of `names` that is the other of
/// the two, a link of another tree, or no address.
pub fn piece(tree: &str, published: bool, names: &[String], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let to = named(&home, published, names)?;
    Ok(meta::form(&home, End::empty(), to, T_PIECE, id))
}

/// Composes the first snapshot of the tree `tree`: from its record's `words`,
/// the statement's position first, to `names` (TREE-RECORD-1222).
///
/// It follows no other: a look has one state (TREE-RECORD-1749), and a first
/// import makes a published tree's first.
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::NoWords`],
/// [`FormFault::Span`], and [`FormFault::Document`] as [`piece`] gives it.
pub fn snapshot(tree: &str, published: bool, words: &[StoredIspan], names: &[String], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::words(words, FormFault::NoWords)?;
    let to = named(&home, published, names)?;
    Ok(meta::form(&home, from, to, T_SNAPSHOT, id))
}

/// Returns the end over `names`, each a link of `home` or a file: by its version
/// where the tree is `published`, and else by its document.
fn named(home: &str, published: bool, names: &[String]) -> Result<End, FormFault> {
    let is_a_file = |name: &str| {
        let own = own_document(name).as_deref() == Some(name);
        if published { !own && document_of(name).is_some_and(|document| document != name) && home_of(name).is_none() } else { own }
    };
    let stray = names.iter().find(|name| home_of(name) != Some(home) && !is_a_file(name));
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
    let value = LinkValue { from: Vec::new(), to: names.iter().map(|name| unit(name)).collect(), ty: vec![unit(T_SNAPSHOT)], at: Some(u64::MAX), time: None, retracted_at: None };
    reader.state(tree, &address, &value)
}

/// Returns the unit span at `address`, as the board stores it.
fn unit(address: &str) -> LinkSpan {
    LinkSpan { start: address.to_string(), width: format!("{}1", "0.".repeat(address.split('.').count() - 1)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "1.1.0.7.0.4";

    /// A published state names each file by its version, which stays what it is, and a
    /// look's by its document; either names a link by its address, and neither what
    /// the other does (TREE-RECORD-1755).
    #[test]
    fn a_published_state_names_versions_and_a_looks_documents() {
        let (document, version, link) = ("1.1.0.7.0.9".to_string(), "1.1.0.7.0.9.1".to_string(), format!("{TREE}.0.2.3"));
        let words = [StoredIspan { chain: "1.1.0.7.0.8.0.1".to_string(), first: 1, width: 3 }];
        for published in [false, true] {
            let (names, other) = if published { (&version, &document) } else { (&document, &version) };
            let of = |names: &[String]| [piece(TREE, published, names, None), snapshot(TREE, published, &words, names, None)];
            for form in of(&[names.clone(), link.clone()]) {
                assert_eq!(form.expect("a form").frame["to"]["addrs"], serde_json::json!([names, link]), "published: {published}");
            }
            for form in of(&[other.clone(), link.clone()]) {
                assert!(form.is_err(), "{other}, published: {published}");
            }
        }
    }
}
