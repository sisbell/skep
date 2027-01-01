//! A landing's row: which documents it names, and how a lost one is told.
//!
//! A landing puts a finished change into its tree. Its one commit makes a
//! next version of each file that the change alters, makes a document with its
//! first version for each that it brings in, writes the tree's new snapshot, and may write into other documents beside them. It has one row
//! in the change feed all the same, and this module says what that row
//! names: the tree first, then each version the commit makes, by its own
//! address, then every other document it writes (CHANGE-SETS-1179). The
//! versions stand in address order, and so do the others.
//!
//! **Two ways to one list.** [`landed_docs`] answers it for the row that is
//! recorded at the commit, from what the request names. [`Landing`] answers
//! it for a row whose record was lost, from the commit's two worlds alone,
//! as `classify` reads every such row. Both go through [`Landing::docs`],
//! so the two rows are found by the same documents and masked alike.
//!
//! **No terms.** The row says of no version what it was made over nor its
//! extent: a reader asks each version for them (CHANGE-SETS-1352). A row
//! made again from the journal names no operation either
//! (CHANGE-SETS-1394).

use std::collections::BTreeSet;

use skep_address::{document_of, parent, Address, Nat};
use skep_arrangement::trunk_of;
use skep_engine::World;
use skep_links::{is_replaces_class, HasLinks};
use skep_namespace::HasM3;

use super::classify::{chain_member, next_ordinal};

/// The operation that a landing's row names (CHANGE-SETS-1414).
pub(super) const LAND: &str = "land";

/// A commit that is a landing, or is at least no single publication.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Landing {
    /// The document of the tree, where the commit says which it is.
    tree: Option<Address>,
    /// The versions the commit made.
    versions: BTreeSet<Address>,
}

impl Landing {
    /// Reads a landing off what a commit made, or `None` where it is none.
    ///
    /// `versions` are the version members the commit minted and `links` the
    /// links it deposited. Two facts tell a landing, and no other write of
    /// the wire shows either:
    ///
    /// - more than one version, where a `publish` and a `version` make one;
    /// - a version beside a `replaces` link, which a landing's snapshot
    ///   carries (CHANGE-SETS-1333) and which a publication is refused.
    ///
    /// The second tells a landing of one version. The tree is the home of
    /// that `replaces` link; a commit of several versions with none names no
    /// tree, and is taken for no publication all the same.
    pub(super) fn read(after: &World, links: &[Address], versions: &[Address]) -> Option<Landing> {
        if versions.is_empty() {
            return None;
        }
        let tree = links.iter().find_map(|link| {
            let value = after.links().readlink(link)?;
            is_replaces_class(value.type_slot()).then(|| document_of(link)).flatten()
        });
        (tree.is_some() || versions.len() > 1)
            .then(|| Landing { tree, versions: versions.iter().cloned().collect() })
    }

    /// Returns the documents the row names, in its order, each once.
    ///
    /// `others` are the documents the commit wrote beside the tree and the
    /// versions; one that is either is not named again.
    pub(super) fn docs(self, mut others: BTreeSet<Address>) -> Vec<Address> {
        let Landing { tree, mut versions } = self;
        if let Some(tree) = &tree {
            versions.remove(tree);
            others.remove(tree);
        }
        others.retain(|doc| !versions.contains(doc));
        tree.into_iter().chain(versions).chain(others).collect()
    }
}

/// Returns the documents that the recorded row of a landing names.
///
/// `tree` is the tree that the landing writes, `files` the documents it asks
/// a next version of, and `written` every other document that it names and
/// writes into: the home of each of its links, and the staging draft that
/// its words came from. What the commit made is read off its two worlds:
/// the version of each file, and each document it made under the tree's
/// account, with a first version where it has one.
///
/// **Precondition.** `before` and `after` are the worlds on either side of
/// the one commit, which gives no document two versions (CHANGE-SETS-1330).
///
/// **Cost.** A look at two frontiers for each file and each document made.
/// Neither the board's links nor its documents are walked, since the record
/// step runs under the lock that every write waits for.
pub(super) fn landed_docs(
    before: &World,
    after: &World,
    tree: &Address,
    files: &[Address],
    written: &[Address],
) -> Vec<Address> {
    let (b, a) = (before.m3(), after.m3());
    let made = documents_made(before, after, tree);
    let versions = files
        .iter()
        .map(trunk_of)
        .chain(made.iter().cloned())
        .filter_map(|doc| a.latest_version(&doc).filter(|newest| b.latest_version(&doc).as_ref() != Some(newest)))
        .collect();
    let others = written.iter().cloned().chain(made).collect();
    Landing { tree: Some(tree.clone()), versions }.docs(others)
}

/// Returns the version of the record that a landing made, where `nth` counts
/// the record among the documents that the landing makes, from 0.
///
/// It is read off the commit's two worlds, as [`landed_docs`] reads the rest:
/// the documents are made in the request's order (CHANGE-SETS-1409).
pub(super) fn landed_record(before: &World, after: &World, tree: &Address, nth: usize) -> Option<Address> {
    documents_made(before, after, tree).get(nth).and_then(|record| after.m3().latest_version(record))
}

/// Returns the documents that a commit made under the account of `tree`.
///
/// They are the ones from the account's next document at `before` up to the
/// first that `after` does not hold: a chain of documents has no gap.
fn documents_made(before: &World, after: &World, tree: &Address) -> Vec<Address> {
    // The mint is asked for its address alone; its record is staged nowhere.
    let next = parent(&trunk_of(tree)).and_then(|account| before.m3().mint_document(&account, true).ok());
    let Some((first, _)) = next else { return Vec::new() };
    let mut made = Vec::new();
    let mut k = next_ordinal(&first);
    while let Some(doc) = chain_member(&first, &k).filter(|doc| after.m3().is_registered_document(doc)) {
        made.push(doc);
        k += Nat::from(1u32);
    }
    made
}

#[cfg(test)]
mod tests;
