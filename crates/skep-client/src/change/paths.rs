//! The files that a change brings in and takes out, laid over the state beneath it.
//!
//! The change's document names both (CODE-ORGANIZATION-1123), and its form holds them to
//! nothing but one another. What a path is to the project is asked here, of the one state
//! that the change is over (CODE-ORGANIZATION-1119, SOURCE-CLIENT-1509): a file that is
//! taken out is there, at that path; and one that is brought in lies at a path that the
//! state can have, where nothing stands once the others are out, and neither in a file nor
//! in a folder's place (TREE-RECORD-1236). Where any of it is not so, nobody knows what the
//! change would do to the project. So whoever reads the change stops there, and names each
//! such path ([`Clash`]; CODE-ORGANIZATION-1128).
//!
//! A file that is brought in has no document in the project and no version. In the state
//! that [`laid`] gives it goes by its draft, as the document's own list of drafts has it
//! ([`Document::drafts`](super::document::Document::drafts)).

use crate::tree::names::File;
use crate::tree::read::Found;
use crate::tree::record::is_a_trees;

use super::document::{Added, Document};

/// A path of a change that does not go with the state beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    /// The path, from the project's root.
    pub path: String,
    /// What is wrong with it, as a clause.
    pub why: String,
}

/// Returns `found`, the state that the change is over, with each file that `document` takes
/// out gone, and each that it brings in at its path. The files that it edits stand as the
/// state has them.
///
/// # Errors
///
/// Every path that does not go with the state.
pub fn laid(document: &Document, found: &Found) -> Result<Found, Vec<Clash>> {
    let mut clashes = Vec::new();
    let clash = |path: &str, why: &str| Clash { path: path.to_string(), why: why.to_string() };
    let names = found.state.names();
    for removed in &document.removed {
        if names.of(&removed.file).is_none_or(|file| file.path != removed.path) {
            clashes.push(clash(&removed.path, &format!("the change takes the file {} out there, and the state beneath it has no such file at that path", removed.file)));
        }
    }
    let out: Vec<&str> = document.removed.iter().map(|removed| removed.path.as_str()).collect();
    let less = names.with_paths(&out, &[]);
    for Added { path, .. } in &document.added {
        let folder = path.match_indices('/').map(|(at, _)| &path[..at]).find(|above| less.at(above).is_some());
        clashes.extend(if !is_a_trees(path) {
            Some("the change brings a file in there, and no project holds a file under such a name")
        } else if less.at(path).is_some() {
            Some("the change brings a file in there, and the state beneath it has something at that path, which the change does not take out")
        } else if less.has_beneath(path) {
            Some("the change brings a file in there, and the state beneath it has a folder at that path")
        } else {
            None
        }.map(|why| clash(path, why)));
        clashes.extend(folder.map(|above| clash(path, &format!("the change brings a file in there, and the state beneath it has a file at {above}, where a folder would have to be"))));
    }
    if !clashes.is_empty() {
        return Err(clashes);
    }
    let brought: Vec<File> = document.added.iter().map(|added| File { path: added.path.clone(), link: String::new(), document: added.draft.clone(), version: None, executable: None }).collect();
    Ok(Found { state: found.state.clone().with_paths(&out, &brought), acted: found.acted.clone(), others: found.others.clone() })
}
