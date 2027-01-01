//! The names of a state, and what they join.
//!
//! A state names links and versions, and its names are what a reader asks by:
//! a path gives a file, with the document it is and the version the state
//! holds of it, or a symlink with its target; a document gives its path; and
//! a name link's address gives the entry it is part of. [`Names`] is that
//! index. The state's check makes it ([`super::state::check`]), so no two of
//! its names are alike and each of its files has one document.
//!
//! [`reusable`] is the one rule here about words rather than names: which
//! published words of a text a later act may name again (TREE-RECORD-1292).
//!
//! Nothing here reads a board.

use std::collections::{BTreeMap, BTreeSet};

use crate::board::LinkValue;
use crate::meta::Link;
use crate::publication::StoredIspan;

#[cfg(test)]
mod tests;

/// A file as a state names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The path, relative to the tree's root.
    pub path: String,
    /// The path link that gives the path; empty for a file that a change brings in, which has
    /// none.
    pub link: String,
    /// The file's document.
    pub document: String,
    /// The version of the document the state holds. `None` in a private tree,
    /// whose state names the document itself and pins no version of it
    /// (TREE-RECORD-1755), and for a file that a change laid over the state holds in a draft.
    pub version: Option<String>,
    /// The executable link the state names for the document; `None` where the
    /// file is not executable at this state.
    pub executable: Option<String>,
}

/// A symlink as a state names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symlink {
    /// The symlink's own path, relative to the tree's root.
    pub path: String,
    /// The symlink link.
    pub link: String,
    /// The target's bytes, as they were published. They are held to no form:
    /// git leaves a target free (TREE-RECORD-1243).
    pub target: Vec<u8>,
}

/// What stands at one path of a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A file.
    File(File),
    /// A symlink.
    Symlink(Symlink),
}

impl Entry {
    /// Returns the path the entry stands at.
    pub fn path(&self) -> &str {
        match self {
            Entry::File(file) => &file.path,
            Entry::Symlink(symlink) => &symlink.path,
        }
    }
}

/// The names of one state, by path, by document and by link.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Names {
    entries: BTreeMap<String, Entry>,
    documents: BTreeMap<String, String>,
    links: BTreeMap<String, String>,
}

impl Names {
    /// Returns the index over `entries`.
    ///
    /// **Precondition.** No two entries have one path, and no two files one
    /// document: the state's check has asked both.
    pub(super) fn over(entries: impl IntoIterator<Item = Entry>) -> Names {
        let mut names = Names::default();
        for entry in entries {
            let path = entry.path().to_string();
            match &entry {
                Entry::File(file) => {
                    names.documents.insert(file.document.clone(), path.clone());
                    names.links.insert(file.link.clone(), path.clone());
                    if let Some(executable) = &file.executable {
                        names.links.insert(executable.clone(), path.clone());
                    }
                }
                Entry::Symlink(symlink) => {
                    names.links.insert(symlink.link.clone(), path.clone());
                }
            }
            names.entries.insert(path, entry);
        }
        names
    }

    /// Returns the same names with a change laid over them: each file whose document
    /// `drafts` names is read from the draft beside it, at no version. Its path and its
    /// mode stay as they are, and it is found by either document.
    pub(super) fn laid_over(&self, drafts: &BTreeMap<String, String>) -> Names {
        let mut names = self.clone();
        for (document, draft) in drafts {
            let Some(path) = names.documents.get(document).cloned() else { continue };
            if let Some(Entry::File(file)) = names.entries.get_mut(&path) {
                file.document.clone_from(draft);
                file.version = None;
                names.documents.insert(draft.clone(), path);
            }
        }
        names
    }

    /// Returns the same names without those at the paths `out`, and then with each file of
    /// `brought`, which no link of the state names.
    pub(crate) fn with_paths(&self, out: &[&str], brought: &[File]) -> Names {
        let mut names = self.clone();
        for path in out {
            names.entries.remove(*path);
            names.documents.retain(|_, at| at != path);
            names.links.retain(|_, at| at != path);
        }
        for file in brought {
            names.documents.insert(file.document.clone(), file.path.clone());
            names.entries.insert(file.path.clone(), Entry::File(file.clone()));
        }
        names
    }

    /// Returns whether any name stands beneath `path`, as in a folder.
    pub(crate) fn has_beneath(&self, path: &str) -> bool {
        let folder = format!("{path}/");
        self.entries.range(folder.clone()..).next().is_some_and(|(name, _)| name.starts_with(&folder))
    }

    /// Returns the same names with the modes that the sealed change at `seal` gives: each
    /// file at a path of `may_run` may be run, or not, as that says. One that no link of
    /// the state makes so has the seal in the link's place.
    pub(super) fn with_modes(mut self, may_run: &BTreeMap<String, bool>, seal: &str) -> Names {
        for (path, may_run) in may_run {
            if let Some(Entry::File(file)) = self.entries.get_mut(path) {
                file.executable = may_run.then(|| file.executable.take().unwrap_or_else(|| seal.to_string()));
            }
        }
        self
    }

    /// Returns what stands at `path`, or `None` where the state names nothing
    /// so.
    pub fn at(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    /// Returns the file whose document is `document`, or `None` where the
    /// state holds no version of it.
    pub fn of(&self, document: &str) -> Option<&File> {
        match self.entries.get(self.documents.get(document)?)? {
            Entry::File(file) => Some(file),
            Entry::Symlink(_) => None,
        }
    }

    /// Returns the entry the name link at `link` is part of, or `None` where
    /// the state names no such link.
    pub fn by_link(&self, link: &str) -> Option<&Entry> {
        self.entries.get(self.links.get(link)?)
    }

    /// Returns every entry, by path in byte order.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// Returns how many names the state has, its files' and its symlinks'.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the state names nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Words a later act may name again in place of publishing them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reusable {
    /// The words, whole, as the link's `from` spells them.
    pub words: Vec<StoredIspan>,
    /// The link whose `from` they are.
    pub link: String,
    /// The record that published them.
    pub record: String,
}

/// Returns the words of `text` a later act of the tree may name again, or
/// `None` where none may be.
///
/// `links` are name links of the tree, each with its address, its value and
/// the text its `from` holds, in address order. The first whose text is
/// `text` and whose words lie in a record of `honored` is taken, its `from`
/// whole and never a part of it (TREE-RECORD-1291). `honored` holds the records
/// an honored snapshot's `from` names, and a link whose words lie in any other
/// is passed over: a stopped run's record, or a lost race's, would become the
/// home of the tree's words while no state of the tree names it
/// (TREE-RECORD-1292).
pub fn reusable<'a>(text: &[u8], links: impl IntoIterator<Item = (&'a str, &'a LinkValue, &'a [u8])>, honored: &BTreeSet<String>) -> Option<Reusable> {
    links.into_iter().filter(|(_, _, held)| *held == text).find_map(|(link, value, _)| {
        let (Link::Path { words, .. } | Link::Symlink { words, .. }) = Link::of(value)? else { return None };
        let record = words.first()?.document()?;
        let whole = words.iter().all(|span| span.document().as_deref() == Some(record.as_str()));
        (whole && honored.contains(&record)).then(|| Reusable { words, link: link.to_string(), record })
    })
}
