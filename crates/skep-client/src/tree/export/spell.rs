//! The spelling of the names in a working folder: a file stands under the name
//! that the state gives it.
//!
//! A filesystem may take two spellings for one name, and it keeps the one that a
//! name was made by. So a file put where another stood, or into a folder that
//! stood, is found by its path and listed under somebody else's spelling; and by
//! a listing, which is what git and a build go by, the folder then lacks a file
//! of the state (TREE-RECORD-1589, TREE-RECORD-1590). Each path that a run
//! writes, or finds written, is given its own spelling before it is entered, its
//! folders first: so one that a killed run did not come to is made up for by the
//! next, which enters it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};

use super::disk::{self as looks, above, cut, names_in, place, Way};
use crate::tree::record::{disk, Doing, Fault, Filesystem, Held};
use crate::tree::source::shown;

/// What a run knows of the names it looked at.
#[derive(Debug, Default)]
pub(super) struct Spelling {
    /// The names in each folder that are known to be listed so: those of a
    /// listing, and those that the run made since. One that is not among them is
    /// asked about.
    listed: BTreeMap<String, BTreeSet<OsString>>,
}

impl Spelling {
    /// Notes that the run made `path` where nothing stood, by that spelling.
    pub fn made(&mut self, path: &str) {
        let (folder, name) = cut(path);
        self.listed.entry(folder.to_string()).or_default().insert(OsString::from(name));
    }

    /// Gives `path` and each folder above it the spelling they have here, where
    /// the filesystem lists them under another that it takes for the same.
    /// `respelled` takes each as it was and as it is.
    ///
    /// Returns the folders in which a name changed, by their paths.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn spell(&mut self, held: &Held, filesystem: &dyn Filesystem, path: &str, respelled: &mut Vec<(String, String)>) -> Result<Vec<String>, Fault> {
        let mut changed = Vec::new();
        for whole in above(path).chain([path]) {
            let (folder, name) = cut(whole);
            let own = OsStr::new(name);
            if self.listed.get(folder).is_some_and(|names| names.contains(own)) {
                continue;
            }
            let Way::To(dir) = looks::folder(held, folder)? else { return Ok(changed) };
            let mut names = names_in(&dir)?;
            // Nothing stands there, or something under its own name.
            let seen = dir.look(own).ok();
            let another = seen.filter(|_| !names.iter().any(|name| name == own)).and_then(|seen| {
                // A file can have two names here that are links to it, and one
                // of them alone is this one's.
                let of_it: Vec<&OsString> = names.iter().filter(|name| dir.look(name).is_ok_and(|other| other.id == seen.id)).collect();
                let folded = |other: &&&OsString| other.to_str().is_some_and(|other| other.to_lowercase() == name.to_lowercase());
                of_it.iter().find(folded).or(of_it.first()).map(|other| (*other).clone())
            });
            if let Some(other) = another {
                let at = place(held.folder(), whole);
                filesystem.before(Doing::Respell, &at).map_err(disk(&at, "renamed"))?;
                if super::stage::still(held, folder, &dir)? {
                    dir.renamed(&other, own).map_err(disk(&at, "renamed"))?;
                    let was = shown(other.as_encoded_bytes());
                    respelled.push((if folder.is_empty() { was } else { format!("{folder}/{was}") }, whole.to_string()));
                    changed.push(folder.to_string());
                }
                names = names_in(&dir)?;
            }
            self.listed.entry(folder.to_string()).or_default().extend(names);
        }
        Ok(changed)
    }
}
