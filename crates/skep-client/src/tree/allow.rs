//! The values that stand in a project's files, for the account's owner to pick
//! the one they let past the check for secrets.
//!
//! A folder and a commit are read as an import reads them, by the same readers
//! and the same look at each file and each path, so a value picked here is the
//! one that an import and its plan meet (SOURCE-CLIENT-1687). What an import
//! leaves out is not looked through: it would not come in.

use std::path::Path;

use super::plan::values_of;
use super::source::class::Rule;
use super::source::folder::Recorded;
use super::source::{commit, folder, Refused};
use crate::allow::values::Values;
use crate::allow::Lines;
use crate::board::Token;
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::OwnSecrets;

/// Looks through the files of the folder `at`, each told by its path in it.
///
/// # Errors
///
/// The folder's reader's.
pub fn in_folder(at: &Path, own: &OwnSecrets, token: &Token, lines: &Lines) -> Result<Values, Refused> {
    let own = own.beside(Some(token));
    Ok(values_of(&folder::read_recorded(at, &Rule::default(), &Recorded::default(), own)?, own, lines))
}

/// Looks through what the commit that `revision` names holds at `within`, a file
/// or a folder by its path from the repository's root, as git stores it
/// (SOURCE-CLIENT-1227); nothing where the commit holds no such path. `beside` is
/// a folder of the repository's.
///
/// # Errors
///
/// The commit's reader's.
pub fn in_commit(beside: &Path, revision: &str, within: &str, own: &OwnSecrets, token: &Token, lines: &Lines) -> Result<Option<Values>, Refused> {
    let within = within.trim_start_matches("./").trim_end_matches('/');
    let within = if within == "." { "" } else { within };
    let own = own.beside(Some(token));
    let source = commit::read_within(beside, revision, &Rule::default(), own, within.as_bytes())?;
    let holds_it = !(source.entries.is_empty() && source.left_out.is_empty());
    Ok(holds_it.then(|| values_of(&source, own, lines)))
}

/// Returns whether a file of a working folder is by its name one made to hold
/// keys, and so a secret as a whole.
pub fn made_for_keys(path: &str) -> bool {
    holds_keys_by_name(path.as_bytes(), true)
}
