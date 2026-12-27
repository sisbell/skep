//! The values that stand in a project's files, for the account's owner to pick
//! the one they let past the check for secrets.
//!
//! A folder and a commit are read as an import reads them, by the same readers
//! and the same look at each file and each path, so a value picked here is the
//! one that an import and its plan meet (SOURCE-CLIENT-1687). What an import
//! leaves out is not looked through, since it would not come in, and is named:
//! a file that git ignores is where a secret most often stands. A folder within
//! that an export made is looked through all the same, though an import leaves
//! it out.

use std::path::Path;

use super::plan::values_of;
use super::source::class::{LeftOut, Rule};
use super::source::folder::Recorded;
use super::source::{commit, folder, shown, Refused, Source};
use crate::allow::values::Values;
use crate::allow::Lines;
use crate::board::Token;
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::{look_at_name, Own, OwnSecrets};

/// Looks through the files of the folder `at`, each told by its path in it.
///
/// # Errors
///
/// The folder's reader's.
pub fn in_folder(at: &Path, own: &OwnSecrets, token: &Token, lines: &Lines) -> Result<Values, Refused> {
    let own = own.beside(Some(token));
    Ok(looked_through(&folder::read_recorded(at, &Rule::default(), &Recorded::default(), own)?, own, lines))
}

fn looked_through(source: &Source, own: Own<'_>, lines: &Lines) -> Values {
    Values { left_out: source.left_out.iter().map(|left| named(left, own)).collect(), ..values_of(source, own, lines) }
}

/// Returns a path that was left out, and why; neither where one of them holds what
/// the check looks for.
fn named(left: &LeftOut, own: Own<'_>) -> String {
    let said = format!("{}{}: {}", shown(&left.path), if left.folder { "/" } else { "" }, left.why);
    let holds_none = |text: &[u8]| look_at_name(own, text).is_ok_and(|found| found.is_empty());
    if holds_none(&left.path) && holds_none(said.as_bytes()) { said } else { "a path that is not spelled here, since it holds what looks like a secret".to_string() }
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
    Ok(holds_it.then(|| looked_through(&source, own, lines)))
}

/// Returns whether a file of a working folder is by its name one made to hold
/// keys, and so a secret as a whole.
pub fn made_for_keys(path: &str) -> bool {
    holds_keys_by_name(path.as_bytes(), true)
}
