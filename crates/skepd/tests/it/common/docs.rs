//! The readers the document suites share: the repository's root, a file's
//! text, and a comment line's words. Kept out of `common`'s glob import
//! (`common::*`), since their names are a suite's own words elsewhere: a
//! document suite names each one it reads by.

use std::path::{Path, PathBuf};

/// The repository's root, two levels above this crate.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `path`'s text, a byte that is no UTF-8 replaced.
pub fn read(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A line with a comment's leader, `//!`, `///`, `//` or `#`, and the space
/// before and after it, taken off.
pub fn unled(line: &str) -> &str {
    let line = line.trim_start();
    ["//!", "///", "//", "#"]
        .iter()
        .find_map(|leader| line.strip_prefix(leader))
        .map_or(line, str::trim_start)
}
