//! Tells the program which commit it is built from, for the records it writes
//! (TREE-RECORD-1726). `skepd`'s build takes this file for its own.
//!
//! `SKEP_GIT_SHA` says it where the build sets it, as a release's does. Else
//! git is asked, where these sources stand in a repository of their own and
//! nothing of them differs from its commit. In every other case the program is
//! told of none: a commit that does not hold what was built would send whoever
//! reads the record to another build.

use std::path::Path;
use std::process::Command;

pub fn main() {
    // Cargo runs this in the package's own folder. The folder that it was compiled in
    // may be another, where two checkouts share what is built.
    let workspace = Path::new("../..");
    println!("cargo:rerun-if-env-changed=SKEP_GIT_SHA");
    // What is built, and what git says of it.
    for watched in ["crates", "Cargo.toml", "Cargo.lock", ".git/HEAD", ".git/index", ".git/refs"] {
        let path = workspace.join(watched);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    let commit = match std::env::var("SKEP_GIT_SHA") {
        // A commit with a word behind it is that of a tree that was changed.
        Ok(named) => Some(named).filter(|named| !named.is_empty() && named.bytes().all(|byte| byte.is_ascii_hexdigit())),
        Err(_) => asked(workspace),
    };
    println!("cargo:rustc-env=SKEP_BUILT_FROM={}", commit.unwrap_or_default());
}

/// Asks git for the commit of `workspace`, where that is a repository's root
/// and no source in it is changed or new.
fn asked(workspace: &Path) -> Option<String> {
    let git = |args: &[&str]| {
        let answer = Command::new("git").args(["-c", "core.fsmonitor=", "-C"]).arg(workspace).args(args).output().ok()?;
        answer.status.success().then(|| String::from_utf8_lossy(&answer.stdout).trim().to_string())
    };
    let root = git(&["rev-parse", "--show-toplevel"])?;
    if std::fs::canonicalize(root).ok()? != std::fs::canonicalize(workspace).ok()? {
        return None;
    }
    let changed = git(&["status", "--porcelain", "--", "crates", "Cargo.toml", "Cargo.lock"])?;
    if changed.is_empty() { git(&["rev-parse", "--short=12", "HEAD"]) } else { None }
}
