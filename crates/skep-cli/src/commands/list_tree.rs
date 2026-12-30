//! `skep list-tree`, the thirtieth command, over `skep_client::tree::read`:
//! every path of a project, as it stands now or as it stood
//! (SOURCE-CLIENT-1159).
//!
//! Which project, which state, on which board and as whom is `reading`'s.
//!
//! **What it prints.** On stdout a line that names the project, the state and
//! the position that it was read at, with how many paths there are; and a row a
//! path beneath it, in the byte order of the paths from the project's root:
//! `file`, `runs` for a file that may be run, or `symlink`, and then the path, of
//! a symlink with what it leads to behind an arrow. Each path is one word of a
//! shell's line, and is typed so at `read-lines` in the same place: in the
//! project's folder it is spelled from where one stands. Whether a file is a text
//! is not said, since a list would have to read each of them for it.
//!
//! With `--json` one document: `tree`, `published`, `state`, `is_listed`,
//! `as_of`, `count`, `paths`, `folder`, `said`, `outcome` and `ending`. Each of
//! `paths` has its `path` from the project's root, `kind`, `executable`, the
//! `document` and the `version` that hold a file's words, the `target` of a
//! symlink, or `target_hex`, and `typed`, the path as it is typed here.
//!
//! **What it asks** is the reader's to say: some ten requests for a project of a
//! few thousand paths, and never one a path. It writes nothing.

use serde_json::{json, Value};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Found;

use super::reading::{a_tree, as_of, document_text, ended, facts, joined, named, of_the_state, position, prints, text_or_hex, At, On, Reading, Unread};
use super::{talk, Stop};
use crate::args::CommandLine;

/// Lists the paths of a project.
///
/// # Errors
///
/// In this order: an operand or an `--at` that names nothing, exit 2; what
/// [`Reading::of`] gives; no project named, exit 2; the refusal of a read; and a
/// stdout that does not take the whole list.
pub fn list_tree(c: &CommandLine) -> Result<(), Stop> {
    ended(c, lists(c))
}

fn lists(c: &CommandLine) -> Result<(), Unread> {
    let named = c.operand().map(a_tree).transpose()?;
    let at = At::of(c)?;
    let reading = Reading::of(c, On::Project(named), "the project was not listed")?;
    lists_of(c, &reading, &at).map_err(|unread| unread.after(&reading.said))
}

fn lists_of(c: &CommandLine, reading: &Reading, at: &At) -> Result<(), Unread> {
    let tree = reading.tree("skep list-tree <project>")?;
    let (found, at) = reading.asks(|reader| {
        let found = reading.found(reader, &tree, at)?;
        let at = position(reader, &found, None);
        Ok((found, at))
    })?;
    let said = reading.beside(&found);
    let names = found.state.names();
    if c.switch("--json") {
        let paths: Vec<Value> = names.iter().map(|entry| member(reading, entry)).collect();
        let all: Vec<&String> = reading.said.iter().chain(&said).collect();
        let document = joined(joined(facts(&found, at), reading.of_the_folder()), json!({"count": names.len(), "paths": paths, "said": all, "outcome": "done", "ending": "done"}));
        prints(&document_text(&document))?;
    } else {
        let mut text = format!("{}, {}: {}\n", of_the_state(&found), as_of(at), count(&found));
        for entry in names.iter() {
            text += &row(reading, entry);
        }
        prints(&text)?;
    }
    said.iter().for_each(talk);
    Ok(())
}

fn count(found: &Found) -> String {
    match found.state.names().len() {
        0 => "it holds no file".to_string(),
        1 => "1 path".to_string(),
        n => format!("{n} paths"),
    }
}

/// Returns a path's row, with its line end.
fn row(reading: &Reading, entry: &Entry) -> String {
    let path = named(reading.typed(entry.path()).as_bytes());
    match entry {
        Entry::File(file) if file.executable.is_some() => format!("runs     {path}\n"),
        Entry::File(_) => format!("file     {path}\n"),
        Entry::Symlink(symlink) => format!("symlink  {path} -> {}\n", named(&symlink.target)),
    }
}

/// Returns a path's member of the document.
fn member(reading: &Reading, entry: &Entry) -> Value {
    let typed = reading.typed(entry.path());
    match entry {
        Entry::File(file) => json!({"path": file.path, "kind": "file", "executable": file.executable.is_some(), "document": file.document, "version": file.version, "typed": typed}),
        Entry::Symlink(symlink) => {
            let (name, target) = text_or_hex("target", &symlink.target);
            json!({"path": symlink.path, "kind": "symlink", name: target, "typed": typed})
        }
    }
}
