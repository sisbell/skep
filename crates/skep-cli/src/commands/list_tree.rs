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
//! **In the folder of a change** the list is the project's all the same. Where the change
//! brings files in or takes files out, a row for each stands beneath it, `added` or
//! `removed`, and the document has them as `brings_in` and `takes_out`: the list would else
//! pass for what the folder holds (SOURCE-CLIENT-1845). A state that the line names is
//! listed alone.
//!
//! **What it asks** is the reader's to say: some ten requests for a project of a
//! few thousand paths, and never one a path. It writes nothing.

use serde_json::{json, Value};
use skep_client::change::document::Document;
use skep_client::change::Unread as Unheard;
use skep_client::tree::names::Entry;
use skep_client::tree::read::Found;

use super::in_change::paths;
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
    let tree = reading.tree("skep list-tree <tree>")?;
    let in_change = reading.inside.as_ref().and_then(|inside| inside.config.in_change()).filter(|_| matches!(at, At::Current));
    let (found, at, change) = reading.asks(|reader| {
        let found = reading.found(reader, &tree, at)?;
        let at = position(reader, &found, None);
        // The list stands without it, and it is said where it was not read.
        let change = in_change.map(|change| skep_client::change::read(reader, change).map(|kept| kept.document().clone()).map_err(|unread| match unread {
            Unheard::Refused(refusal) => refusal.to_string(),
            Unheard::Unknown(fault) => fault.to_string(),
        }));
        Ok((found, at, change))
    })?;
    let mut said = reading.beside(&found);
    let changed = match &change {
        Some(Ok(document)) if document.has_paths() => Some(document),
        Some(Err(why)) => {
            said.push(format!("Whether the change {} brings files in or takes files out was not read: {why}.", in_change.unwrap_or_default()));
            None
        }
        _ => None,
    };
    if let Some(all) = changed.and_then(|document| paths::named_all(reading, document)) {
        // In the place of the word that the answer has nothing of the change.
        said.retain(|line| reading.shows_a_change().is_none_or(|shows| !line.starts_with(&shows)));
        let shows = reading.shows_a_change().map(|shows| format!("{shows} ")).unwrap_or_default();
        said.push(format!("{shows}The change {} {all}: that is in the change alone, and the project is as it is listed here.", in_change.unwrap_or_default()));
    }
    let names = found.state.names();
    if c.switch("--json") {
        let paths: Vec<Value> = names.iter().map(|entry| member(reading, entry)).collect();
        let all: Vec<&String> = reading.said.iter().chain(&said).collect();
        let document = joined(joined(facts(&found, at), reading.of_the_folder()), json!({"count": names.len(), "paths": paths, "said": all, "outcome": "done", "ending": "done"}));
        let document = match changed {
            Some(changed) => joined(document, joined(json!({"change": in_change}), paths::facts(changed))),
            None => document,
        };
        prints(&document_text(&document))?;
    } else {
        let mut text = format!("{}, {}: {}\n", of_the_state(&found), as_of(at), count(&found));
        for entry in names.iter() {
            text += &row(reading, entry);
        }
        text += &changed.map(|document| rows_of(reading, in_change.unwrap_or_default(), document)).unwrap_or_default();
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

/// Returns a row for each path that the change at `change` takes out or brings in, beneath a
/// line that says so.
fn rows_of(reading: &Reading, change: &str, document: &Document) -> String {
    let row = |what: &str, path: &str| format!("{what:<8} {}\n", named(reading.typed(path).as_bytes()));
    let rows: String = document.removed.iter().map(|removed| row("removed", &removed.path)).chain(document.added.iter().map(|added| row("added", &added.path))).collect();
    format!("what the change {change}, which this folder is in, takes out and brings in:\n{rows}")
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
