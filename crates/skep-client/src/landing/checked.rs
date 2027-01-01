//! The check for secrets over what a landing would put into the project (CHANGE-SETS-1288).
//!
//! The words have been public since the seal, but their maker may have handed them in by a
//! program that has no such check, and from the project every export would give a secret out.
//! So the words that the change brings into each file are looked through again, beside those
//! that they come to stand beside, each file by itself; and so is the landing's own record. A
//! file whose name says that it holds keys, or that is marked as UTF-16, is read as its reader
//! reads it too (TREE-RECORD-1822). What stood in the file before is no cause: the change did
//! not bring it in.
//!
//! What one is let pass by is a line of the owner's, whose act the landing is.

use std::ops::Range;

use super::Asked;
use crate::allow::Lines;
use crate::board::Token;
use crate::change::rests::{Changed, Stretch};
use crate::leak_gate::{self, kinds::holds_keys_by_name, look_past, Matter, Out, Place, Said, Stopped, Thing, Unjudged};
use crate::tree::source::shown;

/// What the landing's record is called where a match stands there.
const THE_RECORD: &str = "the record of the landing";

/// Returns the words of `file`, each stretch with where it begins, from 1, and whether the
/// change brings it in.
fn things(file: &Changed) -> Vec<(u64, Thing<'_>, bool)> {
    let (mut all, mut from) = (Vec::with_capacity(file.parts.len()), 0usize);
    for part in &file.parts {
        let width = match part {
            Stretch::Stays(place) | Stretch::Moved { from: place, .. } => place.width,
            Stretch::New { words } => words.iter().map(|run| run.width).sum(),
            Stretch::Quoted { words } => words.width,
        } as usize;
        let is_new = matches!(part, Stretch::New { .. } | Stretch::Quoted { .. });
        all.push((from as u64 + 1, Thing::Text(file.after.bytes.get(from..from + width).unwrap_or_default()), is_new));
        from += width;
    }
    all
}

/// Looks through what the change brings into `files`, and the landing's `statement`, where
/// that was made.
///
/// # Errors
///
/// What stops the landing, of every file together.
pub(super) fn checked(asked: &Asked<'_>, token: &Token, owner: &str, files: &[Changed], statement: Option<&[u8]>) -> Result<Said, Box<Stopped>> {
    let lines = || Lines::read_for(asked.board, token, owner);
    let mut stopped: Option<Stopped> = None;
    let mut said: Option<Said> = None;
    let mut meets = |answer: Result<leak_gate::Answer, Stopped>| match (answer, &mut stopped, &mut said) {
        (Ok(answer), _, Some(said)) => {
            let more = answer.said();
            said.let_pass.extend(more.let_pass);
            said.unlooked.extend(more.unlooked);
            if said.lines.owner.is_none() {
                said.lines = more.lines;
            }
        }
        (Ok(answer), _, none) => *none = Some(answer.said()),
        (Err(more), Some(all), _) => {
            all.matches.extend(more.matches);
            // A key file that does not read is told once.
            all.unjudged.extend(more.unjudged.into_iter().filter(|one| !matches!(one, Unjudged::Key(_))));
            all.let_pass.extend(more.let_pass);
        }
        (Err(more), none, _) => *none = Some(more),
    };
    let mut as_read = Vec::new();
    for file in files {
        let in_the_file = |line: Option<u64>| Place::File { path: shown(file.path.as_bytes()), line, commit: None };
        let place = |at: Range<u64>| in_the_file(Some(1 + file.after.bytes.iter().take(at.start as usize - 1).filter(|byte| **byte == b'\n').count() as u64));
        meets(look_past(Matter::of_a_record(&place, things(file), asked.own).under(token), lines));
        let holds_keys = holds_keys_by_name(file.path.as_bytes(), false);
        if file.before.bytes != file.after.bytes && (holds_keys || is_marked(&file.after.bytes)) {
            as_read.push((file, holds_keys));
        }
    }
    if let Some(statement) = statement {
        let place = |_: Range<u64>| Place::Thing(THE_RECORD.to_string());
        meets(look_past(Matter::of_a_record(&place, [(1, Thing::Value(statement), true)], asked.own).under(token), lines));
    }
    for (file, holds_keys) in as_read {
        let own = asked.own.beside(Some(token));
        let place = |line: Option<u64>| Place::File { path: shown(file.path.as_bytes()), line, commit: None };
        let read = |bytes: &[u8], lines: &Lines| leak_gate::in_a_file(bytes, holds_keys, own, place, lines);
        let was = read(&file.before.bytes, &Lines::none());
        let is_new = |found: &leak_gate::Match| !was.matches.iter().any(|one| one.kind == found.kind && one.value() == found.value()) || found.value().is_empty();
        if !read(&file.after.bytes, &Lines::none()).matches.iter().any(is_new) {
            continue;
        }
        let lines = lines();
        let now = read(&file.after.bytes, &lines);
        let matches: Vec<_> = now.matches.into_iter().filter(is_new).collect();
        if !matches.is_empty() {
            let unjudged = now.failed.into_iter().map(|(place, _)| Unjudged::Failed(place)).collect();
            meets(Err(Stopped { matches, unjudged, unlooked: now.unlooked, let_pass: now.let_pass, lines: lines.read(), out: Out::Nothing, only_merged: false }));
        }
    }
    match stopped {
        Some(mut stopped) => {
            // The list and the look through the whole file can both meet one.
            let mut told = Vec::new();
            stopped.matches.retain(|one| {
                let own = (one.kind, one.place.clone());
                let is_first = !told.contains(&own);
                told.push(own);
                is_first
            });
            Err(Box::new(stopped))
        }
        None => Ok(said.unwrap_or_else(|| Said { let_pass: Vec::new(), unlooked: Vec::new(), lines: leak_gate::LinesRead::default() })),
    }
}

/// Returns whether a text says by its first bytes that it is in UTF-16.
fn is_marked(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff")
}
