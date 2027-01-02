//! The files that a change brings in and takes out, as the commands tell them
//! (CODE-ORGANIZATION-1123, SOURCE-CLIENT-1845).
//!
//! No comparison is made of either: the project has nothing of the one, and the change
//! nothing of the other. So all the lines of a file that comes in are shown as new, and all
//! of one that goes as gone, by the signs that `skep diff` has for lines.

use serde_json::{json, Value};
use skep_client::change::document::{Added, Document, Removed};
use skep_client::change::paths::Clash;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::tree::read::{FileRead, Reader};
use skep_client::tree::source::class::is_text;

use super::super::reading::{joined, named, Reading, Unread};
use super::super::texting::{rows_of, said_otherwise, Under};
use super::{In, Told};

/// Which side of a change the only text of a file is on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The change has it: the file comes in.
    In,
    /// The state beneath has it: the file goes.
    Out,
}

/// Returns `count` files as a sentence names them.
fn files(count: usize) -> String {
    if count == 1 { "1 file".to_string() } else { format!("{count} files") }
}

/// Returns what a change does to how many files, as a clause: what it brings in and takes
/// out is said only of one that does.
pub(in crate::commands) fn counted(document: &Document) -> String {
    let edits = match document.files.len() {
        0 => "it edits no file".to_string(),
        n => format!("it edits {}", files(n)),
    };
    let more = [(document.added.len(), "brings in"), (document.removed.len(), "takes out")];
    let more: Vec<String> = more.into_iter().filter(|(count, _)| *count > 0).map(|(count, does)| format!("{does} {}", files(count))).collect();
    if more.is_empty() { edits } else { format!("{edits}, {}", more.join(" and ")) }
}

/// Returns the files that `document` brings in and takes out, by path and as a clause;
/// `None` where there is none of either.
pub(in crate::commands) fn named_all(reading: &Reading, document: &Document) -> Option<String> {
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let added: Vec<String> = document.added.iter().map(|added| typed(&added.path)).collect();
    let removed: Vec<String> = document.removed.iter().map(|removed| typed(&removed.path)).collect();
    let those = |what: &str, paths: &[String]| (!paths.is_empty()).then(|| format!("{what} {}", paths.join(", ")));
    let each: Vec<String> = those("brings in", &added).into_iter().chain(those("takes out", &removed)).collect();
    (!each.is_empty()).then(|| each.join(" and "))
}

/// Returns the members of a document that say the same.
pub(in crate::commands) fn facts(document: &Document) -> Value {
    json!({
        "brings_in": document.added.iter().map(|added| json!({"path": added.path, "draft": added.draft})).collect::<Vec<_>>(),
        "takes_out": document.removed.iter().map(|removed| json!({"path": removed.path, "document": removed.file, "edited_in": removed.draft})).collect::<Vec<_>>(),
    })
}

/// Returns the refusal of a change whose paths do not go with the state beneath it.
pub(super) fn clashed(reading: &Reading, change: &str, state: &str, clashes: &[Clash]) -> Unread {
    let each: Vec<String> = clashes.iter().map(|clash| format!("- {}: {}.", named(reading.typed(&clash.path).as_bytes()), clash.why)).collect();
    Unread::refused(format!("this build of skep does not know what the change {change} does to the project, since it does not go with the state {state}, which it is over. So it writes nothing in the change, and shows nothing of it:")).also(&each).knowing(json!({"is": "paths_do_not_go_with_the_state", "paths": clashes.iter().map(|clash| json!({"path": clash.path, "why": clash.why})).collect::<Vec<_>>()}))
}

impl In {
    /// Returns the file that the change takes out at `path`, where it brings no other in
    /// there.
    pub(super) fn taken_out(&self, path: &str) -> Option<&Removed> {
        let document = self.kept.document();
        document.removed.iter().find(|removed| removed.path == path).filter(|_| !document.added.iter().any(|added| added.path == path))
    }

    /// Returns the file that the change brings in and that goes by `document`, its draft.
    pub(in crate::commands) fn brought_in(&self, document: &str) -> Option<&Added> {
        self.kept.document().added.iter().find(|added| added.draft == document)
    }

    /// Returns the refusal of a line on a file that the change takes out, with the line that
    /// shows what the project has there.
    pub(super) fn is_taken_out(&self, reading: &Reading, removed: &Removed) -> Unread {
        let name = named(reading.typed(&removed.path).as_bytes());
        let version = self.version_of(&removed.file);
        let words = reading.settings.words();
        let edited = removed.draft.as_ref().map(|draft| format!(" What the change had edited in it stands in the private draft {draft}, which is no part of the change any more: `skep read-lines {draft}{words}` shows it.")).unwrap_or_default();
        Unread::refused(format!("the change {} takes {name} out of the project, so it has no lines of it. The project has the file until the change lands: `skep read-lines {version}{words}` shows it as the state beneath the change has it.{edited}", self.change())).knowing(json!({"is": "taken_out", "document": removed.file, "version": version, "edited_in": removed.draft}))
    }

    fn version_of(&self, document: &str) -> String {
        self.found.state.names().of(document).and_then(|file| file.version.clone()).unwrap_or_else(|| document.to_string())
    }

    /// Returns what is said of the files that the change brings in and takes out, as a
    /// sentence; `None` where there is none of either.
    pub(in crate::commands) fn of_paths(&self, reading: &Reading) -> Option<String> {
        named_all(reading, self.kept.document()).map(|all| format!("The change {all}."))
    }

    /// Returns what no build does with the change yet once it is handed in, as a sentence, where
    /// that is for the files that it brings in or takes out.
    pub(in crate::commands) fn is_not_landed(&self, reading: &Reading) -> Option<String> {
        named_all(reading, self.kept.document()).map(|all| format!("The change {all}. `skep seal` hands it in with that, and this build of skep cannot show, judge or land such a change yet: a later one can."))
    }

    /// Tells each file that the change takes out and then each that it brings in, of those
    /// at `path` or, with none, of all: each by its path, with the members of a document
    /// that are its own and how many lines it has.
    pub(in crate::commands) fn paths_told(&self, reading: &Reading, under: &Under<'_>, is_json: bool, path: Option<&str>) -> Result<Vec<(String, u64, Told)>, Unread> {
        let document = self.kept.document();
        let is_asked = |own: &str| path.is_none_or(|path| path == own);
        let mut told = Vec::new();
        for removed in document.removed.iter().filter(|removed| is_asked(&removed.path)) {
            let version = self.version_of(&removed.file);
            let (count, one) = all_of(reading, under, is_json, &removed.path, &version, Side::Out)?;
            let own = json!({"path": removed.path, "document": removed.file, "version": version, "edited_in": removed.draft, "what": "taken_out"});
            let edited = removed.draft.as_ref().map(|draft| format!("What the change had edited in it before stands in the private draft {draft}, and is no part of the change any more."));
            told.push((removed.path.clone(), count, Told { answer: joined(one.answer, own), more: one.more.into_iter().chain(edited).collect(), ..one }));
        }
        for added in document.added.iter().filter(|added| is_asked(&added.path)) {
            let (count, one) = all_of(reading, under, is_json, &added.path, &added.draft, Side::In)?;
            let own = json!({"path": added.path, "document": null, "draft": added.draft, "what": "brought_in", "imported": added.imported.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<_>>()});
            told.push((added.path.clone(), count, Told { answer: joined(one.answer, own), ..one }));
        }
        Ok(told)
    }

    /// Shows the whole of a file that the change brings in, as what is in doubt of it.
    pub(in crate::commands) fn all_brought_in(&self, reading: &Reading, under: &Under<'_>, is_json: bool, added: &Added) -> Result<Told, Unread> {
        all_of(reading, under, is_json, &added.path, &added.draft, Side::In).map(|(_, told)| told)
    }
}

/// Shows all the lines of the text at `address`, the only one that there is of the file at
/// `path`, and how many they are.
fn all_of(reading: &Reading, under: &Under<'_>, is_json: bool, path: &str, address: &str, side: Side) -> Result<(u64, Told), Unread> {
    let name = named(reading.typed(path).as_bytes());
    let (read, at) = under.with(|session| {
        let reader = Reader::new(reading.board(), Some(session.token()));
        let came = reader.text_at(address, MAX_FILE_BYTES).map_err(|refusal| reading.refused(&reader, refusal))?.came;
        Ok::<_, Unread>((came.read, reader.oldest().max(came.at)))
    })?;
    let is = match side {
        Side::In => format!("{name} in the change, as of position {}: brought in, and the project has no such file; its draft is {address}", at.map_or_else(|| "?".to_string(), |at| at.to_string())),
        Side::Out => format!("{name}: taken out by the change; the project has it as the version {address}"),
    };
    let sign = if side == Side::In { '+' } else { '-' };
    let bytes = match read {
        FileRead::Whole(bytes) => bytes,
        FileRead::Stored { cell, .. } => return Ok((0, no_rows(format!("{is}. It is no text, and has {} bytes", cell.size), at, json!({"size": cell.size, "is_text": false})))),
        FileRead::Refused(refusal) => return Err(under.with(|session| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal))),
        FileRead::Short(_) | FileRead::Unknown(_) => return Err(Unread::refused(format!("nothing was shown: the board does not give all of {name}, at {address}, in a form that this build of skep knows, and a part would pass for the whole."))),
    };
    let size = bytes.len();
    let Some(text) = std::str::from_utf8(&bytes).ok().filter(|_| is_text(&bytes)) else {
        let why = if is_text(&bytes) { "Its words are no UTF-8, so its lines are not shown" } else { "It is no text" };
        return Ok((0, no_rows(format!("{is}. {why}, and it has {size} bytes"), at, json!({"size": size, "is_text": is_text(&bytes)}))));
    };
    let lines: Vec<&str> = text.split_inclusive('\n').map(|line| line.strip_suffix('\n').unwrap_or(line)).collect();
    let count = lines.len() as u64;
    let mut rows: Vec<String> = Vec::with_capacity(lines.len() + 2);
    rows.extend((count > 0).then(|| if side == Side::In { format!("@@ -0,0 +1,{count} @@") } else { format!("@@ -1,{count} +0,0 @@") }));
    rows.extend(lines.iter().enumerate().map(|(k, line)| format!("{sign}{}\t{line}", k + 1)));
    rows.extend((count > 0 && !text.ends_with('\n')).then(|| "\\ no line break at the end".to_string()));
    let (drawn, otherwise) = rows_of(&json!(rows));
    let has = match (count, side) {
        (0, _) => "it is empty".to_string(),
        (1, Side::In) => "1 line new".to_string(),
        (n, Side::In) => format!("{n} lines new"),
        (1, Side::Out) => "1 line gone".to_string(),
        (n, Side::Out) => format!("{n} lines gone"),
    };
    let (new, gone) = if side == Side::In { (count, 0) } else { (0, count) };
    let answer = json!({"outcome": "diffed", "as_of": at, "rows": rows, "lines": {"added": new.to_string(), "removed": gone.to_string(), "moved": "0"}, "size": size, "is_text": true});
    Ok((count, Told { first: format!("{is}: {has}"), rows: drawn, more: if is_json { Vec::new() } else { said_otherwise(otherwise).into_iter().collect() }, answer }))
}

/// Returns a file of which no line is shown.
fn no_rows(first: String, at: Option<u64>, own: Value) -> Told {
    Told { first, rows: String::new(), more: Vec::new(), answer: joined(json!({"outcome": "diffed", "as_of": at, "rows": null}), own) }
}
