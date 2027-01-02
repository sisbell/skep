//! What a newer seal of a change does otherwise than an older one, over
//! `skep_client::change::since` (CHANGE-SETS-1112): file by file, each under its path, with
//! what the maker did told apart from what came from the project.
//!
//! **For anybody**, as `change show` is: without a key the board is asked as a guest.
//!
//! **On stdout** stands first what the two are and how the rows are read; then each file that
//! differs, the one first that its maker edited most, with its rows as `skep diff` draws
//! them. Ahead of the sign of a row that came from the project stands `p`. The mark is for
//! those rows and not for the maker's: whoever passes over one by a slip has then still read
//! what the maker did.
//!
//! **The summary too** is shown line by line, ahead of the files, where it is another one: it is
//! what the change says of itself, and becomes the message of git's commit.
//!
//! **A seal that brings files in or takes some out** is compared with none yet: it is refused,
//! with each of those files by its name (SOURCE-CLIENT-1845).
//!
//! **It gives no digest.** A word is given on the whole of a seal (CHANGE-SETS-1113), and what
//! differs is a part of it.

use serde_json::{json, Value};
use skep_client::change::sealed::{self, At, Look, NoSeal, Sealed};
use skep_client::change::since::{since as altered, Count, File, Since, Whose};
use skep_client::tree::read::Reader;

use super::super::reading::{as_of, as_typed, document_text, joined, named, prints, Reading, Unread};
use super::super::show::broken;
use super::super::show::told::{another_text, drawn, with_paths};
use super::super::texting::{rows_of, said_otherwise, Under};
use super::super::talk;
use super::{noted, UNDONE};
use crate::args::CommandLine;
use crate::terminal::shows_the_data;

/// Refuses the public text at `address` where it is a seal, or the page of a change: set
/// beside a text that is none it gives rows with no file's name.
///
/// # Errors
///
/// That refusal; and what fails of a read.
pub(super) fn refuses(reading: &Reading, under: &Under<'_>, address: &str) -> Result<(), Unread> {
    under.with(|session| {
        let reader = Reader::new(reading.board(), Some(session.token()));
        match sealed::at(&reader, address).map_err(|refusal| reading.refused(&reader, refusal))? {
            At::Seal(sealed) => Err(alone(reading, &sealed.version, sealed.before().as_deref(), &format!("{address} is the seal of a change"))),
            At::OfAChange { newest } => Err(alone(reading, &newest, None, &format!("{address} is the page of a change that was handed in, whose newest seal is {newest}"))),
            At::NotKnown { version, met } => Err(not_known(&version, &met.to_string())),
            At::WithPaths(sealed) => Err(not_compared(&sealed)),
            _ => Ok(()),
        }
    })
}

/// Returns the refusal of a seal that no older seal of its change stands beside.
fn alone(reading: &Reading, seal: &str, before: Option<&str>, first: &str) -> Unread {
    let words = reading.settings.words();
    let shows = format!("skep change show {seal}{words}");
    let since = before.map(|before| format!("skep diff {seal} --since {before}{words}"));
    let compares = match &since {
        Some(line) => format!(" What it alters against the one before it: `{line}`"),
        None => format!(" What a newer seal alters against an older one of the same change is shown by `skep diff <newer seal> --since <older seal>{words}`"),
    };
    Unread::refused(format!("{UNDONE}: {first}. A seal holds words of several files one behind another, so it is compared with an older seal of the same change, and with nothing else. What it does to each file of the project: `{shows}`.{compares}")).knowing(json!({"is": "a_seal", "seal": seal, "command": since.unwrap_or(shows)}))
}

/// Returns the refusal of a seal that brings files in or takes some out.
fn not_compared(sealed: &Sealed) -> Unread {
    with_paths(sealed, "", "compare that", "nothing was compared")
}

fn not_known(version: &str, met: &str) -> Unread {
    Unread::refused(format!("{UNDONE}: {version} says that it is a seal, and {met}. A part would pass for the whole. A build of skep that knows this can compare it.")).knowing(json!({"is": "not_known", "version": version, "met": met}))
}

/// Shows what the seal at `address` does otherwise than the older one at `since`, and returns
/// that it did; `false` where `address` is no seal, and nothing was said.
///
/// # Errors
///
/// A seal with no older one of its change beside it, or with a newer one; one that this build
/// does not know whole; what fails of a read; and a stdout that does not take the whole
/// answer.
pub(super) fn shows(c: &CommandLine, reading: &Reading, address: &str, since: Option<&str>) -> Result<bool, Unread> {
    reading.asks(|reader| {
        let refused = |reader: &Reader<'_>, refusal| reading.refused(reader, refusal);
        let newer = match sealed::at(reader, address).map_err(|refusal| refused(reader, refusal))? {
            At::Seal(sealed) => *sealed,
            At::NotKnown { version, met } => return Err(not_known(&version, &met.to_string())),
            At::WithPaths(sealed) => return Err(not_compared(&sealed)),
            At::OfAChange { newest } => return Err(alone(reading, &newest, None, &format!("{address} is no seal, and stands on the page of a change whose newest seal is {newest}"))),
            // Whatever else it is, a draft's comparison says.
            At::Public | At::Private | At::Nothing => return Ok(false),
        };
        let before = newer.before();
        let is_alone = |first: &str| alone(reading, &newer.version, before.as_deref(), first);
        let Some(since) = since else { return Err(is_alone(&format!("{address} is the seal of a change, and no older one is named"))) };
        let older = match sealed::at(reader, since).map_err(|refusal| refused(reader, refusal))? {
            At::Seal(sealed) => *sealed,
            At::NotKnown { version, met } => return Err(not_known(&version, &met.to_string())),
            At::WithPaths(sealed) => return Err(not_compared(&sealed)),
            _ => return Err(is_alone(&format!("{since} is no seal"))),
        };
        if older.edition != newer.edition {
            return Err(is_alone(&format!("{since} is a seal of another change")));
        }
        if older.is_later_than(&newer) {
            let line = format!("skep diff {} --since {}{}", older.version, newer.version, reading.settings.words());
            return Err(Unread::refused(format!("{UNDONE}: {since} is the newer of the two, and behind `--since` stands the older: `{line}`")).knowing(json!({"is": "the_newer_one", "command": line})));
        }
        let look = |reader: &mut Reader<'_>, sealed: &Sealed| -> Result<Look, Unread> {
            match sealed::look(reader, sealed).map_err(|refusal| refused(reader, refusal))? {
                Ok((_, look)) => Ok(look),
                Err(NoSeal::Unknown(met)) => Err(not_known(&sealed.version, &met.to_string())),
                Err(NoSeal::Another(another)) => Err(another_text(&sealed.version, &another, "", "nothing of it is compared")),
                Err(_) => Err(not_known(&sealed.version, "it reads otherwise than it did a moment ago")),
            }
        };
        let (was, is) = (look(reader, &older)?, look(reader, &newer)?);
        let came = altered(reader, (&older, &was), (&newer, &is)).map_err(|refusal| refused(reader, refusal))?;
        let newest = sealed::newest(reader, &newer.edition).map_err(|refusal| refused(reader, refusal))?.filter(|newest| *newest != newer.version);
        let told = Told { reading, older: &older, newer: &newer, came: &came, newest, at: reader.oldest() };
        told.gives(c)?;
        Ok(true)
    })
}

/// A comparison of two seals, to be told.
struct Told<'t> {
    reading: &'t Reading,
    older: &'t Sealed,
    newer: &'t Sealed,
    came: &'t Since,
    /// A seal that has taken the place of the newer one.
    newest: Option<String>,
    at: Option<u64>,
}

/// Returns what of a file differs on one side, as a clause.
fn counted(Count { added, removed, moved }: Count) -> String {
    format!("{added} {} new, {removed} gone, {moved} moved", if added == 1 { "line" } else { "lines" })
}

fn path_of(path: &str) -> String {
    named(as_typed(path.to_string()).as_bytes())
}

/// Returns the line that opens a file.
fn first(file: &File) -> String {
    let none = Count::default();
    let mut said = Vec::new();
    said.extend((file.makers != none).then(|| format!("the maker did {}", counted(file.makers))));
    said.extend((file.projects != none).then(|| format!("from the project came {}", counted(file.projects))));
    said.extend((file.taken_out > 0).then(|| format!("of what came from the project the maker took out or wrote over {}", if file.taken_out == 1 { "1 line".to_string() } else { format!("{} lines", file.taken_out) })));
    said.extend(file.mode_is.map(|whose| format!("{} {}", match whose { Whose::Makers => "by the maker it", Whose::Projects => "by the project it" }, if file.executable.1 { "MAY NOW BE RUN, and could not before" } else { "may no longer be run" })));
    if said.is_empty() {
        said.push("no line of it reads otherwise".to_string());
    }
    format!("{}: {}", path_of(&file.path), said.join("; "))
}

/// Returns the rows of a file, with `p` ahead of those that came from the project, and how
/// many of them do not stand as they are.
fn rows(file: &File) -> (String, u64) {
    let (rows, otherwise) = rows_of(&file.compared["rows"]);
    let marked = rows.lines().zip(&file.whose).map(|(row, whose)| format!("{}{row}\n", if *whose == Some(Whose::Projects) { "p" } else { "" })).collect();
    (marked, otherwise)
}

impl Told<'_> {
    /// Returns what is said of a file beneath its first line.
    fn beside(&self, file: &File) -> Vec<String> {
        let mut said = Vec::new();
        said.extend(match file.is_in {
            (false, true) => Some("The older seal did not change this file. What stands here as gone is as the project had it.".to_string()),
            (true, false) => Some("The newer seal does not change this file any more: with it the file is as the project has it.".to_string()),
            _ => None,
        });
        said.extend((file.taken_out > 0).then(|| format!("What came from the project and is not in the newer seal as the project has it stands in neither of the two, so no row here shows it gone. `skep change show {}{}` does.", self.newer.version, self.reading.settings.words())));
        said.extend(file.is_apart.then(|| "It holds the same passages so many times over that the two texts were not set side by side: every line of the one is shown as gone, and of the other as new, and all as the maker's, though some can be the project's.".to_string()));
        said.extend(file.compared["notes"].as_array().into_iter().flatten().filter_map(|note| noted(note, "the file as the older seal has it")));
        said
    }

    /// Returns what stands ahead of the files.
    fn ahead(&self) -> Vec<String> {
        let Since { files, moved, is_one_summary, summary, .. } = self.came;
        let (older, newer) = (&self.older.version, &self.newer.version);
        let edited = files.iter().filter(|file| file.is_edited()).count();
        let mut said = vec![match files.len() {
            0 => format!("seal {newer} against the older seal {older} of the same change, {}: no file reads otherwise", as_of(self.at)),
            1 => format!("seal {newer} against the older seal {older} of the same change, {}: 1 file to look at", as_of(self.at)),
            n => format!("seal {newer} against the older seal {older} of the same change, {}: {n} files to look at", as_of(self.at)),
        }];
        said.extend(match (moved, edited) {
            (Some((from, to)), _) => Some(format!("The change was moved meanwhile, from the state {from} of the project to {to}. {} A line that came with that, from the project, has `p` ahead of its sign, as in `p+12`. Every other line that differs is the maker's, one that holds words of both among them.", if edited == 0 { "Its maker has edited no file of it." } else { "So two kinds of lines differ." })),
            (None, 0) => None,
            (None, _) => Some("Both are over one state of the project, so every line that differs is the maker's.".to_string()),
        });
        if !files.is_empty() || summary.is_some() {
            said.push("`+` is a line that is new, `-` one that is gone, `>` one that moved here with its words the same, `<` says where lines moved from and to, a space is one that stands as it did, and `@@` opens a part. What the older seal had and the newer one has too is shown around those alone.".to_string());
        }
        said.push(if *is_one_summary { "The summary is the same, word for word.".to_string() } else { format!("The summary is another one: `skep change show {newer}{}` gives it. What was altered in it stands beneath, line by line, ahead of any file; all of that is the maker's.", self.reading.settings.words()) });
        said
    }

    /// Returns what is said beside the answer.
    fn said(&self) -> Vec<String> {
        let words = self.reading.settings.words();
        let (alike, newer) = (&self.came.alike, &self.newer.version);
        let mut said = Vec::new();
        said.extend(self.newest.as_ref().map(|newest| format!("A still newer seal has taken the place of both, {newest}: `skep change show {newest}{words}`")));
        if !alike.is_empty() {
            said.push(format!("Of the files that the change is of these are the same by both seals: {}.", alike.iter().map(|path| path_of(path)).collect::<Vec<_>>().join(", ")));
        }
        said.extend(self.came.moved.is_some().then(|| "What the project altered in files that neither seal changes is not told here.".to_string()));
        said.push(format!("This is what differs, and not all that the newer seal does: that, and the digest by which a word is given on it, is shown by `skep change show {newer}{words}`"));
        said.push("This build did not look whether either seal is signed.".to_string());
        said
    }

    fn gives(&self, c: &CommandLine) -> Result<(), Unread> {
        let (ahead, said) = (self.ahead(), self.said());
        if c.switch("--json") {
            let all: Vec<&String> = self.reading.said.iter().chain(&ahead).chain(&said).collect();
            prints(&document_text(&joined(self.document(), json!({"said": all, "ending": "done"}))))?;
            said.iter().for_each(talk);
            return Ok(());
        }
        let is_a_terminal = shows_the_data();
        let mut text = ahead.join("\n") + "\n";
        if let Some(summary) = &self.came.summary {
            let (rows, otherwise) = rows_of(&summary["rows"]);
            text += &format!("\nThe summary: {}\n", drawn(summary));
            said_otherwise(otherwise).iter().for_each(|more| text += &format!("  {more}\n"));
            text += &if is_a_terminal { broken(&rows) } else { rows };
        }
        for file in &self.came.files {
            let (rows, otherwise) = rows(file);
            text += &format!("\n{}\n", first(file));
            for more in self.beside(file).into_iter().chain(said_otherwise(otherwise)) {
                text += &format!("  {more}\n");
            }
            text += &if is_a_terminal { broken(&rows) } else { rows };
        }
        prints(&text)?;
        said.iter().for_each(talk);
        Ok(())
    }

    fn document(&self) -> Value {
        let count = |count: Count| json!({"added": count.added, "removed": count.removed, "moved": count.moved});
        let whose = |whose: &Option<Whose>| whose.map(|whose| match whose { Whose::Makers => "maker", Whose::Projects => "project" });
        let files: Vec<Value> = self.came.files.iter().map(|file| {
            joined(file.compared.clone(), json!({
                "path": file.path,
                "document": file.document,
                "by_the_maker": count(file.makers),
                "from_the_project": count(file.projects),
                "of_the_projects_taken_out": file.taken_out,
                "whose": file.whose.iter().map(whose).collect::<Vec<_>>(),
                "in_the_older_seal": file.is_in.0,
                "in_the_newer_seal": file.is_in.1,
                "executable_before": file.executable.0,
                "executable": file.executable.1,
                "executable_is": whose(&file.mode_is),
                "set_side_by_side": !file.is_apart,
            }))
        }).collect();
        json!({
            "outcome": if files.is_empty() { "unchanged" } else { "diffed" },
            "doc": self.newer.version,
            "since": self.older.version,
            "edition": self.newer.edition,
            "maker": self.newer.says.maker,
            "state": self.newer.says.state,
            "older_state": self.older.says.state,
            "edited_by_the_maker": self.came.is_edited(),
            "summary_is_the_same": self.came.is_one_summary,
            "summary_altered": self.came.summary,
            "newest_seal": self.newest.as_ref().unwrap_or(&self.newer.version),
            "files": files,
            "alike": self.came.alike,
            "as_of": self.at,
            "signed": "not_looked_at",
        })
    }
}
