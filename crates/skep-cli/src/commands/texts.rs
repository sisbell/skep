//! Every text of a project, read at one state: what `search-text` looks through.
//!
//! Which project, which state, on which board and as whom is `reading`'s. Where `--change`
//! names a change, or the folder's record does and no state is named by `--at`, each file is
//! read as the change has it (`in_change`): one that it edits or brings in by its draft, and
//! none that it takes out.
//!
//! **No file is passed over unsaid.** One that gives no text is counted, and named with why
//! ([`NotRead`]): it is no text, it is in UTF-16, it holds words that the board does not let
//! the caller read, the board does not give all of it, or this build does not know what it
//! holds. Of a private look that is asked for at a position, one that was changed since is
//! among them, since a look keeps no earlier words. A symlink is no file, and where it leads
//! is not looked at; how many there are is said.
//!
//! **What it asks** is the reader's to say: what a list of the paths does, and then the words
//! of many files to a request, 131,072 positions in each, as an export asks for them. In a
//! change it is what a comparison asks to find the change too. It writes nothing.

use serde_json::{json, Value};
use skep_client::media::MAX_FILE_BYTES;
use skep_client::tree::names::{Entry, File};
use skep_client::tree::read::{NoText, Notice, Reader, Refusal};
use skep_client::tree::source::class::is_utf16;

use super::in_change;
use super::reading::{a_tree, as_of, facts, joined, named, of_the_state, position, At, On, Reading, Unread};
use crate::args::CommandLine;

/// How many files a sentence names of those that it counts.
const NAMED: usize = 5;

/// A file that gave no text, and why.
pub(super) struct NotRead {
    /// Its path, from the project's root.
    path: String,
    /// Why, as the document has it.
    word: &'static str,
    /// What is known of it beside that, for the document.
    facts: Value,
    /// The same, as a sentence has it behind the path; empty where the word says all.
    beside: String,
}

/// Each `word` that says why a file gave no text, and how a sentence opens that counts such
/// files: of one, and of several.
const WHYS: [(&str, &str, &str); 7] = [
    ("no_text", "1 file is no text", "files are no text"),
    ("utf16", "1 file is in UTF-16, in which no words are sought", "files are in UTF-16, in which no words are sought"),
    ("withheld", "1 file holds words that the board does not let you read", "files hold words that the board does not let you read"),
    ("in_part", "The board does not give all of 1 file", "files are not given whole by the board"),
    ("unknown", "1 file holds what this build of skep does not know", "files hold what this build of skep does not know"),
    ("refused", "1 file could not be read", "files could not be read"),
    ("changed_since", "1 file was changed after that position, and a private look keeps no earlier words", "files were changed after that position, and a private look keeps no earlier words"),
];

impl NotRead {
    fn of(path: &str, why: NoText) -> NotRead {
        let (word, facts, beside) = match why {
            NoText::Binary { size, .. } => ("no_text", json!({"size": size}), String::new()),
            NoText::Withheld { origin } => ("withheld", json!({"origin": origin}), format!("words of {origin}")),
            NoText::Short => ("in_part", json!({}), String::new()),
            NoText::Unknown(kinds) => ("unknown", json!({"kinds": kinds}), kinds.iter().map(|kind| named(kind.as_bytes())).collect::<Vec<_>>().join(" and ")),
            NoText::Refused(refusal) => ("refused", json!({"cause": refusal.to_string()}), refusal.to_string()),
        };
        NotRead { path: path.to_string(), word, facts, beside }
    }

    fn by(path: &str, word: &'static str, facts: Value) -> NotRead {
        NotRead { path: path.to_string(), word, facts, beside: String::new() }
    }
}

/// What the texts were read of, and which files gave none.
pub(super) struct Texts {
    /// The project, the state and the position, and the change where they are of one, as the
    /// first line of an answer names them.
    pub(super) opens: String,
    /// Their members of the document.
    pub(super) facts: Value,
    /// What is said beside the answer.
    pub(super) said: Vec<String>,
    /// How many files gave their text.
    pub(super) read: usize,
    /// Those that gave none, in the order of their paths.
    pub(super) not_read: Vec<NotRead>,
}

/// Has each text of the project that `c` is on handed to `take`, with its path from the
/// project's root, and in no order that a caller may go by; `reading` is that of the line.
///
/// # Errors
///
/// In this order: no project named, exit 2, where no change is; what [`in_change::find`]
/// gives, or the refusal of the state; and what fails of a read.
pub(super) fn each(c: &CommandLine, reading: &Reading, at: &At, change: Option<String>, form: &str, take: impl FnMut(&str, &[u8])) -> Result<Texts, Unread> {
    // A state that the line names is read as it is, in a change's folder too.
    let of_the_folder = || reading.inside.as_ref().and_then(|inside| inside.config.in_change()).filter(|_| c.value("--at").is_none()).map(str::to_string);
    match change.or_else(of_the_folder) {
        Some(change) => of_a_change(reading, &change, take).map_err(|unread| unread.knowing(json!({"change": change}))),
        None => of_a_state(reading, at, form, take),
    }
}

/// Returns the project that `--tree` names, the state that `--at` does, and the change that
/// `--change` does, and settles the line, `undone` saying what does not come of it where a
/// read fails.
///
/// # Errors
///
/// A value that is none of these, exit 2; and what [`Reading::of`] gives.
pub(super) fn asked(c: &CommandLine, undone: &'static str) -> Result<(Reading, At, Option<String>), Unread> {
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let (at, change) = (At::of(c)?, in_change::asked(c)?);
    Ok((Reading::of(c, On::Project(tree), undone)?, at, change))
}

fn of_a_state(reading: &Reading, at: &At, form: &str, take: impl FnMut(&str, &[u8])) -> Result<Texts, Unread> {
    let tree = reading.tree(form)?;
    reading.asks(|reader| {
        let found = reading.found(reader, &tree, at)?;
        let names = found.state.names();
        let files: Vec<&File> = names.iter().filter_map(|entry| if let Entry::File(file) = entry { Some(file) } else { None }).collect();
        let upto = if let At::Position(position) = at { Some(*position) } else { None };
        let (read, not_read, changed) = through(reading, reader, &files, upto, take)?;
        let come = position(reader, &found, changed);
        let mut said = reading.beside(&found);
        if found.acted.notices.contains(&Notice::PinsNothing) {
            said.insert(0, format!("{tree} is a private look: these are the words as they stand now, and it keeps no earlier ones."));
        }
        said.extend(of_the_symlinks(names.len() - files.len()));
        Ok(Texts { opens: format!("{}, {}", of_the_state(&found), as_of(come)), facts: joined(facts(&found, come), reading.of_the_folder()), said, read, not_read })
    })
}

fn of_a_change(reading: &Reading, change: &str, take: impl FnMut(&str, &[u8])) -> Result<Texts, Unread> {
    let _patiently = reading.board().patiently();
    let session = reading.signed_in()?;
    let mut reader = Reader::new(reading.board(), Some(session.token()));
    let read = in_change::find(reading, &mut reader, session.account(), change, false).and_then(|within| {
        let files = within.files();
        let (read, not_read, changed) = through(reading, &reader, &files.iter().collect::<Vec<_>>(), None, take)?;
        let come = position(&reader, &within.found, changed);
        Ok((within, files.len(), read, not_read, come))
    });
    // One that the board did not close lapses by itself, and the read stands.
    let _ = session.close();
    let (within, count, read, not_read, come) = read?;
    let mut said = within.not_whole(reading);
    said.push(format!("Each file is as the change {change} has it, and not as the project does where the two differ."));
    said.extend(within.beside(reading, &[]));
    said.extend(of_the_symlinks(within.has().state.names().len() - count));
    let opens = format!("the change {change}, over the state {} of the project {}, {}", within.state(), within.tree(), as_of(come));
    Ok(Texts { opens, facts: within.facts(reading, come), said, read, not_read })
}

/// Hands the text of each of `files` to `take`: how many there were, those that gave none,
/// and the last position at which a draft among them changed. One that changed after `upto`
/// gives none.
fn through(reading: &Reading, reader: &Reader<'_>, files: &[&File], upto: Option<u64>, mut take: impl FnMut(&str, &[u8])) -> Result<(usize, Vec<NotRead>, Option<u64>), Unread> {
    let (mut read, mut not_read, mut changed) = (0, Vec::new(), None);
    reader
        .each_file(files, MAX_FILE_BYTES, |k, came| {
            let path = files[k].path.as_str();
            if let Some(at) = came.at.filter(|at| upto.is_some_and(|upto| *at > upto)) {
                not_read.push(NotRead::by(path, "changed_since", json!({"changed_at": at})));
                return Ok(());
            }
            changed = changed.max(came.at);
            match came.read.text() {
                Ok(text) if is_utf16(&text) => not_read.push(NotRead::by(path, "utf16", json!({"size": text.len()}))),
                Ok(text) => {
                    read += 1;
                    take(path, &text);
                }
                Err(why) => not_read.push(NotRead::of(path, why)),
            }
            Ok::<(), Refusal>(())
        })
        .map_err(|refusal| reading.refused(reader, refusal))?;
    not_read.sort_by(|one, other| one.path.cmp(&other.path));
    Ok((read, not_read, changed))
}

fn of_the_symlinks(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 symlink is no file, and where it leads was not looked at.".to_string()),
        n => Some(format!("{n} symlinks are no files, and where they lead was not looked at.")),
    }
}

impl Texts {
    /// Returns a sentence for each reason for which files gave no text, with their number and
    /// some of their paths, as each is typed where the line was.
    pub(super) fn not_read_said(&self, reading: &Reading) -> Vec<String> {
        let mut said = Vec::new();
        for (word, one, several) in WHYS {
            let those: Vec<&NotRead> = self.not_read.iter().filter(|file| file.word == word).collect();
            let opens = match those.len() {
                0 => continue,
                1 => one.to_string(),
                n => format!("{n} {several}"),
            };
            let name = |file: &&NotRead| {
                let path = named(reading.typed(&file.path).as_bytes());
                if file.beside.is_empty() { path } else { format!("{path} ({})", file.beside) }
            };
            let names: Vec<String> = those.iter().take(NAMED).map(name).collect();
            let more = if those.len() > NAMED { format!(" and {} more, which `--json` names", those.len() - NAMED) } else { String::new() };
            said.push(format!("Not searched: {opens}: {}{more}.", names.join(", ")));
        }
        said
    }

    /// Returns the same as the document has them.
    pub(super) fn not_read_facts(&self) -> Vec<Value> {
        self.not_read.iter().map(|file| joined(json!({"path": file.path, "why": file.word}), file.facts.clone())).collect()
    }
}
