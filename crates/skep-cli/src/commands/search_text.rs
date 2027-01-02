//! `skep search-text`, the fortieth command, over `skep_client::tree::read`: each line of a
//! project that holds some words, with its path and its number (SOURCE-CLIENT-1158).
//!
//! Which project, which state or change, and what becomes of a file that gives no text is
//! `texts`'.
//!
//! **What is sought** is the words as they are typed, byte for byte: no pattern, and a letter
//! and its capital are two. They are sought within a line, so words that hold a line end are
//! refused. Words that open with a dash stand behind `--`, and are no path there
//! (SOURCE-CLIENT-1019).
//!
//! **What a line is, and its number,** is as `read-lines` has it: what stands up to a line
//! feed, counted from 1.
//!
//! **What it prints.** On stdout a line that names the project, the state and the position
//! that it was read at, with how many lines hold the words, in how many files, how many files
//! were searched and how many not; and beneath it a row a line, in the byte order of the paths
//! from the project's root and then by number: the path, a colon, the number, a tab and the
//! words of the line. A path is one word of a shell's line, as at `list-tree`, which holds no
//! tab, so a row reads in one way alone, whatever a file or its name holds. Where a row has
//! `*` before its number, a sign in the line is written by its number (`reading`).
//!
//! With `--json` one document: what `list-tree` says of the state, or `diff` of the change,
//! `words`, `count`, `files`, `searched`, `not_searched`, `lines`, `folder`, `said`, `outcome`
//! and `ending`. Each of `lines` has its `path` from the project's root, `typed`, its
//! `number` and its `text`, with the end that it has, or `text_hex` where it is no UTF-8. Each
//! of `not_searched` has its `path` and `why`.
//!
//! **How it ends.** 0 where the project was searched: nothing found is an answer, and so is one
//! that some files gave no text for, which the first line on stdout says (CLIENT-2988).

use std::fmt::Write;

use serde_json::{json, Value};

use super::reading::{document_text, ended, inert, joined, named, prints, text_or_hex, Reading, Unread};
use super::texts::{self, Texts};
use super::{clipped, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed that names a project.
const FORM: &str = "skep search-text <words> --tree <tree>";

/// A file that holds the words.
struct Hit {
    /// Its path, from the project's root.
    path: String,
    /// Each line that holds them, by its number, with the end that it has.
    lines: Vec<(u64, Vec<u8>)>,
}

/// Prints each line of a project that holds the words.
///
/// # Errors
///
/// In this order: no words, or words that hold a line end, exit 2; what [`texts::asked`] and
/// [`texts::each`] give; and a stdout that does not take the whole answer.
pub fn search_text(c: &CommandLine) -> Result<(), Stop> {
    ended(c, searches(c))
}

fn searches(c: &CommandLine) -> Result<(), Unread> {
    let Some(words) = c.operand() else {
        return Err(Usage(format!("<words> is required: `{FORM}`. Words that open with a dash are typed last, behind `--`, as `skep search-text -- '->'`")).into());
    };
    if words.contains('\n') {
        return Err(Usage("the words hold a line end, and are sought within one line: give those of one line".to_string()).into());
    }
    let (reading, at, change) = texts::asked(c, "nothing was searched")?;
    let mut hits = Vec::new();
    let read = texts::each(c, &reading, &at, change, FORM, |path, text| {
        let lines: Vec<(u64, Vec<u8>)> = holding(text, words.as_bytes()).map(|(number, line)| (number, line.to_vec())).collect();
        if !lines.is_empty() {
            hits.push(Hit { path: path.to_string(), lines });
        }
    });
    let read = read.map_err(|unread| unread.after(&reading.said))?;
    hits.sort_by(|one, other| one.path.cmp(&other.path));
    tells(c, &reading, words, read, &hits).map_err(|unread| unread.after(&reading.said))
}

/// Returns each line of `text` that holds `words`, with its number.
fn holding<'t>(text: &'t [u8], words: &'t [u8]) -> impl Iterator<Item = (u64, &'t [u8])> {
    let holds = move |line: &[u8]| line.windows(words.len()).any(|at| at == words);
    (1..).zip(text.split_inclusive(|byte| *byte == b'\n')).filter(move |(_, line)| holds(line))
}

fn tells(c: &CommandLine, reading: &Reading, words: &str, mut read: Texts, hits: &[Hit]) -> Result<(), Unread> {
    let lines: usize = hits.iter().map(|hit| hit.lines.len()).sum();
    let not_searched = read.not_read_said(reading);
    let mut said = std::mem::take(&mut read.said);
    said.extend(not_searched);
    if reading.inside.is_some() {
        said.push("What was edited by hand in this folder was not searched: this answer is of what skep holds.".to_string());
    }
    if c.switch("--json") {
        let given = |hit: &Hit| {
            let typed = reading.typed(&hit.path);
            let row = |(number, line): &(u64, Vec<u8>)| {
                let (member, text) = text_or_hex("text", line);
                json!({"path": hit.path, "typed": typed, "number": number, member: text})
            };
            hit.lines.iter().map(row).collect::<Vec<Value>>()
        };
        let all: Vec<&String> = reading.said.iter().chain(&said).collect();
        let own = json!({"words": words, "count": lines, "files": hits.len(), "searched": read.read, "not_searched": read.not_read_facts(), "lines": hits.iter().flat_map(given).collect::<Vec<Value>>(), "said": all, "outcome": "done", "ending": "done"});
        prints(&document_text(&joined(read.facts, own)))?;
    } else {
        let (mut rows, mut otherwise) = (String::new(), 0u64);
        for hit in hits {
            let path = named(reading.typed(&hit.path).as_bytes());
            for (number, line) in &hit.lines {
                let (line, other) = inert(line.strip_suffix(b"\n").unwrap_or(line));
                otherwise += u64::from(other);
                // A text takes whatever is written to it.
                let _ = writeln!(rows, "{path}:{}{number}\t{line}", if other { "*" } else { "" });
            }
        }
        if otherwise > 0 {
            let on = if otherwise == 1 { "One line holds".to_string() } else { format!("{otherwise} lines hold") };
            said.push(format!("{on} a sign that is not printed as it stands, and has `*` before its number: <U+000D> is written there for the sign of that number, and <0xE9> for a byte that is no UTF-8. `--json` gives the words themselves."));
        }
        let shown = named(clipped(words).as_bytes());
        let count = |n: usize, what: &str| if n == 1 { format!("1 {what}") } else { format!("{n} {what}s") };
        let holds = match lines {
            0 => format!("no line holds {shown}"),
            n => format!("{} in {} {} {shown}", count(n, "line"), count(hits.len(), "file"), if n == 1 { "holds" } else { "hold" }),
        };
        let not = if read.not_read.is_empty() { String::new() } else { format!(", {} not", read.not_read.len()) };
        prints(&format!("{}: {holds}; {} searched{not}\n{rows}", read.opens, count(read.read, "file")))?;
    }
    said.iter().for_each(talk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line is found once, however often it holds the words, by its number in the file, the
    /// last one with no end among them; and a letter is not its capital.
    #[test]
    fn a_line_is_given_once_by_its_number() {
        let of = |text: &'static [u8], words: &'static str| holding(text, words.as_bytes()).collect::<Vec<_>>();
        assert_eq!(of(b"a->b->c\n\nx\n->", "->"), [(1, &b"a->b->c\n"[..]), (4, b"->")]);
        assert_eq!(of(b"aaab\r\n\xffaab\n", "aab"), [(1, &b"aaab\r\n"[..]), (2, b"\xffaab\n")]);
        assert_eq!(of(b"Door\n", "door"), []);
        assert_eq!(of(b"", "x"), []);
        assert_eq!(of(b"ab\ncd\n", "abcd"), [], "no words go over a line's end");
    }
}
