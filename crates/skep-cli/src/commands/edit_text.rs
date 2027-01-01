//! `skep edit-text`, the thirty-second command, over
//! `skep_client::text::edit`: exact words of a private draft put in the place of
//! others (SOURCE-CLIENT-1160).
//!
//! In the draft's place a path names a file of a project, which is edited in a change
//! of it (`in_change`); what follows here is of a draft.
//!
//! **Which words.** One pair by `--old` and `--new`, or a list of them by
//! `--edits`, in the form of the agents' tool: a JSON list of `{"old": …,
//! "new": …}`. The pairs go in their order, each on the text that those before it
//! leave, and all of them land in one write or none. An empty `--new` takes the
//! old words out. A list is read whole before a board is asked; one that is cut
//! off, that is empty, or whose pair has another member is refused.
//!
//! **Where they go.** Where the old words stand exactly once, and nowhere else.
//! Nothing is written where they stand more or less often, nor where the draft
//! changed between the read and the write, which is typed against that read; nor
//! into what is published, nor into a draft of a private look, in which no act
//! writes (TREE-RECORD-1749).
//!
//! **What it prints.** On stdout a line that names the draft and the position of
//! the edit, and beneath it the lines that changed as `diff` shows them: what
//! went, and what stands now, with two lines around it. On stderr the line that
//! puts the draft back (SOURCE-CLIENT-1296); and where the draft is that of a file in a
//! change of a project, that the change is not whole now, with the line of `skep change
//! mend`. With `--json` one document: the
//! members of the tool's answer, with `as_of`, `rows`, `restore`, `said` and
//! `ending`.
//!
//! **What it says is so.** It ends 0 where the edit is in, or where the new words
//! are the old ones. A refusal says that nothing was written. Where no answer came
//! to the write, the same request goes out once more, which is said, and then the
//! draft is read: it is told as in only where the draft reads so. Else it is said
//! not to be known, exit 3. A line that is typed again puts nothing in twice: the
//! old words are gone, or stand more than once by the edit itself, or the draft
//! reads as the edit leaves it, and that is said.

use std::fs::File;
use std::io::{self, Read};

use serde::Deserialize;
use serde_json::{json, Value};
use skep_client::text::edit::{edit, Pair, To};
use skep_client::tree::home::of_a_look;
use skep_client::tree::read::Reader;

use super::in_change;
use super::reading::{document_text, ended, joined, named, On, Reading, Unread};
use super::restore::in_a_look;
use super::texting::{cause_of, draft_of, of_a_change, path_of, rows_of, said_otherwise, Under, MASKED};
use super::{clipped, data_verbatim, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep edit-text <draft> --old <words> --new <words>";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was written";

/// What is said beneath a refusal, whichever it is.
const NOTHING: &str = "Nothing was written.";

/// The most bytes that a list of edits may be: eight times the new words that one
/// edit takes, for the old ones beside them and for how JSON writes a sign.
const MAX_LIST_BYTES: usize = 8 * skep_client::text::draft::MAX_NEW_BYTES;

/// Puts the new words in the place of the old.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; a list that does
/// not read; what [`Reading::of`] gives; no key; a draft that is not there, that
/// may not be read, or that is a look's; what the edit is refused for; and an
/// answer that did not come.
pub fn edit_text(c: &CommandLine) -> Result<(), Stop> {
    ended(c, edits(c))
}

fn edits(c: &CommandLine) -> Result<(), Unread> {
    if let Some(path) = path_of(c, FORM)? {
        return in_change::edits(c, path, &pairs_of(c)?);
    }
    let draft = draft_of(c, FORM)?;
    let pairs = pairs_of(c)?;
    let reading = Reading::of(c, On::Address, UNDONE)?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let made = makes(c, &reading, &under, draft, &pairs);
    let before: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).cloned().collect();
    under.close();
    made.map_err(|unread| unread.after(&before))
}

/// Returns the pairs that the line names, in their order.
fn pairs_of(c: &CommandLine) -> Result<Vec<(String, String)>, Unread> {
    match (c.value("--old"), c.value("--new"), c.value("--edits")) {
        (None, None, Some(at)) => list_of(at),
        (Some(old), Some(new), _) => Ok(vec![(old.to_string(), new.to_string())]),
        (Some(_), None, _) => Err(Usage(format!("`--old` needs `--new` beside it: `{FORM}`. An empty one, `--new ''`, takes the old words out")).into()),
        _ => Err(Usage(format!("the words to replace are required: `{FORM}`, or `--edits <file>` with a list of them")).into()),
    }
}

/// One pair of a list, as it is written.
///
/// A list is read by it a second time, since a pair that names a member twice
/// reads as if it had named the last alone.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    old: String,
    new: String,
}

/// Reads the list at `at`, a file or `-` for standard input.
///
/// # Errors
///
/// A list that cannot be read, that is no list of pairs, or that is empty. The
/// pair at fault is named by its number, counted from 1.
fn list_of(at: &str) -> Result<Vec<(String, String)>, Unread> {
    let is = if at == "-" { "the list on standard input".to_string() } else { format!("the list at {}", named(at.as_bytes())) };
    let fails = |why: String| Unread::refused(format!("{is} {why}. Nothing was written. `skep help edit-text` shows how a list is written."));
    let bytes = read_list(at).map_err(|e| fails(format!("could not be read: {e}")))?;
    if bytes.len() > MAX_LIST_BYTES {
        return Err(fails(format!("runs past {MAX_LIST_BYTES} bytes, the most that one may be")));
    }
    if bytes.trim_ascii().is_empty() {
        return Err(fails("is empty".to_string()));
    }
    let list: Value = serde_json::from_slice(&bytes).map_err(|e| fails(if e.is_eof() { "ends in the middle: it was cut off".to_string() } else { format!("is no JSON: {e}") }))?;
    let list = list.as_array().ok_or_else(|| fails("is no list: it opens with `[` and ends with `]`".to_string()))?;
    if list.is_empty() {
        return Err(fails("has no pair in it".to_string()));
    }
    let is_a_pair = |(k, pair): (usize, &Value)| {
        let fails = |why: &str| fails(format!("has a pair, number {}, that {why}", k + 1));
        let members = pair.as_object().ok_or_else(|| fails("is not written as {\"old\": \"…\", \"new\": \"…\"}"))?;
        if let Some(other) = members.keys().find(|name| !["old", "new"].contains(&name.as_str())) {
            return Err(fails(&format!("has a member {}, and a pair has `old` and `new` alone", named(clipped(other).as_bytes()))));
        }
        let words = |name: &str| members.get(name).and_then(Value::as_str).ok_or_else(|| fails(&format!("has no words as its `{name}`")));
        let old = words("old")?;
        words("new")?;
        if old.is_empty() { Err(fails("has an empty `old`, which stands nowhere")) } else { Ok(()) }
    };
    list.iter().enumerate().try_for_each(is_a_pair)?;
    let pairs: Vec<Written> = serde_json::from_slice(&bytes).map_err(|e| fails(format!("does not read: {e}")))?;
    Ok(pairs.into_iter().map(|Written { old, new }| (old, new)).collect())
}

/// Reads no further than one byte past [`MAX_LIST_BYTES`].
fn read_list(at: &str) -> io::Result<Vec<u8>> {
    let (limit, mut bytes) = (MAX_LIST_BYTES as u64 + 1, Vec::new());
    if at == "-" {
        io::stdin().take(limit).read_to_end(&mut bytes)?;
    } else {
        File::open(at)?.take(limit).read_to_end(&mut bytes)?;
    }
    Ok(bytes)
}

fn makes(c: &CommandLine, reading: &Reading, under: &Under<'_>, draft: &str, pairs: &[(String, String)]) -> Result<(), Unread> {
    let about = json!({"doc": draft});
    under.with(|session| {
        let of = of_a_look(reading.board(), session.token(), draft).map_err(|refusal| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal).also([&NOTHING.to_string()]).knowing(about.clone()))?;
        match (of, skep_client::address::parse_address(draft)) {
            (Some(of), Some(address)) => Err(Unread::from(in_a_look(&address, &of)).knowing(about.clone())),
            _ => Ok(()),
        }
    })?;
    let words: Vec<Pair<'_>> = pairs.iter().map(|(old, new)| Pair { old, new }).collect();
    let answer = edit(under, draft, &words, To::Person).map_err(|halt| reading.no_answer(halt).knowing(about))?.into_value();
    match answer["outcome"].as_str() {
        Some("edited") => tells(c, reading, under, draft, answer),
        Some("unchanged") => {
            let said = format!("The new words are the old ones: {draft} reads as this edit would leave it, and nothing was written.");
            if c.switch("--json") {
                let all: Vec<&String> = reading.said.iter().chain([&said]).collect();
                Ok(super::reading::prints(&document_text(&joined(answer, json!({"said": all, "ending": "done"}))))?)
            } else {
                super::reading::prints(&format!("draft {draft}: nothing to change\n"))?;
                talk(said);
                Ok(())
            }
        }
        Some("answer_lost") => {
            let so_far = if answer["reads_as_before"] == true { "The draft was read once more and stands as it did, but a request that is on its way may still come in." } else { "The draft could not be read, or reads otherwise than before and not as this edit leaves it." };
            let words = reading.settings.words();
            Err(Unread::not_known(format!("whether the edit is in is not known: no answer came that says so ({}). {so_far} `skep diff {draft}{words}` shows how the draft stands. The same line can be typed again: it does not put the same words in twice.", answer["cause"].as_str().unwrap_or_default())).knowing(answer))
        }
        _ => Err(refused(draft, pairs, &answer, NOTHING).knowing(answer)),
    }
}

/// Returns the refusal that `answer` is, of the text called `draft`; `nothing` says
/// what was written.
pub(super) fn refused(draft: &str, pairs: &[(String, String)], answer: &Value, nothing: &str) -> Unread {
    let k = answer["pair"].as_u64().unwrap_or_default() as usize;
    let of = if pairs.len() > 1 && answer["pair"].is_u64() { format!("pair {} of {}: ", k + 1, pairs.len()) } else { String::new() };
    let old = pairs.get(k).map_or_else(String::new, |(old, _)| quoted(old));
    let now = if k > 0 { ", as the pairs before it leave it" } else { "" };
    let lines = |member: &str| answer[member].as_array().into_iter().flatten().map(Value::to_string).collect::<Vec<String>>();
    let at = |lines: &[String]| format!("{} {}", if lines.len() == 1 { "line" } else { "lines" }, lines.join(", "));
    // Of an edit that may be in already, where its new words stand.
    let new_at = lines("new_at");
    let there = if new_at.is_empty() { String::new() } else { format!(" The new words stand there already, at {}: where this line was typed before, it is in.", at(&new_at)) };
    if !answer["refusal"].is_null() {
        let code = answer["cause"].as_str().unwrap_or_default();
        return Unread::by_the_board(match code {
            "arrangement_moved" => format!("{draft} was changed by somebody else between the read and the write, so the board refused the edit ({code}). {nothing} The same line can be typed again: it goes by the draft as it then stands."),
            "not_owner" => format!("{draft} is another account's draft, and nobody else writes in it: the board refused the edit ({code}). {nothing}"),
            code => format!("the board refused the edit: {}{}. {nothing}", named(code.as_bytes()), answer["refusal"]["detail"].as_str().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default()),
        });
    }
    Unread::refused(match answer["cause"].as_str().unwrap_or_default() {
        "published" => format!("{draft} is published, and what is published stays as it is, for good: an edit is of a private draft. {nothing}"),
        "not_found" => format!("{of}the old words stand 0 times in {draft}{now}: {old}. {nothing}{there}"),
        "not_unique" => {
            let more = if there.is_empty() { "Give more of the words around the one that is meant." } else { "Where another edit is meant, give more of the words around the old ones." };
            format!("{of}the old words stand {} times in {draft}{now}, and are to stand once: {old}. {nothing}{there} {more}", answer["count"])
        }
        "crosses_atom" => format!("{of}the old words stand in {draft}{now} only across something that is no text, at position {}: {old}. {nothing}", answer["ordinal"].as_str().unwrap_or("?")),
        "stands_already" => format!("{draft} reads already as this edit leaves it, at {}: where this line was typed before, it is in. {nothing} Where the words are to go in once more, give more of the words around them.", at(&new_at)),
        "arrangement_moved" => format!("{}. {nothing} The same line can be typed again.", cause_of(answer)),
        _ => format!("{}. {nothing}", cause_of(answer)),
    })
}

/// Returns words as one word of a shell's line, no more than an operator's line
/// takes of another's text.
fn quoted(words: &str) -> String {
    named(clipped(words).as_bytes())
}

/// Tells an edit that is in.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it: the edit is in all the
/// same, and that is said.
fn tells(c: &CommandLine, reading: &Reading, under: &Under<'_>, draft: &str, answer: Value) -> Result<(), Unread> {
    let is_in = answer["at"].as_u64().map_or_else(|| "at a position that the board's lost answer would have said".to_string(), |at| format!("at position {at}"));
    // Held to the edit's own position: what is written after it is not taken back.
    let held = answer["at"].as_u64().map(|at| format!(" --as-of {at}")).unwrap_or_default();
    let back = format!("skep restore {draft} --at {}{held}{}", answer["as_of"], reading.settings.words());
    let (rows, otherwise) = rows_of(&answer["rows"]);
    let mut said = vec![format!("To put {draft} back as it stood: `{back}`, while the board keeps that state.")];
    said.extend((answer["masked"] == true).then(|| MASKED.to_string()));
    let of = under.with(|session| of_a_change(reading.board(), session.token(), session.account(), draft, &reading.settings.words()));
    said.extend(of.as_ref().map(|of| of.said.clone()));
    let text = if c.switch("--json") {
        let all: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).chain(&said).cloned().collect();
        let of = of.map_or_else(|| json!({}), |of| json!({"in_change": of.facts}));
        document_text(&joined(joined(answer, of), json!({"restore": back, "said": all, "ending": "done"})))
    } else {
        said.extend(said_otherwise(otherwise));
        let count = |sign: char| rows.lines().filter(|row| row.starts_with(sign)).count();
        format!("draft {draft}, edited {is_in}: {}\n{rows}", counted(count('+'), count('-')))
    };
    data_verbatim(text.as_bytes()).map_err(|_| Unread::in_part(format!("the edit is in {draft}, {is_in}, but whoever reads this output took no more of it. `{back}` puts it back as it stood, while the board keeps that state.")))?;
    said.iter().for_each(talk);
    Ok(())
}

/// Returns how many lines are new and how many are gone.
pub(super) fn counted(new: usize, gone: usize) -> String {
    let lines = |n: usize| if n == 1 { "1 line".to_string() } else { format!("{n} lines") };
    format!("{} new, {gone} gone", lines(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of the help is a list that is read as it stands.
    #[test]
    fn the_helps_example_is_a_list_that_reads() {
        let example = crate::args::help_of(crate::args::Command::EditText, None).lines().skip_while(|line| !line.trim_start().starts_with("[{\"old\"")).take_while(|line| line.trim_start().starts_with(['[', '{'])).map(|line| format!("{}\n", line.trim())).collect::<String>();
        let at = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(at.path(), &example).unwrap();
        let pairs = list_of(at.path().to_str().unwrap()).unwrap_or_else(|_| panic!("the example does not read: {example}"));
        assert!(pairs.len() == 2 && pairs[1].1.is_empty(), "{pairs:?}");
    }
}
