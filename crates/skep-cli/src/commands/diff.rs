//! `skep diff`, the thirty-third command, over `skep_client::text::compare`: all
//! that a draft changed (SOURCE-CLIENT-1154).
//!
//! A path in the draft's place, or none with a change named, asks what a change did
//! (`in_change`); what follows here is of a draft.
//!
//! **Against what.** The version that the draft was made from, as the board
//! records it (SOURCE-CLIENT-1174), or what `--since` names: a version, a mark, a
//! draft. A draft that was made from nothing has no such version, and one that was
//! begun on a document before its first version has none that it holds words of:
//! both are told, with `--since`, and none is picked.
//!
//! **What it prints.** On stdout a line that names the two and counts the lines;
//! and beneath it the rows of the agents' tool, in the same words: `@@` opens a
//! part, `+` is a line that is new, `-` one that is gone, `>` one that moved here,
//! `<` says where lines moved from and to, and a line with none of these is
//! unchanged. Every row is given: a tool's answer leaves the middle of a long run
//! out, and a terminal has a pager. On stderr what the rows do not show: a block
//! that moved, that stands twice, or that was typed again word for word.
//!
//! Where the two share no word there is nothing to set side by side: no line is
//! shown, and it is said how each text is read. With `--json` one document: the
//! members of the tool's answer, with `said` and `ending`.
//!
//! **Two seals of one change** (`seals`). A seal is a page on which the new words of a change
//! stand one behind another, with no file's name, so rows of that page tell nobody anything.
//! In the place of a draft the address of a seal, with an older one behind `--since`, asks
//! what the newer one does otherwise, file by file. A seal beside anything else is refused,
//! with the line that shows it.
//!
//! It writes nothing.

use serde_json::{json, Value};
use skep_client::address::{document_of, is_address_text};
use skep_client::board::{frames, sole_entry, Image, Rejection};
use skep_client::halt::Halt;
use skep_client::history::{mapped_image, records};
use skep_client::merge::Refusal as Unmapped;
use skep_client::text::compare::{diff as compare, Asked, NowSide};
use skep_client::text::draft::Calls;
use skep_client::text::rows::Bounds;
use skep_client::tree::read::{Reader, Refusal};

use super::in_change;
use super::reading::{document_text, ended, is_an_address, joined, prints, On, Reading, Unread};
use super::texting::{cause_of, draft_of, lines, path_of, rows_of, said_otherwise, Under, MASKED};
use super::{clipped, talk, Stop};
use crate::args::{CommandLine, Usage};

mod seals;

/// How the line is typed.
const FORM: &str = "skep diff <draft>";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was compared";

/// Shows what a draft changed.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what
/// [`Reading::of`] gives; no key; a draft that is not there, or may not be read;
/// one with no version to compare with; what the comparison is refused for; and a
/// stdout that does not take the whole answer.
pub fn diff(c: &CommandLine) -> Result<(), Stop> {
    ended(c, compares(c))
}

fn compares(c: &CommandLine) -> Result<(), Unread> {
    let path = path_of(c, FORM)?;
    if path.is_some() || c.operand().is_none() {
        return in_change::compares(c, path);
    }
    let draft = draft_of(c, FORM)?;
    let since = match c.value("--since") {
        Some(since) if is_address_text(since) && is_an_address(since) && since.split('.').filter(|part| *part == "0").count() == 2 => Some(since),
        Some(other) => return Err(Usage(format!("--since: '{}' is no address of a version, a mark or a draft", clipped(other))).into()),
        None => None,
    };
    let reading = Reading::of(c, On::Address, UNDONE)?;
    let _patiently = reading.board().patiently();
    if document_of(draft).is_some_and(|document| document != draft) && seals::shows(c, &reading, draft, since).map_err(|unread| unread.after(&reading.said))? {
        return Ok(());
    }
    let under = Under::open(&reading)?;
    let made = shows(c, &reading, &under, draft, since);
    under.close();
    made.map_err(|unread| unread.after(&reading.said))
}

fn shows(c: &CommandLine, reading: &Reading, under: &Under<'_>, draft: &str, since: Option<&str>) -> Result<(), Unread> {
    let of = entry(reading, under, draft)?;
    // A version's own address was looked at ahead of this.
    if of["published"] == true && document_of(draft).as_deref() == Some(draft) {
        seals::refuses(reading, under, draft)?;
    }
    let is = if of["published"] == true { "document" } else { "draft" };
    let since = match since {
        Some(since) => {
            if entry(reading, under, since)?["published"] == true {
                seals::refuses(reading, under, since)?;
            }
            since.to_string()
        }
        None => base(reading, under, draft, &of).map_err(|unread| unread.knowing(json!({"doc": draft})))?,
    };
    let about = json!({"doc": draft, "since": since});
    let asked = Asked { now: NowSide::Doc(draft), since: &since, stat: false, hunk: 1 };
    let answer = compare(under, &asked, &|before, now| mapped(under, before, now), Bounds::NONE).map_err(|halt| reading.no_answer(halt).knowing(about))?.into_value();
    let sides = Sides { is: format!("{is} {draft}"), now: draft, since: &since };
    let Some((first, rows, said)) = drawn(reading, c.switch("--json"), &sides, &answer) else {
        return Err(Unread::refused(format!("{UNDONE}: {}. The same line can be typed again.", cause_of(&answer))).knowing(answer));
    };
    if c.switch("--json") {
        let all: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).chain(&said).cloned().collect();
        prints(&document_text(&joined(answer, json!({"said": all, "ending": "done"}))))?;
    } else {
        prints(&format!("{first}\n{rows}"))?;
    }
    said.iter().for_each(talk);
    Ok(())
}

/// The two texts of a comparison, as its answer names them.
pub(super) struct Sides<'s> {
    /// How the first line names the text as it stands now.
    pub(super) is: String,
    /// The draft that holds it.
    pub(super) now: &'s str,
    /// What it is compared with.
    pub(super) since: &'s str,
}

/// Returns a comparison as it is told: its first line, its rows, and what is said beside
/// them; `None` where `answer` compares nothing.
pub(super) fn drawn(reading: &Reading, is_json: bool, sides: &Sides<'_>, answer: &Value) -> Option<(String, String, Vec<String>)> {
    let Sides { is, now, since } = sides;
    let position = answer["as_of"].to_string();
    Some(match answer["outcome"].as_str() {
        Some("unchanged") => (format!("{is}, as of position {position}, against {since}: nothing changed"), String::new(), Vec::new()),
        Some("diffed") if answer["rows"].is_null() => {
            let words = reading.settings.words();
            let said = format!("Not one word of {now} is a word of {since}, so no line of the two is shown beside another. `skep read-lines {now}{words}` gives the one, and `skep read-lines {since}{words}` the other.");
            (format!("{is}, as of position {position}, against {since}: all of it is new, {} bytes, and all {} of the other are gone", text(&answer["bytes"]["new"]), text(&answer["bytes"]["gone"])), String::new(), vec![said])
        }
        Some("diffed") => {
            let (rows, otherwise) = rows_of(&answer["rows"]);
            let count = &answer["lines"];
            let counts = if ["added", "removed", "moved"].iter().all(|of| count[of] == "0") {
                "no line reads otherwise".to_string()
            } else {
                format!("{} new, {} gone, {} moved", lines(&count["added"]), text(&count["removed"]), text(&count["moved"]))
            };
            let mut said: Vec<String> = answer["notes"].as_array().into_iter().flatten().filter_map(|note| noted(note, since)).collect();
            if rows.is_empty() && said.is_empty() {
                said.push(format!("Words were typed again as they stood: {} bytes of {now} are new ones that read as the {} that went. A link on those does not lead here.", text(&answer["bytes"]["new"]), text(&answer["bytes"]["gone"])));
            }
            said.extend((answer["masked"] == true).then(|| MASKED.to_string()));
            if !is_json {
                said.extend(said_otherwise(otherwise));
            }
            (format!("{is}, as of position {position}, against {since}: {counts}"), rows, said)
        }
        _ => return None,
    })
}

/// Returns what the board says of the document at `address`.
///
/// # Errors
///
/// Where nothing stands there, or it may not be read.
fn entry(reading: &Reading, under: &Under<'_>, address: &str) -> Result<Value, Unread> {
    let about = json!({"doc": address});
    let answer = under.op(frames::doc_metadata(&[address])).map_err(|halt| reading.no_answer(halt).knowing(about.clone()))?;
    if let Some(rejection) = Rejection::of_one(&answer) {
        let address = address.to_string();
        let refusal = match rejection.code() {
            "withheld" => Refusal::Withheld { address },
            "doc_not_registered" => Refusal::NoDocument { address },
            _ => return Err(reading.no_answer(rejection.refused_one(&answer)).knowing(about)),
        };
        return Err(under.with(|session| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal)).knowing(about));
    }
    Ok(sole_entry(&answer).cloned().unwrap_or(answer))
}

/// Returns the version that `draft` was made from, which the board says `of` it.
///
/// # Errors
///
/// Where there is none, or none that the draft can be held to: `--since` is asked
/// for, and nothing is picked.
fn base(reading: &Reading, under: &Under<'_>, draft: &str, of: &Value) -> Result<String, Unread> {
    let ask = |why: String| Unread::refused(format!("{why} Name what it is to be compared with: `skep diff {draft} --since <address>{}`, by the address of a version, a mark or a draft. {}.", reading.settings.words(), "Nothing was compared"));
    if of["published"] == true {
        return Err(ask(format!("{draft} is published, and no draft that was made from a version.")));
    }
    let Some(base) = of["base"].as_str() else {
        return Err(ask(format!("The board records no version that the draft {draft} was made from.")));
    };
    // A draft begun on a document that had no version yet: its address now
    // stands for one that came later.
    if document_of(base).as_deref() == Some(base) && entry(reading, under, base)?["head"].is_string() {
        return Err(ask(format!("The draft {draft} was begun on {base} before that had a version, and it has one since.")));
    }
    Ok(base.to_string())
}

/// Returns the two images mapped through what the publications left, so that a
/// word that was published meanwhile is the one it was.
pub(super) fn mapped(under: &Under<'_>, before: &Image, now: &Image) -> Result<(Image, Image), Halt> {
    let left = under.with(|session| records(under.board(), session.token(), &[before, now])).map_err(|refusal| match refusal {
        Unmapped::Halt(halt) | Unmapped::SessionEnded(halt) | Unmapped::OfAProject(halt) => halt,
        other => Halt::face("which words were published meanwhile was not read", other.to_string(), "type the same line again"),
    })?;
    Ok((mapped_image(before, &left)?, mapped_image(now, &left)?))
}

/// Returns a member of an answer that is a string.
fn text(member: &Value) -> &str {
    member.as_str().unwrap_or("?")
}

/// Returns what a note says.
pub(super) fn noted(note: &Value, since: &str) -> Option<String> {
    let span = |side: &str| match (&note[side][0], &note[side][1]) {
        (first, last) if first == last => format!("line {first}"),
        (first, last) => format!("lines {first} to {last}"),
    };
    let (before, now) = (span("before"), span("now"));
    Some(match note["kind"].as_str()? {
        "moved" => format!("Moved, the same words at another place: {before} of {since}, now {now}."),
        "placed_twice" => format!("Standing twice: {before} of {since} stand again at {now}."),
        "retyped" => format!("Typed again word for word: {now} read as {before} of {since}, and are new words. A link on the old ones does not lead here."),
        "moved_within_lines" => format!("{} bytes moved within lines that are shown as changed.", text(&note["bytes"])),
        _ => return None,
    })
}
