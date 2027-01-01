//! `skep change mend`, over `skep_client::change::{doubt, mend}`: what keeps a change from
//! being whole, and the word of its maker that settles it (SOURCE-CLIENT-1588).
//!
//! **Which change.** The one that `--change` names, else the one of the folder that the
//! line is typed in, by the rules of `in_change`. It is the caller's own.
//!
//! **What it shows, and writes nothing.** Of each file whose draft has changed since the
//! position that the change's document gives for it: what has changed since, as `diff`
//! shows it; when it was last written, and that a run may be at work there still, since no
//! read tells a stopped run from a live one (SOURCE-CLIENT-1807); and the lines that
//! settle it, each with the position that the draft was read at (SOURCE-CLIENT-1808). A
//! change that is whole is told to be.
//!
//! **What a move left out** (`update`) it shows as the move did (`places`), each place with
//! what stood there before and both sides, and with what became of it since; for each such
//! file the line that settles it; and that a folder still shows the older state
//! (CHANGE-SETS-1427). What a move left out of a file whole it shows likewise (`apart`), each
//! with the line that drops it, by an address. Where the project has moved once more and nothing was edited, the way
//! back stands ahead of them all (CHANGE-SETS-1430).
//!
//! **The two ways.** `--keep` counts the draft as it stands (SOURCE-CLIENT-1723), and names
//! what a move left out of it no more. Its answer says of each such place whether the file
//! was edited there since, or the edit is dropped by that word, and gives the line that
//! takes the word back (CHANGE-SETS-1429). `skep
//! restore` puts it back as the change had it; that is a write like any other, so the
//! change is not whole after it, and this command then says that the draft stands as the
//! change had it, with the line that counts it.
//!
//! **Where the board no longer keeps the older text** nothing shows what was written since
//! (CODE-ORGANIZATION-1127). All that the change did in the file is shown instead, and two
//! ways are left: to keep it, or `--anew`, by which the file is made again from the state
//! beneath the change, with none of its edits. The draft that held them stays, private,
//! and the answer names it. `--anew` is taken there alone, and settles no place that a move
//! left out. The new draft is written ahead of the change's entry of it, so it can stand
//! with nothing settled: each ending names it then.
//!
//! **A file that the change brings in** is in doubt and settled as any other, but that
//! nothing makes it again: the state beneath has no text of it. One that the change takes
//! out is in no doubt, and is named.
//!
//! **A word holds for what its giver saw** (SOURCE-CLIENT-1225). `--keep` and `--anew` each
//! settle one file, and need `--as-of`. Where the draft has changed since that position
//! nothing is written, the file is shown again, and the line ends 3.
//!
//! **What it prints.** On stdout a line that names the change, its project, its state and
//! the position, and beneath it each file with its rows, or the word `kept` or `anew` with
//! the file; on stderr what is said of each, and its lines. With `--json` one document,
//! whose `outcome` is `whole`, `in_doubt`, `left_out`, `kept`, `dropped`, `anew`, `counted` where the change
//! counted the file already, or `changed_since`.

use serde_json::{json, Value};
use skep_client::board::Token;
use skep_client::change::back::LeftOut;
use skep_client::change::document::{File as Held, Left};
use skep_client::change::doubt::{Look, Why};
use skep_client::change::mend::{settle, How, NotSettled, Settled};
use skep_client::change::update::again::{again, Again, Since};
use skep_client::change::update::apart;
use skep_client::change::{self, Unwritten};
use skep_client::halt::Halt;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::sheet::shell_word;
use skep_client::text::compare::diff_since;
use skep_client::text::draft::{read as text_of, Calls};
use skep_client::text::rows::Bounds;
use skep_client::tree::names::Entry;
use skep_client::tree::plan::said::clock;
use skep_client::tree::read::Reader;

use super::apart::{fact as apart_fact, left_fact, settled as dropped_whole, told as told_whole, Settles};
use super::diff::{mapped, Sides};
use super::in_change::{against, all_anew, asked, exports, find, is_apart, none, of_the_folder, told_as, unknown, In, Told};
use super::places::{again_fact, counted, placed_again, settled, Whose};
use super::read_lines::{parts, resolved, whole_of};
use super::reading::{a_tree, as_of, document_text, ended, is_a_document, joined, named, position, prints, On, Reading, Unread};
use super::texting::Under;
use super::update::of_a_folder;
use super::{clipped, sent, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep change mend";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was settled";

/// What is said beneath a refusal.
const NOTHING: &str = "Nothing was written.";

/// Returns the same, or, once the run has written ahead of the change's document, what that
/// was: at `--anew` a new draft is made first. Its address is said beneath the ending
/// ([`Unread::with_what_stands`]).
fn nothing_or_a_draft() -> &'static str {
    if sent().is_nothing() { NOTHING } else { "What was written before, or may have been, is a private draft that nothing names, and no part of the change. It is said here too." }
}

/// How often the change is read again where it went on changing while it was shown.
const TRIES: usize = 5;

/// What the maker says of one file.
struct Word<'c> {
    /// The file, by its path or by its document's address.
    what: &'c str,
    /// Whether it is to be made again, and not kept.
    anew: bool,
    /// The position at which it was shown.
    as_of: u64,
}

impl Word<'_> {
    fn flag(&self) -> &'static str {
        if self.anew { "--anew" } else { "--keep" }
    }
}

/// Shows what keeps a change from being whole, or settles one file of it.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; no change named, exit 2, and no key; what [`find`] gives; a file that the change
/// does not edit; one that has changed since the position given, which is shown again; and
/// what became of the write.
pub fn change_mend(c: &CommandLine) -> Result<(), Stop> {
    ended(c, mends(c))
}

fn mends(c: &CommandLine) -> Result<(), Unread> {
    let word = word_of(c)?;
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let change = asked(c)?;
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?.ok_or_else(|| none(&reading, "what is made whole is one"))?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let made = match &word {
        None => shows(c, &reading, &under, &change, None),
        Some(word) => settles(c, &reading, &under, &change, word),
    };
    under.close();
    made.map_err(|unread| unread.with_what_stands().knowing(json!({"change": change})).after(&reading.said))
}

/// Returns what the line says of a file; `None` where it asks to be shown.
fn word_of(c: &CommandLine) -> Result<Option<Word<'_>>, Usage> {
    let (what, anew) = match (c.value("--keep"), c.value("--anew")) {
        (Some(what), _) => (what, false),
        (None, Some(what)) => (what, true),
        (None, None) if c.value("--as-of").is_some() => return Err(Usage(format!("`--as-of` says at which position you saw a file, and belongs to `{FORM} --keep <path>`"))),
        (None, None) => return Ok(None),
    };
    let flag = if anew { "--anew" } else { "--keep" };
    let as_of = c.value("--as-of").ok_or_else(|| Usage(format!("`--as-of <position>` is required beside `{flag}`: the position at which you were shown the file, so that nothing is settled that you have not seen. `{FORM}` shows it, and gives the whole line")))?;
    let as_of = as_of.parse().map_err(|_| Usage(format!("--as-of: '{}' is no position of the board, a number as `{FORM}` gives it", clipped(as_of))))?;
    if !is_a_document(what) {
        parts(what)?;
    }
    Ok(Some(Word { what, anew, as_of }))
}

// ── what is in doubt ──────────────────────────────────────────────────────

/// A file in doubt, as it is told.
struct Shown {
    /// Its first line and its rows.
    text: String,
    /// What is said of it, with the lines that settle it.
    said: Vec<String>,
    facts: Value,
}

/// What is said of a file that a move left something out of, with the line that settles it:
/// `None` where that is not to be had yet.
fn left_out_of(reading: &Reading, within: &In, name: &str, its: &[&Again], keep: Option<&str>) -> Vec<String> {
    let edits = within.line(reading, "edit-text", name, " --old <words> --new <words>");
    let mut said = vec![format!("A move left something out of {name} at {}. To make an edit again there, over what the file has now: `{edits}`. This line, typed again, then shows the place with what the file has there.", counted(its.len(), "place", "places"))];
    said.push(match keep {
        Some(keep) => {
            let dropped = its.iter().filter(|again| again.since == Since::AsLeft).count();
            let drops = match dropped {
                0 => String::new(),
                n if n == its.len() => format!(" As the file stands, nothing was edited {}, so that line DROPS what was left out there.", if n == 1 { "there" } else { "at any of them" }),
                n => format!(" As the file stands, nothing was edited at {n} of them, so that line DROPS what was left out there."),
            };
            format!("Once {name} is as you mean it there, or to drop what you do not make again: `{keep}`. That settles every place of this file, and its answer says of each whether the file was edited there.{drops}")
        }
        None => format!("Once {name} is no more in doubt, this line, typed again, gives the one that settles that."),
    });
    said
}

/// Shows each file in doubt and each place that a move left out, or those of the file whose
/// document is `only`; nothing is written.
fn shows(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str, only: Option<(&str, &str)>) -> Result<(), Unread> {
    let mut tried = 0;
    let (within, come, each, places, wholes, whose) = loop {
        let (within, come, places, wholes, whose) = under.with(|session| {
            let mut reader = Reader::new(reading.board(), Some(session.token()));
            let within = looked(reading, &mut reader, session.account(), change)?;
            let come = position(&reader, &within.found, None);
            let places = again(reading.board(), session.token(), &mut reader, &within.kept, only.map(|(document, _)| document)).map_err(|refusal| reading.refused(&reader, refusal))?;
            let wholes = apart::all(&mut reader, &within.kept, only.map(|(document, _)| document)).map_err(|refusal| reading.refused(&reader, refusal))?;
            let whose = Whose::of(&reader, &within.kept, session.account());
            Ok::<_, Unread>((within, come, places, wholes, whose))
        })?;
        let mut looks: Vec<(String, &Look)> = within.looks.iter().filter(|look| only.is_none_or(|(document, _)| look.doubt.file.file == document)).map(|look| (within.path_of(reading, &look.doubt.file.file), look)).collect();
        looks.sort_by(|(one, _), (other, _)| one.cmp(other));
        let each = looks.iter().map(|(name, look)| shown(c, reading, under, &within, name, look)).collect::<Result<Vec<_>, _>>();
        tried += 1;
        // What is said of a file and what is shown of it are to be of one moment.
        let is_as_read = under.with(|session| {
            let reader = Reader::new(reading.board(), Some(session.token()));
            let still = |look: &Look| change::doubts(&reader, &within.kept).is_ok_and(|now| now.contains(&look.doubt));
            within.kept.since(&reader).map(|since| !since.document && since.files.len() == within.looks.len() && within.looks.iter().all(still)).map_err(|refusal| reading.refused(&reader, refusal))
        })?;
        if is_as_read {
            break (within, come, each?, places, wholes, whose);
        }
        if tried == TRIES {
            return Err(Unread::refused(format!("the change {change} was written in as often as it was read, so a run is at work in it. {} Type the same line once that is done.", nothing_or_a_draft())));
        }
    };
    let files = within.kept.document().drafts().count();
    let edits = match (files, within.kept.document().added.is_empty()) {
        (1, true) => "1 file that it edits".to_string(),
        (_, true) => format!("{files} files that it edits"),
        (1, false) => "1 file that it edits or brings in".to_string(),
        (_, false) => format!("{files} files that it edits or brings in"),
    };
    let is_whole = within.is_whole();
    let left_out = within.left.as_ref().map(|left| {
        let (places, files) = (left.places.len(), left.files().len());
        let edits = (places > 0).then(|| format!("edits out of it at {} in {}", counted(places, "place", "places"), counted(files, "file", "files")));
        let whole = (!left.whole.is_empty()).then(|| format!("{} out of it whole", counted(left.whole.len(), "file", "files")));
        format!("a move left {}", edits.into_iter().chain(whole).collect::<Vec<_>>().join(", and "))
    });
    let is = if let (Some(left_out), true) = (&left_out, within.looks.is_empty()) { format!("NOT whole: {left_out}") } else if is_whole { format!("whole: the change counts all that stands in the {edits}") } else { format!("NOT whole: {} of the {edits} {} in doubt", within.looks.len(), if within.looks.len() == 1 { "is" } else { "are" }) + &left_out.map(|left_out| format!(", and {left_out}")).unwrap_or_default() };
    let mut said = Vec::new();
    said.extend(only.map(|(_, why)| why.to_string()));
    said.extend(within.of_paths(reading));
    let left_out = within.left_out_beside(reading, None);
    // The way back stands ahead of the places where the project has moved once more.
    let first = if within.left.as_ref().is_some_and(LeftOut::is_back_first) { left_out.last().cloned() } else { None };
    said.extend(left_out);
    if let Some(left) = &within.left {
        said.push(of_a_folder(reading, &within.kept, left.open().map(|back| back.state.as_str()).or_else(|| left.places.first().map(|place| place.state.as_str())).or_else(|| left.whole.first().map(|left| left.state.as_str())), true));
    }
    said.extend(each.iter().flat_map(|shown| shown.said.iter().cloned()));
    let mut files_left: Vec<&str> = places.iter().map(|again| again.place.file.as_str()).collect();
    files_left.dedup();
    let mut settles = Vec::new();
    for file in files_left {
        let its: Vec<&Again> = places.iter().filter(|again| again.place.file == file).collect();
        let name = within.path_of(reading, file);
        let keep = match each.iter().find(|shown| shown.facts["document"] == file) {
            Some(shown) => shown.facts["lines_to_settle"]["keep"].as_str().map(str::to_string),
            // Nothing was written in it up to the position that all this was read at.
            None => come.map(|come| within.line(reading, "change mend", "", &format!(" --keep {name} --as-of {come}"))),
        };
        said.extend(left_out_of(reading, &within, &name, &its, keep.as_deref()));
        settles.push(json!({"path": its[0].path, "document": file, "places": its.len(), "keep": keep}));
    }
    let at = come.unwrap_or_else(|| within.kept.as_of());
    let lines: Vec<Settles> = wholes.iter().map(|whole| Settles::of(reading, &whole.left, at, |verb, path, more| within.line(reading, verb, path, more))).collect();
    // Behind a write it is shown for the word that it overtook, and the ending says the rest.
    let stands = sent().lines();
    if !within.looks.is_empty() {
        said.push(format!("{}While a file is in doubt the change is neither written out nor sealed: `{}` writes it out once it is whole.", if stands.is_empty() { "Nothing was written by this. " } else { "" }, exports(reading, within.change())));
    } else if !is_whole && stands.is_empty() {
        said.push("Nothing was written by this.".to_string());
    }
    said.extend(within.beside(reading, &[]));
    if c.switch("--json") {
        let all: Vec<&String> = reading.said.iter().chain(&said).chain(&stands).collect();
        let outcome = if only.is_some() { "changed_since" } else if is_whole { "whole" } else if within.looks.is_empty() { "left_out" } else { "in_doubt" };
        let files_shown: Vec<&Value> = each.iter().map(|shown| &shown.facts).collect();
        prints(&document_text(&joined(within.facts(reading, come), json!({"files": files_shown, "left_whole": wholes.iter().zip(&lines).map(|(whole, lines)| apart_fact(reading, whole, lines)).collect::<Vec<_>>(), "places": places.iter().map(again_fact).collect::<Vec<_>>(), "change_side": whose.fact(within.change()), "places_to_settle": settles, "edits": files, "outcome": outcome, "said": all, "ending": if only.is_some() { "refused" } else { "done" }}))))?;
    } else {
        let ahead = first.as_ref().map(|first| format!("first: {first}\n")).unwrap_or_default();
        let text: String = ahead + &each.iter().map(|shown| shown.text.clone()).chain(places.iter().enumerate().map(|(k, again)| placed_again(reading, (k + 1, places.len()), again, &whose)))
            .chain(wholes.iter().zip(&lines).enumerate().map(|(k, (whole, lines))| told_whole(reading, (k + 1, wholes.len()), whole, &whose, lines)))
            .collect::<String>();
        prints(&format!("change {change} of the project {}, over its state {}, {}: {is}\n{text}", within.tree(), within.state(), as_of(come)))?;
    }
    said.iter().filter(|line| c.switch("--json") || Some(*line) != first.as_ref()).for_each(talk);
    Ok(())
}

/// Finds the change, with the past of each file in doubt: without it nothing is shown, and
/// nothing is settled.
fn looked(reading: &Reading, reader: &mut Reader<'_>, account: &str, change: &str) -> Result<In, Unread> {
    let mut within = find(reading, reader, account, change, true)?;
    match within.not_looked.take() {
        None => Ok(within),
        Some(refusal) => Err(reading.refused(reader, refusal)),
    }
}

/// The reads of a text as it stood at one position.
struct Stood<'u, 'r> {
    under: &'u Under<'r>,
    at: u64,
}

impl Calls for Stood<'_, '_> {
    type Refusal = Halt;

    fn op(&self, frame: Value) -> Result<Value, Halt> {
        self.under.op(json!({"at": self.at, "frame": frame}))
    }

    fn changes(&self, doc: &str, since: u64) -> Result<Value, Halt> {
        self.under.changes(doc, since)
    }

    fn key(&self) -> Option<String> {
        None
    }
}

/// Compares the draft of the file called `name` with how it stood at `at`, where the
/// change counted it up to `counted`.
fn since(c: &CommandLine, reading: &Reading, under: &Under<'_>, name: &str, draft: &str, at: u64, counted: u64) -> Result<Told, Unread> {
    let halted = |halt: Halt| reading.no_answer(halt);
    let mut answer = diff_since(under, draft, at, &|before, now| mapped(under, before, now), Bounds::NONE).map_err(halted)?.into_value();
    if is_apart(&answer) {
        let before = text_of(&Stood { under, at }, draft).map_err(halted)?;
        let now = under.with(|session| {
            let reader = Reader::new(reading.board(), Some(session.token()));
            reader.text_at(draft, MAX_FILE_BYTES).map_err(|refusal| reading.refused(&reader, refusal))
        })?;
        if let (Ok(before), Some(now)) = (before, whole_of(&now.came)) {
            if before.text.gaps.is_empty() {
                all_anew(&mut answer, &before.text.bytes, now);
            }
        }
    }
    let side = format!("the change's own text of it, at position {counted}");
    told_as(reading, c.switch("--json"), &Sides { is: format!("{name} in the change"), now: draft, since: &side }, name, answer)
}

/// Shows a file in doubt, with the lines that settle it.
fn shown(c: &CommandLine, reading: &Reading, under: &Under<'_>, within: &In, name: &str, look: &Look) -> Result<Shown, Unread> {
    let Look { doubt, why, written, kept_at, as_counted } = look;
    let Held { file, draft, position: counted } = &doubt.file;
    let version = within.found.state.names().of(file).and_then(|file| file.version.clone());
    let brought_in = within.brought_in(file);
    let when = match (doubt.changed_at, written) {
        (Some(at), Some(time)) => format!("{name} was last written at position {at}, on {}.", clock(*time)),
        (Some(at), None) => format!("{name} was last written at position {at}; the board does not say when."),
        (None, _) => format!("The board does not have {draft}, the draft of {name}, as where it was put back to an older copy of itself."),
    };
    let told = match (kept_at, doubt.changed_at, &version) {
        (Some(at), Some(_), _) => since(c, reading, under, name, draft, *at, *counted)?,
        (None, Some(_), Some(version)) => against(reading, under, c.switch("--json"), name, draft, version)?,
        (None, Some(_), None) if brought_in.is_some() => within.all_brought_in(reading, under, c.switch("--json"), brought_in.unwrap_or_else(|| unreachable!("it was asked")))?,
        _ => {
            let come = under.with(|session| {
                let reader = Reader::new(reading.board(), Some(session.token()));
                reader.stands(within.change()).map(|_| reader.oldest()).map_err(|refusal| reading.refused(&reader, refusal))
            })?;
            Told { first: format!("{name} in the change: its draft, {draft}, is not there"), rows: String::new(), more: Vec::new(), answer: json!({"as_of": come}) }
        }
    };
    // The position that the draft was read at holds each line to what is shown here.
    let read_at = told.answer["as_of"].as_u64().ok_or_else(|| Unread::refused(format!("nothing was shown: the board did not say at which position it gave {name}. The same line can be typed again.")))?;
    let line = |flag: &str| within.line(reading, "change mend", "", &format!(" {flag} {name} --as-of {read_at}"));
    let (keep, anew) = (line("--keep"), line("--anew"));
    let restore = kept_at.filter(|_| !as_counted).map(|at| format!("skep restore {draft} --at {at} --as-of {read_at}{}", reading.settings.words()));
    let mut said = vec![format!("{when}{}", if doubt.changed_at.is_some() { " A run may still be at work there: nothing on the board tells a stopped run from one that goes on. Where one does, let it end first, and type this line again." } else { "" })];
    let mut lines = json!({"keep": keep, "restore": restore, "anew": null});
    let half = format!("Where an edit in it is only half made, finish it first by `{}`, and type `{}` again.", within.line(reading, "edit-text", name, " --old <words> --new <words>"), within.line(reading, FORM.trim_start_matches("skep "), "", ""));
    match (why, &restore) {
        (Why::Gone, _) if brought_in.is_some() => {
            lines["keep"] = Value::Null;
            said.push(format!("The change brings {name} in, so the project has no text to make it again from, and this build cannot take it out of the change. What is left is to tell whoever runs the board that it lacks {draft}."));
        }
        (Why::NotKept, _) if brought_in.is_some() => {
            said.push(format!("The board no longer keeps {name} as it stood at position {counted}, where the change last counted it, so nothing can show what was written since, and it cannot be put back to that. What is shown is all of the file, which the change brings in."));
            said.push(format!("To keep {name} as it stands: `{keep}`. Nothing that stands there is lost; but where an edit was stopped half way, that half counts as meant, so read it first. {half}"));
        }
        (Why::Gone, _) => {
            lines["keep"] = Value::Null;
            lines["anew"] = json!(anew);
            said.push(format!("What is left is to make {name} again as the state beneath the change has it: `{anew}`. All that the change did in this file is lost by it."));
        }
        (Why::NotKept, _) => {
            lines["anew"] = json!(anew);
            said.push(format!("The board no longer keeps {name} as it stood at position {counted}, where the change last counted it, so nothing can show what was written since, and it cannot be put back to that. What is shown is all that the change did in this file, against the version that the state beneath has. Two ways are left:"));
            said.push(format!("To keep {name} as it stands: `{keep}`. Nothing that stands there is lost; but where an edit was stopped half way, that half counts as meant, so read it first. {half}"));
            said.push(format!("To make {name} again as the state beneath the change has it: `{anew}`. The change loses every edit of this file, all that is shown here; they still stand in the private draft {draft}, which is then no part of the change. No other file is touched."));
        }
        (_, None) => {
            said.push(format!("The draft of {name} stands as the change had it at position {counted}: nothing in it is another. It was written since all the same, so the change does not count it until you say so: `{keep}`"));
        }
        (_, Some(restore)) => {
            if *why == Why::Written {
                said.push(format!("Where you have the line of an edit that was stopped in {name}, type that line again, and nothing of what follows: it finishes the edit."));
            } else {
                said.push(format!("The draft of {name} was put back since the change last counted it. No line of an edit, typed again, settles that."));
            }
            said.push(format!("To keep {name} as it stands, with what is shown here: `{keep}`. {half}"));
            said.push(format!("To put {name} back as the change had it, without what is shown here: `{restore}`. The change is not whole after that either, since it is a write too: `{}` then gives the line that counts it.", within.line(reading, FORM.trim_start_matches("skep "), "", "")));
        }
    }
    said.extend(told.more.iter().map(|more| format!("{name}: {more}")));
    let facts = json!({"path": brought_in.map(|added| &added.path).or_else(|| within.found.state.names().of(file).map(|file| &file.path)), "document": file, "version": version, "last_written": {"position": doubt.changed_at, "time": written}, "as_the_change_had_it": as_counted, "past_is_kept": kept_at.is_some(), "compared_with": if kept_at.is_some() { "the_change" } else { "the_state" }, "lines_to_settle": lines});
    let counts = within.facts(reading, None)["not_whole"].as_array().and_then(|all| all.iter().find(|one| one["document"] == *file)).cloned().unwrap_or(Value::Null);
    Ok(Shown { text: format!("{}\n{}", told.first, told.rows), said, facts: joined(told.answer, joined(counts, facts)) })
}

// ── a file settled ────────────────────────────────────────────────────────

/// Takes the maker's word on one file.
fn settles(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str, word: &Word<'_>) -> Result<(), Unread> {
    let nothing = [NOTHING.to_string()];
    let (within, document, name, places, made) = under.with(|session| {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        let within = looked(reading, &mut reader, session.account(), change).map_err(|unread| unread.also(&nothing))?;
        let (document, name) = named_by(reading, &within, word).map_err(|unread| unread.also(&nothing))?;
        if word.anew && within.brought_in(&document).is_some() {
            return Err(Unread::refused(format!("the change brings {name} in, so the state beneath it has no text to make the file again from. {NOTHING} `{}` shows whether it is in doubt, and how it is settled.", within.line(reading, "change mend", "", ""))));
        }
        // Nobody was shown a draft where the board has not been.
        let come = reader.oldest().unwrap_or_default();
        if word.as_of > come {
            return Err(Unread::refused(format!("the board has not come to position {} yet: it was at {come} when it was asked, so nobody was shown {name} there. {NOTHING} `{}` shows it, and gives the whole line.", word.as_of, within.line(reading, "change mend", "", ""))));
        }
        // What the word drops is read ahead of it: nothing names it afterwards.
        let places = if word.anew { Vec::new() } else { again(reading.board(), session.token(), &mut reader, &within.kept, Some(&document)).map_err(|refusal| reading.refused(&reader, refusal).also(&nothing))? };
        let made = tries(reading, session.token(), &reader, &within, &document, word);
        Ok((within, document, name, places, made))
    })?;
    let made = match made {
        Ok(made) => made,
        Err(Tried::StillKept) => {
            shows(c, reading, under, change, Some((&document, &format!("{NOTHING} The board still keeps {name} as the change had it, so none of its edits need be lost: it can be put back to that."))))?;
            return Err(Unread::in_part(format!("{name} was not made again: the board still keeps it as the change had it. {NOTHING}")));
        }
        Err(Tried::Not(NotSettled::Changed(at))) => {
            let at = at.map_or_else(String::new, |at| format!(", at position {at}"));
            let why = format!("{name} has changed since position {}{at}, so `{}` settles nothing: that word was given for what stood there before. It is shown again as it stands.", word.as_of, word.flag());
            shows(c, reading, under, change, Some((&document, &why)))?;
            return Err(Unread::in_part(format!("{name} has changed since position {}{at}. {}", word.as_of, nothing_or_a_draft())));
        }
        Err(Tried::Not(no)) => return Err(not_settled(reading, under, &within, &name, no)),
    };
    tells(c, reading, under, change, word, &document, &name, places, made)
}

/// Why nothing was settled.
enum Tried {
    /// The file is to be made again, and the board keeps it as the change had it.
    StillKept,
    /// What the library says.
    Not(NotSettled),
}

fn tries(reading: &Reading, token: &Token, reader: &Reader<'_>, within: &In, document: &str, word: &Word<'_>) -> Result<Option<Settled>, Tried> {
    let version = within.found.state.names().of(document).and_then(|file| file.version.clone());
    let how = match (word.anew, &version) {
        (false, _) => How::Keep,
        (true, Some(version)) => How::Anew { state: within.state(), version },
        (true, None) => return Err(Tried::Not(NotSettled::NotEdited)),
    };
    let look = within.looks.iter().find(|look| look.doubt.file.file == document);
    // One that was written since is shown again, whatever else is so of it.
    let is_seen = look.is_some_and(|look| look.doubt.changed_at.is_none_or(|at| at <= word.as_of));
    if word.anew && is_seen && look.is_some_and(|look| look.kept_at.is_some()) {
        return Err(Tried::StillKept);
    }
    settle(reading.board(), token, reader, within.change(), document, word.as_of, how).map_err(Tried::Not)
}

/// Returns the document of the file that the line names, and its name as it is typed here.
///
/// # Errors
///
/// A path with no file at it, and a file that the change does not edit.
fn named_by(reading: &Reading, within: &In, word: &Word<'_>) -> Result<(String, String), Unread> {
    let all = within.kept.document();
    let document = if let Some(left) = left_by(reading, within, word)? {
        left
    } else if is_a_document(word.what) {
        // The draft's address names the file too: no document is both.
        all.drafts().find(|own| own.draft == word.what).map_or_else(|| word.what.to_string(), |own| own.file)
    } else {
        let path = resolved(&parts(word.what)?, reading.inside.as_ref())?;
        within.file(reading, &path, word.what.ends_with('/'))?.document.clone()
    };
    let name = within.path_of(reading, &document);
    if all.held(&document).is_some() || all.left_whole(&document).is_some() {
        return Ok((document, name));
    }
    Err(Unread::refused(format!("the change {} does not edit {name}, so there is nothing of it to settle.", within.change())).also(&within.not_whole(reading)))
}

/// Returns what goes by what the line names of that which a move left out whole: by the
/// address of the file or of its draft, or by the path, where the change holds no file there
/// that the line could mean.
///
/// # Errors
///
/// A path at which more than one was left out.
fn left_by(reading: &Reading, within: &In, word: &Word<'_>) -> Result<Option<String>, Unread> {
    let all = within.kept.document();
    if is_a_document(word.what) {
        return Ok(all.left.iter().find(|left| left.key() == word.what || left.draft.as_deref() == Some(word.what)).map(|left| left.key().to_string()));
    }
    if all.left.is_empty() {
        return Ok(None);
    }
    let path = resolved(&parts(word.what)?, reading.inside.as_ref())?;
    let there = within.has().state.names().at(&path).and_then(|entry| if let Entry::File(file) = entry { Some(&file.document) } else { None });
    if there.is_some_and(|document| all.held(document).is_some()) {
        return Ok(None);
    }
    let lefts: Vec<&Left> = all.left.iter().filter(|left| left.path == path).collect();
    match lefts[..] {
        [] => Ok(None),
        [left] => Ok(Some(left.key().to_string())),
        _ => Err(Unread::refused(format!("a move left more than one thing out at {}, so the path does not say which is meant. `{}` shows each, and gives its line, by an address.", named(reading.typed(&path).as_bytes()), within.line(reading, "change mend", "", "")))),
    }
}

/// Ends a line that settled nothing, or of which that is not known.
fn not_settled(reading: &Reading, under: &Under<'_>, within: &In, name: &str, no: NotSettled) -> Unread {
    let nothing = nothing_or_a_draft();
    let again = format!("{nothing} The same line can be typed again.");
    match no {
        NotSettled::Unread(change::Unread::Unknown(fault)) | NotSettled::Fault(fault) => unknown(within.change(), &fault).also([&nothing.to_string()]),
        NotSettled::Unread(change::Unread::Refused(refusal)) => under.with(|session| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal)),
        NotSettled::NotEdited => Unread::refused(format!("the change {} does not edit {name} by now, so there is nothing of it to settle. {nothing}", within.change())),
        NotSettled::Changed(_) | NotSettled::Moving => Unread::refused(format!("other runs wrote in the change first, as often as it was tried. {again}")),
        NotSettled::NotKnown(why) => Unread::not_known(format!("whether {name} is settled is not known: no answer came that says so ({why}). `{}` shows how the change stands. The same line can be typed again: it does nothing twice.", within.line(reading, "change mend", "", ""))).knowing(json!({"outcome": "not_known"})),
        NotSettled::Unwritten(Unwritten::Refused(rejection, _)) => Unread::by_the_board(format!("the board refused the write ({}{}). {again}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
        NotSettled::Unwritten(Unwritten::Unknown(why)) => Unread::not_known(format!("no answer came to a write ahead of the one that settles {name} ({why}), so nothing is settled. What it may have left is a private draft that nothing names. The same line can be typed again.")),
        NotSettled::Unwritten(Unwritten::Failed(halt)) => reading.no_answer(halt),
        NotSettled::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("the board ended the session meanwhile. {again}")),
    }
}

/// Tells a file that is settled, and what of the change is in doubt still.
///
/// # Errors
///
/// Where the change was not read again; and where whoever reads the output takes no more
/// of it: the file is settled all the same, and that is said.
#[allow(clippy::too_many_arguments)]
fn tells(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str, word: &Word<'_>, document: &str, name: &str, places: Vec<Again>, made: Option<Settled>) -> Result<(), Unread> {
    // Each place that the write took out of the change's document, as it was read before.
    let places: Vec<Again> = made.iter().flat_map(|made| &made.left_out).map(|place| {
        let why = "another run wrote in the change meanwhile".to_string();
        places.iter().find(|again| again.place == *place).cloned().unwrap_or_else(|| Again { place: place.clone(), path: name.to_string(), shown: Err(why.clone()), since: Since::NotTold(why), now: Vec::new() })
    }).collect();
    let dropped = places.iter().filter(|again| again.since == Since::AsLeft).count();
    let dropped_file = made.as_ref().and_then(|made| made.whole.as_ref());
    let (outcome, first) = match &made {
        Some(Settled { whole: Some(left), at, .. }) => ("dropped", format!("settled in the change {change}, at position {at}. {}", dropped_whole(reading, left))),
        None if word.anew => ("counted", format!("{name} in the change {change}: not made again, since the change counts it as it stands")),
        Some(made) if !places.is_empty() => {
            let drops = match (dropped, places.len()) {
                (0, all) if places.iter().all(|again| again.since == Since::Edited) => format!("The file was edited {} since", if all == 1 { "there" } else { "at each of them" }),
                (0, _) => "What the file has there by now stands beneath".to_string(),
                (n, all) if n == all => format!("The file was NOT edited at {} since, so what was left out there is DROPPED", if all == 1 { "that place" } else { "any of them" }),
                (n, all) => format!("At {n} of these {all} the file was NOT edited since, so what was left out there is DROPPED"),
            };
            ("kept", format!("kept {name} in the change {change}, at position {}: the change counts it as it stands, and names no more what a move left out of it at {}. {drops}.", made.at, counted(places.len(), "place", "places")))
        }
        None => ("counted", format!("{name} in the change {change}: nothing to settle, the change counts it as it stands")),
        Some(made) if word.anew => ("anew", format!("anew {name} in the change {change}, at position {}: it is as the state beneath the change has it", made.at)),
        Some(made) => ("kept", format!("kept {name} in the change {change}, at position {}: the change counts it as it stands", made.at)),
    };
    let mut said = Vec::new();
    // The document as it stood is one write away while nothing else was entered in it.
    let back = made.as_ref().map(|made| format!("skep restore {change} --at {} --as-of {}{}", made.before, made.at, reading.settings.words()));
    if made.is_none() {
        // Another run settled the file first, and a draft that was made for it stands.
        said.extend(sent().lines());
    }
    if let Some(was) = made.as_ref().filter(|_| word.anew).and_then(|made| made.was.as_ref()).map(|was| &was.draft) {
        said.push(format!("Every edit that the change had of {name} is out of it. They still stand in the private draft {was}, which is no part of the change any more: `skep read-lines {was}{}` shows it.", reading.settings.words()));
    }
    let now = under.with(|session| {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        find(reading, &mut reader, session.account(), change, true)
    });
    let (whole, facts) = match &now {
        Ok(within) => {
            let not_whole = within.not_whole(reading);
            if not_whole.is_empty() {
                said.push(format!("The change {change} is whole. `{}` writes it out, to build and to test it, `{}` shows all that it did{}", exports(reading, within.change()), within.line(reading, "diff", "", ""), match within.is_not_sealed(reading) {
                    Some(not) => format!(". {not}"),
                    None => format!(", and `{}` hands it in, once you have said yes to what that makes public.", within.line(reading, "seal", "", " -m <summary>")),
                }));
            }
            said.extend(not_whole);
            // A seal over a state that is past could never land.
            said.extend(within.later.as_ref().filter(|_| within.is_whole()).map(|later| format!("The project has another state by now, {}. {}", later.acted.snapshot, within.moves(reading, later))));
            (json!(within.is_whole()), within.facts(reading, None))
        }
        Err(_) => {
            said.push(format!("Whether the change is whole now could not be read. `{FORM} --change {}{}` says it.", shell_word(change), reading.settings.words()));
            (Value::Null, json!({"change": change}))
        }
    };
    if let Some(back) = &back {
        said.push(format!("To take this word back, so that {}: `{back}`. It writes nothing once anything else was entered in the change.", if dropped_file.is_some() { format!("what was left out is named again, and shown by `{FORM}`") } else if places.is_empty() { format!("{name} is in doubt again") } else { format!("each place of {name} is named again, and shown by `{FORM}`") }));
    }
    let text = if c.switch("--json") {
        let all: Vec<&String> = reading.said.iter().chain(&said).collect();
        let own = json!({"outcome": outcome, "path": name_of(&now, document), "document": document, "draft": made.as_ref().and_then(|made| made.is.as_ref()).map(|is| &is.draft), "was_draft": made.as_ref().and_then(|made| made.was.as_ref()).map(|was| &was.draft), "counted_at": made.as_ref().and_then(|made| made.is.as_ref()).map(|is| is.position), "left_whole": dropped_file.map(left_fact), "at": made.as_ref().map(|made| made.at), "places": places.iter().map(again_fact).collect::<Vec<_>>(), "dropped": dropped, "whole": whole, "back": back, "said": all, "ending": "done"});
        document_text(&joined(facts, own))
    } else {
        format!("{first}\n") + &places.iter().enumerate().map(|(k, again)| settled(reading, (k + 1, places.len()), again)).collect::<String>()
    };
    prints(&text).map_err(|_| Unread::in_part(format!("{first}; but whoever reads this output took no more of it.")))?;
    said.iter().for_each(talk);
    Ok(())
}

/// Returns the path of the file `document`, where the change was read again.
fn name_of(now: &Result<In, Unread>, document: &str) -> Option<String> {
    let now = now.as_ref().ok()?;
    now.brought_in(document).map(|added| added.path.clone()).or_else(|| now.found.state.names().of(document).map(|file| file.path.clone()))
}
