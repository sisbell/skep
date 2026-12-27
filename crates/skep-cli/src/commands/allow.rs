//! `skep allow`, the twenty-ninth command, over
//! `skep_client::ceremony::allow_line` (SOURCE-CLIENT-1687): the owner of an
//! account lets one exact value past the check for secrets, or takes that back.
//!
//! **What is named is where the value stands**, and never the value: a draft by
//! its address; a file or a folder by its path; with `--git`, a path in a commit,
//! from the repository's root. Its bytes are looked through as an act over them
//! would be, and each value found is told by its kind and every place it stands
//! at. `--lines` leaves the ones that start on those lines. An operand that is an
//! address and the name of a file here is refused, naming both.
//!
//! **Writing a line is a person's door** (SOURCE-CLIENT-1689). The terminal is
//! asked for before anything is read. The owner picks a value by its number, is
//! told all that follows for good (PUB-2889), and types `allow`; any other answer
//! writes nothing, and no flag stands for that word. `--dead-since` says that the
//! secret was made useless, and since which day.
//!
//! **`--undo` is no door** (SOURCE-CLIENT-1697). It asks for no yes. Given a line's
//! own address it takes that line back; given a thing, the line of the one value
//! let pass there. Where there are several, a person is asked which; with no
//! terminal none is taken back, and each one's own command is given
//! (SOURCE-CLIENT-1694). Where there is none, nothing is written, and the line's
//! address is asked for, since it may stand still.
//!
//! One JSON document goes on stdout. A line that stands already is `unchanged`
//! and ends 0, as is one that was taken back before; a refusal of this command's
//! own ends 3 with nothing written.

use std::io::Read;
use std::path::Path;

use serde_json::{json, Value as Json};
use skep_address::Address;
use skep_client::address::{document_of, parse_address};
use skep_client::allow::values::{self, Value, Values};
use skep_client::allow::Lines;
use skep_client::board::{Board, Scope};
use skep_client::ceremony::allow_line::{a_line_of, take_back, write, Before, NoPlace, NotALine, Place, TakenBack, Unfinished, Written};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::leak_gate::{none_found, OwnSecrets};
use skep_client::media::MAX_FILE_BYTES;
use skep_client::person::{Confirmation, Consent, Person};
use skep_client::sign::Signer;
use skep_client::store::{KeySelector, KeyStore, Purpose};
use skep_client::tree;
use skep_registry::Day;

use super::{board_of, civil_date, data_verbatim, has_terminal, key_named, principal_or_bound, require_terminal, select_key, store_of, talk, Door, Stop};
use crate::args::{CommandLine, Usage};
use crate::terminal::{answer, Terminal};

/// The word the owner types to have the line written (PUB-3000).
const CONFIRMATION: &str = "allow";

/// What the command line names.
enum Thing {
    /// A line's own address, for `--undo`.
    Line(Address),
    /// A document.
    Document(Address),
    /// A file or a folder here.
    Path(String),
    /// A path in a commit, from the repository's root.
    InCommit { path: String, revision: String },
}

/// What the command line asks, judged whole before any socket opens.
struct Asked {
    thing: Thing,
    lines: Option<(u64, u64)>,
    undo: bool,
    dead_since: Option<Day>,
    /// The line typed, less `--lines` and `--undo`, for another command to name
    /// the same thing by.
    typed: String,
}

impl Asked {
    /// # Errors
    ///
    /// Returns the usage refusal: no operand, one with two readings, `--lines` or
    /// `--dead-since` in no form it has, or `--git` beside an address.
    fn of(c: &CommandLine) -> Result<Asked, Usage> {
        let undo = c.switch("--undo");
        let Some(what) = c.operand() else {
            let or = if undo { ", or the line's own address" } else { "" };
            return Err(Usage(format!("name where the value stands: a draft by its address, or a file or a folder by its path{or}; never the value itself")));
        };
        let lines = c.value("--lines").map(|text| lines_of(text).ok_or_else(|| Usage(format!("--lines: '{text}' names no lines: one as `12`, or a range as `12-14`")))).transpose()?;
        let dead_since = c.value("--dead-since").map(|text| day_of(text)).transpose()?;
        let address = parse_address(what);
        let thing = match (c.value("--git"), address, Path::new(what).exists()) {
            (Some(revision), _, _) => Thing::InCommit { path: what.to_string(), revision: revision.to_string() },
            (None, Some(address), true) => {
                return Err(Usage(format!("`{what}` is an address and the name of a file or a folder here: type `./{what}` for the one here, or run this in another folder for the document {address}")))
            }
            // By how many fields it has: a document's address has two noughts
            // that part them, and one of a thing in a document a third.
            (None, Some(address), false) => match (what.split('.').filter(|part| *part == "0").count(), document_of(what)) {
                (3.., Some(_)) if undo => Thing::Line(address),
                (3.., Some(document)) => return Err(Usage(format!("`{what}` lies in a document and is none: name the draft, {document}"))),
                (2, Some(_)) => Thing::Document(address),
                _ => return Err(Usage(format!("`{what}` is the address of no document: name a draft, or a file or a folder by its path"))),
            },
            (None, None, _) => Thing::Path(what.to_string()),
        };
        if lines.is_some() && matches!(thing, Thing::Line(_)) {
            return Err(Usage("`--lines` belongs beside a draft or a file: the address of a line names one already".into()));
        }
        let typed = match c.value("--git") {
            Some(revision) => format!("{} --git {}", quoted(what), quoted(revision)),
            None => quoted(what),
        };
        Ok(Asked { thing, lines, undo, dead_since, typed })
    }
}

/// Returns the lines that `12` or `12-14` names.
fn lines_of(text: &str) -> Option<(u64, u64)> {
    let (from, upto) = text.split_once('-').unwrap_or((text, text));
    let (from, upto) = (from.parse().ok()?, upto.parse().ok()?);
    (0 < from && from <= upto).then_some((from, upto))
}

/// Returns the day `text` spells, which is no day to come. A day has begun
/// somewhere before it has here, so tomorrow's is let by.
fn day_of(text: &str) -> Result<Day, Usage> {
    let day = Day::new(text).ok_or_else(|| Usage(format!("--dead-since: '{text}' is no day: write it as `2026-12-26`")))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
    if day.as_str() > civil_date(now + 86_400).as_str() {
        return Err(Usage(format!("--dead-since: {day} is still to come, and says since when the secret is dead already")));
    }
    Ok(day)
}

/// Returns `text` as one word of a shell's line.
fn quoted(text: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"./_-+,=:@%".contains(&byte);
    if !text.is_empty() && !text.starts_with('-') && text.bytes().all(plain) { text.to_string() } else { format!("'{}'", text.replace('\'', "'\\''")) }
}

/// Returns a refusal of this command's own: nothing was sent, and it ends 3.
fn refused(said: impl Into<String>) -> Stop {
    Stop::Ended { said: said.into(), code: 3 }
}

pub fn allow(c: &CommandLine) -> Result<(), Stop> {
    let asked = Asked::of(c)?;
    if !asked.undo {
        require_terminal(Door { form: "allow", moments: "which of the values found may pass, and the typed confirmation" })?;
    }
    let board = board_of(c)?;
    let store = store_of(c)?;
    let given = c.principal()?;
    let key_file = c.key_file()?;
    if let Some(w) = plaintext_non_loopback_warning(board.dialed()) {
        talk(w);
    }
    if board.health()?.claimant().is_none() {
        return Err(no_place(NoPlace::Unclaimed, &asked));
    }
    let principal = principal_or_bound(given, &store, &board)?;
    let key = select_key(key_file.as_deref(), &store, &board, principal, Purpose::Sign)?;
    let signer = store.signer(&KeySelector::Path(&key.path))?;
    let own = store.own_secrets();
    let session = handshake(&board, Scope::Content, &*signer, principal, Site::Session)?;
    talk(format!("acting as principal {principal} at account {} with key {}", session.account(), key_named(&key)));
    let act = Act { board: &board, session: &session, signer: &*signer, own: &own, asked: &asked };
    let outcome = if asked.undo { act.undo() } else { act.allow(&key_named(&key)) };
    // The session is closed on every exit; a close the board refuses speaks
    // only where the run itself passed.
    match session.close() {
        Ok(_) => outcome,
        Err(h) => {
            outcome?;
            Err(h.into())
        }
    }
}

/// Returns the refusal at an account whose own lines count for nothing.
fn no_place(why: NoPlace, asked: &Asked) -> Stop {
    let undo = if asked.undo { " --undo" } else { "" };
    match why {
        NoPlace::Unclaimed => refused("this board is unclaimed, and takes no line of an owner's: claim it first, with `skep claim`. Nothing was written"),
        NoPlace::Older => refused("this board's skep is older than this one and does not know an owner's line, so nothing it holds could let a value pass. Whoever runs the board can bring it up to date. Nothing was written"),
        NoPlace::Anothers { account, owner } => refused(format!(
            "this is not account {account}'s to do: the lines that count for it are those of account {owner}, and one written here would be public for good and let nothing pass. \
             Whoever holds a key of account {owner} does it, by `skep allow{undo} {}` at their own terminal. Nothing was written",
            asked.typed
        )),
        NoPlace::Halt(halt) => halt.into(),
    }
}

/// Returns the stop of an act that did not end, with what stands of it.
///
/// A board that refused, or that was out of reach, keeps its own exit code where
/// nothing was written; after a write either is a stop like any other.
fn unfinished(Unfinished { halt, stands }: Unfinished) -> Stop {
    let wrote = !stands.first().is_some_and(|first| first.starts_with("Nothing was written"));
    let said = std::iter::once(halt.to_string()).chain(stands).collect::<Vec<_>>().join("\n  ");
    Stop::Ended { said, code: if wrote { 3 } else { halt.exit_code() } }
}

/// One run of the command, in its session.
struct Act<'a> {
    board: &'a Board,
    session: &'a Session<'a>,
    signer: &'a dyn Signer,
    own: &'a OwnSecrets,
    asked: &'a Asked,
}

impl Act<'_> {
    /// Looks through what the command line names, and keeps the lines asked for.
    fn look(&self, lines: &Lines) -> Result<Values, Stop> {
        let token = self.session.token();
        let mut found = match &self.asked.thing {
            Thing::Line(_) => Values::default(),
            Thing::Document(document) => values::in_document(self.board, token, document, self.own, lines)?,
            Thing::Path(path) if Path::new(path).is_dir() => tree::allow::in_folder(Path::new(path), self.own, token, lines).map_err(|unread| refused(format!("{unread}. Nothing was written")))?,
            Thing::Path(path) => {
                let mut bytes = Vec::new();
                let read = std::fs::File::open(path).and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes));
                read.map_err(|e| refused(format!("`{path}` is no address, and as a file it could not be read: {e}. Nothing was written")))?;
                if bytes.len() as u64 > MAX_FILE_BYTES {
                    return Err(refused(format!("`{path}` is past the {MAX_FILE_BYTES} bytes that one file may have, so no act of skep's would take it. Nothing was written")));
                }
                values::in_file(path, None, &bytes, tree::allow::made_for_keys(path), self.own, token, lines)
            }
            Thing::InCommit { path, revision } => {
                let found = tree::allow::in_commit(Path::new("."), revision, path, self.own, token, lines).map_err(|unread| refused(format!("{unread}. Nothing was written")))?;
                found.ok_or_else(|| refused(format!("the commit that `{revision}` names holds no `{path}`: a path is given from the repository's root. Nothing was written")))?
            }
        };
        if let Some((from, upto)) = self.asked.lines {
            found.on_lines(from, upto);
        }
        Ok(found)
    }

    /// Has the owner pick a value, tells them what follows, and writes the line.
    fn allow(&self, key: &str) -> Result<(), Stop> {
        let place = Place::of(self.board, self.session.account()).map_err(|why| no_place(why, self.asked))?;
        let lines = place.lines(self.board, self.session.token())?;
        let found = self.look(&lines)?;
        say_not_judged(&found);
        if found.values.is_empty() {
            let there = if self.asked.lines.is_some() { "on those lines of what you named" } else { "in what you named" };
            return Err(refused(format!("nothing to let pass was found {there}: {}. Nothing was written", none_found())));
        }
        talk(match found.values.len() {
            1 => "The check for secrets finds one value there:".to_string(),
            n => format!("The check for secrets finds {n} values there:"),
        });
        say_list(&found.values, true);
        let picked = &found.values[pick(found.values.len(), "Which one may pass?")?];
        if !picked.can_pass() {
            return Err(refused("no line can let that one pass: a line is made over a whole value, and this one's end was not seen or it is longer than 1 MiB. Take it out, or leave its file out. Nothing was written"));
        }
        if self.asked.dead_since.is_some() && !picked.can_be_dead() {
            return Err(refused("`--dead-since` says that a secret was made useless, and nothing makes that one so. Nothing was written"));
        }
        let unchanged = |line: &Address| answered("unchanged", line, picked, None);
        if let Some(line) = picked.by.as_ref().filter(|_| self.asked.dead_since.is_none() || self.asked.dead_since == picked.dead_since) {
            talk(format!("The line {line} lets it pass already. Nothing was written."));
            return unchanged(line);
        }
        say_what_follows(picked, &place, &place.before(&lines, picked), self.asked.dead_since.as_ref(), key);
        let text = format!("Let this one value pass, for you and every agent of yours? Type `{CONFIRMATION}` to write the line; any other answer writes nothing.");
        let typed = Terminal.confirm_typed(Consent(Confirmation { text, expected: CONFIRMATION.to_string() })).map_err(|_| refused("no answer was typed. Nothing was written"))?;
        if typed != CONFIRMATION {
            return Err(refused(format!("the answer was not `{CONFIRMATION}`. Nothing was written")));
        }
        match write(self.board, self.session, self.signer, &place, picked, self.asked.dead_since.as_ref()).map_err(unfinished)? {
            Written::Unchanged { line } => {
                talk(format!("The line {line} lets it pass already. Nothing was written."));
                unchanged(&line)
            }
            Written::Line { line, replaces, key } => {
                talk(format!("The line is {line}: that value passes from now on, wherever you or an agent of yours publish it. The key of your lines stands in your private draft {key}."));
                talk(format!("To take it back: `skep allow --undo {line}`. Keep that address: once the value is out of the text, naming the text leads to the line no more."));
                answered("done", &line, picked, replaces.as_ref())
            }
        }
    }

    /// Takes a line back.
    fn undo(&self) -> Result<(), Stop> {
        let account = self.session.account();
        if let Thing::Line(line) = &self.asked.thing {
            match a_line_of(self.board, self.session.token(), account, line)? {
                Ok(()) => return self.take_back(line, None),
                Err(NotALine::None) => return Err(refused(format!("no owner's line stands at {line}. Nothing was written"))),
                Err(NotALine::Anothers { owner }) => {
                    return Err(refused(format!(
                        "the line {line} is account {owner}'s, and only its owner takes it back: whoever holds a key of account {owner} does it, by `skep allow --undo {line}`. Nothing was written"
                    )))
                }
            }
        }
        let place = Place::of(self.board, account).map_err(|why| no_place(why, self.asked))?;
        let lines = place.lines(self.board, self.session.token())?;
        let mut found = self.look(&lines)?;
        found.values.retain(|value| value.by.is_some());
        let picked = match found.values.as_slice() {
            [] => {
                return Err(refused(
                    "no value that a line of yours lets pass was found in what you named, so nothing was taken back and nothing was written. The line may stand all the same, and lets its value pass \
                     wherever else it is: `skep allow --undo` takes the line's own address too, which `skep allow` gave when it wrote it and which every act that gives the value out names",
                ))
            }
            [one] => one,
            several => {
                talk(format!("{} values are let pass there, and one line is taken back at a time:", several.len()));
                say_list(several, false);
                if !has_terminal() {
                    let each: Vec<Json> = several.iter().map(|value| json!({"kind": value.told(), "places": places(value), "by": by(value), "undo": undo_line(value)})).collect();
                    data_verbatim(json!({"outcome": "refused", "let_pass": each, "next": null}).to_string().as_bytes())?;
                    let commands: Vec<String> = several.iter().map(undo_line).collect();
                    return Err(refused(format!("which of them is meant is a person's to say, and there is no terminal: none was taken back. Each has its own command:\n  {}", commands.join("\n  "))));
                }
                &several[pick(several.len(), "Which one is to be stopped again?")?]
            }
        };
        let line = picked.by.clone().ok_or_else(|| refused("that value is let pass by no line. Nothing was written"))?;
        self.take_back(&line, Some(picked))
    }

    /// Takes the line at `line` back, and names it with the value it was for,
    /// where that was found (SOURCE-CLIENT-1708).
    fn take_back(&self, line: &Address, value: Option<&Value>) -> Result<(), Stop> {
        let done = take_back(self.board, self.session, self.signer, line).map_err(unfinished)?;
        let of = value.map_or_else(String::new, |value| format!(", which let pass {} at {}", value.told(), places(value).join(" and at ")));
        let outcome = match done {
            TakenBack::Now => {
                talk(format!("The line {line}{of} is taken back: that value is stopped again from now on. What was published while it stood stays public."));
                "done"
            }
            TakenBack::Already => {
                talk(format!("The line {line}{of} was taken back before. Nothing was written."));
                "unchanged"
            }
        };
        data_verbatim(json!({"outcome": outcome, "taken_back": line.to_string(), "kind": value.map(Value::told), "places": value.map(places).unwrap_or_default(), "next": null}).to_string().as_bytes())?;
        Ok(())
    }
}

/// Prints the answer of an act that ended with a line standing.
fn answered(outcome: &str, line: &Address, value: &Value, replaces: Option<&Address>) -> Result<(), Stop> {
    let document = json!({
        "outcome": outcome,
        "line": line.to_string(),
        "kind": value.told(),
        "places": places(value),
        "replaces": replaces.map(ToString::to_string),
        "undo": format!("skep allow --undo {line}"),
    });
    data_verbatim(document.to_string().as_bytes())?;
    Ok(())
}

fn places(value: &Value) -> Vec<String> {
    value.places.iter().map(ToString::to_string).collect()
}

fn by(value: &Value) -> Option<String> {
    value.by.as_ref().map(ToString::to_string)
}

fn undo_line(value: &Value) -> String {
    format!("skep allow --undo {}", by(value).unwrap_or_default())
}

/// Says each text that could not be judged, by its place, and what was not looked
/// into (PUB-2999).
fn say_not_judged(found: &Values) {
    for one in &found.not_judged {
        talk(format!("not judged — {one}"));
    }
    for one in &found.not_looked_into {
        talk(format!("not looked into — {one}"));
    }
}

/// Says each value by its number, its kind and every place it stands at, and
/// never a part of it. Of several of one kind that stand at one and the same
/// place each is told by which it is there, from the left.
fn say_list(values: &[Value], all: bool) {
    for (n, value) in values.iter().enumerate() {
        let alike = |other: &&Value| other.told() == value.told() && other.places == value.places;
        let there = values.iter().filter(alike).count();
        let which = if there > 1 { format!(" (number {} of {there} there, from the left)", values[..=n].iter().filter(alike).count()) } else { String::new() };
        let passes = match (&value.by, value.can_pass()) {
            (Some(line), _) if all => format!(" — let pass already, by the line {line}"),
            (Some(line), _) => format!(" — by the line {line}"),
            (None, false) => " — its end was not seen or it is longer than 1 MiB, so no line can let it pass".to_string(),
            (None, true) => String::new(),
        };
        talk(format!("  {}. {}{which}{passes}", n + 1, value.told()));
        for place in &value.places {
            talk(format!("       at {place}"));
        }
    }
}

/// Asks which of `n` values is meant; one alone is it.
fn pick(n: usize, question: &str) -> Result<usize, Stop> {
    if n == 1 {
        return Ok(0);
    }
    let typed = answer(&format!("{question} Its number, 1 to {n}, or `no`: ")).ok().flatten().unwrap_or_default();
    match typed.trim().parse::<usize>() {
        Ok(picked) if (1..=n).contains(&picked) => Ok(picked - 1),
        _ => Err(refused("no number of the list was typed. Nothing was written")),
    }
}

/// Says all that follows for good, before the word is typed (PUB-2889).
fn say_what_follows(value: &Value, place: &Place, before: &Before, dead_since: Option<&Day>, key: &str) {
    talk(format!("This lets one exact value past skep's check for secrets: {}, at {}.", value.told(), places(value).join(" and at ")));
    talk("From then on you, and every agent of yours, can publish that value for good, wherever it stands, or open it to every account on this board. No other value passes by it.");
    talk(format!("It is a public record, signed by you with key {key}, in your document {}, and it stands there for good.", place.document()));
    let mut tells = vec!["that you let a value pass".to_string()];
    tells.push(match &before.key {
        Some(draft) => format!("that the key of its fingerprint stands in your private draft {draft}"),
        None => "in which private draft of yours the key of its fingerprint stands: this makes that draft".to_string(),
    });
    tells.extend(before.replaces.as_ref().map(|line| format!("that it takes the place of your line {line}")));
    tells.extend(dead_since.map(|day| format!("that the secret is dead, and since when: {day}. That is your word, and skep cannot check it")));
    talk(format!("It tells every reader {}. It never spells the value; whoever can read that draft can try guesses against it: you, your agents and whoever runs this board.", tells.join(", ")));
    talk(
        "You take it back by `skep allow --undo` and the line's address, which you are given once it stands. That stops only what comes after: what was published stays public. It needs a key of yours, so \
         once your last one is gone the line lets the value through for good. The line counts as long as the key that signs it opens your account: retire that key, and the value is stopped again until you \
         write another line.",
    );
    if dead_since.is_none() {
        talk("If this is a secret that still opens something, answer `no`, and make it useless where it was issued first.");
    }
}
