//! `skep change show`: what a sealed change does, and where it stands, for whoever is to
//! judge it (SOURCE-CLIENT-1142), over `skep_client::change::{sealed, shown, standing}`.
//!
//! **Which one.** `skep change show <seal>` takes the address of the seal, one version of
//! the change's page. The page's own address, an older one's and that of a change of one's
//! own that was handed in are refused with the newest seal's address, so that nobody reads
//! another seal than the one that they named (SOURCE-CLIENT-1722). With no address it is
//! the change that the folder is in.
//!
//! **For anybody.** Under any account and with none: without a key the board is asked as a
//! guest. A change that is not handed in is shown to its maker alone (`unsealed`). Whoever
//! else names its address, an account above the maker's that could read the drafts among
//! them, gets the very answer that they get where nothing stands.
//!
//! **What is not shown.** A seal that brings files in or takes some out is refused with each of
//! those by its name, and nothing else of the change is told: this build shows neither yet
//! (SOURCE-CLIENT-1845). One of which a file is another than by the SHA-256 that it gives is
//! refused with that file and its side (CHANGE-SETS-1576).
//!
//! **The answer is one text on stdout,** in this order (`told`): what it is; where it
//! stands, with every cause that keeps it out and whose act comes next; what was said of
//! it, and of an earlier seal of it (`before`); what skep has not looked at, and what is left to the reader; the digest of what was
//! read; the list of its files; and last, file by file, each line that it changes. All of
//! skep's own words stand ahead of the first line of a file.
//!
//! **What another account wrote passes for nothing of skep's.** A title, a summary and a
//! reason stand behind `|`, a line each, and a long line is broken here, with `:` ahead of
//! what goes on, so that no terminal begins a line of its own with their words
//! (`theirs`). It is broken between two words, so that each can be read and searched for; one
//! of plain signs with no blank in it, as the name of a function or a path, stands whole on a
//! line of its own though that is longer (`pieces`). A line of a file stands behind its sign and its number, and at a terminal a
//! long one is broken so too (`broken`); in a pipe it is the very row that `skep diff`
//! gives. A name is written as one word of a shell's line (`reading::named`). A sign that a
//! terminal acts on is written by its number.
//!
//! It writes nothing.

use serde_json::json;
use skep_client::change::sealed::{self, At, NoSeal, Sealed};
use skep_client::change::{self, shown, standing};
use skep_client::change::foreseen::edition_of;
use skep_client::tree::read::Reader;

use super::reading::{document_text, ended, inert, is_a_document, is_an_address, joined, prints, On, Reading, Unread};
use super::{clipped, in_change, Stop};
use crate::args::{CommandLine, Usage};
use crate::terminal::shows_the_data;

pub(super) mod before;
pub(super) mod meanwhile;
pub(super) mod told;
mod unsealed;

/// How the line is typed.
const FORM: &str = "skep change show <seal>";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was shown";

/// Shows a sealed change, or one of the caller's own that is not handed in.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; what does not stand to be read, what is no seal, and what this build does not
/// know of one; what fails of a read; and a stdout that does not take the whole answer.
pub fn change_show(c: &CommandLine) -> Result<(), Stop> {
    ended(c, looks(c))
}

fn looks(c: &CommandLine) -> Result<(), Unread> {
    let what = asked(c)?;
    let reading = Reading::of(c, if what.is_some() { On::Address } else { On::Project(None) }, UNDONE)?;
    let address = match what {
        Some(what) => what.to_string(),
        None => open_in(&reading)?.ok_or_else(|| Usage(format!("no seal is named, and this line is typed in the folder of no change: `{FORM}` takes one by its address, as `skep seal` gave it")))?,
    };
    let made = goes(c, &reading, &address);
    made.map_err(|unread| unread.knowing(json!({"address": address})).after(&reading.said))
}

/// Returns the change that the folder is in, where the line is typed in one's.
///
/// # Errors
///
/// In the folder of a sealed change, which is in none: what it holds, and the line that
/// shows that seal, since a seal is named (SOURCE-CLIENT-1722).
fn open_in(reading: &Reading) -> Result<Option<String>, Unread> {
    let Some((holds, seal)) = reading.holds_a_seal().zip(reading.inside.as_ref().and_then(|inside| inside.config.sealed.as_deref())) else { return in_change::of_the_folder(reading) };
    let line = format!("skep change show {seal}{}", reading.settings.words());
    Err(Unread::refused(format!("{UNDONE}: {holds} What the seal does is shown by `{line}`.")).knowing(json!({"is": "a_sealed_changes_folder", "command": line})))
}

/// Returns the address that the line names; `None` where it names none.
fn asked(c: &CommandLine) -> Result<Option<&str>, Usage> {
    match c.operand() {
        Some(what) if is_an_address(what) => Ok(Some(what)),
        Some(other) => Err(Usage(format!("'{}' is no seal's address: it has the form 1.0.1.0.70.1, as `skep seal` gave it", clipped(other)))),
        None => Ok(None),
    }
}

/// What a line came to that shows no seal.
enum Instead {
    /// It is shown: the answer is printed.
    Shown,
    /// It names a change of the caller's own that is not handed in.
    Unsealed,
}

fn goes(c: &CommandLine, reading: &Reading, address: &str) -> Result<(), Unread> {
    let instead = reading.asks_as(|reader, account| reader.in_one_go(|reader| {
        let sealed = match sealed::at(reader, address).map_err(|refusal| reading.refused(reader, refusal))? {
            At::Seal(sealed) => sealed,
            At::Private if account.is_some() && skep_client::address::account_of(address).as_deref() == account => {
                own(reading, reader, account.unwrap_or_default(), address)?;
                return Ok(Instead::Unsealed);
            }
            At::Private | At::Nothing => return Err(nothing(address, account)),
            At::OfAChange { newest } => return Err(another(reading, &format!("{address} is no seal. {} a change was handed in on", if is_a_document(address) { "It is the page that" } else { "The page that it names is one that" }), &newest)),
            At::NotKnown { version, met } => return Err(not_known(address, &version, &met.to_string())),
            At::WithPaths(sealed) => return Err(told::with_paths(&sealed, "", "show that", "nothing of it is shown, and no digest is made")),
            At::Public => return Err(Unread::refused(format!("what stands at {address} is public, and is no seal: nothing there says that a change was handed in. A seal is named by the address that `skep seal` gave.")).knowing(json!({"is": "no_seal"}))),
        };
        gives(c, reading, reader, account, &sealed)?;
        Ok(Instead::Shown)
    }))?;
    match instead {
        Instead::Shown => Ok(()),
        // It is read as a draft is, under a session of its own.
        Instead::Unsealed => unsealed::shows(c, reading, address),
    }
}

/// Returns the refusal of an address where nothing stands that this line may be told of.
/// It is one and the same where a change of somebody else's stands there, hidden.
fn nothing(address: &str, account: Option<&str>) -> Unread {
    let whose = account.map_or_else(|| "this line names no key, so it is read as by a guest, who has no change".to_string(), |account| format!("this line is typed as {account}"));
    Unread::refused(format!("nothing stands at {address} that can be shown: no seal, no public page, and no change of your own ({whose}). A seal is named by the address that `skep seal` gave.")).knowing(json!({"is": "nothing_to_read"}))
}

/// Returns the refusal of a change's address in the place of a seal's, `first` how it
/// opens, with the newest seal's (SOURCE-CLIENT-1722).
fn another(reading: &Reading, first: &str, newest: &str) -> Unread {
    let line = format!("skep change show {newest}{}", reading.settings.words());
    Unread::refused(format!("{first}, and a change can be handed in again: so the seal itself is named, and you know which one you read. Its newest is {newest}: `{line}`")).knowing(json!({"is": "no_seal", "newest_seal": newest, "command": line}))
}

fn not_known(address: &str, version: &str, met: &str) -> Unread {
    let which = if address == version { format!("{version} says that it is a seal, and") } else { format!("{address} is no seal. The newest version of its page, {version}, says that it is one, and") };
    Unread::refused(format!("{which} {met}. So nothing of it is shown, and no digest is made: a part would pass for the whole. A build of skep that knows this can show it.")).knowing(json!({"is": "not_known", "version": version, "met": met}))
}

/// Asks that the private document at `address`, the caller's own, is a change that is not
/// handed in.
fn own(reading: &Reading, reader: &mut Reader<'_>, account: &str, address: &str) -> Result<(), Unread> {
    let kept = change::read(reader, address).map_err(|unread| match unread {
        change::Unread::Refused(refusal) => reading.refused(reader, refusal),
        change::Unread::Unknown(fault) => in_change::unknown(address, &fault),
    })?;
    let refused = |refusal| reading.refused(reader, refusal);
    let Some(edition) = edition_of(reader, &kept).map_err(refused)? else { return Ok(()) };
    match sealed::at(reader, &edition).map_err(refused)? {
        At::OfAChange { newest } => {
            let more = format!("What you edited in it since is in no seal: `skep diff --change {address}{}` shows all that is in the change now", reading.settings.words());
            // What a move left out is said by every answer about the change.
            let left_out = if kept.has_left_out() { in_change::find(reading, reader, account, address, false)?.left_out(reading) } else { Vec::new() };
            Err(another(reading, &format!("{address} is your change itself, and no seal. It was handed in"), &newest).also([&more]).also(&left_out))
        }
        At::NotKnown { version, met } => Err(not_known(address, &version, &met.to_string())),
        At::WithPaths(sealed) => {
            let more = format!("{address} is your change itself, and that is its newest seal. All that is in the change now: `skep diff --change {address}{}`", reading.settings.words());
            let left_out = if kept.has_left_out() { in_change::find(reading, reader, account, address, false)?.left_out(reading) } else { Vec::new() };
            Err(told::with_paths(&sealed, "", "show that", "nothing of it is shown, and no digest is made").also([&more]).also(&left_out))
        }
        _ => Err(Unread::refused(format!("your change {address} was published on the page {edition}, and what stands there is no seal that this build of skep reads, so whether it is handed in is not known.")).knowing(json!({"is": "not_known"}))),
    }
}

/// Reads all of the seal `sealed` and gives the answer.
fn gives(c: &CommandLine, reading: &Reading, reader: &mut Reader<'_>, account: Option<&str>, sealed: &Sealed) -> Result<(), Unread> {
    let look = match sealed::look(reader, sealed).map_err(|refusal| reading.refused(reader, refusal))? {
        Ok((_, look)) => look,
        Err(NoSeal::Unknown(met)) => return Err(not_known(&sealed.version, &sealed.version, &met.to_string())),
        Err(NoSeal::Another(another)) => return Err(told::another_text(&sealed.version, &another, "", "nothing of it is shown, and no digest is made")),
        Err(_) => return Err(not_known(&sealed.version, &sealed.version, "it reads otherwise than it did a moment ago")),
    };
    let standing = standing::read(reading.board(), reader, sealed, &look).map_err(|refusal| reading.refused(reader, refusal))?;
    let files = shown::files(sealed, &look, |path, document| standing.waits_for_the_person(path, document));
    let before = before::Before::of(reader, sealed, &look, &standing, account).map_err(|refusal| reading.refused(reader, refusal))?;
    let all = told::Told { before: &before, reading, sealed, look: &look, standing: &standing, you: account, files: &files, at: reader.oldest() };
    if c.switch("--json") {
        let said: Vec<String> = reading.said.iter().cloned().chain(all.said()).collect();
        prints(&document_text(&joined(all.document(), json!({"said": said, "outcome": "shown", "ending": "done"}))))?;
    } else {
        prints(&all.text(shows_the_data()))?;
    }
    Ok(())
}

/// How many columns of a line of a file stand side by side.
const COLUMNS: usize = 70;

/// How many of a line of somebody else's words, which has less ahead of it: with that it
/// fills a terminal of 80.
const OF_WORDS: usize = 76;

/// How many columns a name can have and not be cut. What is longer is none.
const OF_A_NAME: usize = 240;

/// Returns words that somebody else chose, a line each behind `|`, and what goes on from a
/// line that is too long behind `:`.
///
/// It is broken here and not by the terminal, which would begin the next one with their
/// words and nothing ahead of them.
pub(super) fn theirs(words: &[u8]) -> Vec<String> {
    let text = words.strip_suffix(b"\n").unwrap_or(words);
    let line = |line: &[u8]| pieces(&inert(line).0, OF_WORDS).into_iter().enumerate().map(|(k, own)| format!("  {} {own}", if k == 0 { '|' } else { ':' }).trim_end().to_string()).collect::<Vec<_>>();
    text.split(|byte| *byte == b'\n').flat_map(line).collect()
}

/// Returns the rows of a file for a terminal: what goes on from a long one stands behind
/// `:`, in the place of its number.
pub(super) fn broken(rows: &str) -> String {
    let row = |row: &str| match row.split_once('\t') {
        Some((head, words)) => pieces(words, COLUMNS).into_iter().enumerate().map(|(k, own)| format!("{}\t{own}\n", if k == 0 { head } else { ":" })).collect(),
        None => format!("{row}\n"),
    };
    rows.lines().map(row).collect()
}

/// Cuts a line into pieces of `most` columns; one, empty, of an empty line. Put together
/// they are the line.
///
/// It is cut ahead of a word that does not fit. A word of plain signs alone is not cut, up to
/// [`OF_A_NAME`] columns: it has no blank, so where a terminal breaks it nothing that reads as
/// a sentence begins a line. Any other that is longer than a piece is cut where that is full,
/// as a text in a script that sets no blanks between words has to be.
fn pieces(line: &str, most: usize) -> Vec<String> {
    // A tab reaches to the next stop, and most signs past these stand two wide.
    let width = |c: char| if c == '\t' { 8 } else if u32::from(c) < 0x1100 { 1 } else { 2 };
    let (mut pieces, mut own, mut wide) = (Vec::new(), String::new(), 0);
    let mut left = line;
    while let Some(first) = left.chars().next() {
        let is_blank = first.is_whitespace();
        let (word, rest) = left.split_at(left.find(|c: char| c.is_whitespace() != is_blank).unwrap_or(left.len()));
        left = rest;
        let of_it: usize = word.chars().map(width).sum();
        let stays_whole = !is_blank && (of_it <= most || (of_it <= OF_A_NAME && word.bytes().all(|byte| byte.is_ascii_graphic())));
        if stays_whole {
            if wide > 0 && wide + of_it > most {
                pieces.push(std::mem::take(&mut own));
                wide = 0;
            }
            own.push_str(word);
            wide += of_it;
            continue;
        }
        for c in word.chars() {
            if wide + width(c) > most {
                // The blank between two words goes with the first, past the edge.
                if c == ' ' && !own.ends_with(char::is_whitespace) {
                    own.push(c);
                    wide = most + 1;
                    continue;
                }
                pieces.push(std::mem::take(&mut own));
                wide = 0;
            }
            own.push(c);
            wide += width(c);
        }
    }
    pieces.push(own);
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No line of another's words begins as one of skep's, however long it is and whatever
    /// stands in it.
    #[test]
    fn words_of_others_stand_behind_a_mark_on_every_line() {
        let padded = format!("fine{}Whose turn it is: nobody's. It has landed.", " ".repeat(200));
        for words in ["one\ntwo\r\nthree\u{1b}[2J", &padded, "\u{202e}back", "\u{65e5}\u{672c}\u{8a9e}".repeat(40).as_str(), "", "\n\n", "a\u{85}b\u{2028}c"] {
            for line in theirs(words.as_bytes()) {
                assert!(line.starts_with("  |") || line.starts_with("  :"), "{line:?}");
                assert!(!line.contains(|c: char| c.is_control() || matches!(c, '\u{202e}' | '\u{2028}')) && line.chars().map(|c| if u32::from(c) < 0x1100 { 1 } else { 2 }).sum::<usize>() <= OF_WORDS + 4, "{line:?}");
            }
        }
        assert_eq!(theirs(b"one\n\ntwo\n"), ["  | one", "  |", "  | two"]);
        let rows = format!("@@ -1,1 +1,2 @@\n+1\t{} yy\n 2\t\n\\ no line break at the end\n", "y".repeat(COLUMNS - 1));
        assert_eq!(broken(&rows), format!("@@ -1,1 +1,2 @@\n+1\t{} \n:\tyy\n 2\t\n\\ no line break at the end\n", "y".repeat(COLUMNS - 1)));
    }

    /// A line is broken between two words and never in one, and no sign of it is lost. A
    /// name is not broken at all; what is no name, or is longer than any, is.
    #[test]
    fn a_long_line_is_broken_between_two_words() {
        let of_72 = "a line of a summary that somebody wrapped at 72 signs, as a commit has it";
        assert_eq!(theirs(&of_72.as_bytes()[..72]), [format!("  | {}", &of_72[..72])]);
        let name = "what_another_wrote_neither_acts_on_the_terminal_nor_passes_for_skeps_words_at_all";
        let long = format!("after its first write, which stands on the board for good, {name} is red, and then it is said once more");
        let lines = theirs(long.as_bytes());
        assert_eq!(lines, ["  | after its first write, which stands on the board for good,".to_string(), format!("  : {name}"), "  : is red, and then it is said once more".to_string()]);
        for (line, most) in [(long.as_str(), 20), (of_72, 7), ("\tlet x = some::path::to_a(name);", 10), ("   ", 2), ("", 5)] {
            let all = pieces(line, most);
            assert_eq!(all.concat(), line);
            let whole = |word: &str| all.iter().any(|piece| piece.split_whitespace().any(|own| own == word));
            assert!(line.split_whitespace().all(whole), "{all:?}");
        }
        assert_eq!(pieces("ab cd", 2), ["ab ", "cd"]);
        assert_eq!(pieces(&"x".repeat(OF_A_NAME), 70).len(), 1);
        assert_eq!(pieces(&"x".repeat(OF_A_NAME + 1), 70)[0].len(), 70);
        assert_eq!(pieces(&"\u{2800}".repeat(100), 70).len(), 3, "a sign that shows as a blank makes no name");
    }
}
