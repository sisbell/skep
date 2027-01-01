//! A place at which a move left an edit out of a change, as a terminal and a document have
//! it: `change update` tells it once it has moved a change (`update`), and `change mend` for
//! as long as it is not settled (`mend`), in the same words (CODE-ORGANIZATION-1127).
//!
//! **What stands of each:** why it was left out; the lines as they were before, as the change
//! has them and as the project has them, each side by whose it is; and the project's lines
//! around (CHANGE-SETS-1062, CHANGE-SETS-1063). A landing is named by the change that it brought
//! in and by who made that; who landed it stands behind. Behind them, where it is told again, what
//! became of it since ([`Since`]).
//!
//! **How much.** Of a text with more lines than [`MOST_LINES`], and of a line of more bytes
//! than [`MOST_BYTES`], a part is shown and the rest is said to be left out. A document has
//! all of it.

use serde_json::{json, Value};
use skep_client::change::document::{Kind, Place};
use skep_client::change::update::again::{Again, Since};
use skep_client::change::update::{title_of, ActOn, Brought, Row, Shown};
use skep_client::change::Kept;
use skep_client::publication::StoredIspan;
use skep_client::tree::plan::said::clock;
use skep_client::tree::read::{Act, Reader};

use super::reading::{inert, joined, named, text_or_hex, Reading};

/// How many lines of one text are shown, and how many bytes of one line.
const MOST_LINES: usize = 40;
const MOST_BYTES: usize = 400;

/// Returns `1 edit` or `3 edits`.
pub(super) fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Returns what an act of the project's was, as a sentence names it.
pub(super) fn act_said(act: &ActOn) -> String {
    let what = match (&act.act, &act.unread) {
        (_, Some(fault)) => format!("an act that is not known, since the statement of its record {fault}"),
        (Some(Act::FirstImport), _) => "the project's import".to_string(),
        (Some(Act::Commit), _) => "a git commit that was brought in".to_string(),
        (Some(Act::Reimport), _) => "a re-import".to_string(),
        (Some(Act::Import), _) => "an import of files into the project".to_string(),
        (Some(Act::Undo), _) => "an undo (the why that its record may give is not read by this build)".to_string(),
        (Some(Act::ForwardWrite), _) => "an earlier state written once more".to_string(),
        (Some(Act::Landing), _) => "the landing of a change".to_string(),
        (Some(Act::Other(name)), _) => format!("an act that this build does not know, {}", named(name.as_bytes())),
        (None, None) => "an act that its record does not name".to_string(),
    };
    let when = act.time.map(|time| format!(", on {}", clock(time))).unwrap_or_default();
    let only = if act.only_took_out { "; it only took lines out here" } else { "" };
    match &act.brought {
        Some(Ok(Brought { seal, title, maker, .. })) => format!("the change \"{}\", made by the account {maker} and sealed as {seal}; the account {} landed it{when}, which gave the state {}{only}", inert(title).0, act.account, act.state),
        Some(Err(why)) => format!("{what} (whose change it was, and so who wrote the lines, is not known, for {why}), by the account {}{when}, which gave the state {}{only}", act.account, act.state),
        None => format!("{what}, made by the account {}{when}, which gave the state {}{only}", act.account, act.state),
    }
}

pub(super) fn act_word(act: &ActOn) -> Value {
    let word = match &act.act {
        None => Value::Null,
        Some(Act::FirstImport) => json!("first_import"),
        Some(Act::Commit) => json!("commit"),
        Some(Act::Reimport) => json!("reimport"),
        Some(Act::Import) => json!("import"),
        Some(Act::Undo) => json!("undo"),
        Some(Act::ForwardWrite) => json!("forward_write"),
        Some(Act::Landing) => json!("landing"),
        Some(Act::Other(name)) => json!(name),
    };
    let mut fact = json!({"act": word, "account": act.account, "state": act.state, "position": act.at, "time": act.time, "unread": act.unread, "only_took_out": act.only_took_out});
    match &act.brought {
        Some(Ok(Brought { seal, edition, title, maker })) => fact["change"] = json!({"seal": seal, "page": edition, "title": text_or_hex("title", title).1, "account": maker}),
        Some(Err(why)) => (fact["change"], fact["change_not_known"]) = (Value::Null, json!(why)),
        None => {}
    }
    // What this build does not tell is no silence of the record's.
    if act.act == Some(Act::Undo) {
        fact["why"] = json!("not_read");
    }
    fact
}

/// Whose the change's side is.
pub(super) struct Whose {
    title: Result<Option<Vec<u8>>, String>,
    account: String,
}

impl Whose {
    /// Reads whose the change `kept` of `account` is.
    pub(super) fn of(reader: &Reader<'_>, kept: &Kept, account: &str) -> Whose {
        Whose { title: title_of(reader, kept).map_err(|refusal| refusal.to_string()), account: account.to_string() }
    }

    /// Returns it as a sentence names it: by its title, with the account.
    pub(super) fn said(&self) -> String {
        let title = match &self.title {
            Ok(Some(title)) => format!("\"{}\"", inert(title).0),
            Ok(None) => "whose title is not there".to_string(),
            Err(why) => format!("whose title was not read ({why})"),
        };
        format!("{title}, made by the account {}", self.account)
    }

    /// Returns it as a document has it.
    pub(super) fn fact(&self, change: &str) -> Value {
        json!({"change": change, "title": self.title.as_ref().ok().and_then(Option::as_deref).map(|title| text_or_hex("title", title).1), "account": self.account})
    }
}

/// Returns rows as they are printed, `sign` ahead of each, and what is said where they are
/// not shown whole or not as they stand.
pub(super) fn drawn(sign: char, rows: &[Row]) -> String {
    let mut text = String::new();
    let shown = if rows.len() > MOST_LINES { MOST_LINES / 2 } else { rows.len() };
    let mut one = |row: &Row| {
        let line = row.words.strip_suffix(b"\n").unwrap_or(&row.words);
        let mut cut = line.len().min(MOST_BYTES);
        // No sign is cut in the middle.
        while cut < line.len() && cut > MOST_BYTES - 4 && line[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        let (words, _) = inert(&line[..cut]);
        let rest = if cut < line.len() { format!(" [cut here: the line has {} bytes, and `--json` gives it whole]", line.len()) } else { String::new() };
        let end = if row.words.ends_with(b"\n") { "" } else { " [no line end]" };
        let number = row.number.map(|number| number.to_string()).unwrap_or_default();
        text += &format!("    {sign}{number:>6}\t{words}{rest}{end}\n");
    };
    rows[..shown].iter().for_each(&mut one);
    if rows.len() > MOST_LINES {
        one_left_out(&mut text, rows.len() - 2 * shown);
        rows[rows.len() - shown..].iter().for_each(|row| {
            text += &drawn(sign, std::slice::from_ref(row));
        });
    }
    text
}

fn one_left_out(text: &mut String, count: usize) {
    *text += &format!("     [{count} lines more stand between, which are left out here: `--json` gives them]\n");
}

/// Returns `line 3` or `lines 3 to 5`.
fn span((from, to): (u64, u64)) -> String {
    if from == to { format!("line {from}") } else { format!("lines {from} to {to}") }
}

/// Returns why a place was left out, as a sentence.
fn why_of(shown: &Shown) -> String {
    let each = || shown.stands.iter().map(|lines| span(*lines)).collect::<Vec<_>>().join("; ");
    match shown.place.kind {
        Kind::Met => format!("Left out since both sides met here: the project altered these lines too, or a line beside them.{}", if shown.is_equal { " Both sides have the very same words here now. They are two copies all the same, and neither was taken for the other: the file has the project's." } else { "" }),
        Kind::Twice => format!("Left out since the lines that were edited stand at {} places of the file by now, with the same lines around them: {}. They are copies of one another, by their addresses, so nothing tells at which of them the edit was made.", shown.stands.len(), each()),
        Kind::OneLeft => format!("Left out since the lines that were edited stood at {} places of the file before, copies of one another, and one of those is left by now: nothing tells whether that is the one that was edited.", shown.place.copy.1.max(2)),
    }
}

/// Returns the place that is number `n` of `of` as it is printed, `since` being what became
/// of it where it is told again.
pub(super) fn placed(reading: &Reading, (n, of): (usize, usize), shown: &Shown, whose: &Whose, since: Option<(&Since, &[Row])>) -> String {
    let name = named(reading.typed(&shown.path).as_bytes());
    let Shown { before, change, project, around: (above, below), .. } = shown;
    let mut text = format!("\nplace {n} of {of}: {name}, from line {} on, as the file is now\n  {}\n", shown.now_at, why_of(shown));
    if shown.place.copy.1 > 1 {
        text += &format!("  These lines stood in the file {} times before, copies of one another. Meant is the one that is number {}, counted from the file's start.\n", shown.place.copy.1, shown.place.copy.0);
    }
    text += &format!("  before, in the state {}:\n", shown.place.state);
    text += &if before.is_empty() { "    nothing stood here: the two lines around stood side by side\n".to_string() } else { drawn(' ', before) };
    text += &format!("  the change's side: this change, {}:\n", whose.said());
    text += &if change.is_empty() { "    it took these lines out, and put nothing in their place\n".to_string() } else { drawn('+', change) };
    if change.iter().any(|row| row.number.is_none()) {
        text += "    (they have no number here: no text of the file with them in it is to be had, and they were read at their addresses)\n";
    }
    if !change.is_empty() && change.iter().map(|row| &row.words).eq(before.iter().map(|row| &row.words)) {
        text += "    (they read as before, and were typed again: they are new words)\n";
    }
    text += &format!("  the project's side{}{}:\n", if since.is_none_or(|(since, _)| *since == Since::AsLeft) { ", which the file has now" } else { "" }, if shown.acts.is_empty() { ", by an act that this build does not find among the project's states".to_string() } else { format!(", by {}", shown.acts.iter().map(act_said).collect::<Vec<_>>().join("; then by ")) });
    text += &if project.is_empty() { "    it took these lines out, and put nothing in their place\n".to_string() } else { drawn('=', project) };
    if let Some((first, count)) = shown.elsewhere {
        text += &format!("    {} of the lines that stood here {} elsewhere in the project's file, from its line {first} on\n", count, if count == 1 { "stands" } else { "stand" });
    }
    if shown.went_along > 0 {
        text += &format!("    {} more of the change's edits {} among its lines above, and went along: {} in the file, at the place that those lines have now\n", shown.went_along, if shown.went_along == 1 { "is" } else { "are" }, if shown.went_along == 1 { "it is" } else { "they are" });
    }
    text += "  the lines around, in the project's file:\n";
    text += &if above.is_empty() { "    above: the file begins here\n".to_string() } else { drawn(' ', above) };
    text += "     …\n";
    text += &if below.is_empty() { "    below: the file ends here\n".to_string() } else { drawn(' ', below) };
    if let Some((since, now)) = since {
        text += &became(since, now);
    }
    text
}

/// Returns what became of a place since the move, as it is printed.
fn became(since: &Since, now: &[Row]) -> String {
    let rows = if now.is_empty() { "    nothing: the lines around stand side by side\n".to_string() } else { drawn(' ', now) };
    match since {
        Since::AsLeft => "  since the move: nothing was edited here, so the edit that was left out is not in the change\n".to_string(),
        Since::Edited => format!("  since the move: edited here. The file has here now, in the change:\n{rows}"),
        Since::Beside => format!("  since the move: the project's lines stand here still, and a line right beside them was edited. The file has here now, in the change:\n{rows}"),
        Since::NotTold(why) => format!("  since the move: whether the file was edited here is not known, for {why}\n"),
    }
}

/// Returns a place that is told again, as it is printed.
pub(super) fn placed_again(reading: &Reading, at: (usize, usize), again: &Again, whose: &Whose) -> String {
    match &again.shown {
        Ok(shown) => placed(reading, at, shown, whose, Some((&again.since, &again.now))),
        Err(why) => format!("\nplace {} of {}: {}\n  Its lines cannot be shown here, for {why}. The older draft {} is what held the edit.\n", at.0, at.1, named(reading.typed(&again.path).as_bytes()), again.place.draft),
    }
}

/// Returns a place that the word of its maker has settled, as it is printed: whether the
/// file was edited there since, or the edit is dropped by that word (CHANGE-SETS-1429).
pub(super) fn settled(reading: &Reading, (n, of): (usize, usize), again: &Again) -> String {
    let name = named(reading.typed(&again.path).as_bytes());
    let line = again.shown.as_ref().map(|shown| format!(", from line {} on", shown.now_at)).unwrap_or_default();
    let opens = format!("\nplace {n} of {of}: {name}{line}\n");
    let change = match &again.shown {
        Ok(shown) if shown.change.is_empty() => "    it took lines out, and put nothing in their place:\n".to_string() + &drawn('-', &shown.before),
        Ok(shown) => drawn('+', &shown.change),
        Err(why) => format!("    not shown, for {why}\n"),
    };
    let has = if again.now.is_empty() { "    nothing: the lines around stand side by side\n".to_string() } else { drawn(' ', &again.now) };
    let left_out = format!("  the edit that the move left out:\n{change}");
    opens + &match &again.since {
        Since::AsLeft => format!("  DROPPED: the file was not edited here since the move, and holds what the project has. The edit that was left out is gone from the change.\n{left_out}  the file has here:\n{has}"),
        Since::Edited => format!("  edited here since the move, so the file stands as you made it. The edit that was left out counts as made again, or as dropped where these lines have it not.\n{left_out}  the file has here:\n{has}"),
        Since::Beside => format!("  the project's lines stand here still, and a line right beside them was edited since the move. Where that is not the edit made again, the edit is DROPPED.\n{left_out}  the file has here:\n{has}"),
        Since::NotTold(why) => format!("  whether the file was edited here since the move is not known, for {why}. Where it was not, the edit is DROPPED.\n{left_out}"),
    }
}

/// Returns the addresses of a place as a document gives them.
pub(super) fn addresses(place: &Place) -> Value {
    let spans = |spans: &[StoredIspan]| spans.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<Value>>();
    json!({"before": spans(&place.before), "change": spans(&place.change), "project": spans(&place.project), "above": place.above.as_deref().map(spans), "below": place.below.as_deref().map(spans)})
}

/// Returns lines as a document has them.
pub(super) fn rows(rows: &[Row]) -> Vec<Value> {
    let row = |row: &Row| {
        let (member, text) = text_or_hex("text", &row.words);
        json!({"number": row.number, member: text})
    };
    rows.iter().map(row).collect()
}

/// Returns a place as a document has it.
pub(super) fn place_fact(shown: &Shown) -> Value {
    let Place { file, kind, state, draft, copy: (which, of), .. } = &shown.place;
    json!({
        "path": shown.path, "document": file, "kind": kind.word(), "why": why_of(shown), "edits": shown.edits, "now_at": shown.now_at,
        "over": state, "older_draft": draft, "copy": which, "copies": of,
        "before": rows(&shown.before), "change": rows(&shown.change), "project": rows(&shown.project), "above": rows(&shown.around.0), "below": rows(&shown.around.1),
        "stands_at": shown.stands, "equal": shown.is_equal, "elsewhere": shown.elsewhere, "went_along": shown.went_along,
        "acts": shown.acts.iter().map(act_word).collect::<Vec<_>>(), "addresses": addresses(&shown.place),
    })
}

/// Returns a place that is told again as a document has it: the members of [`place_fact`],
/// and `since`, `now` and `is_dropped`, which is null where that is the maker's to say.
pub(super) fn again_fact(again: &Again) -> Value {
    let own = match &again.shown {
        Ok(shown) => place_fact(shown),
        Err(why) => json!({"path": again.path, "document": again.place.file, "kind": again.place.kind.word(), "over": again.place.state, "older_draft": again.place.draft, "not_shown": why, "addresses": addresses(&again.place)}),
    };
    let (since, why) = match &again.since {
        Since::AsLeft => ("not_edited", None),
        Since::Edited => ("edited", None),
        Since::Beside => ("edited_beside", None),
        Since::NotTold(why) => ("not_known", Some(why)),
    };
    let is_dropped = match again.since {
        Since::AsLeft => json!(true),
        _ => Value::Null,
    };
    joined(own, json!({"since": since, "since_not_known": why, "now": rows(&again.now), "is_dropped": is_dropped}))
}
