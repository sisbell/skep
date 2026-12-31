//! `skep change update`, over `skep_client::change::update`: a change moved to the newest
//! state of its project (SOURCE-CLIENT-1601).
//!
//! **Which change.** The one that `--change` names, else the one of the folder that the
//! line is typed in, by the rules of `in_change`. It is the caller's own.
//!
//! **What it answers first** where something was left out (CHANGE-SETS-1135): why, then
//! each place, and only then the rest. Of each it gives the lines as they stood before, as
//! the change has them and as the project has them, each side by whose it is, and the lines
//! around (CHANGE-SETS-1062, CHANGE-SETS-1063). It ends 3 then, `stopped`
//! (CHANGE-SETS-1057), since the change is not whole; the place is told again by every
//! answer about the change (`change::back`).
//!
//! **What follows is said each time**, also where nothing was to be moved
//! (CHANGE-SETS-1426, CHANGE-SETS-1427): that nothing went into the project, what becomes
//! of an older seal, what a folder still shows, that nobody looked for lines in another
//! file, the line that takes the move back, and what comes next.
//!
//! **What it cannot move it names**, all of it, and writes nothing.
//!
//! **What it prints.** On stdout a sentence that names the change and both states; beneath
//! it each place, and then a row for each file. On stderr the rest. Of a text with more
//! lines than [`MOST_LINES`], and of a line of more bytes than [`MOST_BYTES`], a part is
//! shown and the rest is said to be left out; with `--json`, one document, all of it is
//! there. Its `outcome` is `moved`, `stopped` or `there`.

use serde_json::{json, Value};
use skep_client::change::back::{way_back, Back};
use skep_client::change::document::{Kind, Place};
use skep_client::change::update::{seal_of, title_of, update, ActOn, Came, Cause, Moved, NotMoved, Row, Seal, Shown, Why};
use skep_client::change::{self, Kept, Unwritten};
use skep_client::publication::StoredIspan;
use skep_client::tree::plan::said::clock;
use skep_client::tree::read::{Act, Reader, Refusal};

use super::in_change::{asked, exports, find, none, of_the_folder, unknown, In};
use super::reading::{a_tree, document_text, inert, joined, named, prints, text_or_hex, On, Reading, Unread};
use super::texting::Under;
use super::{clipped, talk};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep change update";

/// What a line that failed did not do.
const UNDONE: &str = "the change was not moved";

/// What is said beneath a refusal.
const NOTHING: &str = "Nothing was written.";

/// How many lines of one text are shown, and how many bytes of one line.
const MOST_LINES: usize = 40;
const MOST_BYTES: usize = 400;

/// That nobody looked further than the file.
const NOT_LOOKED: &str = "This build did not look whether lines were moved to another file. An edit of lines that were counts as one that met, at the place that they left.";

/// Moves a change to the newest state of its project.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; no change named, exit 2, and no key; what [`find`] gives; one that is not whole;
/// what stops the move; what became of the writes; and, where something was left out, that.
pub(super) fn updates(c: &CommandLine) -> Result<(), Unread> {
    let of_others = ["-m", "--for", "--yes", "--keep", "--anew", "--as-of"].into_iter().find(|flag| c.value(flag).is_some()).or_else(|| c.switch("--hidden").then_some("--hidden"));
    if let Some(flag) = of_others {
        return Err(Usage(format!("`{flag}` is nothing that `{FORM}` has a use for: it moves the whole change to the project's newest state, and takes `--change <change>`, and no more in a folder of it")).into());
    }
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let change = asked(c)?;
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?.ok_or_else(|| none(&reading, "what is moved is one"))?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let made = moves(c, &reading, &under, &change);
    under.close();
    made.map_err(|unread| unread.knowing(json!({"change": change})).after(&reading.said))
}

fn moves(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str) -> Result<(), Unread> {
    let looks = || under.with(|session| find(reading, &mut Reader::new(reading.board(), Some(session.token())), session.account(), change, true));
    let within = looks().map_err(|unread| unread.also([&NOTHING.to_string()]))?;
    if !within.is_whole() {
        return Err(not_whole(reading, &within));
    }
    let came = under.with(|session| update(reading.board(), session.token(), change));
    match came {
        Ok(Came::There(kept)) => tells(c, reading, under, &kept, None, looks().ok()),
        Ok(Came::Moved(moved)) => tells(c, reading, under, &moved.kept, Some(&moved), looks().ok()),
        Err(NotMoved { why: Why::NotWhole(_), .. }) => Err(looks().map_or_else(|unread| unread, |within| if within.is_whole() { moving(change) } else { not_whole(reading, &within) })),
        Err(no) => Err(not_moved(reading, under, &within, no)),
    }
}

// ── one that is not moved ─────────────────────────────────────────────────

/// Returns the refusal of a change that is not whole (CODE-ORGANIZATION-1127).
fn not_whole(reading: &Reading, within: &In) -> Unread {
    let there = if within.later.is_none() { " It is over the project's newest state already, so once it is whole there is nothing to move." } else { "" };
    Unread::refused(format!("a change is moved only while it is whole, so the change {} stays where it is, over the state {}.{there} {NOTHING}", within.change(), within.state())).also(&within.not_whole(reading)).knowing(joined(within.facts(reading, None), json!({"is": "not_whole"})))
}

fn moving(change: &str) -> Unread {
    Unread::refused(format!("other runs wrote in the change {change}, or in its project, as often as it was tried, so the change stays where it is. The same line can be typed again.")).knowing(json!({"is": "moving"}))
}

/// Returns how a line ends that did not move the change, or of which that is not known.
fn not_moved(reading: &Reading, under: &Under<'_>, within: &In, NotMoved { why, wrote }: NotMoved) -> Unread {
    let (change, over) = (within.change(), within.state());
    let left = if wrote { " What was written before is private drafts that nothing names: they are no part of the change." } else { " Nothing was written." };
    let stays = format!("The change {change} stands where it was, over the state {over}.{left}");
    let again = "The same line can be typed again.";
    let end = match why {
        Why::NotWhole(_) | Why::Moving => moving(change),
        Why::Unread(change::Unread::Unknown(fault)) => unknown(change, &fault).also([&stays]),
        Why::Unread(change::Unread::Refused(refusal)) => under.with(|session| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal)).also([&stays]),
        Why::Stops { over, to, causes } => stops(reading, within, &over, &to, &causes),
        Why::NotKnown { to, why } => Unread::not_known(format!(
            "whether the change {change} is moved to the state {to} is not known: no answer says it ({why}). It is over that one by now or, as before, over {over}, whole either way or with each place named that was left out: nothing of it is lost. Nothing went into the project. {again} It moves the change where that was not done, and else says that it is, with the line that takes it back."
        ))
        .knowing(json!({"outcome": "not_known", "to": to})),
        Why::Unwritten(Unwritten::Refused(rejection, _)) => Unread::by_the_board(format!("the board refused a write ({}{}). {stays} {again}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
        Why::Unwritten(Unwritten::Unknown(why)) => Unread::not_known(format!("no answer came to a write ahead of the one that moves the change ({why}). The change {change} stands where it was, over the state {over}. What that write may have left is a private draft that nothing names. {again}")).knowing(json!({"outcome": "not_moved"})),
        Why::Unwritten(Unwritten::Failed(halt)) => reading.no_answer(halt).also([&stays]),
        Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("the board ended the session meanwhile. {stays} {again}")),
    };
    end.knowing(json!({"state": {"address": over}}))
}

/// Returns the refusal of a change that something stands in the way of, each cause named.
fn stops(reading: &Reading, within: &In, over: &str, to: &str, causes: &[Cause]) -> Unread {
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let one = |cause: &Cause| match cause {
        Cause::Gone { file, path, another: None } => format!("{} is gone: the newest state has no such file any more (its document is {file}), and nothing stands at its path. What is to become of the change's edits in it this build cannot ask.", typed(path)),
        Cause::Gone { file, path, another: Some(other) } => format!("{} is gone: the newest state has another file at that path, {other}, and not the one that the change edits, {file}. An edit of the one is none of the other.", typed(path)),
        Cause::Renamed { file, path, now } => format!("{} is called {} in the newest state (its document is {file}). An edit is not carried along to a new name by this build.", typed(path), typed(now)),
        Cause::NotLaid { path, why, .. } => format!("{} cannot be laid over the newest state: {why}.", typed(path)),
        Cause::Landed { state, seal } => format!("a seal of this change has landed already: the state {state} was made by the landing of {seal}. What of the change is in the project by that and what is not this build does not tell apart."),
        Cause::NotTold { state, why } => format!("whether a seal of this change has landed is not known, for of the state {state} {why}."),
        Cause::Follows { branch } => format!("the project follows the branch {} of a git repository by now, so its files are git's to write, and a change that was moved there could never go into it.", named(branch)),
    };
    let word = |cause: &Cause| match cause {
        Cause::Gone { file, path, another } => json!({"is": "gone", "path": path, "document": file, "another": another}),
        Cause::Renamed { file, path, now } => json!({"is": "renamed", "path": path, "now": now, "document": file}),
        Cause::NotLaid { file, path, why } => json!({"is": "not_laid", "path": path, "document": file, "why": why}),
        Cause::Landed { state, seal } => json!({"is": "landed", "state": state, "seal": seal}),
        Cause::NotTold { state, why } => json!({"is": "landing_not_known", "state": state, "why": why}),
        Cause::Follows { branch } => json!({"is": "follows_a_branch", "branch": String::from_utf8_lossy(branch)}),
    };
    let each: Vec<String> = causes.iter().map(|cause| format!("- {}", one(cause))).collect();
    let (shows, edits) = (within.line(reading, "diff", "", ""), within.line(reading, "edit-text", "<path>", " --old <words> --new <words>"));
    let stays = format!("{NOTHING} The change is whole where it was, over the state {over}, and can be worked on there: `{shows}` shows what it did, and `{edits}` edits a file in it.");
    Unread::refused(format!("the change {} was not moved to the newest state of its project, {to}, since this build cannot move all of it:", within.change()))
        .also(&each)
        .also([&stays])
        .knowing(json!({"is": "stopped_by", "to": to, "causes": causes.iter().map(word).collect::<Vec<_>>()}))
}

// ── a place that was left out ─────────────────────────────────────────────

/// Returns what an act of the project's was, as a sentence names it.
fn act_said(act: &ActOn) -> String {
    let what = match (&act.act, &act.unread) {
        (_, Some(fault)) => format!("an act that is not known, since the statement of its record {fault}"),
        (Some(Act::FirstImport), _) => "the project's import".to_string(),
        (Some(Act::Commit), _) => "a git commit that was brought in".to_string(),
        (Some(Act::Reimport), _) => "a re-import".to_string(),
        (Some(Act::Import), _) => "an import of files into the project".to_string(),
        (Some(Act::Undo), _) => "an undo (the why that its record may give is not read by this build)".to_string(),
        (Some(Act::ForwardWrite), _) => "an earlier state written once more".to_string(),
        (Some(Act::Landing), _) => "the landing of a change (whose change it was, and so who wrote the lines, is not read by this build)".to_string(),
        (Some(Act::Other(name)), _) => format!("an act that this build does not know, {}", named(name.as_bytes())),
        (None, None) => "an act that its record does not name".to_string(),
    };
    let when = act.time.map(|time| format!(", on {}", clock(time))).unwrap_or_default();
    format!("{what}, made by the account {}{when}, which gave the state {}{}", act.account, act.state, if act.only_took_out { "; it only took lines out here" } else { "" })
}

fn act_word(act: &ActOn) -> Value {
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
    // What this build does not tell is no silence of the record's.
    if act.act == Some(Act::Undo) {
        fact["why"] = json!("not_read");
    }
    fact
}

/// Whose the change's side is.
struct Whose {
    title: Result<Option<Vec<u8>>, String>,
    account: String,
}

/// Returns rows as they are printed, `sign` ahead of each, and what is said where they are
/// not shown whole or not as they stand.
fn drawn(sign: char, rows: &[Row]) -> String {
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
        text += &format!("    {sign}{:>6}\t{words}{rest}{end}\n", row.number);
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

/// Returns a place as it is printed.
fn placed(reading: &Reading, n: usize, of: usize, shown: &Shown, whose: &Whose) -> String {
    let name = named(reading.typed(&shown.path).as_bytes());
    let Shown { before, change, project, around: (above, below), .. } = shown;
    let mut text = format!("\nplace {n} of {of}: {name}, from line {} on, as the file is now\n  {}\n", shown.now_at, why_of(shown));
    if shown.place.copy.1 > 1 {
        text += &format!("  These lines stood in the file {} times before, copies of one another. Meant is the one that is number {}, counted from the file's start.\n", shown.place.copy.1, shown.place.copy.0);
    }
    text += &format!("  before, in the state {}:\n", shown.place.state);
    text += &if before.is_empty() { "    nothing stood here: the two lines around stood side by side\n".to_string() } else { drawn(' ', before) };
    let title = match &whose.title {
        Ok(Some(title)) => format!("\"{}\"", inert(title).0),
        Ok(None) => "whose title is not there".to_string(),
        Err(why) => format!("whose title was not read ({why})"),
    };
    text += &format!("  the change's side: this change, {title}, made by the account {}:\n", whose.account);
    text += &if change.is_empty() { "    it took these lines out, and put nothing in their place\n".to_string() } else { drawn('+', change) };
    if !change.is_empty() && change.iter().map(|row| &row.words).eq(before.iter().map(|row| &row.words)) {
        text += "    (they read as before, and were typed again: they are new words)\n";
    }
    text += &format!("  the project's side, which the file has now{}:\n", if shown.acts.is_empty() { ", by an act that this build does not find among the project's states".to_string() } else { format!(", by {}", shown.acts.iter().map(act_said).collect::<Vec<_>>().join("; then by ")) });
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
    text
}

/// Returns the addresses of a place as a document gives them.
pub(super) fn addresses(place: &Place) -> Value {
    let spans = |spans: &[StoredIspan]| spans.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<Value>>();
    json!({"before": spans(&place.before), "change": spans(&place.change), "project": spans(&place.project), "above": place.above.as_deref().map(spans), "below": place.below.as_deref().map(spans)})
}

fn place_fact(shown: &Shown) -> Value {
    let rows = |rows: &[Row]| {
        let row = |row: &Row| {
            let (member, text) = text_or_hex("text", &row.words);
            json!({"number": row.number, member: text})
        };
        rows.iter().map(row).collect::<Vec<Value>>()
    };
    let Place { file, kind, state, draft, copy: (which, of), .. } = &shown.place;
    json!({
        "path": shown.path, "document": file, "kind": kind.word(), "why": why_of(shown), "edits": shown.edits, "now_at": shown.now_at,
        "over": state, "older_draft": draft, "copy": which, "copies": of,
        "before": rows(&shown.before), "change": rows(&shown.change), "project": rows(&shown.project), "above": rows(&shown.around.0), "below": rows(&shown.around.1),
        "stands_at": shown.stands, "equal": shown.is_equal, "elsewhere": shown.elsewhere, "went_along": shown.went_along,
        "acts": shown.acts.iter().map(act_word).collect::<Vec<_>>(), "addresses": addresses(&shown.place),
    })
}

// ── what is told ──────────────────────────────────────────────────────────

/// Returns `1 edit` or `3 edits`.
fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What stands beside a change once it is where it was to go.
struct Beside {
    whose: Whose,
    /// The change's newest seal; `None` where it has none.
    seal: Result<Option<Seal>, String>,
    /// The way back from the last move, where there is one that is open.
    back: Option<Back>,
    /// Why whether there is one was not read, where it was not.
    back_not_read: Option<String>,
}

fn beside(reading: &Reading, under: &Under<'_>, kept: &Kept, moved: Option<&Moved>) -> Beside {
    under.with(|session| {
        let reader = Reader::new(reading.board(), Some(session.token()));
        let unread = |refusal: Refusal| refusal.to_string();
        // As every later answer gives it; and by the move's own word where that is not read.
        let (back, back_not_read) = match (way_back(&reader, kept), moved) {
            (Ok(back), _) => (back.ok(), None),
            (Err(_), Some(moved)) => (moved.at.map(|at| Back { at: moved.before, as_of: at, state: moved.from.clone() }), None),
            (Err(refusal), None) => (None, Some(unread(refusal))),
        };
        Beside { whose: Whose { title: title_of(&reader, kept).map_err(unread), account: session.account().to_string() }, seal: seal_of(&reader, kept).map_err(unread), back, back_not_read }
    })
}

/// Says what becomes of an older seal (CHANGE-SETS-1426).
fn of_the_seal(kept: &Kept, seal: &Result<Option<Seal>, String>, is_moved: bool) -> String {
    let state = &kept.document().state;
    match seal {
        Ok(None) => "The change was never handed in, so it has no seal that stays behind.".to_string(),
        Ok(Some(Seal { version, state: Some(over) })) if over == state => format!("The last seal of the change, {version}, is over this very state and stays as it was. What was edited since is in no seal."),
        Ok(Some(Seal { version, state: over })) => format!(
            "The last seal of the change, {version}, stays as it was, over {}, and nothing of it was moved. {} can land only by a new seal, with a new yes to it.",
            over.as_ref().map_or_else(|| "an older state".to_string(), |over| format!("the older state {over}")),
            if is_moved { "What was moved now" } else { "The change as it is now" }
        ),
        Err(why) => format!("Whether the change has an older seal was not read ({why}). Where it has one, that stays as it was, over its own state, and the change as it is now can land only by a new seal, with a new yes to it."),
    }
}

/// Says what a folder shows (CHANGE-SETS-1427).
fn of_a_folder(reading: &Reading, kept: &Kept, from: Option<&str>, left_out: bool) -> String {
    let (change, state, line) = (kept.address(), &kept.document().state, exports(reading, kept.address()));
    let once = if left_out { ", once the change is whole" } else { "" };
    let with = if left_out { ", with each edit that was left out" } else { "" };
    let config = reading.inside.as_ref().map(|inside| &inside.config).filter(|config| config.in_change() == Some(change));
    match (config.and_then(|config| config.base.as_ref()), from) {
        (Some(base), _) if base.snapshot != *state => format!("This folder was not touched. It still shows the change over the older state {}{with}, so what is tested here is not the change as it is now. `{line}` brings it to the newer one{once}. So it is with any other folder that the change was written to.", base.snapshot),
        (Some(_), None) => format!("This folder shows the change over that state, by its record. Another one that the change was written to before a move may show an older one still: `{line}`, typed there, brings it to the newer."),
        (_, Some(from)) => format!("A folder that the change was written to was not touched. It still shows it over the older state {from}{with}, so what is tested there is not the change as it is now. `{line}`, typed in that folder, brings it to the newer one{once}."),
        (_, None) => format!("A folder that the change was written to before it was moved may still show it over an older state. `{line}`, typed in that folder, brings it to this one."),
    }
}

/// Says how the last move is taken back.
fn of_the_way_back(change: &str, back: &Back, reading: &Reading) -> String {
    format!("To take the whole move back: `{}`. The change is then over {} again, as it was. The line works from any folder, but only while nothing was edited in the change since the move, and only as long as the board keeps the older state.", back.line(change, &reading.settings), back.state)
}

/// Tells a change that was moved, or that was there already where `moved` is `None`.
/// `within` is the change as it was found once more.
///
/// # Errors
///
/// Where something was left out, or an edit was made meanwhile that is not in the change:
/// the change is moved all the same, and that is said. And where whoever reads the output
/// takes no more of it.
fn tells(c: &CommandLine, reading: &Reading, under: &Under<'_>, kept: &Kept, moved: Option<&Moved>, within: Option<In>) -> Result<(), Unread> {
    let Beside { whose, seal, back, back_not_read } = beside(reading, under, kept, moved);
    let (change, state) = (kept.address(), &kept.document().state);
    let tree = kept.tree().unwrap_or_default();
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let places = moved.map(|moved| moved.places.as_slice()).unwrap_or_default();
    let edits: usize = places.iter().map(|place| place.edits).sum();
    let strays = moved.map(|moved| moved.strays.as_slice()).unwrap_or_default();
    let later = within.as_ref().and_then(|within| within.later.as_ref()).map(|later| &later.acted.snapshot);

    let mut text = match moved {
        None => format!("change {change} of the project {tree}: nothing to move, it is over the state {state}, the project's newest when this was asked. Nothing was written, and nothing went into the project.\n"),
        Some(moved) if places.is_empty() => format!(
            "change {change} of the project {tree}: moved from the state {} to {state}, with every edit{}. Nothing went into the project.\n",
            moved.from,
            if strays.is_empty() { "" } else { " that it had, but NOT with one that another run made in an older draft meanwhile" }
        ),
        Some(moved) => format!(
            "change {change} of the project {tree}: moved from the state {} to {state}, but {} left out of it at {}, so the change is NOT whole.\nWhy: the project had altered the same lines, or one right beside them, or has them more than once. No rule puts two such sides together, so somebody has to look at both. In the file stand the project's lines there, and no mark. Nothing went into the project, and nothing of the change is lost.\n",
            moved.from,
            if edits == 1 { "1 edit was".to_string() } else { format!("{edits} edits were") },
            counted(places.len(), "place", "places")
        ),
    };
    places.iter().enumerate().for_each(|(k, shown)| text += &placed(reading, k + 1, places.len(), shown, &whose));
    if let Some(moved) = moved {
        text += if places.is_empty() { "" } else { "\nall files of the change:\n" };
        for file in &moved.files {
            let what = match (file.is_altered, file.along, file.left_out) {
                (false, ..) => "as it was, since the project has not altered it".to_string(),
                (true, 0, 0) => "the project's newer version; the change had no edit in it that was still to be carried".to_string(),
                (true, along, 0) => format!("{} over the project's newer version", counted(along, "edit went along", "edits went along")),
                (true, along, left) => format!("{} over the project's newer version, {} left out", counted(along, "edit went along", "edits went along"), left),
            };
            text += &format!("  {}: {what}\n", typed(&file.path));
        }
    }

    let mut said = Vec::new();
    for (path, draft) in strays {
        said.push(format!("Another run wrote in the older draft of {} while this one was at work, behind its last look: what it put there is in {draft} and NOT in the change. Type that edit again, in the change, or take the move back first.", typed(path)));
    }
    said.extend(moved.and_then(|moved| moved.not_looked.as_ref()).map(|why| format!("Whether another run wrote in an older draft meanwhile was not read ({why}). A run that did says so itself.")));
    if places.is_empty() {
        said.push(format!("The change is private, as before, and the project {tree} stays as it is, for everybody. This build lands no change."));
    } else {
        said.extend(match &back {
            Some(back) => [of_the_way_back(change, back, reading), "In this build that is the one way on, since no command of it settles a place that was left out; an edit of any file in the change closes it.".to_string()].to_vec(),
            None => vec!["The line that would take the move back is not known here, since another run has written in the change by now. No command of this build settles a place that was left out.".to_string()],
        });
        let mut older: Vec<(&str, &str)> = places.iter().map(|shown| (shown.path.as_str(), shown.place.draft.as_str())).collect();
        older.dedup();
        let each: Vec<String> = older.iter().map(|(path, draft)| format!("`skep read-lines {draft}{}` shows {}", reading.settings.words(), typed(path))).collect();
        said.push(format!("What was left out stands in the older draft still, private as before: {}. The change's own document keeps each place, by addresses.", each.join(", ")));
        said.push("While it is not settled the change is neither written out, moved nor sealed.".to_string());
    }
    said.push(of_the_seal(kept, &seal, moved.is_some()));
    said.push(of_a_folder(reading, kept, moved.map(|moved| moved.from.as_str()), !places.is_empty()));
    said.push(NOT_LOOKED.to_string());
    let moves_on = in_line(reading, change, tree, "change update");
    said.extend(later.map(|later| format!("The project has got yet another state meanwhile, {later}. {}", if places.is_empty() { format!("`{moves_on}` moves the change there.") } else { format!("Once the move is taken back, `{moves_on}` moves the change there.") })));
    let mends = in_line(reading, change, tree, "change mend");
    let next = if places.is_empty() {
        said.extend(back.as_ref().map(|back| of_the_way_back(change, back, reading)));
        said.extend(back_not_read.map(|why| format!("Whether the change was moved before, and can be taken back from that, was not read ({why}).")));
        let line = exports(reading, change);
        said.push(format!("What comes next: `{line}`, in a folder of the project, to build and to test the change over this state; and then `skep seal -m <summary> --change {change}{}`, which hands it in once you have said yes to what that makes public.", reading.settings.words()));
        line
    } else {
        said.push(format!("What comes next is `{mends}`. In this build it names each file that something was left out of and settles nothing: the way back, above, is the one way on for as long as it works."));
        mends
    };
    let is_stopped = !places.is_empty() || !strays.is_empty();
    let end = if places.is_empty() {
        format!("the change {change} is moved to the state {state}, but an edit that another run made meanwhile is not in it.")
    } else {
        format!("the change {change} is moved to the state {state}, and {} left out of it: it is not whole.", if edits == 1 { "1 edit was".to_string() } else { format!("{edits} edits were") })
    };
    if c.switch("--json") {
        let all: Vec<&String> = reading.said.iter().chain(&said).chain(is_stopped.then_some(&end)).collect();
        let outcome = if is_stopped { "stopped" } else if moved.is_some() { "moved" } else { "there" };
        let facts = within.as_ref().map_or_else(|| json!({"tree": tree, "state": {"address": state}, "whole": places.is_empty()}), |within| within.facts(reading, None));
        let files = moved.map(|moved| moved.files.iter().map(|file| json!({"path": file.path, "document": file.document, "draft": file.is, "older_draft": file.was, "altered_by_the_project": file.is_altered, "along": file.along, "left_out": file.left_out})).collect::<Vec<_>>());
        let own = json!({
            "outcome": outcome,
            "ending": if is_stopped { "stopped" } else { "done" },
            "why": text.lines().take(2).collect::<Vec<_>>(),
            "from": moved.map(|moved| &moved.from),
            "to": state,
            "at": moved.and_then(|moved| moved.at),
            "places": places.iter().map(place_fact).collect::<Vec<_>>(),
            "change_side": {"change": change, "title": whose.title.as_ref().ok().and_then(Option::as_deref).map(|title| text_or_hex("title", title).1), "account": whose.account},
            "files": files,
            "not_in_the_change": strays.iter().map(|(path, draft)| json!({"path": path, "draft": draft})).collect::<Vec<_>>(),
            "back": back.as_ref().map(|back| back.line(change, &reading.settings)),
            "older_seal": seal.as_ref().ok().and_then(Option::as_ref).map(|seal| json!({"seal": seal.version, "over": seal.state})),
            "went_into_the_project": false,
            "looked_for_lines_in_other_files": false,
            "next": {"command": next, "same": false},
            "said": all,
        });
        text = document_text(&joined(facts, own));
    }
    let stands = if is_stopped { end.clone() } else { format!("the change {change} is over the state {state}, whole.") };
    prints(&text).map_err(|_| Unread::in_part(format!("{stands} But whoever reads this output took no more of it. `{moves_on}` says once more where the change stands.")))?;
    said.iter().for_each(talk);
    if is_stopped { Err(Unread::in_part(end)) } else { Ok(()) }
}

/// Returns the line `skep <verb>` on the change.
fn in_line(reading: &Reading, change: &str, tree: &str, verb: &str) -> String {
    let tree = if reading.inside.is_some() { String::new() } else { format!(" --tree {tree}") };
    format!("skep {verb} --change {change}{tree}{}", reading.settings.words())
}
