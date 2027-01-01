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
//! **Where it did not move the change, or that is not known, it says what it wrote**
//! (CLIENT-2960). The new drafts are made ahead of the write that moves the change, and a
//! move that began again can have made some before it met what stops it. Each that stands is
//! named by its address, however many they are.
//!
//! **What it prints.** On stdout a sentence that names the change and both states; beneath
//! it each place, and then a row for each file. On stderr the rest. Of a text with more
//! lines than are shown of one, and of a long line, a part is shown and the rest is said to
//! be left out (`places`); with `--json`, one document, all of it is there. Its `outcome` is `moved`, `stopped` or `there`.

use serde_json::json;
use skep_client::change::back::{way_back, Back};
use skep_client::change::update::{seal_of, update, Came, Cause, Moved, NotMoved, Seal, Why};
use skep_client::change::{self, Kept, Unwritten};
use skep_client::tree::read::{Reader, Refusal};

use super::in_change::paths::named_all;
use super::in_change::{asked, exports, find, none, of_the_folder, unknown, In};
use super::places::{counted, place_fact, placed, Whose};
use super::reading::{a_tree, document_text, ended, joined, named, prints, On, Reading, Unread};
use super::texting::Under;
use super::{clipped, sent, talk, Stop};
use crate::args::CommandLine;

/// What a line that failed did not do.
const UNDONE: &str = "the change was not moved";

/// What is said beneath a refusal.
const NOTHING: &str = "Nothing was written.";

/// Returns the same, or, once the run has written ahead of the change's document, what that
/// was. Each draft's address is said beneath the ending ([`naming_each`]).
fn nothing_or_drafts() -> &'static str {
    if sent().is_nothing() { NOTHING } else { "What was written before, or may have been, is private drafts that nothing names: they are no part of the change. They are said here too." }
}

/// Returns `unread` with what the run wrote beneath it, each draft by its address: also
/// those that are past as many writes as are said one by one.
fn naming_each(unread: Unread) -> Unread {
    let lines = sent().lines();
    let rest: Vec<String> = sent().drafts().into_iter().filter(|draft| !lines.iter().any(|line| line.contains(&format!(" a private draft, {draft},")))).collect();
    let unread = unread.with_what_stands();
    if rest.is_empty() { unread } else { unread.also([&format!("private drafts among those that are counted: {}", rest.join(", "))]) }
}

/// That nobody looked further than the file.
const NOT_LOOKED: &str = "This build did not look whether lines were moved to another file. An edit of lines that were counts as one that met, at the place that they left.";

/// Moves a change to the newest state of its project.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; no change named, exit 2, and no key; what [`find`] gives; one that is not whole;
/// what stops the move; what became of the writes; and, where something was left out, that.
pub fn change_update(c: &CommandLine) -> Result<(), Stop> {
    ended(c, updates(c))
}

fn updates(c: &CommandLine) -> Result<(), Unread> {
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
        Err(NotMoved { why: Why::NotWhole(_), .. }) => Err(naming_each(looks().map_or_else(|unread| unread, |within| if within.is_whole() { moving(change) } else { not_whole(reading, &within) }))),
        Err(no) => Err(naming_each(not_moved(reading, under, &within, no.why))),
    }
}

// ── one that is not moved ─────────────────────────────────────────────────

/// Returns the refusal of a change that is not whole (CODE-ORGANIZATION-1127).
fn not_whole(reading: &Reading, within: &In) -> Unread {
    let there = if within.later.is_none() { " It is over the project's newest state already, so once it is whole there is nothing to move." } else { "" };
    Unread::refused(format!("a change is moved only while it is whole, so the change {} stays where it is, over the state {}.{there} {}", within.change(), within.state(), nothing_or_drafts())).also(&within.not_whole(reading)).knowing(joined(within.facts(reading, None), json!({"is": "not_whole"})))
}

fn moving(change: &str) -> Unread {
    Unread::refused(format!("other runs wrote in the change {change}, or in its project, as often as it was tried, so the change stays where it is. {} The same line can be typed again.", nothing_or_drafts())).knowing(json!({"is": "moving"}))
}

/// Returns how a line ends that did not move the change, or of which that is not known.
fn not_moved(reading: &Reading, under: &Under<'_>, within: &In, why: Why) -> Unread {
    let (change, over) = (within.change(), within.state());
    let stays = format!("The change {change} stands where it was, over the state {over}. {}", nothing_or_drafts());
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
        Cause::Added { path } => format!("the change brings {} in, and this build cannot tell yet whether the newest state has room for it.", typed(path)),
        Cause::Removed { path, .. } => format!("the change takes {} out, and this build cannot tell yet whether the newest state still has that file as the change took it out.", typed(path)),
        Cause::NotLaid { path, why, .. } => format!("{} cannot be laid over the newest state: {why}.", typed(path)),
        Cause::Landed { state, seal } => format!("a seal of this change has landed already: the state {state} was made by the landing of {seal}. What of the change is in the project by that and what is not this build does not tell apart."),
        Cause::NotTold { state, why } => format!("whether a seal of this change has landed is not known, for of the state {state} {why}."),
        Cause::Follows { branch } => format!("the project follows the branch {} of a git repository by now, so its files are git's to write, and a change that was moved there could never go into it.", named(branch)),
    };
    let word = |cause: &Cause| match cause {
        Cause::Gone { file, path, another } => json!({"is": "gone", "path": path, "document": file, "another": another}),
        Cause::Renamed { file, path, now } => json!({"is": "renamed", "path": path, "now": now, "document": file}),
        Cause::Added { path } => json!({"is": "brought_in", "path": path}),
        Cause::Removed { file, path } => json!({"is": "taken_out", "path": path, "document": file}),
        Cause::NotLaid { file, path, why } => json!({"is": "not_laid", "path": path, "document": file, "why": why}),
        Cause::Landed { state, seal } => json!({"is": "landed", "state": state, "seal": seal}),
        Cause::NotTold { state, why } => json!({"is": "landing_not_known", "state": state, "why": why}),
        Cause::Follows { branch } => json!({"is": "follows_a_branch", "branch": String::from_utf8_lossy(branch)}),
    };
    let each: Vec<String> = causes.iter().map(|cause| format!("- {}", one(cause))).collect();
    let (shows, edits) = (within.line(reading, "diff", "", ""), within.line(reading, "edit-text", "<path>", " --old <words> --new <words>"));
    let stays = format!("{} The change is whole where it was, over the state {over}, and can be worked on there: `{shows}` shows what it did, and `{edits}` edits a file in it.", nothing_or_drafts());
    Unread::refused(format!("the change {} was not moved to the newest state of its project, {to}, since this build cannot move all of it:", within.change()))
        .also(&each)
        .also([&stays])
        .knowing(json!({"is": "stopped_by", "to": to, "causes": causes.iter().map(word).collect::<Vec<_>>()}))
}

// ── what is told ──────────────────────────────────────────────────────────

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
        Beside { whose: Whose::of(&reader, kept, session.account()), seal: seal_of(&reader, kept).map_err(unread), back, back_not_read }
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
pub(super) fn of_a_folder(reading: &Reading, kept: &Kept, from: Option<&str>, left_out: bool) -> String {
    let (change, state, line) = (kept.address(), &kept.document().state, exports(reading, kept.address()));
    let once = if left_out { ", once the change is whole" } else { "" };
    let with = if left_out { ", with each edit that was left out" } else { "" };
    let config = reading.inside.as_ref().map(|inside| &inside.config).filter(|config| config.in_change() == Some(change));
    match (config.and_then(|config| config.base.as_ref()), from) {
        (Some(base), _) if base.snapshot != *state => format!("This folder was not touched. It still shows the change over the older state {}{with}, so what is tested here is not the change as it is now. `{line}` brings it to the newer one{once}. So it is with any other folder that the change was written to.", base.snapshot),
        (Some(_), _) => format!("This folder shows the change over that state, by its record. Another one that the change was written to before a move may show an older one still{with}: `{line}`, typed there, brings it to the newer{once}."),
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
    places.iter().enumerate().for_each(|(k, shown)| text += &placed(reading, (k + 1, places.len()), shown, &whose, None));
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
            Some(back) => [of_the_way_back(change, back, reading), "An edit of any file in the change closes that way.".to_string()].to_vec(),
            None => vec!["The line that would take the move back is not known here, since another run has written in the change by now.".to_string()],
        });
        let mut older: Vec<(&str, &str)> = places.iter().map(|shown| (shown.path.as_str(), shown.place.draft.as_str())).collect();
        older.dedup();
        let each: Vec<String> = older.iter().map(|(path, draft)| format!("`skep read-lines {draft}{}` shows {}", reading.settings.words(), typed(path))).collect();
        said.push(format!("What was left out stands in the older draft still, private as before: {}. The change's own document keeps each place, by addresses.", each.join(", ")));
        said.push("While it is not settled the change is neither written out, moved nor sealed.".to_string());
    }
    said.push(of_the_seal(kept, &seal, moved.is_some()));
    said.extend(within.iter().flat_map(|within| within.heard(reading)));
    said.push(of_a_folder(reading, kept, moved.map(|moved| moved.from.as_str()), !places.is_empty()));
    let paths = named_all(reading, kept.document());
    said.extend(paths.as_ref().map(|all| format!("The change {all}, as before.")));
    said.push(NOT_LOOKED.to_string());
    let moves_on = in_line(reading, change, tree, "change update");
    said.extend(later.map(|later| format!("The project has got yet another state meanwhile, {later}. {}", if places.is_empty() { format!("`{moves_on}` moves the change there.") } else { format!("Once the move is taken back, `{moves_on}` moves the change there.") })));
    let mends = in_line(reading, change, tree, "change mend");
    let next = if places.is_empty() {
        said.extend(back.as_ref().map(|back| of_the_way_back(change, back, reading)));
        said.extend(back_not_read.map(|why| format!("Whether the change was moved before, and can be taken back from that, was not read ({why}).")));
        let line = exports(reading, change);
        said.push(format!("What comes next: `{line}`, in a folder of the project, to build and to test the change over this state{}", match &paths {
            Some(all) => format!(". This build of skep cannot hand it in, since it {all}: a later one can."),
            None => format!("; and then `skep seal -m <summary> --change {change}{}`, which hands it in once you have said yes to what that makes public.", reading.settings.words()),
        }));
        line
    } else {
        said.push(format!("What comes next is `{mends}`. It shows each place again, for as long as it is not settled, and gives the line that settles it, once you have made the edit again in the file, by `skep edit-text`, or mean to drop it."));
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
            "change_side": whose.fact(change),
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
