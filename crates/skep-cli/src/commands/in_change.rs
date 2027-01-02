//! A file of a project in a change of it: what `edit-text`, `diff` and
//! `read-lines` do where a path is typed and a change is named, over
//! `skep_client::change` (CODE-ORGANIZATION-1117 to CODE-ORGANIZATION-1120). `seal`
//! and `change mend` find their change by the same rules.
//!
//! **Which change.** The one that `--change` names, by the address that `skep change
//! new` gave; else the one that the record of the project's folder names. With
//! neither, an edit and a comparison of a path are refused with the line that begins
//! one, and `read-lines` reads the project (`read_lines`).
//!
//! **Which project, and which state.** The change says both: it is of one project,
//! over one state (CODE-ORGANIZATION-1119), so outside of a folder `--tree` may be left
//! out. A folder or a `--tree` of another project is refused. The path is looked for
//! in that state, whatever the folder shows, and each answer names it.
//!
//! **Whose.** An edit goes into a change of the caller's own account alone. A
//! comparison and a read are given to whom the board gives the drafts, the accounts
//! above the maker's and beneath it among them.
//!
//! **What is said beside each answer.** That the change is not whole, with each file
//! that keeps it from being so (CODE-ORGANIZATION-1125), and what gets on: the line of a
//! stopped edit, typed again, and then `skep change mend` (`mend`); or that one alone,
//! where no such line finishes anything. Ahead of that, what a move left out of it, that
//! no mark stands in the file, the line that shows and settles each place, and the way back
//! (`skep_client::change::back`, CHANGE-SETS-1428, CHANGE-SETS-1430). That somebody has
//! judged the newest seal of the change, with the line that shows their reason: nobody sends
//! the maker word of it, and here is where they work (CHANGE-SETS-1048). That the project has another
//! state by now, with the files shown that are another there (CODE-ORGANIZATION-1141) and
//! the line that moves the change; and that the folder shows another state. Where the change holds something that
//! this build does not know, nothing is written and nothing is shown
//! (CODE-ORGANIZATION-1128).
//!
//! **A file that the change brings in or takes out** (`paths`). A path is looked for in the
//! state beneath with both laid over it (SOURCE-CLIENT-1509). So one that was brought in is
//! read, compared and edited as any other, by its draft; and a line on one that was taken out
//! is refused, and says so, but for a comparison, which shows what goes.
//!
//! **How an edit ends.** 0 where it is in the change, and the change counts it; 3
//! where it is in the file's draft and the change is not whole in that file, which is
//! said last; and else as an edit of a draft ends (`edit_text`).

use std::collections::HashMap;

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::back::LeftOut;
use skep_client::change::document::{Fault, Met, Place};
use skep_client::change::doubt::{looks, Look, Why as InDoubt};
use skep_client::change::foreseen::edition_of;
use skep_client::change::edit::{put, Counted, NotPut, Put, Target, Why};
use skep_client::change::paths as of_the_change;
use skep_client::change::standing::{on_it, OnIt};
use skep_client::change::{self, is_listed, Kept, NoPlan, NoTitle, Open, Unwritten};
use skep_client::media::MAX_FILE_BYTES;
use skep_client::sheet::shell_word;
use skep_client::text::compare::{diff as compare, Asked, NowSide};
use skep_client::text::edit::Pair;
use skep_client::text::rows::Bounds;
use skep_client::tree::names::{Entry, File};
use skep_client::tree::read::{Found, Notice, Reader, Refusal};

use super::diff::{drawn, mapped, Sides};
use super::edit_text::{counted, refused};
use super::read_lines::{gives, on_the_disk, parts, resolved, stands_at, whole_of, Of};
use super::change::no_plan;
use super::reading::{a_tree, as_of, document_text, facts, inert, is_a_document, joined, named, position, prints, At, On, Reading, Unread};
use super::texting::{rows_of, said_otherwise, Under, MASKED};
use super::show::told::{heard, heard_as_facts};
use super::{clipped, data_verbatim, talk};
use crate::args::{CommandLine, Usage};

pub(super) mod paths;

/// What an edit that failed did not do. It holds whatever private words were typed
/// before.
const NOT_IN: &str = "nothing of this edit is in the change";

/// What is said beneath a refusal where nothing at all was written.
const NOTHING: &str = "Nothing was written.";

/// How often an edit is looked for again where the change was moved meanwhile.
const TRIES: usize = 5;

// ── the change that a line is in ──────────────────────────────────────────

/// Returns the change that `--change` names.
///
/// # Errors
///
/// A value that is no document's address.
pub(super) fn asked(c: &CommandLine) -> Result<Option<String>, Usage> {
    match c.value("--change") {
        Some(change) if is_a_document(change) => Ok(Some(change.to_string())),
        Some(other) => Err(Usage(format!("--change: '{}' is no change's address: it has the form 1.0.1.0.64, as `skep change new` gave it", clipped(other)))),
        None => Ok(None),
    }
}

/// Returns the change that the folder is in by its record, where the line is typed in it;
/// or the one that an export which has not ended was bringing it into, so that nobody is
/// sent to begin another.
///
/// # Errors
///
/// In the folder of a sealed change, which is no change that a line goes on with
/// ([`Reading::is_no_seals_folder`]).
pub(super) fn of_the_folder(reading: &Reading) -> Result<Option<String>, Unread> {
    reading.is_no_seals_folder()?;
    Ok(reading.inside.as_ref().and_then(|inside| inside.config.in_change()).map(str::to_string))
}

/// Returns the refusal of a path with no change named: what is `done` in one alone, and
/// the line that begins one.
pub(super) fn none(reading: &Reading, done: &str) -> Usage {
    let tree = if reading.inside.is_some() { String::new() } else { format!(" --tree {}", reading.tree_named().unwrap_or("<tree>")) };
    Usage(format!("no change is named, and {done}. One is named by `--change <change>`, and begun by `skep change new --hidden -m <title>{tree}{}`, which gives its address", reading.settings.words()))
}

/// Returns the refusal of what is done in a change alone where none is named
/// (SOURCE-CLIENT-1506): `opens` says so, each that the account has open on `tree` is named
/// behind that, and then how one goes on. `line` is what was typed, up to `--change`, `does`
/// what it does once it has one, and `nothing` that nothing was done.
pub(super) fn none_open(reading: &Reading, under: &Under<'_>, tree: &str, opens: &str, line: &str, does: &str, nothing: &str) -> Unread {
    let looked = under.with(|session| {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        let found = reading.found(&mut reader, tree, &At::Current)?;
        if !found.acted.tree.published {
            return Err(no_plan(reading, &reader, &found, NoPlan::Look));
        }
        let made = reader.made(&found.acted.snapshot).map_err(|refusal| reading.refused(&reader, refusal))?;
        if let Some(branch) = made.statement.and_then(|statement| statement.reference) {
            return Err(no_plan(reading, &reader, &found, NoPlan::Follows { branch }));
        }
        change::open(&reader, session.account(), tree).map_err(|refusal| reading.refused(&reader, refusal))
    });
    let open = match looked {
        Ok(open) => open,
        Err(unread) => return unread.also([&nothing.to_string()]),
    };
    let words = reading.settings.words();
    let at = if reading.inside.is_some() { String::new() } else { format!(" --tree {tree}") };
    let begins = format!("skep change new --hidden -m <title>{at}{words}");
    let mut said = vec![opens.to_string()];
    for Open { address, title } in &open {
        let called = match title {
            Ok(title) => inert(title).0,
            Err(NoTitle::Unknown(fault)) => format!("not read by this build: {fault}"),
            Err(NoTitle::NotThere { .. }) => "its title does not read".to_string(),
        };
        said.push(format!("  {address}  {called}"));
    }
    let goes = format!("{line} --change <change>{at}{words}");
    let brings = if reading.inside.is_some() { format!("; or `skep export --change <change>{words}`, in this folder, which brings the folder into the change, and then this line as it is") } else { String::new() };
    said.push(if open.is_empty() {
        format!("You have none open on it. `{begins}` begins one, and gives its address. Then `{goes}` {does}.")
    } else {
        format!("Those are the changes that you have open on it. To go on with one: `{goes}`{brings}. For another piece of work `{begins}` begins one more.")
    });
    let listed: Vec<Value> = open.iter().map(|open| json!({"change": open.address, "title": open.title.as_ref().ok().map(|title| String::from_utf8_lossy(title))})).collect();
    Unread::refused(said.join("\n  ")).knowing(json!({"is": "no_change", "tree": tree, "open": listed}))
}

/// A change as a line found it, with the state that it is over.
pub(super) struct In {
    pub(super) kept: Kept,
    pub(super) found: Found,
    /// The same with each file that the change takes out gone and each that it brings in at
    /// its path; `None` where it does neither.
    laid: Option<Found>,
    /// The project's current state, where that is another.
    pub(super) later: Option<Found>,
    /// The files that keep the change from being whole.
    pub(super) looks: Vec<Look>,
    /// Why the past of those was not read, where it was not: what each is in doubt for is
    /// then not known.
    pub(super) not_looked: Option<Refusal>,
    /// What a move left out of the change, where that is not settled.
    pub(super) left: Option<LeftOut>,
    /// The words that stand on its newest seal, where it was handed in and anybody has said
    /// one; or why that was not read.
    pub(super) words: Result<Option<OnIt>, Refusal>,
    /// Whether the change is the caller's own.
    is_own: bool,
}

/// Finds the change at `change` for `account`, `writes` saying whether it is to be
/// written in.
///
/// # Errors
///
/// In this order: a change of another account, where it is to be written in; one that
/// is not there or may not be read, what is no change, and one that this build does not
/// know whole; one of another project than the line is on; one whose start was cut off,
/// where it is to be written in; one that brings in or takes out what does not go with the
/// state; and what fails of a read.
pub(super) fn find(reading: &Reading, reader: &mut Reader<'_>, account: &str, change: &str, writes: bool) -> Result<In, Unread> {
    let whose = account_of(change).unwrap_or_default();
    if writes && whose != account {
        return Err(Unread::refused(format!("{change} is no change of yours: it stands under the account {whose}, and this line is typed as {account}. A change is edited by its maker alone.")));
    }
    let kept = change::read(reader, change).map_err(|unread| match unread {
        change::Unread::Refused(refusal) => reading.refused(reader, refusal),
        change::Unread::Unknown(fault) => unknown(change, &fault),
    })?;
    let tree = kept.tree().unwrap_or_default().to_string();
    if let Some(other) = reading.tree_named().filter(|named| *named != tree) {
        return Err(Unread::refused(format!("{change} is a change of the project {tree}, and this line is on {other}. With `--tree {tree}` it is on that one, the path then from its root.")));
    }
    if writes && !is_listed(reader, account, &kept).map_err(|refusal| reading.refused(reader, refusal))? {
        return Err(Unread::refused(format!("the start of the change {change} was cut off before its end, so nothing lists it, and nothing is put into it. `skep change new` begins another.")));
    }
    let found = reader.at_address(&kept.document().state).map_err(|refusal| reading.refused(reader, refusal))?;
    let laid = if kept.document().has_paths() { Some(of_the_change::laid(kept.document(), &found).map_err(|clashes| paths::clashed(reading, change, &found.acted.snapshot, &clashes))?) } else { None };
    let is_current = !found.acted.notices.iter().any(|notice| matches!(notice, Notice::NotCurrent { current: Some(_) }));
    let later = if is_current { None } else { Some(reader.current(&tree).map_err(|refusal| reading.refused(reader, refusal))?) };
    let (looks, not_looked) = looks(reader, &kept, found.state.at()).map_err(|refusal| reading.refused(reader, refusal))?;
    let left = LeftOut::of(reader, &kept, later.as_ref());
    // It is said beside the answer, and no answer waits for it.
    // Where a run was stopped behind its seal the change's document does not name the page yet.
    let words = edition_of(reader, &kept).and_then(|edition| edition.map_or(Ok(None), |edition| on_it(reading.board(), reader, &edition)));
    Ok(In { kept, found, laid, later, looks, not_looked, left, words, is_own: whose == account })
}

/// Returns the line that writes the change at `change` into a folder of its project.
pub(super) fn exports(reading: &Reading, change: &str) -> String {
    format!("skep export --change {change}{}", reading.settings.words())
}

/// Returns the refusal of a change that is not known whole (CODE-ORGANIZATION-1128).
pub(super) fn unknown(change: &str, fault: &Fault) -> Unread {
    let is_none = fault.position == 1 && matches!(fault.met, Met::Nothing | Met::NoValue | Met::NoObject | Met::Type(_));
    Unread::refused(if is_none {
        format!("what stands at {change} is no change of a project: {fault}. A change is named by the address that `skep change new` gave.")
    } else {
        format!("the change {change} is not one that this build of skep knows whole: {fault}. So it writes nothing in it, and shows nothing of it. A build that knows this can go on with it.")
    })
}

impl In {
    pub(super) fn change(&self) -> &str {
        self.kept.address()
    }

    pub(super) fn state(&self) -> &str {
        &self.found.acted.snapshot
    }

    pub(super) fn tree(&self) -> &str {
        &self.found.acted.tree.address
    }

    /// Returns the state with what the change brings in and takes out laid over it.
    pub(super) fn has(&self) -> &Found {
        self.laid.as_ref().unwrap_or(&self.found)
    }

    /// Returns each file of the project as the change has it: one that it edits or brings in by
    /// its draft, and each other by the version that the state names.
    pub(super) fn files(&self) -> Vec<File> {
        let drafts: HashMap<String, String> = self.kept.document().drafts().map(|own| (own.file, own.draft)).collect();
        let as_held = |file: &File| match drafts.get(&file.document) {
            Some(draft) => File { document: draft.clone(), version: None, ..file.clone() },
            None => file.clone(),
        };
        self.has().state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some(as_held(file)) } else { None }).collect()
    }

    /// Returns the file whose document is `document`, or whose draft where the change brings
    /// it in; one that it takes out among them.
    fn named_by(&self, document: &str) -> Option<&File> {
        self.has().state.names().of(document).or_else(|| self.found.state.names().of(document))
    }

    /// Returns the path of the file `document`, as it is typed here.
    pub(super) fn path_of(&self, reading: &Reading, document: &str) -> String {
        let left = || self.kept.document().left_whole(document).map(|left| &left.path);
        self.named_by(document).map(|file| &file.path).or_else(left).map_or_else(|| document.to_string(), |path| named(reading.typed(path).as_bytes()))
    }

    /// Returns the line `skep <verb>` in this change, `path` as it is typed here.
    pub(super) fn line(&self, reading: &Reading, verb: &str, path: &str, more: &str) -> String {
        let tree = if reading.inside.is_some() { String::new() } else { format!(" --tree {}", self.tree()) };
        let path = if path.is_empty() { String::new() } else { format!(" {path}") };
        format!("skep {verb}{path} --change {}{tree}{more}{}", self.change(), reading.settings.words())
    }

    /// Returns whether the change is whole.
    pub(super) fn is_whole(&self) -> bool {
        self.looks.is_empty() && self.left.is_none()
    }

    /// Returns what is said where the change is not whole: what a move left out of it,
    /// first; and then each file in doubt, and what finishes it.
    pub(super) fn not_whole(&self, reading: &Reading) -> Vec<String> {
        let mut said = self.left_out(reading);
        said.extend(said_of(self.change(), &self.looks, |document| self.path_of(reading, document), &self.line(reading, "change mend", "", "")));
        said
    }

    /// Returns what is said where a move left something out of the change.
    pub(super) fn left_out(&self, reading: &Reading) -> Vec<String> {
        self.left_out_beside(reading, Some(&self.line(reading, "change mend", "", "")))
    }

    /// Returns the same with `mends` for the line that shows and settles each place, `None`
    /// where the answer is that line's own.
    pub(super) fn left_out_beside(&self, reading: &Reading, mends: Option<&str>) -> Vec<String> {
        let moves = self.line(reading, "change update", "", "");
        self.left.as_ref().map(|left| left.said(self.change(), |document| self.path_of(reading, document), &moves, mends, &reading.settings)).unwrap_or_default()
    }

    /// Returns what gets the change to the state `later`, the project's current one: the line
    /// that moves it or, where this build cannot, the files for which that is so. An edit in a file
    /// that is gone is left out by it, and said beforehand.
    pub(super) fn moves(&self, reading: &Reading, later: &Found) -> String {
        let line = self.line(reading, "change update", "", "");
        if !self.is_own {
            return "Its maker alone moves it to the newest state.".to_string();
        }
        let path = |found: &Found, document: &str| found.state.names().of(document).map(|file| file.path.clone());
        let document = self.kept.document();
        let those = |files: &[&str]| files.iter().map(|file| self.path_of(reading, file)).collect::<Vec<_>>().join(", ");
        let held = document.files.iter().map(|file| file.file.as_str());
        let renamed: Vec<&str> = held.clone().chain(document.removed.iter().map(|removed| removed.file.as_str())).filter(|file| path(later, file).is_some_and(|now| Some(now) != path(&self.found, file))).collect();
        if !renamed.is_empty() {
            return format!("This build cannot move the change to the newest state, which has {} under another name: `{line}` says so, and writes nothing.", those(&renamed));
        }
        let gone: Vec<&str> = held.filter(|file| path(later, file).is_none()).collect();
        let once = if self.is_whole() { "" } else { ", once it is whole" };
        let gone = if gone.is_empty() { String::new() } else { format!(" That state no longer has {}: what the change edited there and did not land is left out by that, and shown with the line that drops it.", those(&gone)) };
        format!("`{line}` moves the change to the newest state{once}.{gone}")
    }

    /// Returns what is said of the words on the change's newest seal: nothing where there are
    /// none.
    pub(super) fn heard(&self, reading: &Reading) -> Vec<String> {
        heard_or_not(&self.words, &account_of(self.change()).unwrap_or_default(), &reading.settings.words()).into_iter().collect()
    }

    /// Returns what is said of the words on the last seal, of the project and of the folder, `shown` the documents of
    /// the files that the answer gives.
    pub(super) fn beside(&self, reading: &Reading, shown: &[&str]) -> Vec<String> {
        let (tree, state) = (self.tree(), self.state());
        let mut said = self.heard(reading);
        if let Some(later) = &self.later {
            let is_later = later.state.at().zip(self.found.state.at()).is_none_or(|(now, own)| now > own);
            let version = |found: &Found, document: &str| found.state.names().of(document).map(|file| (file.path.clone(), file.version.clone()));
            // One that the change brings in the project has in neither.
            let shown: Vec<&&str> = shown.iter().filter(|document| self.brought_in(document).is_none()).collect();
            let others: Vec<String> = shown.iter().filter(|document| version(later, document) != version(&self.found, document)).map(|document| self.path_of(reading, document)).collect();
            let which = match (shown.len(), others.len()) {
                (0, _) => String::new(),
                (_, 0) => " What is shown here is the same there.".to_string(),
                _ => format!(" Of what is shown here this is another there: {}.", others.join(", ")),
            };
            // Where something was left out, how it gets there is said with that.
            let moves = if self.left.is_some() { String::new() } else { format!(" {}", self.moves(reading, later)) };
            said.push(format!("The project {tree} has {} state by now, {}. This change is over {state}, and goes by that one.{which}{moves}", if is_later { "a later" } else { "another" }, later.acted.snapshot));
        }
        if self.found.acted.notices.contains(&Notice::OffTheListing) {
            said.push(format!("The owner of {tree} has taken it off their list."));
        }
        let Some(config) = reading.inside.as_ref().map(|inside| &inside.config) else { return said };
        if let Some(going) = &config.going {
            said.push(format!("An export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states. The change is over {state}.", going.snapshot));
        } else if let Some(base) = config.base.as_ref().filter(|base| base.snapshot != state) {
            said.push(format!("This folder shows another state of the project, {}, by its record. The change is over {state}, and this answer goes by that one.", base.snapshot));
        }
        said
    }

    /// Returns the members of a document that say which change it is of.
    pub(super) fn facts(&self, reading: &Reading, position: Option<u64>) -> Value {
        let not_whole: Vec<Value> = self.looks.iter().map(|look| doubtful(look, self.named_by(&look.doubt.file.file))).collect();
        let all = joined(joined(facts(&self.found, position), reading.of_the_folder()), json!({"change": self.change(), "whole": self.is_whole(), "not_whole": not_whole}));
        let all = if self.laid.is_some() { joined(all, paths::facts(self.kept.document())) } else { all };
        let all = match &self.words {
            Ok(Some(on_it)) => joined(all, json!({"words_on_the_seal": heard_as_facts(on_it, &reading.settings.words())})),
            _ => all,
        };
        let Some(left) = &self.left else { return all };
        let place = |place: &Place| json!({"path": self.found.state.names().of(&place.file).map(|file| &file.path), "document": place.file, "kind": place.kind.word(), "over": place.state, "older_draft": place.draft, "copy": place.copy.0, "copies": place.copy.1, "addresses": super::places::addresses(place)});
        joined(all, json!({"left_out": {"places": left.places.iter().map(place).collect::<Vec<_>>(), "files": left.whole.iter().map(super::apart::left_fact).collect::<Vec<_>>(), "back": left.open().map(|back| back.line(self.change(), &reading.settings)), "a_mark_in_the_file": false}}))
    }

    /// Returns the file at `path`, from the project's root, as the change has the project.
    ///
    /// # Errors
    ///
    /// One that the change takes out; and what else than a file stands there.
    pub(super) fn file<'f>(&'f self, reading: &Reading, path: &str, slash: bool) -> Result<&'f File, Unread> {
        if let Some(removed) = self.taken_out(path) {
            return Err(self.is_taken_out(reading, removed));
        }
        match stands_at(reading, self.has(), path, slash)? {
            Entry::File(file) => Ok(file),
            Entry::Symlink(_) => Err(Unread::refused("a symlink has no words of its own")),
        }
    }
}

/// Returns what whoever works in a change of `account`'s is told of `words`, those on its
/// newest seal, or that they were not read.
pub(super) fn heard_or_not(words: &Result<Option<OnIt>, Refusal>, account: &str, settings: &str) -> Option<String> {
    match words {
        Ok(words) => words.as_ref().map(|on_it| heard(on_it, account, settings)),
        Err(refusal) => Some(format!("Whether anybody has judged the last seal of this change was not read ({refusal}). `skep change show`, with the address of that seal, says it.")),
    }
}

/// Returns a file that keeps a change from being whole, as a document names it.
fn doubtful(look: &Look, file: Option<&File>) -> Value {
    let Look { doubt, why, .. } = look;
    json!({"path": file.map(|file| &file.path), "document": doubt.file.file, "draft": doubt.file.draft, "counted_at": doubt.file.position, "changed_at": doubt.changed_at, "why": word_of(*why)})
}

/// Returns the word by which a document says why a file is in doubt.
fn word_of(why: InDoubt) -> &'static str {
    match why {
        InDoubt::Written => "written",
        InDoubt::PutBack => "put_back",
        InDoubt::NotKept => "past_not_kept",
        InDoubt::Gone => "draft_gone",
    }
}

/// Says that the change is not whole, `mends` the line that shows and settles it.
fn said_of(change: &str, looks: &[Look], path_of: impl Fn(&str) -> String, mends: &str) -> Vec<String> {
    if looks.is_empty() {
        return Vec::new();
    }
    let those = |why: InDoubt| {
        let at = |look: &Look| look.doubt.changed_at.map_or_else(|| "a position that the board does not say".to_string(), |at| format!("position {at}"));
        let each: Vec<String> = looks.iter().filter(|look| look.why == why).map(|look| format!("{} (written at {}, counted up to {})", path_of(&look.doubt.file.file), at(look), look.doubt.file.position)).collect();
        (!each.is_empty()).then(|| each.join(", "))
    };
    let written = those(InDoubt::Written);
    let is_written = written.is_some();
    let mut said = format!("The change {change} is NOT whole.");
    if let Some(files) = written {
        said += &format!(" Something was written that it does not count yet, by a line that was stopped or by a run that is still at work, in {files}. The line that wrote it, typed again, finishes it, and puts nothing in twice.");
    }
    if let Some(files) = those(InDoubt::PutBack) {
        said += &format!(" The draft was put back, which it does not count yet, and which no line typed again finishes, of {files}.");
    }
    if let Some(files) = those(InDoubt::NotKept) {
        said += &format!(" Something was written that it does not count, and the board no longer keeps how the draft stood before, so no line typed again finishes it, in {files}.");
    }
    if let Some(files) = those(InDoubt::Gone) {
        said += &format!(" The board does not have the draft of {files}.");
    }
    said += &if is_written { format!(" Without that line, or where it finishes nothing: `{mends}` shows what is in doubt, and how it is settled.") } else { format!(" `{mends}` shows what is in doubt, and how it is settled.") };
    vec![said]
}

// ── an edit ───────────────────────────────────────────────────────────────

/// Puts the new words in the place of the old in the file at `what`.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what
/// [`Reading::of`] gives; no change named, exit 2; a path that leads out of the folder;
/// no key; what [`find`] gives; what else than a file stands at the path; what the edit
/// is refused for; an answer that did not come; and an edit that the change does not
/// count.
pub(super) fn edits(c: &CommandLine, what: &str, pairs: &[(String, String)]) -> Result<(), Unread> {
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let (change, names) = (asked(c)?, parts(what)?);
    let reading = Reading::of(c, On::Project(tree), NOT_IN)?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?.ok_or_else(|| none(&reading, "a file of a project is edited in one, the project itself staying as it is"))?;
    let path = resolved(&names, reading.inside.as_ref())?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let made = edit_at(c, &reading, &under, &change, &path, what.ends_with('/'), pairs);
    let before: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).cloned().collect();
    under.close();
    made.map_err(|unread| unread.knowing(json!({"change": change, "path": path})).after(&before))
}

fn edit_at(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str, path: &str, slash: bool, pairs: &[(String, String)]) -> Result<(), Unread> {
    let words: Vec<Pair<'_>> = pairs.iter().map(|(old, new)| Pair { old, new }).collect();
    let mut wrote = false;
    for _ in 0..TRIES {
        let (mut within, file, made) = under.with(|session| {
            let mut reader = Reader::new(reading.board(), Some(session.token()));
            let nothing = [NOTHING.to_string()];
            let within = find(reading, &mut reader, session.account(), change, true).map_err(|unread| unread.also(&nothing))?;
            let not_whole = within.not_whole(reading);
            let refuses = |unread: Unread| unread.also(&nothing).also(&not_whole);
            let file = within.file(reading, path, slash).map_err(refuses)?.clone();
            let version = file.version.clone().or_else(|| within.brought_in(&file.document).map(|added| added.draft.clone())).ok_or_else(|| refuses(Unread::refused(format!("{} is a private look at a project, in which no act writes.", within.tree()))))?;
            let target = Target { change, state: within.state(), file: &file.document, version: &version };
            let made = put(reading.board(), session.token(), &reader, target, &words);
            Ok::<_, Unread>((within, file, made))
        })?;
        match made {
            Ok(put) => {
                // As it stands behind the edit, by whichever run.
                let now = under.with(|session| {
                    let reader = Reader::new(reading.board(), Some(session.token()));
                    let kept = change::read(&reader, change).ok()?;
                    let (looks, _) = looks(&reader, &kept, within.found.state.at()).ok()?;
                    Some((looks, LeftOut::of(&reader, &kept, within.later.as_ref())))
                });
                let is_known = now.is_some();
                if let Some((looks, left)) = now {
                    (within.looks, within.left) = (looks, left);
                } else {
                    within.looks = Vec::new();
                }
                return tells(c, reading, under, &within, &file, pairs, &put, is_known);
            }
            // The change was moved to another state between: the path is looked for there.
            Err(NotPut { why: Why::AnotherState, wrote: some, .. }) => {
                wrote |= some;
                let line = format!("The change {change} was moved to another state of the project meanwhile, so {path} is looked for in that one.", path = named(reading.typed(path).as_bytes()));
                talk(&line);
                under.said.borrow_mut().push(line);
            }
            Err(NotPut { why, wrote: some, past_is_gone }) => {
                let gone = past_is_gone.then(|| format!("The board no longer keeps {} as it stood when the change was whole, so whether this line is the one that was stopped cannot be told.", within.path_of(reading, &file.document)));
                return unput(c, reading, under, &within, &file, pairs, why, wrote || some).map_err(|unread| unread.also(&gone));
            }
        }
    }
    Err(Unread::refused(format!("{NOT_IN}: it was moved to another state, as often as it was tried. The same line can be typed again.")))
}

/// Ends a line whose edit is not known to be in.
#[allow(clippy::too_many_arguments)]
fn unput(c: &CommandLine, reading: &Reading, under: &Under<'_>, within: &In, file: &File, pairs: &[(String, String)], why: Why, wrote: bool) -> Result<(), Unread> {
    let name = named(reading.typed(&file.path).as_bytes());
    let shows = within.line(reading, "diff", &name, "");
    let nothing = if wrote { "Nothing of this edit is in the change. What was written before is private: words that no file has, or a draft of the file as the state has it." } else { NOTHING };
    let again = format!("{NOT_IN}. {} The same line can be typed again.", if matches!(&why, Why::Unwritten(Unwritten::Unknown(_))) { "What that write may have left is private, and in no file." } else if wrote { "What was written before is private, and in no file." } else { NOTHING });
    let not_whole = within.not_whole(reading);
    // An edit closes the way back from a move that left something out, so that is said
    // ahead of the word that the line can be typed again.
    let is_ahead = within.left.is_some() && !matches!(&why, Why::Planned(_) | Why::NoText);
    let with = |unread: Unread| if is_ahead { unread.behind(&not_whole) } else { unread.also(&not_whole) }.knowing(within.facts(reading, None));
    Err(with(match why {
        Why::Planned(answer) if answer.value["outcome"] == "unchanged" => {
            let said = format!("The new words are the old ones: {name} reads as this edit would leave it, and nothing was written.");
            let all: Vec<&String> = not_whole.iter().chain([&said]).collect();
            if c.switch("--json") {
                let all: Vec<&String> = reading.said.iter().chain(all).collect();
                prints(&document_text(&joined(joined(answer.value, within.facts(reading, None)), json!({"path": file.path, "said": all, "ending": "done"}))))?;
            } else {
                prints(&format!("{name} in the change {}, over the state {}: nothing to change\n", within.change(), within.state()))?;
                all.into_iter().for_each(talk);
            }
            return Ok(());
        }
        Why::Planned(answer) => refused(&name, pairs, &answer.clone().into_value(), nothing).also(&[format!("Read: {name} in the change {}, over the state {}.", within.change(), within.state())]).also(&within.beside(reading, &[])).knowing(answer.into_value()),
        Why::LetGo => Unread::refused(format!("another run has taken {name} out of the change {} meanwhile. {nothing}", within.change())).knowing(json!({"is": "let_go"})),
        Why::NoText => Unread::refused(format!("{name} is no text, so no words of it are edited. {nothing}")).knowing(json!({"is": "no_text"})),
        Why::Unread(change::Unread::Unknown(fault)) => unknown(within.change(), &fault).also(&[nothing.to_string()]),
        Why::Unread(change::Unread::Refused(refusal)) => under.with(|session| reading.refused(&Reader::new(reading.board(), Some(session.token())), refusal)),
        Why::Failed(halt) => reading.no_answer(halt),
        Why::NotKnown { draft, why } => Unread::not_known(format!("whether the edit is in is not known: no answer came that says so ({why}). `{shows}` shows how the file stands in the change. The same line can be typed again: it does not put the same words in twice, and finishes the edit where it is in.")).knowing(json!({"outcome": "answer_lost", "draft": draft})),
        Why::Moving | Why::AnotherState => Unread::refused(format!("other runs wrote in the change first, as often as it was tried: {again}")),
        Why::Unwritten(Unwritten::Refused(rejection, _)) => Unread::by_the_board(format!("the board refused a write ({}{}): {again}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
        Why::Unwritten(Unwritten::Unknown(why)) => Unread::not_known(format!("no answer came to a write ahead of the edit ({why}): {again}")),
        Why::Unwritten(Unwritten::Failed(halt)) => reading.no_answer(halt),
        Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("the board ended the session meanwhile: {again}")),
    }))
}

/// The most bytes of words that the line which takes an edit back spells.
const MOST_BACK: usize = 400;

/// Tells an edit that is in the file's draft.
///
/// # Errors
///
/// Where the change does not count it, or is not whole in this file; and where whoever
/// reads the output takes no more of it: the edit is in all the same, and that is said.
#[allow(clippy::too_many_arguments)]
fn tells(c: &CommandLine, reading: &Reading, under: &Under<'_>, within: &In, file: &File, pairs: &[(String, String)], put: &Put, is_known: bool) -> Result<(), Unread> {
    let (name, change) = (named(reading.typed(&file.path).as_bytes()), within.change());
    let Put { draft, at, .. } = put;
    let fault = match &put.counted {
        Counted::In if !is_known => Some(format!("Whether the change {change} is whole could not be read.")),
        Counted::In => within.looks.iter().any(|look| look.doubt.file.file == file.document).then(|| format!("The edit is in, and another run has written in {name} since, which the change does not count yet.")),
        Counted::Behind if within.looks.iter().any(|look| look.doubt.file.file == file.document && look.why != InDoubt::Written) => Some(format!("The edit is in the draft of {name}, and the change does not count it: ahead of it something was written in that draft which no line typed again finishes.")),
        Counted::Behind => Some(format!("The edit is in the draft of {name}, and the change does not count it: ahead of it stands an edit that another line left unfinished, or that another run is still making. Type that line again first, and then this one: neither is put in twice.")),
        Counted::Elsewhere(Some(other)) => Some(format!("The edit is in the draft {draft}, which is no part of the change {change} any more: by now it names another draft for {name}, {other}. The same line typed again puts the edit in there.")),
        Counted::Elsewhere(None) => Some(format!("The edit is in the draft {draft}, which is no part of the change {change} any more: by now it names no draft for {name}. The same line typed again makes the edit there.")),
        Counted::Unknown(met) => Some(format!("The edit is in the draft of {name}, and the change does not count it: by now the change holds something that this build of skep does not know, so nothing was written there: {met}.")),
        Counted::NotWritten(why) => Some(format!("The edit is in the draft of {name}, and it is not known that the change counts it ({why}). The same line typed again finishes it, and puts nothing in twice.")),
    };
    let not_whole = within.not_whole(reading);
    let mut said = Vec::new();
    said.extend(put.was_stopped.then(|| "This line had made its edit before and was stopped, or another run made the very same one: the words were in the file's draft already, and stand there once.".to_string()));
    if fault.is_none() {
        said.extend(not_whole.iter().cloned());
    }
    let whose = if fault.is_none() { "The edit is in the change alone, and private." } else { "Nothing of it is public." };
    said.push(format!("{whose} The project {} stays as it is, for everybody{}.", within.tree(), if reading.inside.is_some() { ", and the file in this folder was not touched" } else { "" }));
    said.extend(within.beside(reading, &[&file.document]));
    said.push(format!("All that the change did so far: `{}`", within.line(reading, "diff", "", "")));
    // What is not counted yet is finished first: an edit more would stand on it.
    let back = match pairs {
        _ if fault.is_some() => None,
        [(old, new)] if put.turns_back && old.len() + new.len() <= MOST_BACK => {
            let words = format!(" --old={} --new={}", shell_word(new), shell_word(old));
            let line = within.line(reading, "edit-text", &name, &words);
            said.push(format!("To take it out again: `{line}`. The words that this puts back are new ones, on which a link to the old does not lead."));
            Some(line)
        }
        _ => {
            said.push("To take it out again, edit the words the other way round: those that are put back are then new ones, on which a link to the old does not lead.".to_string());
            None
        }
    };
    said.extend(put.masked.then(|| MASKED.to_string()));
    let fault = fault.map(|fault| [vec![fault], not_whole].concat().join(" "));
    let (rows, otherwise) = rows_of(&json!(put.rows));
    let text = if c.switch("--json") {
        let earlier = under.said.borrow();
        let all: Vec<&String> = reading.said.iter().chain(earlier.iter()).chain(&said).chain(&fault).collect();
        let is_whole = if is_known && fault.is_none() { json!(within.is_whole()) } else if is_known || put.counted != Counted::In { json!(false) } else { Value::Null };
        let own = json!({"outcome": "edited", "path": file.path, "document": file.document, "version": file.version, "draft": draft, "at": at, "rows": put.rows, "was_stopped": put.was_stopped, "counted": put.counted == Counted::In, "whole": is_whole, "back": back, "said": all, "ending": if fault.is_some() { "in_part" } else { "done" }});
        document_text(&joined(within.facts(reading, Some(*at)), own))
    } else {
        said.extend(said_otherwise(otherwise));
        let count = |sign: char| rows.lines().filter(|row| row.starts_with(sign)).count();
        format!("{name} in the change {change}, over the state {}, edited at position {at}: {}\n{rows}", within.state(), counted(count('+'), count('-')))
    };
    data_verbatim(text.as_bytes()).map_err(|_| Unread::in_part(format!("the edit is in {name} in the change {change}, at position {at}, but whoever reads this output took no more of it.{}", fault.iter().map(|fault| format!(" {fault}")).collect::<String>())))?;
    said.iter().for_each(talk);
    fault.map_or(Ok(()), |fault| Err(Unread::in_part(fault)))
}

// ── a comparison ──────────────────────────────────────────────────────────

/// Shows what the change did: in the file at `what`, or with none in every file.
///
/// # Errors
///
/// As [`edits`], but that it is refused to nobody whom the board gives the drafts; and
/// what a comparison is refused for.
pub(super) fn compares(c: &CommandLine, what: Option<&str>) -> Result<(), Unread> {
    if c.value("--since").is_some() {
        return Err(Usage("`--since` belongs to a draft's address: what a change did is compared with the state that the change is over".to_string()).into());
    }
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let (change, names) = (asked(c)?, what.map(parts).transpose()?);
    let reading = Reading::of(c, On::Project(tree), "nothing was compared")?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?.ok_or_else(|| none(&reading, "without a draft's address what is compared is what a change did. Files that were edited in a folder are not compared by this build"))?;
    let path = names.map(|names| resolved(&names, reading.inside.as_ref())).transpose()?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let made = shows(c, &reading, &under, &change, path.as_deref(), what.is_some_and(|what| what.ends_with('/')));
    under.close();
    made.map_err(|unread| unread.knowing(json!({"change": change})).after(&reading.said))
}

fn shows(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str, path: Option<&str>, slash: bool) -> Result<(), Unread> {
    let (within, come) = under.with(|session| {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        let within = find(reading, &mut reader, session.account(), change, false)?;
        let come = position(&reader, &within.found, None);
        Ok::<_, Unread>((within, come))
    })?;
    let is_gone = path.is_some_and(|path| within.taken_out(path).is_some());
    let one = path.filter(|_| !is_gone).map(|path| within.file(reading, path, slash)).transpose().map_err(|unread| unread.also(&within.not_whole(reading)))?;
    let names = within.found.state.names();
    let mut edited: Vec<_> = within.kept.document().files.iter().filter(|own| path.is_none() || one.is_some_and(|one| one.document == own.file)).map(|own| (own, names.of(&own.file))).collect();
    edited.sort_by_key(|(_, file)| file.map(|file| &file.path));

    let (mut text, mut files, mut said) = (String::new(), Vec::new(), Vec::new());
    let others = within.paths_told(reading, under, c.switch("--json"), path)?;
    let several = edited.len() + others.len() > 1;
    for (own, file) in &edited {
        let Some((file, version)) = file.and_then(|file| Some((file, file.version.as_deref()?))) else {
            return Err(Unread::refused(format!("nothing was compared: the change {change} edits the document {}, and the state {} has no such file.", own.file, within.state())));
        };
        let name = named(reading.typed(&file.path).as_bytes());
        let Told { first, rows, more, answer } = against(reading, under, c.switch("--json"), &name, &own.draft, version)?;
        text += &format!("{first}\n{rows}");
        said.extend(more.into_iter().map(|more| if several { format!("{name}: {more}") } else { more }));
        files.push(joined(json!({"path": file.path, "document": file.document}), answer));
    }
    for (path, _, Told { first, rows, more, answer }) in others.iter().map(|(path, count, told)| (path, count, told.clone())) {
        let name = named(reading.typed(path).as_bytes());
        text += &format!("{first}\n{rows}");
        said.extend(more.into_iter().map(|more| if several { format!("{name}: {more}") } else { more }));
        files.push(answer);
    }
    if let Some(one) = one.filter(|_| edited.is_empty() && others.is_empty()) {
        text += &format!("{} is not edited in the change: it reads as the state has it, version {}\n", named(reading.typed(&one.path).as_bytes()), one.version.as_deref().unwrap_or("?"));
    }
    let count = paths::counted(within.kept.document());
    let mut all = within.not_whole(reading);
    all.extend(said);
    all.push("This is what was put into the change, and no more: nothing is told here of files that were edited in a folder by hand.".to_string());
    let shown: Vec<&str> = edited.iter().map(|(own, _)| own.file.as_str()).chain(one.map(|one| one.document.as_str())).collect();
    all.extend(within.beside(reading, &shown));
    if c.switch("--json") {
        let outcome = if files.iter().all(|file| file["outcome"] == "unchanged") { "unchanged" } else { "diffed" };
        let said: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).chain(&all).cloned().collect();
        prints(&document_text(&joined(within.facts(reading, come), json!({"files": files, "edits": within.kept.document().files.len(), "outcome": outcome, "said": said, "ending": "done"}))))?;
    } else {
        prints(&format!("change {change} of the project {}, over its state {}, {}: {count}\n{text}", within.tree(), within.state(), as_of(come)))?;
    }
    all.iter().for_each(talk);
    Ok(())
}

/// A comparison as it is told: its first line, its rows, what is said beside them, and
/// the library's answer.
#[derive(Clone)]
pub(super) struct Told {
    pub(super) first: String,
    pub(super) rows: String,
    pub(super) more: Vec<String>,
    pub(super) answer: Value,
}

/// Compares the draft of the file called `name` with `version`, the one that the state
/// beneath the change has.
pub(super) fn against(reading: &Reading, under: &Under<'_>, is_json: bool, name: &str, draft: &str, version: &str) -> Result<Told, Unread> {
    let asked = Asked { now: NowSide::Doc(draft), since: version, stat: false, hunk: 1 };
    let mut answer = compare(under, &asked, &|before, now| mapped(under, before, now), Bounds::NONE).map_err(|halt| reading.no_answer(halt))?.into_value();
    if is_apart(&answer) {
        let read = under.with(|session| {
            let reader = Reader::new(reading.board(), Some(session.token()));
            [version, draft].map(|address| reader.text_at(address, MAX_FILE_BYTES).map_err(|refusal| reading.refused(&reader, refusal)))
        });
        let [before, now] = read;
        let (before, now) = (before?.came, now?.came);
        if let Some((before, now)) = whole_of(&before).zip(whole_of(&now)) {
            all_anew(&mut answer, before, now);
        }
    }
    told_as(reading, is_json, &Sides { is: format!("{name} in the change"), now: draft, since: version }, name, answer)
}

/// Returns whether the two texts of a comparison share no word, so that it has no rows.
pub(super) fn is_apart(answer: &Value) -> bool {
    answer["outcome"] == "diffed" && answer["rows"].is_null()
}

/// Returns the comparison `answer`, of the file called `name`, as it is told.
pub(super) fn told_as(reading: &Reading, is_json: bool, sides: &Sides<'_>, name: &str, answer: Value) -> Result<Told, Unread> {
    let (first, rows, more) = drawn(reading, is_json, sides, &answer).ok_or_else(|| Unread::refused(format!("nothing was compared: {}, of {name}. The same line can be typed again.", super::texting::cause_of(&answer))).knowing(answer.clone()))?;
    Ok(Told { first, rows, more, answer })
}

/// Gives a comparison of two texts that share no word the rows of all of both, where each
/// is UTF-8: what a change did is shown, all of it.
pub(super) fn all_anew(answer: &mut Value, before: &[u8], now: &[u8]) {
    let lines = |bytes: &[u8]| Some(std::str::from_utf8(bytes).ok()?.split_inclusive('\n').map(|line| line.strip_suffix('\n').unwrap_or(line).to_string()).collect::<Vec<_>>());
    let Some((before, now)) = lines(before).zip(lines(now)) else { return };
    let rows = |sign: char, lines: &[String]| lines.iter().enumerate().map(|(k, line)| format!("{sign}{}\t{line}", k + 1)).collect::<Vec<_>>();
    answer["rows"] = json!([vec![format!("@@ -1,{} +1,{} @@", before.len(), now.len())], rows('-', &before), rows('+', &now)].concat());
    answer["lines"] = json!({"added": now.len().to_string(), "removed": before.len().to_string(), "moved": "0"});
}

// ── a read ────────────────────────────────────────────────────────────────

/// Gives the lines of the file at `path` as the change has it.
///
/// # Errors
///
/// As [`compares`]; and what a read of lines is refused for.
pub(super) fn reads(c: &CommandLine, reading: &Reading, change: &str, names: &[&str], asked: Option<(u64, u64)>) -> Result<(), Unread> {
    let slash = c.operand().is_some_and(|what| what.ends_with('/'));
    let path = resolved(names, reading.inside.as_ref())?;
    let _patiently = reading.board().patiently();
    let session = reading.signed_in()?;
    let mut reader = Reader::new(reading.board(), Some(session.token()));
    let read = find(reading, &mut reader, session.account(), change, false).and_then(|within| {
        let file = within.file(reading, &path, slash).map_err(|unread| unread.also(&within.not_whole(reading)).also(&within.beside(reading, &[])))?.clone();
        let own = within.kept.document().held(&file.document);
        let address = own.as_ref().map(|own| own.draft.clone()).or_else(|| file.version.clone()).unwrap_or_else(|| file.document.clone());
        let came = reader.text_at(&address, MAX_FILE_BYTES).map_err(|refusal| reading.refused(&reader, refusal))?.came;
        let come = position(&reader, &within.found, came.at);
        Ok((within, file, own, address, came, come))
    });
    // One that the board did not close lapses by itself, and the read stands.
    let _ = session.close();
    let (within, file, own, address, came, come) = read.map_err(|unread| unread.knowing(json!({"change": change, "path": path})))?;
    let name = named(reading.typed(&path).as_bytes());
    let mut said = within.not_whole(reading);
    let is_brought_in = within.brought_in(&file.document).is_some();
    said.push(match &own {
        Some(_) if is_brought_in => {
            let other = if within.kept.document().removed.iter().any(|removed| removed.path == path) { "the file that the project has at that path is another, which the change takes out" } else { "the project has no such file" };
            format!("{name} is in the change {change} alone, which brings it in: {other}.")
        }
        Some(_) => format!("{name} is given as the change {change} has it, and not as the project does."),
        None => format!("The change {change} has not edited {name}: it is as the state beneath the change has it."),
    });
    said.extend(within.beside(reading, &[&file.document]));
    let here = reading.inside.as_ref().zip(whole_of(&came)).map(|(inside, bytes)| on_the_disk(&inside.root, &path, bytes));
    said.extend(here.as_ref().and_then(|here| here.said(&name)));
    let mut facts = within.facts(reading, come);
    if let Some(here) = &here {
        facts["folder"]["file"] = json!(here.word());
    }
    let words = if own.is_some() { format!("draft {address}") } else { format!("version {address}") };
    if is_brought_in {
        facts["brought_in"] = json!(true);
    }
    let of = Of {
        opens: format!("{} in the change {change}, over the state {} of the project {}, {words}, {}", named(path.as_bytes()), within.state(), within.tree(), as_of(come)),
        name: named(path.as_bytes()),
        facts: joined(facts, json!({"path": path, "address": address, "document": file.document, "version": file.version, "draft": own.as_ref().map(|own| &own.draft), "edited": own.is_some(), "changed_at": came.at})),
        said,
        written_out: if is_brought_in { format!("`{}`, typed in a folder of the project, writes the change out there, with the file", exports(reading, change)) } else { format!("`skep export {} <a new folder> --at {}{}` writes the whole project out as that state has it, with the file", within.tree(), within.state(), reading.settings.words()) },
    };
    gives(c, reading, of, came, asked)
}
