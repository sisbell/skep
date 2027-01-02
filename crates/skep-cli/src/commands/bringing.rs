//! `skep import <file> ...`: new files of a folder brought into an open change, each by its
//! name (SOURCE-CLIENT-1126), over `skep_client::change::bring`.
//!
//! **When a line is this one** ([`names_files`]). It gives no kind, and names a file, more
//! than one thing, or a change. A kind is the project's, and a path takes none
//! (SOURCE-CLIENT-1502); with a folder alone the line is `import`'s.
//!
//! **Which folder, board and person.** Those of the folder that the files stand in, whichever
//! one the line is typed in (SOURCE-CLIENT-1753). Files in no folder of a project go to the
//! path that is typed, into the change that `--change` names (SOURCE-CLIENT-1574).
//!
//! **Which change.** The one that `--change` names, else the one that the folder's record
//! does. With neither nothing is sent, and the changes that the account has open are named
//! ahead of the line that begins one (SOURCE-CLIENT-1506).
//!
//! **All of the line, or nothing.** Every path is looked at, and everything that stops one is
//! told at once, before anything is sent: what is no plain text file, what the change or the
//! project has at the path by now, a file that was renamed, one that an ignore file leaves
//! out, and a secret in it (`named`, `bring`). No refusal names an act that this build does
//! not have.
//!
//! **A removal taken back** (SOURCE-CLIENT-1513, SOURCE-CLIENT-1861). Where the change takes
//! the project's file out at a path, and the folder has that file just as the state beneath
//! the change does, whatever kind of file it is, the line brings nothing in: the change takes
//! it out no more, and its document is at its path again. What the change had edited in it
//! does not come back by that, and the draft that holds it is named.
//!
//! **What it writes** is private: words in the account's draft of new words, a draft for each
//! file, and one write of the change's document that names them all. Then the folder's record
//! says of each that it was the person's own, by which no export takes it out as skep's
//! (SOURCE-CLIENT-1508, SOURCE-CLIENT-1851). Where the record is not written the files are in
//! the change all the same, and that is said.
//!
//! **The same line again** finds what the change has by then with the same words, writes
//! nothing on the board, and enters what the folder's record lacks. So a run that was stopped
//! is finished by it, and no file is in the change twice.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use skep_client::allow::Lines;
use skep_client::board::Token;
use skep_client::change::bring::{put, weigh, Beside, Bringing, Comes, Held, NotPut, Put, Stops, Why};
use skep_client::change::foreseen::edition_of;
use skep_client::change::document::Removed;
use skep_client::change::{self, Unwritten};
use skep_client::leak_gate::{lines_read, Stopped as Secret};
use skep_client::sheet::shell_path;
use skep_client::tree::import::named::{self as files, enter, entries, find as find_files, left_out, looked_through, Apart, Found as Files, Named, NotTaken, Now, MOST_BYTES};
use skep_client::tree::plan::said::who_reads;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{File as Recorded, Hash, FOLDER};
use skep_client::tree::source::class::{LeftOut, Why as Out};

use super::in_change::{asked, exports, find, none_open, of_the_folder, unknown, In};
use super::reading::{document_text, ended, joined, named, prints, On, Reading, Unread};
use super::texting::Under;
use super::{clipped, store_of, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep import <file> ...";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was brought into a change";

/// What is said beneath a refusal before the first write.
const NOTHING: &str = "Nothing was sent, and nothing was written.";

/// How often the paths are looked for again where the change was moved meanwhile.
const TRIES: usize = 5;

/// The most names of one kind that a sentence gives.
const NAMED: usize = 12;

/// Returns whether the line of `c` brings files into a change.
///
/// # Errors
///
/// A line that is of both forms: a kind beside a file or beside several things, and an option
/// of a tree's making beside files.
pub(super) fn names_files(c: &CommandLine) -> Result<bool, Usage> {
    let first = c.folder();
    let several = c.operands().len() > 1;
    let is_a_file = |path: &Path| std::fs::metadata(path).is_ok_and(|seen| !seen.is_dir());
    let kind = ["--published", "--private"].into_iter().find(|kind| c.switch(kind));
    let makes = kind.or_else(|| ["--continue", "--abandon"].into_iter().find(|form| c.switch(form))).or_else(|| c.value("--git").map(|_| "--git"));
    if let Some(makes) = makes {
        if several {
            return Err(Usage(format!("`import {makes}` takes one <folder>: `{}` is given, and `{}` is a second", c.operands()[0], c.operands()[1])));
        }
        return match (kind, first) {
            (Some(kind), Some(first)) if is_a_file(&first) => Err(Usage(format!("`{kind}` makes a tree of a folder, and {} is a file. A file comes into a change of a project that stands, and takes no kind: `skep import {0}`, in the project's folder", shell_path(&first)))),
            _ => Ok(false),
        };
    }
    let Some(first) = first else {
        return if c.value("--change").is_some() { Err(Usage(format!("<file> is required: the files to bring into the change, as `{FORM}`"))) } else { Ok(false) };
    };
    if !several && c.value("--change").is_none() && first.is_dir() {
        return Ok(false);
    }
    let of_a_tree = ["--name", "--ref", "--yes", "--proof"].into_iter().find(|flag| c.value(flag).is_some());
    let of_a_tree = of_a_tree.or_else(|| ["--exclude", "--per-byte"].into_iter().find(|flag| !c.values(flag).is_empty())).or_else(|| Some("--allow-dirty").filter(|flag| c.switch(flag)));
    match of_a_tree {
        Some(flag) => Err(Usage(format!("`{flag}` belongs to an import that makes a tree of a folder, and files that come into a change take none of it: `{FORM}`"))),
        None => Ok(true),
    }
}

/// Brings the files that the line names into an open change.
///
/// # Errors
///
/// In this order: a `--change` that is no address, exit 2; files of two folders, or of one
/// and of none; what [`Reading::from`] gives; a folder that an export is still writing, or
/// that holds a sealed change; no key; no change named; what [`find`] gives; what stops a
/// path, a secret the last; and what became of the writes.
pub(super) fn brings(c: &CommandLine) -> Result<(), Stop> {
    ended(c, made(c).map_err(|unread| unread.in_six_words(None)))
}

fn made(c: &CommandLine) -> Result<(), Unread> {
    let change = asked(c)?;
    let here = std::env::current_dir().map_err(|e| Unread::refused(format!("where this runs is not known: {e}. {NOTHING}")))?;
    let typed: Vec<PathBuf> = c.folder().into_iter().chain(c.operands().iter().skip(1).map(PathBuf::from)).collect();
    let found = find_files(&here, &typed, &c.key_stores()?).map_err(|apart| Unread::refused(apart_said(&apart)))?;
    // Where nothing that is named is a file, no board is asked for, as with a folder that was
    // renamed since.
    let none: Vec<Stopping> = found.files.iter().filter_map(|(typed, file)| Some(not_taken(&here, typed, file.as_ref().err()?))).collect();
    if none.len() == found.files.len() {
        return Err(refuses(&none, none.len()));
    }
    let folder = found.folder.as_ref().map(|(root, _)| root.as_path());
    let mut reading = Reading::from(c, if folder.is_some() { On::Project(None) } else { On::Address }, UNDONE, folder)?;
    if let Some(root) = folder.filter(|_| reading.inside.is_none()) {
        return Err(Unread::refused(format!("the files stand in {}, the folder of a project on another board than this line is for. {NOTHING}", named(root.as_os_str().as_encoded_bytes()))));
    }
    if let Some(root) = folder.filter(|root| !std::fs::canonicalize(&here).is_ok_and(|here| here.starts_with(root))) {
        let line = format!("The files stand in {}, a folder of the project {}, and not where this line is typed: each path here is from that folder, and so is each line that is given.", named(root.as_os_str().as_encoded_bytes()), reading.tree_named().unwrap_or_default());
        talk(&line);
        reading.said.push(line);
    }
    reading.is_no_seals_folder()?;
    if let Some(going) = reading.inside.as_ref().and_then(|inside| inside.config.going.as_ref()) {
        return Err(Unread::refused(format!("an export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states, and what is new among them cannot be told. `skep export{}`, in the folder, finishes it first. {NOTHING}", going.snapshot, reading.settings.words())));
    }
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?;
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let line = Line { c, reading: &reading, under: &under, files: &found, here: &here };
    let made = match &change {
        Some(change) => line.brings(change).map_err(|unread| unread.in_six_words(None).knowing(json!({"change": change}))),
        None => Err(line.no_change()),
    };
    let before: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).cloned().collect();
    under.close();
    made.map_err(|unread| unread.after(&before))
}

/// Says why the names of a line go to no one project.
fn apart_said(apart: &Apart) -> String {
    let folder = |path: &Path| named(path.as_os_str().as_encoded_bytes());
    match apart {
        Apart::Two(one, other) => format!("the files stand in two folders of projects, {} and {}, and one line brings files of one. {NOTHING} Type a line for each.", folder(one), folder(other)),
        Apart::OneInNone { folder: own, other } => format!("{} stands in no folder of a project, and another file of the line in {}. A file that is none of the project's folder does not go in with one that is. {NOTHING} Put it into the folder first, where it is meant.", folder(other), folder(own)),
        Apart::Record(fault) => format!("the record of the folder that the files stand in does not read: {fault}. {NOTHING}"),
    }
}

/// One line at work.
struct Line<'l, 'r> {
    c: &'l CommandLine,
    reading: &'l Reading,
    under: &'l Under<'r>,
    files: &'l Files,
    /// Where the line is typed.
    here: &'l Path,
}

/// A file with what becomes of it.
type Weighed<'w> = Vec<(&'w Named, Comes)>;

/// A path that stops the line: how it is typed, why, as a sentence, and the word for it.
struct Stopping {
    path: String,
    why: String,
    is: &'static str,
}

impl Line<'_, '_> {
    fn typed(&self, path: &str) -> String {
        named(self.reading.typed(path).as_bytes())
    }

    /// Returns the settings that stand behind each line that is handed on.
    fn words(&self) -> String {
        self.reading.settings.words()
    }

    // ── no change ─────────────────────────────────────────────────────

    /// Returns the refusal of files that no change is named for (SOURCE-CLIENT-1506): with
    /// each that the account has open on the project, ahead of the line that begins one.
    fn no_change(&self) -> Unread {
        let Some(tree) = self.reading.tree_named() else {
            return Unread::refused(format!("no change is named, and the files stand in no folder of a project, so nothing says where they are to go. {NOTHING} `--change <change>` names one, by the address that `skep change new` gave; the files then go to the paths that are typed."));
        };
        let names: Vec<String> = self.files.files.iter().map(|(typed, _)| shell_path(typed)).collect();
        none_open(self.reading, self.under, tree, &format!("no change is open in this folder, and a new file comes into one alone: the project {tree} itself stays as it is. {NOTHING}"), &format!("skep import {}", names.join(" ")), "brings this in", NOTHING)
    }

    // ── the act ───────────────────────────────────────────────────────

    fn brings(&self, change: &str) -> Result<(), Unread> {
        let nothing = [NOTHING.to_string()];
        let mut wrote = false;
        for _ in 0..TRIES {
            let within = self.within(change).map_err(|unread| if wrote { unread } else { unread.also(&nothing) })?;
            let facts = || within.facts(self.reading, None);
            let recorded = self.recorded().map_err(|unread| unread.knowing(facts()))?;
            let weighed = self.weighed(&within, &recorded).map_err(|unread| unread.knowing(facts()))?;
            let new: Vec<&Named> = weighed.iter().filter(|(_, comes)| matches!(comes, Comes::New(_))).map(|(file, _)| *file).collect();
            let passed = self.checked(&new).map_err(|unread| unread.knowing(facts()))?;
            let returns: Vec<&Removed> = weighed.iter().filter_map(|(_, comes)| if let Comes::Back(removed) = comes { Some(removed) } else { None }).collect();
            let writes = !(new.is_empty() && returns.is_empty());
            let sealed_in = self.sealed_in(&within).map_err(|unread| unread.knowing(facts()))?;
            let plan = self.plan(&within, &weighed, &recorded, passed, sealed_in.as_deref());
            if self.c.is_a_dry_run() {
                return self.tells_the_plan(&within, &weighed, &plan);
            }
            if !writes {
                return self.tells(&within, &weighed, &plan, None);
            }
            plan.before.iter().for_each(talk);
            let put = self.under.with(|session| {
                let reader = Reader::new(self.reading.board(), Some(session.token()));
                put(self.reading.board(), session.token(), &reader, session.account(), change, &within.found, &new, &returns)
            });
            match put {
                Ok(put) => return self.tells(&within, &weighed, &plan, Some(&put)),
                Err(NotPut { why: Why::AnotherState, wrote: some, .. }) => {
                    wrote |= some;
                    talk(format!("The change {change} was moved to another state of the project meanwhile, so the paths are looked at once more, over that one."));
                }
                Err(not) => return Err(self.not_put(&within, not).knowing(facts())),
            }
        }
        Err(Unread::refused(format!("{UNDONE}: it was moved to another state, as often as it was tried. {} The same line can be typed again.", left(wrote))))
    }

    fn within(&self, change: &str) -> Result<In, Unread> {
        self.under.with(|session| find(self.reading, &mut Reader::new(self.reading.board(), Some(session.token())), session.account(), change, true))
    }

    /// Finds the page on which the change was handed in, also where a stopped run has not
    /// named it in the change yet; `None` where it never was.
    fn sealed_in(&self, within: &In) -> Result<Option<String>, Unread> {
        self.under.with(|session| {
            let reader = Reader::new(self.reading.board(), Some(session.token()));
            edition_of(&reader, &within.kept).map_err(|refusal| self.reading.refused(&reader, refusal))
        })
    }

    /// Reads what the folder's record says of each path; nothing where there is no folder.
    fn recorded(&self) -> Result<Vec<Recorded>, Unread> {
        let Some((root, _)) = &self.files.folder else { return Ok(Vec::new()) };
        let lost = || format!("the list of this folder's files in its `{FOLDER}` is lost, so whether a file here is a new one cannot be told. `skep export{}`, in the folder, makes the list again and loses nothing that was edited here. {NOTHING}", self.words());
        entries(root).map_err(|fault| Unread::refused(format!("the record of this folder does not read: {fault}. {NOTHING}")))?.ok_or_else(|| Unread::refused(lost()).knowing(json!({"is": "list_lost"})))
    }

    /// Says what becomes of each file.
    ///
    /// # Errors
    ///
    /// Every path that stops the line, each with its reason.
    fn weighed(&self, within: &In, recorded: &[Recorded]) -> Result<Weighed<'_>, Unread> {
        let mut stops: Vec<Stopping> = Vec::new();
        let (mut taken, mut met): (Vec<&Named>, BTreeSet<&str>) = (Vec::new(), BTreeSet::new());
        for (typed, file) in &self.files.files {
            match file {
                // One that the line gives twice comes in once.
                Ok(file) if met.insert(&file.path) => taken.push(file),
                Ok(_) => {}
                Err(not) => stops.push(not_taken(self.here, typed, not)),
            }
        }
        let inside = self.reading.inside.as_ref();
        let folder = self.files.folder.as_ref().map(|(root, _)| (root.as_path(), inside.and_then(|inside| inside.config.base.as_ref()), recorded));
        let (comes, statement) = self.under.with(|session| {
            let mut reader = Reader::new(self.reading.board(), Some(session.token()));
            let statement = reader.made(within.state()).map_err(|refusal| self.reading.refused(&reader, refusal))?.statement;
            let into = Bringing { kept: &within.kept, found: &within.found, laid: within.has(), folder };
            Ok::<_, Unread>((weigh(&reader, &into, &taken).map_err(|refusal| self.reading.refused(&reader, refusal))?, statement))
        })?;
        let weighed: Weighed<'_> = taken.into_iter().zip(comes).collect();
        stops.extend(weighed.iter().filter_map(|(file, comes)| if let Comes::Not(why) = comes { Some(self.stopped_by(within, file, why)) } else { None }));
        let new: Vec<&str> = weighed.iter().filter(|(_, comes)| matches!(comes, Comes::New(_))).map(|(file, _)| file.path.as_str()).collect();
        if let Some((root, _)) = self.files.folder.as_ref().filter(|_| !new.is_empty()) {
            let out = left_out(root, statement.as_ref(), recorded, &new).map_err(|refused| Unread::refused(format!("the folder was not listed, so whether an ignore file leaves a path out is not known: {refused}. {NOTHING}")))?;
            stops.extend(new.iter().zip(&out).filter_map(|(path, out)| Some(self.stays_out(path, out.as_ref()?))));
        }
        let all: u64 = weighed.iter().filter(|(_, comes)| matches!(comes, Comes::New(_))).map(|(file, _)| file.bytes.len() as u64).sum();
        if all > MOST_BYTES {
            let of = |file: &Named| if file.bytes.len() as u64 > MOST_BYTES { too_long(file.bytes.len() as u64) } else { format!("it has {} of the {all} bytes that this line would bring in. A change is handed in whole, and no hand-in takes more than {MOST_BYTES} bytes of new words", file.bytes.len()) };
            stops.extend(weighed.iter().filter(|(_, comes)| matches!(comes, Comes::New(_))).map(|(file, _)| Stopping { path: self.typed(&file.path), why: of(file), is: "too_large" }));
        }
        if stops.is_empty() { Ok(weighed) } else { Err(refuses(&stops, self.files.files.len())) }
    }

    /// Says what stands in the way of a file, and what gets on.
    fn stopped_by(&self, within: &In, file: &Named, why: &Stops) -> Stopping {
        let (name, change) = (self.typed(&file.path), within.change());
        let edits = within.line(self.reading, "edit-text", &name, " --old <words> --new <words>");
        let all = |paths: &[String]| paths.iter().map(|path| self.typed(path)).collect::<Vec<_>>().join(", ");
        let (is, why) = match why {
            Stops::Differs { is_new, is_text } => ("differs", format!(
                "{}. {}",
                if *is_new { format!("the change {change} brings it in already, with other words than it has here") } else { "the project has it already, as the change has the project, and with other words than it has here".to_string() },
                if *is_text && *is_new {
                    format!("This build brings in no newer text of a file that stands: `{edits}` makes the edit in the change. Or `{}`, and then this line: that brings it in as it is here, without what was edited in skep", within.line(self.reading, "rm", &name, ""))
                } else if *is_text { format!("This build brings in no newer text of a file that stands: `{edits}` makes the edit in the change") } else { "One of the two is no text, and this build puts no such file into a change".to_string() }
            )),
            Stops::Mode => ("mode", "the project has the same words there, but one of the two may be run and the other may not. This build changes no file's mode".to_string()),
            Stops::MayRun => ("may_run", format!("it may be run, and this build cannot bring that in with it, so it would stand in the project as one that may not. Where it need not be: `chmod a-x {name}`, and this line again")),
            Stops::NoText => ("no_text", "it is no text, as a picture is none, and this build brings text alone into a change".to_string()),
            Stops::Symlink => ("symlink_there", "the project has a symlink at that path, and this build takes none out. Give the file another name".to_string()),
            Stops::Folder => ("folder_there", "the project has a folder at that path, with files in it. Give the file another name; or, where it is to stand in the folder's place, take each of those out first, by `skep rm`".to_string()),
            Stops::Inside(above) => ("inside_a_file", format!("there is a file at {0}, where a folder would have to be. Give the folder another name; or, where that file is to go, first `{1}`", self.typed(above), within.line(self.reading, "rm", &self.typed(above), ""))),
            Stops::TakenOut { document, version, back } => {
                let back = back.map(|(at, as_of)| format!(" `skep restore {change} --at {at} --as-of {as_of}{}` puts the project's back, with what the change had edited in it: that holds until something else is written in the change.", self.words())).unwrap_or_default();
                let shows = version.as_ref().map(|version| format!(": `skep read-lines {version}{}` shows that", self.words())).unwrap_or_default();
                ("taken_out", format!("the change {change} takes out the file that the project has there, {document}, and the one here is not that file as the project has it. This build brings no other in at its path.{back} Once the file here is as the project has it, this line puts that one back, without any edit{shows}"))
            }
            Stops::TakenOutSince(document) => ("taken_out_since", format!("the project has taken out the file that stood there when this one was written, {document}. This build cannot put that back at its path, and as a new file it would be a second document, for good, with every link left on the first")),
            Stops::NotYet(document) => ("not_there_yet", format!("it is a file of the project already, {document}, in a later state than the one that the change {change} is over. {}", within.later.as_ref().map_or_else(|| format!("`{}` moves the change there", within.line(self.reading, "change update", "", "")), |later| within.moves(self.reading, later).trim_end_matches('.').to_string()))),
            Stops::OfAnother(other) => ("of_another_change", format!("by the record of this folder it is the file that another change brings in, {other}. To go on with it there, type this line with `--change {other}`")),
            Stops::Renamed(gone) => {
                let (them, those) = if gone.len() == 1 { ("which the project has and this folder lacks: so it is most likely that file, renamed", "that file") } else { ("which the project has and this folder lacks: so it is most likely one of them, renamed", "those files") };
                ("renamed", format!("it holds the very bytes of {}, {them}. This build cannot give a file of a project another name, and nothing is lost by waiting: as a new file it would be a second document, for good, and every link would stay on the first. Where it is no renamed one: `skep export{}`, in the folder, writes {those} here again, and then this line brings it in beside {}. Or, where {} to leave the project: `{}`, and then this line", all(gone), self.words(), if gone.len() == 1 { "it" } else { "them" }, if gone.len() == 1 { "that file is" } else { "those files are" }, within.line(self.reading, "rm", &gone.iter().map(|path| self.typed(path)).collect::<Vec<_>>().join(" "), "")))
            }
        };
        Stopping { path: name, why, is }
    }

    /// Says what leaves a path out, and how it comes in where there is a way
    /// (TREE-RECORD-1877).
    fn stays_out(&self, path: &str, out: &LeftOut) -> Stopping {
        let at = if out.folder { format!(", with the whole folder {}", self.typed(&String::from_utf8_lossy(&out.path))) } else { String::new() };
        // A line of the folder's own `.skepignore` takes back what a `.gitignore` leaves out, or
        // a line ahead of it; nothing takes back what git's other lists do.
        let is_taken_back = |file: &[u8]| file == b".skepignore" || file.rsplit(|b| *b == b'/').next() == Some(b".gitignore");
        let way = match &out.why {
            Out::Ignored(by) if !out.folder && is_taken_back(&by.file) => format!(". A name that is typed lets nothing past, since a shell types each that a `*` matches. Where it is to come in: a last line `!/{path}` in a `.skepignore` at the folder's root takes this one path back in"),
            Out::Ignored(_) | Out::Git => ". A name that is typed lets nothing past, since a shell types each that a `*` matches: where it is to come in, take it out of those lines".to_string(),
            Out::Excluded { .. } => ". That is a pattern that the project was imported with, and it holds for each later import. This build has no way past it".to_string(),
            _ => String::new(),
        };
        Stopping { path: self.typed(path), why: format!("it is left out{at}: {}{way}", out.why), is: "left_out" }
    }

    /// Looks the new files through for secrets; returns what the owner lets pass.
    fn checked(&self, new: &[&Named]) -> Result<Vec<String>, Unread> {
        if new.is_empty() {
            return Ok(Vec::new());
        }
        let own = store_of(self.c)?.own_secrets();
        let looked = self.under.with(|session| looked_through(new, &own, session.token(), || Lines::read_for(self.reading.board(), session.token(), session.account())));
        looked.map_err(|stopped| {
            let spells = |told: &str| new.iter().find(|file| skep_client::tree::source::shown(file.path.as_bytes()) == told).map(|file| self.reading.typed(&file.path));
            let Secret { matches, unjudged, lines, .. } = &*stopped;
            Unread::refused(format!("{UNDONE}: what looks like a secret stands in it.")).also(&files::told(&stopped, &self.reading.settings, &spells)).knowing(json!({
                "is": "secret",
                "matches": matches.iter().map(|one| json!({"kind": one.kind.told(), "place": one.place.to_string()})).collect::<Vec<_>>(),
                "not_judged": unjudged.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "lines": lines_read(lines),
            }))
        })
    }

    // ── what is said ──────────────────────────────────────────────────

    /// Returns what is said of the files before they are sent, and what of each stays so
    /// afterwards; `sealed_in` is the page on which the change was handed in.
    fn plan(&self, within: &In, weighed: &Weighed<'_>, recorded: &[Recorded], passed: Vec<String>, sealed_in: Option<&str>) -> Plan {
        let all = |paths: &[String]| {
            let mut named: Vec<String> = paths.iter().take(NAMED).map(|path| self.typed(path)).collect();
            named.extend((paths.len() > NAMED).then(|| format!("and {} more", paths.len() - NAMED)));
            named.join(", ")
        };
        let mut beside = passed;
        for (file, comes) in weighed {
            let name = self.typed(&file.path);
            match comes {
                Comes::New(Beside { copies, was, alike, had }) => {
                    beside.extend((!copies.is_empty()).then(|| format!("{name} holds the same bytes as {}, which the project has: it comes in as another file, a copy.", all(copies))));
                    beside.extend((!was.is_empty()).then(|| format!("{name} holds what {} held when skep wrote it here, and that one has other words by now. Where the two were renamed, this build cannot give a file another name: each keeps its path, and this one comes in as new.", all(was))));
                    beside.extend(alike.iter().map(|(own, other)| format!("{} and {} are one name to some disks, as a Mac's: on such a one no folder can hold the project with both.", self.typed(own), self.typed(other))));
                    beside.extend(had.as_ref().map(|document| format!("The project had another file at {name} in an earlier state, {document}. This build cannot put that back there: this one comes in as a new document, and each link on the other stays there.")));
                }
                Comes::Held(Held::Same(Some(_))) => beside.push(format!("{name} is in the change already with the same words, so nothing of it is sent.")),
                Comes::Held(Held::Same(None)) => beside.push(format!("{name} is no new file: the project has it, as the change has the project, with the same words. Nothing of it is sent.")),
                Comes::Held(Held::Older) => beside.push(format!("{name} is as skep put it here or took it in, and the change has other words there by now: nothing of it is sent. `{}`, in the folder, writes the newer ones here.", exports(self.reading, within.change()))),
                Comes::Back(Removed { file, draft, .. }) => {
                    let edits = draft.as_ref().map(|draft| format!(" What the change had edited in it does not come back by this line: it stands in the private draft {draft}, which `skep read-lines {draft}{}` shows.", self.words())).unwrap_or_default();
                    beside.push(format!("{name} is no new file: it is the project's own, {file}, which the change takes out. That is taken back: the same document is at its path again, with each link on it, and nothing of it is sent.{edits}"));
                }
                Comes::Not(_) => {}
            }
        }
        let is_new = weighed.iter().any(|(_, comes)| matches!(comes, Comes::New(_)));
        let mut before = Vec::new();
        if is_new {
            let gone: Vec<String> = self.files.folder.iter().flat_map(|(root, _)| recorded.iter().filter(|entry| within.has().state.names().at(&entry.path).is_some() && files::now(root, entry) == Now::Gone)).map(|entry| entry.path.clone()).collect();
            beside.extend((!gone.is_empty()).then(|| format!("Of the project's files this folder lacks {}. {} stays in the project, until `{}` takes it out. Where a new one is one of them renamed and edited, it comes in as another document all the same: this build cannot give a file another name, and `skep rm` takes the new one out of the change again.", all(&gone), if gone.len() == 1 { "It" } else { "Each" }, within.line(self.reading, "rm", "<path>", ""))));
            let trusts = self.reading.board().health().ok().map(|health| health.local_trust());
            before.push(format!("What is brought in is private, and stays on the board for good: no act takes a word off it. Who can read it there: {}. Everybody else can count your private documents, and learns nothing of what they say. `--dry-run` shows what would come in, and sends nothing.", who_reads(trusts)));
        }
        // What was done before by this very line can be in that seal.
        if let Some(edition) = sealed_in.filter(|_| weighed.iter().any(|(_, comes)| matches!(comes, Comes::New(_) | Comes::Back(_)))) {
            beside.push(format!("The change was handed in before, in {edition}. That seal does not hold what {} now. It can be judged as it is, and it is no seal of the change as it will be.", if is_new { "comes in" } else { "is done" }));
        }
        Plan { before: beside.iter().cloned().chain(before).collect(), beside, sealed_in: sealed_in.map(str::to_string) }
    }

    /// Returns a row for each file, and what a document says of each. `put` are those that
    /// went in.
    fn rows(&self, weighed: &Weighed<'_>, put: Option<&Put>) -> (String, Vec<Value>) {
        let (mut text, mut facts) = (String::new(), Vec::new());
        for (file, comes) in weighed {
            let added = put.and_then(|put| put.files.iter().find(|added| added.path == file.path).map(|added| (added.draft.as_str(), added.position)));
            let held = put.and_then(|put| put.held.iter().find(|(path, ..)| *path == file.path)).map(|(_, draft, at)| (draft.as_str(), *at));
            let (word, draft) = match comes {
                Comes::New(_) if put.is_none() || added.is_some() => ("new", added),
                Comes::New(_) => ("held", held),
                Comes::Held(Held::Same(own)) => ("held", own.as_ref().map(|(draft, at)| (draft.as_str(), *at))),
                Comes::Held(Held::Older) => ("older", None),
                Comes::Back(_) => ("back", None),
                Comes::Not(_) => continue,
            };
            let size = file.bytes.len();
            text += &format!("{word:<5}  {}  {size} {}{}\n", self.typed(&file.path), if size == 1 { "byte" } else { "bytes" }, draft.map(|(draft, _)| format!("  draft {draft}")).unwrap_or_default());
            facts.push(json!({"path": file.path, "is": word, "size": size, "form": "text", "blake3": Hash::of(&file.bytes).digest, "draft": draft.map(|(draft, _)| draft), "at": draft.map(|(_, at)| at)}));
        }
        (text, facts)
    }

    fn tells_the_plan(&self, within: &In, weighed: &Weighed<'_>, plan: &Plan) -> Result<(), Unread> {
        let (rows, facts) = self.rows(weighed, None);
        let count = weighed.iter().filter(|(_, comes)| matches!(comes, Comes::New(_))).count();
        let back = weighed.iter().filter(|(_, comes)| matches!(comes, Comes::Back(_))).count();
        let first = format!("planned: {} would come into the change {} of the project {}, over its state {}", came(count, back), within.change(), within.tree(), within.state());
        let mut said = within.not_whole(self.reading);
        said.push("This is a plan: nothing was brought in, and nothing was sent or written. The same line without `--dry-run` does it.".to_string());
        if self.c.switch("--json") {
            let all: Vec<&String> = self.reading.said.iter().chain(&plan.before).chain(&said).collect();
            prints(&document_text(&joined(within.facts(self.reading, None), json!({"outcome": "planned", "ending": "planned", "files": facts, "next": null, "said": all}))))?;
        } else {
            prints(&format!("{first}\n{rows}{}", plan.before.iter().map(|line| format!("{line}\n")).collect::<String>()))?;
        }
        said.iter().for_each(talk);
        Ok(())
    }

    /// Enters what is in the change, and what the folder's record does not have yet, there;
    /// returns what is to be said where that was not done.
    fn enters(&self, within: &In, weighed: &Weighed<'_>, put: Option<&Put>) -> Option<String> {
        let (root, _) = self.files.folder.as_ref()?;
        let recorded = entries(root).ok().flatten().unwrap_or_default();
        let (_, facts) = self.rows(weighed, put);
        let owed: Vec<(String, Hash, String, u64)> = weighed
            .iter()
            .filter_map(|(file, _)| {
                let fact = facts.iter().find(|fact| fact["path"] == file.path.as_str())?;
                let (draft, at) = (fact["draft"].as_str()?, fact["at"].as_u64()?);
                let stands = recorded.iter().any(|entry| entry.path == file.path && entry.document.as_deref() == Some(draft));
                (!stands).then(|| (file.path.clone(), Hash::of(&file.bytes), draft.to_string(), at))
            })
            .collect();
        if owed.is_empty() {
            return None;
        }
        let waits = &mut || talk("Another run of skep is at work in this folder: this one waits for it, to write down what it brought in.");
        enter(root, within.change(), &owed, waits).err().map(|fault| format!("The record of this folder was not written ({fault}), so it does not say yet that what came in was yours. Nothing is lost by that: the same line, typed again, writes it."))
    }

    /// Tells what is in the change.
    ///
    /// # Errors
    ///
    /// Where the change is not whole by then, and where whoever reads the output takes no
    /// more of it: the files are in all the same, and that is said.
    fn tells(&self, within: &In, weighed: &Weighed<'_>, plan: &Plan, put: Option<&Put>) -> Result<(), Unread> {
        let change = within.change();
        let not_entered = self.enters(within, weighed, put);
        let now = self.within(change).ok();
        let after = now.as_ref().unwrap_or(within);
        let (rows, facts) = self.rows(weighed, put);
        let (count, back) = put.map_or((0, 0), |put| (put.files.len(), put.returned.len()));
        let has_written = count + back > 0;
        let word = if has_written { "done" } else { "unchanged" };
        let first = if has_written { format!("{} came into the change {change}", came(count, back)) } else { format!("nothing to bring into the change {change}") };
        let mut said: Vec<String> = if has_written { Vec::new() } else { plan.beside.clone() };
        said.extend(put.map(|put| put.held.iter().map(|(path, ..)| format!("Another run of yours had brought {} in meanwhile, with the same words: the change has it once.", self.typed(path))).collect::<Vec<_>>()).unwrap_or_default());
        said.extend(put.filter(|put| !put.spare.is_empty()).map(|put| format!("This run had made its own draft of that by then, which no change names: {}. It is private, and stays.", put.spare.join(", "))));
        said.extend(not_entered);
        said.extend(after.not_whole(self.reading));
        said.push(match &plan.sealed_in {
            Some(edition) => format!("What the change was handed in with is public, in {edition}, and stays so.{} The project {} stays as it is, for everybody.", if has_written { " What this line did is private, until the change is handed in again." } else { "" }, within.tree()),
            None => format!("All of the change is private still{}: nobody is shown it before the change is handed in, and the project {} stays as it is, for everybody.", if count > 0 { ", what came in now among it" } else { "" }, within.tree()),
        });
        said.extend(after.is_not_landed(self.reading));
        if count > 0 {
            said.push("The words that came in are told from now on as imported by your account, and not as written by it. What wrote them nothing says.".to_string());
            let name = put.and_then(|put| put.files.first()).map(|added| self.typed(&added.path)).unwrap_or_default();
            said.push(format!("What is typed into {} from now on is not in the change: `{}` edits such a file there.", if count == 1 { "the file here" } else { "the files here" }, after.line(self.reading, "edit-text", &name, " --old <words> --new <words>")));
        }
        let account = self.under.with(|session| session.account().to_string());
        said.push(format!("This was done as the account {account}, {}.", self.reading.named_by.told()));
        said.push(format!("All that the change did so far: `{}`", after.line(self.reading, "diff", "", "")));
        if let Some(all) = put.filter(|put| !put.returned.is_empty()).map(|put| put.returned.iter().map(|own| self.typed(&own.path)).collect::<Vec<_>>().join(" ")) {
            said.push(format!("To take {} out of the project again: `{}`.", if back == 1 { "that file" } else { "those files" }, after.line(self.reading, "rm", &all, "")));
        }
        let takes_out = put.filter(|put| !put.files.is_empty()).map(|put| after.line(self.reading, "rm", &put.files.iter().map(|added| self.typed(&added.path)).collect::<Vec<_>>().join(" "), ""));
        let back = put.and_then(|put| put.back).map(|(at, as_of)| format!("skep restore {change} --at {at} --as-of {as_of}{}", self.words()));
        said.extend(back.as_ref().map(|back| match &takes_out {
            Some(rm) => format!("To take it out of the change again: `{back}`. That holds until something else is written in the change, and touches no file here. The drafts stay, private. Later `{rm}` does it."),
            None => format!("To take back what this line did: `{back}`. That holds until something else is written in the change, and touches no file here."),
        }));
        let is_in = self.reading.inside.as_ref().and_then(|inside| inside.config.in_change()) == Some(change);
        let next = (has_written && !is_in && self.files.folder.is_some()).then(|| exports(self.reading, change));
        said.extend(next.as_ref().map(|next| format!("What comes next: this folder is not in the change. `{next}`, in the folder, writes all of the change here, to build and to test it.")));
        said.extend(now.is_none().then(|| format!("Whether the change is whole was not read: `{}` says it.", within.line(self.reading, "change mend", "", ""))));
        let text = if self.c.switch("--json") {
            let before: &[String] = if has_written { &plan.before } else { &[] };
            let earlier = self.under.said.borrow();
            let all: Vec<&String> = self.reading.said.iter().chain(before).chain(earlier.iter()).chain(&said).collect();
            document_text(&joined(after.facts(self.reading, None), json!({
                "outcome": word,
                "ending": word,
                "account": account,
                "account_named_by": self.reading.named_by.word(),
                "files": facts,
                "at": put.and_then(|put| put.back).map(|(_, at)| at),
                "spare_drafts": put.map(|put| &put.spare),
                "public": false,
                "back": back,
                "next": next.as_ref().map(|next| json!({"command": next, "same": false})),
                "said": all,
            })))
        } else {
            format!("{word}: {first} of the project {}, over its state {}\n{rows}", within.tree(), within.state())
        };
        prints(&text).map_err(|_| Unread::in_part(format!("{first}, but whoever reads this output took no more of it. `{}` shows all that the change did.", within.line(self.reading, "diff", "", ""))))?;
        said.iter().for_each(talk);
        Ok(())
    }

    /// Returns how a line ends whose files are not known to be in the change.
    fn not_put(&self, within: &In, NotPut { why, wrote, drafts }: NotPut) -> Unread {
        let (change, left) = (within.change(), left(wrote));
        let held = if drafts.is_empty() { String::new() } else { format!(" Each of these drafts holds a file whole, is named by no change, and stays: {}.", drafts.iter().map(|(path, draft)| format!("{draft} ({})", self.typed(path))).collect::<Vec<_>>().join(", ")) };
        let names: Vec<String> = self.files.files.iter().map(|(typed, _)| shell_path(typed)).collect();
        let again = format!("skep import {} --change {change}{}", names.join(" "), self.words());
        const AGAIN: &str = "The same line, typed again, brings them in, each once.";
        let end = match why {
            Why::Overtaken(path) => {
                let ends = Unread::refused(format!("{UNDONE}: another run has taken {} in the change {change} meanwhile, by another act. {left}{held} `{}` shows what stands there now.", self.typed(&path), within.line(self.reading, "diff", "", "")));
                return ends.in_six_words(None).knowing(json!({"ends": "overtaken", "path": path}));
            }
            Why::Mismatched(path, draft) => {
                let ends = Unread::refused(format!("{UNDONE}: what the board holds of {} is not what was sent. Its draft is {draft}, which no change names. {left}", self.typed(&path)));
                return ends.in_six_words(None).knowing(json!({"ends": "mismatched", "path": path, "draft": draft}));
            }
            Why::Clashes(clashes) => Unread::refused(format!("{UNDONE}: by now the change {change} does not go with the state that it is over: {}. {left}{held}", clashes.iter().map(|clash| format!("{}: {}", self.typed(&clash.path), clash.why)).collect::<Vec<_>>().join("; "))),
            Why::Unread(change::Unread::Unknown(fault)) => unknown(change, &fault).also([&format!("{left}{held}")]),
            Why::Unread(change::Unread::Refused(refusal)) => self.under.with(|session| self.reading.refused(&Reader::new(self.reading.board(), Some(session.token())), refusal)).also([&format!("{left}{held} {AGAIN}")]),
            Why::NotKnown(why) => Unread::not_known(format!("whether the files are in the change {change} is not known: no answer came that says so ({why}). All of them are, or none. They are private either way. {AGAIN} `{}` shows what the change has.", within.line(self.reading, "diff", "", ""))),
            Why::Moving | Why::AnotherState => Unread::refused(format!("{UNDONE}: other runs wrote in the change first, as often as it was tried. {left}{held} {AGAIN}")),
            Why::Unwritten(Unwritten::Refused(rejection, _)) => Unread::by_the_board(format!("{UNDONE}: the board refused a write ({}{}). {left}{held}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
            Why::Unwritten(Unwritten::Unknown(why)) => Unread::not_known(format!("{UNDONE}: no answer came to a write ahead of the one that names the files in it ({why}). What that write may have left is private, and named by no change.{held} {AGAIN}")),
            Why::Unwritten(Unwritten::Failed(halt)) => self.reading.no_answer(halt).also([&format!("{left}{held} {AGAIN}")]),
            Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("{UNDONE}: the board ended the session meanwhile. {left}{held} {AGAIN}")),
        };
        end.in_six_words(Some(&again))
    }
}

/// Returns the refusal of a line that names `named` things, of which `stops` stop it.
fn refuses(stops: &[Stopping], named: usize) -> Unread {
    let each: Vec<String> = stops.iter().map(|stop| format!("- {}: {}.", stop.path, stop.why)).collect();
    let others = if stops.len() < named { " What else the line names comes in once it names none of these." } else { "" };
    Unread::refused(format!("{UNDONE}:")).also(&each).also([&format!("{NOTHING}{others}")]).knowing(json!({"is": stops[0].is, "stopped_by": stops.iter().map(|stop| json!({"path": stop.path, "is": stop.is, "why": stop.why})).collect::<Vec<_>>()}))
}

/// Says why a name is none of a file that comes in.
fn not_taken(here: &Path, typed: &Path, not: &NotTaken) -> Stopping {
    let place = |at: &Path| named(at.as_os_str().as_encoded_bytes());
    let (is, why) = match not {
        NotTaken::Nothing => ("nothing_there", "nothing stands there, neither a file nor a folder".to_string()),
        NotTaken::Folder => ("folder", "it is a folder, and this build brings no whole folder into a change: name the files in it that are new".to_string()),
        NotTaken::NoFile(what) => ("no_file", format!("it is {what}, and no file")),
        NotTaken::Symlink(at) if here.join(typed) == *at => ("symlink", "it is a symlink, and this build brings none into a change. The file that it leads to comes in by its own path, where that is in this folder".to_string()),
        NotTaken::Symlink(at) => ("symlink", format!("it leads through a symlink, {}, and what that leads to may lie outside the project. A file comes in by the path at which it stands", place(at))),
        NotTaken::NoName => ("no_text_name", "its name is no UTF-8 text, and a file of a project has one that is: give it another".to_string()),
        NotTaken::NoTrees => ("no_path", format!("no project holds a file under such a name. What stands in `.git`, in `{FOLDER}` or in `.skep` is no file of one: give the file another name, or another place")),
        NotTaken::NoPlace => ("no_place", "it stands in no folder of a project, so it would go to the path that is typed, and one that is typed from the root, or with `..`, names no place in a project: type the line in the folder above the path that is meant".to_string()),
        NotTaken::Keys(store) => ("key_store", format!("it stands in {}, a key store of yours, and nothing that stands in one comes in", place(store))),
        NotTaken::TooLarge(size) => ("too_large", too_long(*size)),
        NotTaken::Changed => ("changed", "it changed while it was read: type the line again once nothing writes in it".to_string()),
        NotTaken::Unread(why) => ("not_read", format!("it was not read: {why}")),
    };
    Stopping { path: place(typed), why, is }
}

/// Says why no change takes a file of `size` bytes in.
fn too_long(size: u64) -> String {
    format!("it has {size} bytes, and a change is handed in whole: no hand-in takes more than {MOST_BYTES} bytes of new words")
}

/// What is said of files that come in.
struct Plan {
    /// What is known of each that a person would not guess.
    beside: Vec<String>,
    /// The same, with what sending them means, ahead of the first write.
    before: Vec<String>,
    /// The page on which the change was handed in, where it was.
    sealed_in: Option<String>,
}

/// A file of a folder that is in no change, with what this command would do with it.
pub(super) struct WouldCome {
    /// Its path, from the project's root; `None` where it is not to be spelled.
    pub(super) path: Option<String>,
    /// Its size.
    pub(super) size: u64,
    /// Why it would be refused, as a clause; `None` where it would come in.
    pub(super) stopped_by: Option<String>,
}

/// Tells of each of `paths`, files of the folder at `root` that an import of it lists, whether
/// `skep import` would bring it into the change `within`, with nothing sent. `recorded` is what
/// the folder's record says.
///
/// # Errors
///
/// What keeps all of it from being told, as a clause.
#[allow(clippy::too_many_arguments)]
pub(super) fn would_come(c: &CommandLine, reading: &Reading, token: &Token, account: &str, within: &In, root: &Path, recorded: &[Recorded], paths: &[Vec<u8>]) -> Result<Vec<WouldCome>, String> {
    use std::os::unix::ffi::OsStrExt;
    let stores = c.key_stores().map_err(|usage| usage.0)?;
    let own = store_of(c).map_err(|_| "the store of keys does not open".to_string())?.own_secrets();
    let typed: Vec<PathBuf> = paths.iter().map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path))).collect();
    let found = find_files(root, &typed, &stores).map_err(|apart| apart_said(&apart))?;
    let base = reading.inside.as_ref().and_then(|inside| inside.config.base.as_ref());
    let into = Bringing { kept: &within.kept, found: &within.found, laid: within.has(), folder: Some((root, base, recorded)) };
    let files: Vec<&Named> = found.files.iter().filter_map(|(_, file)| file.as_ref().ok()).collect();
    let reader = Reader::new(reading.board(), Some(token));
    let mut comes = weigh(&reader, &into, &files).map_err(|refusal| refusal.to_string())?.into_iter();
    let lines = std::cell::OnceCell::new();
    let is_met = |file: &Named| looked_through(&[file], &own, token, || lines.get_or_init(|| Lines::read_for(reading.board(), token, account)).clone()).is_err();
    let all = found.files.iter().map(|(typed, file)| {
        let path = typed.to_string_lossy().into_owned();
        // The name by itself, of whatever stands there: one that holds a secret is not spelled.
        let is_in_its_name = is_met(&Named { path: path.clone(), at: root.join(typed), bytes: Vec::new(), may_run: false });
        let path = (!is_in_its_name).then_some(path);
        let file = match file {
            Ok(file) => file,
            Err(not) => {
                let why = match not {
                    NotTaken::NoName => "its name is no UTF-8 text".to_string(),
                    NotTaken::Symlink(_) => "it is a symlink, or leads through one".to_string(),
                    not => not_taken(root, typed, not).why,
                };
                return WouldCome { path, size: 0, stopped_by: Some(why) };
            }
        };
        let stops = match comes.next() {
            Some(Comes::Not(why)) => Some(in_short(reading, &why)),
            _ => None,
        };
        let too_long = (file.bytes.len() as u64 > MOST_BYTES).then(|| format!("it has {} bytes, and no hand-in takes more than {MOST_BYTES} bytes of new words", file.bytes.len()));
        let secret = if is_in_its_name { Some("what looks like a secret stands in its name") } else { is_met(file).then_some("what looks like a secret stands in it") };
        WouldCome { path, size: file.bytes.len() as u64, stopped_by: stops.or(too_long).or(secret.map(str::to_string)) }
    });
    Ok(all.collect())
}

/// Returns why a file does not come in, as a clause that gives no way on.
fn in_short(reading: &Reading, why: &Stops) -> String {
    let all = |paths: &[String]| paths.iter().map(|path| named(reading.typed(path).as_bytes())).collect::<Vec<_>>().join(", ");
    match why {
        Stops::Differs { .. } => "other words stand at its path".to_string(),
        Stops::Mode | Stops::MayRun => "it may be run, and this build cannot bring that in with it".to_string(),
        Stops::NoText => "it is no text".to_string(),
        Stops::Symlink => "the project has a symlink at that path".to_string(),
        Stops::Folder => "the project has a folder at that path".to_string(),
        Stops::Inside(above) => format!("there is a file at {}, where a folder would have to be", named(reading.typed(above).as_bytes())),
        Stops::TakenOut { .. } => "the change takes another file out there".to_string(),
        Stops::TakenOutSince(_) => "the project has taken out the file that stood there when this one was written".to_string(),
        Stops::NotYet(_) => "it is a file of a later state of the project than the one that the change is over".to_string(),
        Stops::OfAnother(other) => format!("it is the file that another change brings in, {other}"),
        Stops::Renamed(gone) => format!("it holds the very bytes of {}, which this folder lacks, so it is most likely that file renamed, and this build gives no file another name", all(gone)),
    }
}

/// Returns what came in, as a sentence names it: so many new files, and so many of the
/// project's that the change took out before.
fn came(new: usize, back: usize) -> String {
    let files = if new == 1 { "1 new file".to_string() } else { format!("{new} new files") };
    let returned = if back == 1 { "1 file that it took out before".to_string() } else { format!("{back} files that it took out before") };
    match (new, back) {
        (_, 0) => files,
        (0, _) => returned,
        _ => format!("{files} and {returned}"),
    }
}

/// Says what a line that brought nothing in has left.
fn left(wrote: bool) -> &'static str {
    if wrote { "What was written before is private, and no change names it." } else { "Nothing was written." }
}
