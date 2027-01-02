//! `skep rm <path> ...`, the thirty-eighth command: files taken out of a project, in an open
//! change of it (SOURCE-CLIENT-1137), over `skep_client::change::take_out`.
//!
//! **Which paths.** Those of files, each typed by its name, by the rules of every path of a
//! project (`read_lines`): from where one stands in the project's folder, and else from the
//! project's root. A folder and a symlink are refused, for this build takes neither out. What
//! the change has counts, and not what the folder shows, so a file that was deleted there is
//! taken out as any other.
//!
//! **Which change.** The one that `--change` names, else the one that the folder's record
//! does. With neither nothing is written, and the changes that the account has open are named
//! ahead of the line that begins one (SOURCE-CLIENT-1506).
//!
//! **All of the line, or nothing** (SOURCE-CLIENT-1524). Every path is looked at first, and
//! each that stops the line is told, with what else of it is out already; what goes, goes by
//! one write of the change's document.
//!
//! **What it asks.** Nothing: what it writes is private, and is taken back by a line of its
//! own answer. What would be learned too late, that a seal which stands does not hold it, is
//! said ahead of the write (SOURCE-CLIENT-1507).
//!
//! **What its answer says.** That the project has the file until the change lands, that the
//! folder's file stands, and what the next `skep export` there does with it
//! (SOURCE-CLIENT-1523, SOURCE-CLIENT-1851); which draft holds what the change had of it
//! (SOURCE-CLIENT-1852); that nothing published goes (SOURCE-CLIENT-1850); the links that are
//! left on it; and the two ways back, with the end of each (SOURCE-CLIENT-1861): the restore
//! of the change's document, and the import of the path, which is given as a line only where
//! the folder's file is such that it does what is said.
//!
//! **The same line again** writes nothing where the change takes the file out already, and
//! says the same (SOURCE-CLIENT-1855). Of a file that the change had brought in nothing says
//! that it was there, so that line is refused, and says so (SOURCE-CLIENT-1863).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use skep_client::change::back::way_back_from_a_removal;
use skep_client::change::foreseen::edition_of;
use skep_client::change::take_out::{put, weigh, Goes, Out, Put, Stops, Why};
use skep_client::change::{self, Unwritten};
use skep_client::media::MAX_FILE_BYTES;
use skep_client::tree::import::named::entries;
use skep_client::tree::names::Entry;
use skep_client::tree::read::{FileRead, Reader};
use skep_client::tree::record::File as Recorded;

use super::in_change::{asked, exports, find, none_open, of_the_folder, unknown, In};
use super::read_lines::{near, parts, resolved};
use super::reading::{a_tree, document_text, ended, is_an_address, joined, named, prints, On, Reading, Unread};
use super::texting::Under;
use super::{clipped, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep rm <path> ...";

/// What a line that failed did not do.
const UNDONE: &str = "nothing was taken out";

/// What is said beneath a refusal.
const NOTHING: &str = "Nothing was written.";

/// How often the paths are looked for again where the change was moved meanwhile.
const TRIES: usize = 5;

/// The most links that a sentence names.
const NAMED: usize = 12;

/// Takes the files that the line names out of their project, in an open change.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`] gives;
/// the folder of a sealed change; a path that leads out of the folder; no key; no change
/// named; what [`find`] gives; what stops a path; and what became of the write.
pub fn rm(c: &CommandLine) -> Result<(), Stop> {
    ended(c, takes(c).map_err(|unread| unread.in_six_words(None)))
}

fn takes(c: &CommandLine) -> Result<(), Unread> {
    let typed = c.operands();
    if typed.is_empty() {
        return Err(Usage(format!("<path> is required: the files to take out of the project, as `{FORM}`")).into());
    }
    if let Some(address) = typed.iter().find(|what| is_an_address(what)) {
        return Err(Usage(format!("`{}` reads as an address, and a file is taken out by its path: type `./{0}` for the file that is called so", clipped(address))).into());
    }
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let change = asked(c)?;
    let names = typed.iter().map(|what| parts(what)).collect::<Result<Vec<_>, Usage>>()?;
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?;
    let mut paths: Vec<(String, bool)> = Vec::new();
    for (what, names) in typed.iter().zip(&names) {
        let path = resolved(names, reading.inside.as_ref())?;
        // One that the line gives twice goes once.
        if !paths.iter().any(|(own, _)| *own == path) {
            paths.push((path, what.ends_with('/')));
        }
    }
    let _patiently = reading.board().patiently();
    let under = Under::open(&reading)?;
    let line = Line { c, reading: &reading, under: &under, paths: &paths };
    let made = match &change {
        Some(change) => line.takes(change).map_err(|unread| unread.in_six_words(None).knowing(json!({"change": change}))),
        None => Err(line.no_change()),
    };
    let before: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).cloned().collect();
    under.close();
    made.map_err(|unread| unread.after(&before))
}

/// One line at work.
struct Line<'l, 'r> {
    c: &'l CommandLine,
    reading: &'l Reading,
    under: &'l Under<'r>,
    /// Each path from the project's root, once, and whether a slash stood behind it.
    paths: &'l [(String, bool)],
}

/// A path that stops the line: how it is typed, why, as a sentence, and the word for it.
struct Stopping {
    path: String,
    why: String,
    is: &'static str,
}

/// What stands in the folder at a path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Here {
    /// The line is typed in no folder of the project.
    NoFolder,
    Nothing,
    /// The very file that the state beneath the change has; or, where nothing was asked of
    /// that, any.
    Same,
    Other,
}

impl Line<'_, '_> {
    fn typed(&self, path: &str) -> String {
        named(self.reading.typed(path).as_bytes())
    }

    fn all<'p>(&self, paths: impl IntoIterator<Item = &'p str>, between: &str) -> String {
        paths.into_iter().map(|path| self.typed(path)).collect::<Vec<_>>().join(between)
    }

    fn no_change(&self) -> Unread {
        let Some(tree) = self.reading.tree_named() else {
            return Unread::refused(format!("no change is named, and this is no folder of a project, so nothing says what the files are to be taken out of. {NOTHING} `--change <change>` names one, by the address that `skep change new` gave; each path is then from the project's root."));
        };
        let none = if self.reading.inside.is_some() { "no change is open in this folder" } else { "no change is named" };
        let line = format!("skep rm {}", self.all(self.paths.iter().map(|(path, _)| path.as_str()), " "));
        none_open(self.reading, self.under, tree, &format!("{none}, and a file is taken out in one alone: the project {tree} itself stays as it is. {NOTHING}"), &line, "takes this out", NOTHING)
    }

    fn within(&self, change: &str) -> Result<In, Unread> {
        self.under.with(|session| find(self.reading, &mut Reader::new(self.reading.board(), Some(session.token())), session.account(), change, true))
    }

    fn takes(&self, change: &str) -> Result<(), Unread> {
        let nothing = [NOTHING.to_string()];
        for _ in 0..TRIES {
            let within = self.within(change).map_err(|unread| unread.also(&nothing))?;
            let weighed = self.weighed(&within).map_err(|unread| unread.knowing(within.facts(self.reading, None)))?;
            let (before, was_handed_in) = self.said_before(&within, &weighed).map_err(|unread| unread.knowing(within.facts(self.reading, None)).also(&nothing))?;
            if weighed.iter().all(|(_, goes)| matches!(goes, Goes::Held(_))) {
                return self.tells(&within, &[], was_handed_in, &Put { paths: weighed, gone: Vec::new(), back: None });
            }
            before.iter().for_each(talk);
            let made = self.under.with(|session| {
                let reader = Reader::new(self.reading.board(), Some(session.token()));
                put(self.reading.board(), session.token(), &reader, change, &within.found, &weighed)
            });
            match made {
                Ok(put) => return self.tells(&within, &before, was_handed_in, &put),
                Err(Why::AnotherState) => talk(format!("The change {change} was moved to another state of the project meanwhile, so the paths are looked at once more, over that one.")),
                Err(why) => return Err(self.not_taken(&within, why).knowing(within.facts(self.reading, None))),
            }
        }
        Err(Unread::refused(format!("{UNDONE}: the change was moved to another state, as often as it was tried. {NOTHING} The same line can be typed again.")))
    }

    /// Says what becomes of each path.
    ///
    /// # Errors
    ///
    /// Every path that stops the line, each with its reason, and what of the others is out
    /// already.
    fn weighed(&self, within: &In) -> Result<Vec<(String, Goes)>, Unread> {
        let weighed: Vec<(String, Goes)> = self.paths.iter().map(|(path, _)| (path.clone(), weigh(&within.kept, &within.found, within.has(), within.later.as_ref(), path))).collect();
        let mut stops = Vec::new();
        for ((path, goes), (_, slash)) in weighed.iter().zip(self.paths) {
            match goes {
                Goes::Not(why) => stops.push(self.stopped_by(within, path, why)),
                _ if *slash => stops.push(Stopping { path: self.typed(path), why: "it is a file, and is typed with no `/` at its end".to_string(), is: "slash" }),
                _ => {}
            }
        }
        if stops.is_empty() {
            return Ok(weighed);
        }
        let each: Vec<String> = stops.iter().map(|stop| format!("- {}: {}.", stop.path, stop.why)).collect();
        let held = self.all(weighed.iter().filter(|(_, goes)| matches!(goes, Goes::Held(_))).map(|(path, _)| path.as_str()), ", ");
        let held = if held.is_empty() { String::new() } else { format!(" The change takes out already, and goes on doing so: {held}.") };
        let others = if weighed.iter().any(|(_, goes)| matches!(goes, Goes::Out(_) | Goes::LetGo { .. })) { " What else the line names is taken out once it names none of these." } else { "" };
        Err(Unread::refused(format!("{UNDONE}:")).also(&each).also([&format!("{NOTHING}{others}{held}")]).knowing(json!({"is": stops[0].is, "stopped_by": stops.iter().map(|stop| json!({"path": stop.path, "is": stop.is, "why": stop.why})).collect::<Vec<_>>()})))
    }

    fn stopped_by(&self, within: &In, path: &str, why: &Stops) -> Stopping {
        let change = within.change();
        let (is, why) = match why {
            Stops::Symlink(target) => ("symlink", format!("it is a symlink, to {}, and this build takes none out of a project", named(target))),
            Stops::Folder(count) => ("folder", format!("it is a folder, with {} beneath it, and this build takes out no whole folder: name the files. `skep list-tree {}{}` lists the project's", if *count == 1 { "1 path".to_string() } else { format!("{count} paths") }, within.tree(), self.reading.settings.words())),
            Stops::Later(document) => ("not_there_yet", format!("the project has it in a later state than the one that the change {change} is over, as {document}, so the change has nothing to take out yet. {}", within.later.as_ref().map(|later| within.moves(self.reading, later).trim_end_matches('.').to_string()).unwrap_or_default())),
            Stops::Nothing => {
                let stands = self.reading.inside.as_ref().is_some_and(|inside| std::fs::symlink_metadata(inside.root.join(path)).is_ok());
                let here = if stands { ". What stands there in this folder is in no change and in no project: it is yours alone, and skep has nothing of it to take out" } else { "" };
                let near = near(within.has().state.names(), path);
                let near = if near.is_empty() { String::new() } else { format!(". Another path comes near: {}", self.all(near, ", ")) };
                ("nothing_there", format!("neither the project nor the change {change} has such a file{here}{near}. Where the change had brought it in, and a `skep rm` of it went in before, that one did it"))
            }
        };
        Stopping { path: self.typed(path), why, is }
    }

    /// Returns what is said ahead of the write, that what was handed in before does not hold
    /// it (SOURCE-CLIENT-1507), with whether anything was.
    fn said_before(&self, within: &In, weighed: &[(String, Goes)]) -> Result<(Vec<String>, bool), Unread> {
        let edition = self.under.with(|session| {
            let reader = Reader::new(self.reading.board(), Some(session.token()));
            edition_of(&reader, &within.kept).map_err(|refusal| self.reading.refused(&reader, refusal))
        })?;
        let Some(edition) = edition else { return Ok((Vec::new(), false)) };
        let document = within.kept.document();
        let lets_go = weighed.iter().filter(|(_, goes)| matches!(goes, Goes::LetGo { .. })).count();
        let takes_out = weighed.iter().any(|(_, goes)| matches!(goes, Goes::Out(_)));
        // Where the line does nothing anew, what it did before can be in that seal.
        if !takes_out && lets_go == 0 {
            return Ok((Vec::new(), true));
        }
        let is_empty = !takes_out && document.files.is_empty() && document.removed.is_empty() && document.added.len() == lets_go;
        let then = if is_empty { "This leaves nothing in the change, so no new seal can be made of it: only whoever judges or lands the change can keep the older one out." } else { "It is no seal of the change as it will be: for that the change has to be handed in again." };
        Ok((vec![format!("The change was handed in before, in {edition}. That seal does not hold what this line does, and it can still be judged and landed as it is. {then}")], true))
    }

    // ── what is said ──────────────────────────────────────────────────

    /// Looks what stands in the folder at `path`, against the version that the state beneath
    /// the change has, where there is one.
    fn here(&self, path: &str, version: Option<(&str, bool)>) -> Here {
        use std::os::unix::fs::PermissionsExt;
        let Some(inside) = &self.reading.inside else { return Here::NoFolder };
        // Nothing behind a symlink is the folder's.
        let through = path.match_indices('/').any(|(at, _)| std::fs::symlink_metadata(inside.root.join(&path[..at])).is_ok_and(|seen| seen.is_symlink()));
        let at = inside.root.join(path);
        let Ok(seen) = std::fs::symlink_metadata(&at) else { return Here::Nothing };
        if through || !seen.is_file() {
            return Here::Other;
        }
        let Some((version, may_run)) = version else { return Here::Same };
        let Ok(own) = std::fs::read(&at) else { return Here::Other };
        let is_it = self.under.with(|session| {
            let reader = Reader::new(self.reading.board(), Some(session.token()));
            match reader.text_at(version, MAX_FILE_BYTES).map(|text| text.came.read) {
                Ok(FileRead::Whole(bytes)) => bytes == own,
                Ok(FileRead::Stored { cell, .. }) => cell.size == own.len() as u64 && skep_client::tree::record::Hash::blake3(&cell.hash) == skep_client::tree::record::Hash::of(&own),
                _ => false,
            }
        });
        if is_it && may_run == (seen.permissions().mode() & 0o100 != 0) { Here::Same } else { Here::Other }
    }

    /// Tells what is out of the change.
    ///
    /// # Errors
    ///
    /// Where whoever reads the output takes no more of it: the files are out all the same, and
    /// that is said.
    fn tells(&self, within: &In, before: &[String], was_handed_in: bool, put: &Put) -> Result<(), Unread> {
        let (change, words) = (within.change(), self.reading.settings.words());
        let now = self.within(change).ok();
        let after = now.as_ref().unwrap_or(within);
        let outs: Vec<(&str, &Out, bool)> = put.paths.iter().filter_map(|(path, goes)| match goes {
            Goes::Out(out) => Some((path.as_str(), out, false)),
            Goes::Held(out) => Some((path.as_str(), out, true)),
            _ => None,
        }).collect();
        let lets: Vec<_> = put.paths.iter().filter_map(|(path, goes)| if let Goes::LetGo { added, stays } = goes { Some((path.as_str(), added, stays)) } else { None }).collect();
        let count = put.paths.iter().filter(|(_, goes)| !matches!(goes, Goes::Held(_))).count();
        let files = |count: usize| if count == 1 { "1 file".to_string() } else { format!("{count} files") };
        let (word, first) = if count > 0 { ("done", format!("{} taken out, in the change {change}", files(count))) } else { ("unchanged", format!("nothing is left to take out, in the change {change}")) };

        let may_run = |path: &str| matches!(within.found.state.names().at(path), Some(Entry::File(file)) if file.executable.is_some());
        let is_here: BTreeMap<&str, Here> = outs.iter().map(|(path, out, _)| (*path, self.here(path, Some((out.version.as_deref().unwrap_or(&out.removed.file), may_run(path)))))).chain(lets.iter().map(|(path, ..)| (*path, self.here(path, None)))).collect();
        let recorded: Vec<Recorded> = self.reading.inside.as_ref().and_then(|inside| entries(&inside.root).ok().flatten()).unwrap_or_default();
        let is_in = self.reading.inside.as_ref().and_then(|inside| inside.config.in_change()) == Some(change);
        let that = |which: &dyn Fn(&str) -> bool, from: &[&str]| from.iter().copied().filter(|path| which(path)).map(str::to_string).collect::<Vec<String>>();
        let spelled = |paths: &[String], between: &str| self.all(paths.iter().map(String::as_str), between);

        let mut said: Vec<String> = Vec::new();
        let (mut text, mut facts) = (String::new(), Vec::new());
        for (path, goes) in &put.paths {
            let name = self.typed(path);
            match goes {
                Goes::Out(out) | Goes::Held(out) => {
                    let is_held = matches!(goes, Goes::Held(_));
                    text += &format!("{:<7}  {name}  document {}{}\n", if is_held { "held" } else { "removed" }, out.removed.file, out.removed.draft.as_ref().map(|draft| format!("  edited in {draft}")).unwrap_or_default());
                    facts.push(json!({"path": path, "is": if is_held { "held" } else { "removed" }, "document": out.removed.file, "version": out.version, "edited_in": out.removed.draft, "places_let_go": out.places}));
                }
                Goes::LetGo { added, stays } => {
                    text += &format!("{:<7}  {name}  draft {}\n", "let go", added.draft);
                    facts.push(json!({"path": path, "is": "let_go", "draft": added.draft, "still_takes_out": stays.as_ref().map(|stays| &stays.file)}));
                }
                Goes::Not(_) => {}
            }
        }
        said.extend(put.gone.iter().map(|path| format!("Another run of yours had taken {} out of the change meanwhile.", self.typed(path))));
        said.extend(after.not_whole(self.reading));

        if !outs.is_empty() {
            let (all, it) = (self.all(outs.iter().map(|(path, ..)| *path), ", "), if outs.len() == 1 { "it" } else { "them" });
            let is_private = if was_handed_in { "and private, but for what a seal of the change says of it already" } else { "which is private" };
            said.push(format!("{all}: out in the change {change} alone, {is_private}. The project {} has {it} still, for everybody, until the change lands, and this build of skep lands no such change yet.", within.tree()));
            let paths: Vec<&str> = outs.iter().map(|(path, ..)| *path).collect();
            let (same, other, nothing) = (that(&|path| is_here[path] == Here::Same, &paths), that(&|path| is_here[path] == Here::Other, &paths), that(&|path| is_here[path] == Here::Nothing, &paths));
            let line = if is_in { format!("skep export{words}") } else { exports(self.reading, change) };
            if self.reading.inside.is_none() {
                said.push("No file in any folder was touched: each folder of the project keeps its own until a `skep export` writes the change there.".to_string());
            } else {
                said.extend((!same.is_empty()).then(|| format!("No file of this folder was touched: {} stands here as it was, for what is built and tested too, until `{line}`, in the folder, writes the change here. That takes {} out of the folder.", spelled(&same, ", "), if same.len() == 1 { "it" } else { "them" })));
                said.extend((!other.is_empty()).then(|| format!("No file of this folder was touched: what stands at {} is not as the project has it there. `{line}`, in the folder, does not delete that: it moves it aside, and names where it then is.", spelled(&other, ", "))));
                said.extend((!nothing.is_empty()).then(|| format!("This folder has no file at {}.", spelled(&nothing, ", "))));
            }
        }
        said.extend(outs.iter().filter(|(_, out, _)| out.was_left_out).map(|(path, ..)| format!("A move of the change had left this removal of {} out, since the file was edited meanwhile. That is settled by this: the file goes as the project has it now, with that edit.", self.typed(path))));
        for (path, out, _) in outs.iter().filter(|(_, out, _)| out.removed.draft.is_some()) {
            let draft = out.removed.draft.as_deref().unwrap_or_default();
            let places = match out.places {
                0 => String::new(),
                1 => " With it went the 1 place of it that a move had left out.".to_string(),
                n => format!(" With it went the {n} places of it that a move had left out."),
            };
            said.push(format!("The change had edited {}. Those edits are out of it too, and stand in the private draft {draft}: `skep read-lines {draft}{words}` shows it.{places}", self.typed(path)));
        }
        for (path, added, stays) in &lets {
            let (name, draft) = (self.typed(path), &added.draft);
            let here = match is_here[path] {
                Here::NoFolder => " No file in any folder was touched.".to_string(),
                Here::Nothing => " This folder has no file there.".to_string(),
                _ if recorded.iter().any(|entry| entry.path == **path && !entry.somebodys && entry.change.as_deref() == Some(change)) => " The file here was not touched. An export wrote it, so the next one takes it out of this folder, or moves it aside where it was edited here.".to_string(),
                _ => " The file here was not touched, and is your own again: no export takes it out.".to_string(),
            };
            said.push(format!("The change itself had brought {name} in, and has let it go: nothing in it says that it was there, and the project never had it. Its text stays in the private draft {draft}: `skep read-lines {draft}{words}` shows it.{}{here}", if was_handed_in { " What a seal of the change says of it stays public all the same." } else { "" }));
            said.extend(stays.as_ref().map(|stays| format!("The change goes on taking out the file that the project has at {name}, {}.", stays.file)));
        }
        said.push("Nothing of this leaves the board: what was published of a file stays readable for good, and the rest of it stays there, private. Where a secret stands in either, make it useless where it was issued.".to_string());

        let links = self.links(&outs);
        said.extend(links.as_ref().err().map(|why| format!("Which links are left on what was taken out was not read ({why}).")));
        for (path, links) in links.iter().flatten() {
            let more = if links.len() > NAMED { format!(", and {} more", links.len() - NAMED) } else { String::new() };
            said.push(format!("On {} {} left, where no path of the project leads once the change lands: {}{more}.", self.typed(path), if links.len() == 1 { "1 link is".to_string() } else { format!("{} links are", links.len()) }, links.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ")));
        }
        said.extend(after.beside(self.reading, &outs.iter().map(|(_, out, _)| out.removed.file.as_str()).collect::<Vec<_>>()));
        let document = after.kept.document();
        said.extend((now.is_some() && document.files.is_empty() && !document.has_paths()).then(|| "Nothing is left in the change.".to_string()));
        said.extend(after.is_not_landed(self.reading));
        said.extend(now.is_none().then(|| format!("Whether the change is whole was not read: `{}` says it.", within.line(self.reading, "change mend", "", ""))));
        let account = self.under.with(|session| session.account().to_string());
        said.push(format!("This was done as the account {account}, {}.", self.reading.named_by.told()));
        said.push(format!("All that the change did so far: `{}`", after.line(self.reading, "diff", "", "")));

        // The ways back, the one that brings all of it back first.
        let back = put.back.or_else(|| {
            let documents: Vec<&str> = outs.iter().map(|(_, out, _)| out.removed.file.as_str()).collect();
            self.under.with(|session| way_back_from_a_removal(&Reader::new(self.reading.board(), Some(session.token())), &after.kept, &documents).ok().flatten()).filter(|_| now.is_some() && count == 0 && !documents.is_empty())
        });
        let back = back.map(|(at, as_of)| format!("skep restore {change} --at {at} --as-of {as_of}{words}"));
        said.push(match &back {
            Some(back) => format!("To take all of this back: `{back}`. Each file is then in the change again just as it was, with its edits. That holds until something else is written in the change, or it is handed in."),
            None => "No line takes this back with the edits any more, or none is known: something else was written in the change since.".to_string(),
        });
        let later = self.later(within, &outs, &lets, &is_here, &mut said);

        let text = if self.c.switch("--json") {
            let earlier = self.under.said.borrow();
            let all: Vec<&String> = self.reading.said.iter().chain(before).chain(earlier.iter()).chain(&said).collect();
            document_text(&joined(after.facts(self.reading, None), json!({
                "outcome": word,
                "ending": word,
                "account": account,
                "account_named_by": self.reading.named_by.word(),
                "files": facts,
                "links_left": links.ok().map(|links| links.into_iter().flat_map(|(_, links)| links).collect::<Vec<String>>()),
                "at": put.back.map(|(_, at)| at),
                "public": false,
                "back": back,
                "back_later": later,
                "next": null,
                "said": all,
            })))
        } else {
            format!("{word}: {first} of the project {}, over its state {}\n{text}", within.tree(), within.state())
        };
        prints(&text).map_err(|_| Unread::in_part(format!("{first}, but whoever reads this output took no more of it. `{}` shows all that the change did.", within.line(self.reading, "diff", "", ""))))?;
        said.iter().for_each(talk);
        Ok(())
    }

    /// Says how each file comes back once the restore is closed, and returns the line where
    /// one does it as the folder stands now.
    fn later(&self, within: &In, outs: &[(&str, &Out, bool)], lets: &[(&str, &skep_client::change::document::Added, &Option<skep_client::change::document::Removed>)], is_here: &BTreeMap<&str, Here>, said: &mut Vec<String>) -> Option<String> {
        let words = self.reading.settings.words();
        let import = |paths: &[&str]| format!("skep import {} --change {}{words}", self.all(paths.iter().copied(), " "), within.change());
        let (mut works, mut waits): (Vec<&str>, Vec<(&str, &Out)>) = (Vec::new(), Vec::new());
        for (path, out, _) in outs {
            let has_a_folder = |found: &skep_client::tree::read::Found| found.state.names().iter().any(|entry| entry.path().strip_prefix(path).is_some_and(|rest| rest.starts_with('/')));
            // Something else of the change's stands there by now.
            if has_a_folder(within.has()) {
                said.push(format!("In the place of {} the change has a folder by now, with files in it. Those are not taken out by this line: each is, by its own name. While they are there, no import puts the file back.", self.typed(path)));
            } else if within.has().state.names().at(path).is_some_and(|entry| matches!(entry, Entry::File(file) if file.document != out.removed.file)) {
                said.push(format!("For later no line puts the project's {} back: the change brings another file in at that path.", self.typed(path)));
            } else if is_here[path] == Here::Same {
                works.push(path);
            } else {
                waits.push((path, out));
            }
        }
        if !works.is_empty() {
            let (it, its, them) = if works.len() == 1 { ("the file", "the same document is at its path", "the file here is") } else { ("the files", "the same documents are at their paths", "the files here are") };
            said.push(format!("Later: `{}` puts {it} back: {its} again, with each link, and without any edit of the change's. It does so for as long as {them} as the project has {}, so before an export takes {} out of this folder.", import(&works), if works.len() == 1 { "it" } else { "them" }, if works.len() == 1 { "it" } else { "them" }));
        }
        for (path, out) in waits {
            let shows = out.version.as_ref().map(|version| format!(" `skep read-lines {version}{words}` shows a text as it is there, and `skep export {} <a new folder> --at {}{words}` writes the whole project out.", within.tree(), within.state())).unwrap_or_default();
            said.push(format!("Later: `skep import`, typed with the path of {}, puts the file back, without any edit of the change's, once a folder of the project has it there just as the project does.{shows}", self.typed(path)));
        }
        let mut new = Vec::new();
        for (path, added, stays) in lets {
            let (name, draft) = (self.typed(path), &added.draft);
            if stays.is_some() {
                said.push(format!("For later no line brings that {name} back in: the change takes out the project's file at its path, and this build brings no other in there."));
            } else if is_here[path] == Here::Same {
                new.push(*path);
            } else {
                said.push(format!("Later: a file with its text, which `skep read-lines {draft}{words}` shows, comes in at {name} by `skep import`, from a folder of the project."));
            }
        }
        if !new.is_empty() {
            said.push(format!("Later: `{}` brings {} in again as {} here, without what was edited in skep since the last export into this folder.", import(&new), self.all(new.iter().copied(), ", "), if new.len() == 1 { "it is" } else { "they are" }));
        }
        let all: Vec<&str> = works.into_iter().chain(new).collect();
        (!all.is_empty()).then(|| import(&all))
    }

    /// Finds the links that are left on each file of the project that is out: none of a file
    /// on which there is none.
    fn links<'p>(&self, outs: &[(&'p str, &Out, bool)]) -> Result<Vec<(&'p str, BTreeSet<String>)>, String> {
        self.under.with(|session| {
            let reader = Reader::new(self.reading.board(), Some(session.token()));
            let mut left = Vec::new();
            for (path, out, _) in outs {
                let links = reader.links_on(&out.removed.file).map_err(|refusal| refusal.to_string())?;
                left.extend((!links.is_empty()).then_some((*path, links)));
            }
            Ok(left)
        })
    }

    /// Returns how a line ends whose files are not known to be out.
    fn not_taken(&self, within: &In, why: Why) -> Unread {
        let change = within.change();
        let again = format!("skep rm {} --change {change}{}{}", self.all(self.paths.iter().map(|(path, _)| path.as_str()), " "), if self.reading.inside.is_some() { String::new() } else { format!(" --tree {}", within.tree()) }, self.reading.settings.words());
        let shows = within.line(self.reading, "diff", "", "");
        const AGAIN: &str = "The same line can be typed again.";
        let end = match why {
            Why::Overtaken(path) => {
                let ends = Unread::refused(format!("{UNDONE}: another run has done something else at {} in the change {change} meanwhile. {NOTHING} `{shows}` shows what stands there now.", self.typed(&path)));
                return ends.in_six_words(None).knowing(json!({"ends": "overtaken", "path": path}));
            }
            Why::Clashes(clashes) => Unread::refused(format!("{UNDONE}: by now the change {change} does not go with the state that it is over: {}. {NOTHING}", clashes.iter().map(|clash| format!("{}: {}", self.typed(&clash.path), clash.why)).collect::<Vec<_>>().join("; "))),
            Why::Unread(change::Unread::Unknown(fault)) => unknown(change, &fault).also([&NOTHING.to_string()]),
            Why::Unread(change::Unread::Refused(refusal)) => self.under.with(|session| self.reading.refused(&Reader::new(self.reading.board(), Some(session.token())), refusal)).also([&format!("{NOTHING} {AGAIN}")]),
            Why::NotKnown(why) => Unread::not_known(format!("whether the files are out of the change {change} is not known: no answer came that says so ({why}). All of them are, or none. `{shows}` shows which. The same line, typed again, takes a file of the project out once; of one that the change had brought in it says that there is none, where it went out by this.")),
            Why::Moving | Why::AnotherState => Unread::refused(format!("{UNDONE}: other runs wrote in the change first, as often as it was tried. {NOTHING} {AGAIN}")),
            Why::Unwritten(Unwritten::Refused(rejection, _)) => Unread::by_the_board(format!("{UNDONE}: the board refused the write ({}{}). {NOTHING}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
            Why::Unwritten(Unwritten::Unknown(why)) => Unread::not_known(format!("whether the files are out of the change {change} is not known ({why}). `{shows}` shows it.")),
            Why::Unwritten(Unwritten::Failed(halt)) => self.reading.no_answer(halt).also([&format!("{NOTHING} {AGAIN}")]),
            Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("{UNDONE}: the board ended the session meanwhile. {NOTHING} {AGAIN}")),
        };
        end.in_six_words(Some(&again))
    }
}
