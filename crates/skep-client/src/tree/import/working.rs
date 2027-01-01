//! The folder that a published project was made of: its record, and what a second line
//! in it comes to.
//!
//! **A published import from a folder ends by writing the folder's record**
//! (TREE-RECORD-1622, SOURCE-CLIENT-1108), and touches no file there. Where the project
//! follows no branch the record says which state the folder holds and what stands at
//! each path, so that the files are skep's to write from then on: an edit made since is
//! told from what the import read. Where it follows a branch git goes on writing them,
//! and the record names the project alone.
//!
//! **The folder is known by its record**, whatever it is called and wherever it stands
//! by now ([`Run::made_of`]): one that was renamed or moved is the project's still, and
//! so is a copy that holds the record. In a folder that an export made the record names
//! a project too, and the folder is not what that was made of.
//!
//! **A run can end between its state and that record**, and a person can clean the
//! record away. The project is then found by the folder's outside key, which stands in
//! its private draft ([`Run::stands_here`], TREE-RECORD-1624 to 1628): the line that
//! made it, and the one with no kind, write the record that the run would have left, and
//! nothing on the board. By the key alone nobody can tell a folder from another at the
//! same path on another machine, and so that is said (TREE-RECORD-1840); and where so
//! much differs that no record would be believed, none is written.
//!
//! **A change may have landed in the project since.** The project is found all the same,
//! by what its first record was made of (TREE-RECORD-1837), and the folder is then held to
//! the newest state too ([`Run::beside_the_later`]): a file that is as that has it is as the
//! project has it, and one that only the project changed is behind it and no edit. The record
//! that is written again begins at the import's own state (TREE-RECORD-1626), so an export
//! tells an edit made here from what landed there.
//!
//! **A second line there makes no second project, and no look** (TREE-RECORD-1904,
//! SOURCE-CLIENT-1109): each kind of line names the project and what goes on with it.
//! Where the folder is as the project has it, there was nothing to do; where it is not,
//! the line brings nothing in and is refused, and names what does.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::checks::{chain_of, key_of_source, listed_with, rule_of, Stated};
use super::ended::{shown_all, Stop, Then};
use super::goes_on::held_to;
use super::later::Later;
use super::publish::Way;
use super::staging::{Row, Took};
use super::{checks, Act, Ending, Run, SourceAt};
use crate::address::document_of;
use crate::board::Health;
use crate::tree::export::is_suspect;
use crate::tree::home::{taken_back, Came, Listed};
use crate::tree::names::Entry as Name;
use crate::tree::plan::afterwards::LANDS;
use crate::tree::plan::folder::{a_commit, becomes, is_dirty};
use crate::tree::plan::since::{How, Since};
use crate::tree::plan::Plan;
use crate::tree::read::{OutsideKey, Statement};
use crate::tree::record::{self, Base, Config, File, Hash, Held, Kind, MadeBy, Standing};
use crate::tree::source::class::Rule;
use crate::tree::source::folder::{By, WorkTree};
use crate::tree::source::{shown, Content, Entry, Origin, Source};
use crate::tree::typed::Options;

/// A project that stands of the folder that a line names, with what the folder is beside
/// it.
pub(super) struct Working {
    listed: Listed,
    statement: Statement,
    /// What the import took of the folder, by the list in its private draft.
    took: Took,
    /// The folder as it is now, by the project's own rule.
    source: Source,
    since: Since,
    /// What it is beside the project's newest state, where that is not the import's own.
    later: Option<Later>,
    /// The options that the line gives and the project does not have.
    options: Vec<(&'static str, String)>,
    /// Whether the folder lacks the project's record.
    pub(super) owes: bool,
}

/// Returns what stands on the disk of the folder at `at` for `entry`, which git's index
/// may have told otherwise (SOURCE-CLIENT-1108).
pub(super) fn kind_there(at: &Path, entry: &Entry) -> Kind {
    let by_index = entry.seen.is_some_and(|seen| seen.by_index);
    match &entry.content {
        // Where the repository writes no symlink, a small file stands for one.
        Content::Symlink { .. } if by_index => Kind::File { executable: false },
        Content::Symlink { target } => Kind::Symlink { target: target.clone() },
        Content::File { executable, .. } => Kind::File { executable: if by_index { std::fs::symlink_metadata(at.join(&entry.path)).is_ok_and(|seen| seen.mode() & 0o100 != 0) } else { *executable } },
    }
}

impl Run<'_> {
    // ── the record ────────────────────────────────────────────────────

    /// Writes the record of the folder that the project of `plan` was just made of, whose
    /// files are the `versions`.
    pub(super) fn keeps_the_folder(&self, tree: &str, plan: &Plan, versions: &[Option<String>], held: &Held) -> Result<(), Stop> {
        let (Some((at, standing)), Some(base)) = (&self.folder, &self.answer.snapshot) else { return Ok(()) };
        let follows = plan.names_a_commit().is_some_and(|(commit, _)| commit.reference.is_some());
        let files = plan.source.entries.iter().zip(versions).map(|(entry, version)| {
            let hash = Hash::blake3(&Row::of(entry).cell.hash);
            entered(&entry.path, kind_there(at, entry), hash, version.clone())
        });
        self.writes_the_record(tree, standing, held, (!follows).then(|| (base.clone(), files.collect())))
    }

    /// Writes the folder's record of the project `tree`: at the state and with the files
    /// of `holds`, or, where the project follows a branch, naming the project alone.
    fn writes_the_record(&self, tree: &str, standing: &Standing, held: &Held, holds: Option<(Base, Vec<File>)>) -> Result<(), Stop> {
        let made_by = match standing {
            // No later act changes which one made the folder (TREE-RECORD-1581).
            Standing::Record(record) => record.config.made_by,
            _ => MadeBy::Import,
        };
        let config = Config {
            origin: self.board.dialed().to_string(),
            chain: self.chain.clone().ok_or_else(|| Stop::Failed("the board's chain was not read".to_string()))?,
            tree: tree.to_string(),
            principal: Some(self.principal),
            change: None,
            sealed: None,
            base: holds.as_ref().map(|(base, _)| base.clone()),
            going: None,
            passed: Vec::new(),
            made_by,
        };
        match &holds {
            Some((_, files)) => held.write(&config, files),
            None => held.write_alone(&config),
        }
        .map_err(|fault| Stop::Failed(format!("the project stands, and the folder's record was not written: {fault}")))
    }

    // ── a project that stands ─────────────────────────────────────────

    /// Returns the whole project that was made of the folder which `standing` is the
    /// record of: the one that the record names, whatever the folder is called and wherever
    /// it stands by now, and else the one that `key`, its name and its path, tells.
    pub(super) fn made_of(standing: &Standing, stated: &Stated, key: &OutsideKey) -> Option<(Listed, Statement)> {
        let is_whole = |listed: &Listed| listed.tree.published && matches!(listed.came, Came::Finished { .. });
        if let Standing::Record(record) = standing {
            // A folder that an export made holds a state, and is not what was published.
            let named = stated.iter().find(|(listed, _)| listed.tree.address == record.config.tree && is_whole(listed));
            if let (MadeBy::Import, Some((listed, Some(Ok(statement))))) = (record.config.made_by, named) {
                if statement.from_a_folder {
                    return Some((listed.clone(), statement.clone()));
                }
            }
        }
        listed_with(stated, key).filter(|(listed, _)| is_whole(listed)).max_by_key(|(listed, _)| listed.first_snapshot().and_then(|(_, at)| at))
    }

    /// Finds what the published project that the folder's record names is, on this
    /// board's list or off it, and what a line here comes to over it.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where the folder is not the one that the project was made of, or
    /// its owner took it off their list; what fails of a read.
    pub(super) fn in_its_own_folder(&mut self, at: &Path, standing: &Standing, stated: &Stated) -> Result<Way, Stop> {
        let Standing::Record(record) = standing else { return Err(Stop::Failed("the folder has no record".to_string())) };
        let tree = &record.config.tree;
        let key = key_of_source(&self.wanted.source)?;
        if let Some((listed, statement)) = Run::made_of(standing, stated, &key).filter(|(listed, _)| listed.tree.address == *tree) {
            return self.stands_here(at, standing, &listed, &statement);
        }
        self.answer.tree = Some(tree.clone());
        let listed: Vec<Listed> = stated.iter().map(|(listed, _)| listed.clone()).collect();
        if taken_back(&self.reader(), &self.account, &listed)?.iter().any(|off| off.tree.address == *tree) {
            return Err(Stop::Refused {
                said: vec![
                    format!("{} is the folder of your project {tree}, which is published, and which you took off your list. No line here makes another while the folder is that one's.", shown(at.as_os_str().as_encoded_bytes())),
                    "For a new project of these files the folder is to be freed of it first; the one off the list stays public as it is.".to_string(),
                ],
                then: Then::TakenOut(at.to_path_buf()),
            });
        }
        Err(checks::into_a_tree(at, &record.config, &self.answer.typed))
    }

    /// Returns what a line comes to in the folder at `at`, of which the project `listed`
    /// stands whole: found by the folder's record, or by the folder's key alone where the
    /// record does not name it.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where nothing says what the project took of the folder, or so
    /// much differs that the folder is most likely another; what fails of a read.
    pub(super) fn stands_here(&mut self, at: &Path, standing: &Standing, listed: &Listed, statement: &Statement) -> Result<Way, Stop> {
        let address = &listed.tree.address;
        self.one_is_whole(listed);
        self.begun_by_its_record(statement, listed);
        self.answer.trees = vec![listed.clone()];
        let owes = !matches!(standing, Standing::Record(record) if record.config.tree == *address);
        let draft = listed.first_record().map(|record| self.draft_of(record)).transpose()?.flatten();
        let took = draft.map(|draft| self.begun_with(&draft)).transpose()?.and_then(|opening| opening.took);
        let Some(took) = took else {
            self.answer.public.told = true;
            return Err(Stop::refused(format!(
                "{} is the folder of your published project {}, and the list of what was taken of it, in the project's private draft, does not read: so nothing says which files here are as they were. Nothing was written. {}",
                shown(at.as_os_str().as_encoded_bytes()),
                self.its_name(listed),
                self.takes_its_files(address)
            )));
        };
        let own = self.own.beside(Some(self.token));
        let source = self.read_by(&rule_of(statement), own)?;
        if let Some(begun) = &mut self.answer.begun {
            begun.allow_dirty = is_dirty(&source);
        }
        let label = listed.label.clone().unwrap_or_default();
        let (mut since, _) = held_to(&took, &source, &label, u64::MAX, at);
        let later = self.beside_the_later(listed, standing, &took, &source, at, &mut since)?;
        // With no kind on the line it names no option of the project's.
        let mut options = if self.wanted.published && self.answer.line.is_some() { self.differing(statement, listed.label.as_deref(), &source, false) } else { Vec::new() };
        // What the folder is called by now is no name that the line gives.
        options.retain(|(option, _)| *option != "--name" || self.wanted.name.is_some());
        if owes && is_suspect(since.changed.len(), took.len()) {
            self.answer.public.told = true;
            self.answer.differing_files = since.changed.iter().map(|(path, _)| path.clone()).collect();
            return Err(Stop::refused(format!(
                "Your published project {} was made of a folder at this path, and {} of its {} files are others here or gone: so this is most likely another folder, one at the same path on another machine say. No record of that project is written here, and nothing on the board. A folder that is another one's comes in from another path: import a copy of it. {}",
                self.its_name(listed),
                since.changed.len(),
                took.len(),
                self.takes_its_files(address)
            )));
        }
        Ok(Way::Stands(Box::new(Working { listed: listed.clone(), statement: statement.clone(), took, source, since, later, options, owes })))
    }

    fn its_name(&self, listed: &Listed) -> String {
        listed.label.as_deref().map_or_else(|| listed.tree.address.clone(), |label| format!("{} ({})", shown(label), listed.tree.address))
    }

    /// Says how the files of the project `tree` are had as it holds them.
    fn takes_its_files(&self, tree: &str) -> String {
        format!("`{}` writes the project's own files into a new folder.", self.answer.typed.exports_anew(tree, ""))
    }

    /// Ends the run over a project of this folder that stands: with the folder's record
    /// written where it was owed, by `held`, and what the folder is beside the project.
    /// Without a lock, at a plan, it says that the record would be written.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where a file differs, or an option of the line's; what fails of a
    /// read or of the record's writing.
    pub(super) fn ends_over(&mut self, working: Working, held: Option<&Held>) -> Result<(), Stop> {
        let Some((at, standing)) = self.folder.clone() else { return Err(Stop::Failed("no folder is named".to_string())) };
        let Working { listed, statement, took, source, since, later, options, owes } = working;
        let address = listed.tree.address.clone();
        let (snapshot, position) = listed.came.snapshot().map(|(snapshot, position)| (snapshot.to_string(), position)).unwrap_or_default();
        let hand = self.witnessed(position);
        self.stands_whole(&listed);
        let mut said = vec![format!("{} is the folder of your project {}, which is published, and whose state {snapshot} was made{hand}. No second project was made, and nothing was written on the board.", shown(at.as_os_str().as_encoded_bytes()), self.its_name(&listed))];
        if owes {
            if let Some(held) = held {
                let follows = statement.reference.is_some();
                let holds = if follows { None } else { Some(self.begun_at(&listed, &took, &source, later.as_ref(), &at)?) };
                self.writes_the_record(&address, &standing, held, holds)?;
            }
            said.push(format!(
                "An earlier run made it, and ended before it wrote the folder's record, or that was taken away since. {} The project may be of a folder at this same path on another machine: then no act on it is this folder's, which comes in from another path, and `{}` is to be taken out of here again.",
                if held.is_some() { "This run wrote the record, as that one would have left it." } else { "The act would write the record, as that one would have left it: this plan wrote nothing." },
                record::FOLDER
            ));
        }
        let moved = statement.key.is_some() && statement.key != key_of_source(&self.wanted.source).ok();
        let rule = rule_of(&statement);
        if moved {
            said.push(format!("The folder was called otherwise, or stood elsewhere, when the project was made of it. Its `{}` says that it is the same one, or a copy of it.", record::FOLDER));
        }
        said.extend(becomes(&self.answer.typed, &at, statement.reference.as_deref(), Some(&address), moved.then(|| (&rule, is_dirty(&source)))));
        if let Some(later) = &later {
            said.extend(self.says_what_is_behind(&later.behind, &address, &at, statement.reference.is_some(), owes && held.is_none()));
            self.answer.behind_files.clone_from(&later.behind);
        }
        let differs = !(since.changed.is_empty() && since.new.is_empty() && since.left_out.is_empty());
        if differs || !options.is_empty() {
            let mut refused = Vec::new();
            if !options.is_empty() {
                refused.push(format!("The project was made under other options than this line gives: {}.", checks::named_options(&options)));
                self.answer.differing_options = options.iter().map(|(option, _)| (*option).to_string()).collect();
            }
            if differs {
                refused.extend(not_in_it(&since, later.as_ref()));
                refused.push(self.what_brings_it_in(&statement, &source));
            }
            self.answer.differing_files = since.changed.iter().map(|(path, _)| path).chain(&since.new).chain(since.left_out.iter().map(|(path, _)| path)).cloned().collect();
            self.answer.since = Some(since);
            self.answer.public.told = true;
            said.extend(refused);
            self.answer.ending = Ending::Refused;
            self.tells_a_reader(&address, listed.label.as_deref());
            return Err(Stop::Refused { said, then: Then::Nothing });
        }
        said.push(match &statement.reference {
            Some(reference) => format!("It follows {}.", shown(reference)),
            None => "It follows no branch.".to_string(),
        });
        said.push(if self.answer.behind_files.is_empty() { "Every file here is as the project has it." } else { "Every other file here is as the project has it." }.to_string());
        self.answer.said = said;
        self.answer.ending = Ending::Unchanged;
        self.tells_a_reader(&address, listed.label.as_deref());
        Ok(())
    }

    /// Returns the base and the entries of the record of the folder at `at` for the project
    /// `listed`, as its import would have left them: the state that it made, the list of
    /// what it took, and the versions that that state names. Only a file that is here as a
    /// `later` state has it is entered at that one's version (TREE-RECORD-1626).
    fn begun_at(&self, listed: &Listed, took: &Took, source: &Source, later: Option<&Later>, at: &Path) -> Result<(Base, Vec<File>), Stop> {
        let (snapshot, position) = listed.first_snapshot().map(|(snapshot, position)| (snapshot.to_string(), position)).unwrap_or_default();
        let found = match later {
            Some(later) => later.before.clone(),
            None => self.reader().with_budget(self.bounds.addresses).at_address(&snapshot)?,
        };
        let now: BTreeMap<&str, &Entry> = source.entries.iter().map(|entry| (entry.path.as_str(), entry)).collect();
        let mut files = Vec::with_capacity(took.len());
        for (path, row) in took {
            if let Some(entry) = later.and_then(|later| later.entry_as_now(path, &now, at)) {
                files.push(entry);
                continue;
            }
            let named = found.state.names().at(path).ok_or_else(|| Stop::Failed(format!("the project's state does not name {}, which its import took", shown(path.as_bytes()))))?;
            let (version, kind) = match named {
                Name::File(file) => (file.version.clone(), Kind::File { executable: row.mode == 0o100_755 }),
                Name::Symlink(symlink) => (None, Kind::Symlink { target: symlink.target.clone() }),
            };
            // What the disk has otherwise than the tree is this folder's own, where the
            // file is the one that was taken.
            let kind = now.get(path.as_str()).filter(|entry| Row::of(entry).same(row)).map_or(kind, |entry| kind_there(at, entry));
            files.push(entered(path, kind, Hash::blake3(&row.cell.hash), version));
        }
        files.extend(later.iter().flat_map(|later| later.came_as_now(took).filter_map(|path| later.entry_as_now(path, &now, at))));
        files.sort_by(|one, other| one.path.cmp(&other.path));
        Ok((Base { snapshot, position, change: None }, files))
    }

    /// Says what brings into the project what this folder holds otherwise, and what serves
    /// for the rest until a build does.
    fn what_brings_it_in(&self, statement: &Statement, source: &Source) -> String {
        let commit = if let Origin::Folder(folder) = &source.origin { if let By::Git(tree @ WorkTree { head: Some(_), .. }) = &folder.by { Some(a_commit(&tree.prefix)) } else { None } } else { None };
        let copy = format!("a copy of this folder at another path, without its `{}`", record::FOLDER);
        let meanwhile = commit.map_or_else(|| copy.clone(), |commit| format!("{commit}, with `--git HEAD --published`, or {copy}"));
        if statement.reference.is_some() {
            return format!("What brings that into the project is a commit on that branch, and then `skep sync`, which this build does not have yet. Meanwhile it goes out only as another project, whose every word is published again: by {meanwhile}.");
        }
        format!("What brings that into the project is a change made in skep that lands: an edit comes into one by `skep edit-text`, and a new text file by its name, `skep import <file>{}`. {LANDS} Anything more goes out only as another project, whose every word is published again: by {meanwhile}.", self.answer.typed.settings.words())
    }

    // ── the other lines there ─────────────────────────────────────────

    /// Returns the refusal of a look in the folder at `at`, of which the published
    /// project `listed` stands (TREE-RECORD-1904, TREE-RECORD-1905).
    pub(super) fn no_look_in_a_projects_folder(&self, at: &Path, standing: &Standing, listed: &Listed) -> Stop {
        let recorded = matches!(standing, Standing::Record(record) if record.config.tree == listed.tree.address);
        let mut said = vec![format!("{} is the folder of your project {}, which is published, so no look at it was made. Nothing was written.", shown(at.as_os_str().as_encoded_bytes()), self.its_name(listed))];
        if !recorded {
            said.push(format!(
                "The project was found by the folder's name and path alone, since no record of it stands here. It may be of a folder at this same path on another machine: then no act on it is this folder's, which comes in from another path. Where it is this folder's, and most of its files are as the project took them, `{}` writes the record again, and `--dry-run` with it shows first what it would do. It makes no look, and brings nothing of the folder into the project; where most of them are others by now it writes nothing, and says so.",
                self.answer.typed.with_no_record().into_the_tree()
            ));
        } else {
            said.push(format!("What stands is told, and nothing brought into the project, by the line with no kind: `{}`.", self.answer.typed.into_the_tree()));
        }
        let none = Rule::default();
        let options = self.answer.line.as_ref().map_or(Options { published: false, rule: &none, name: None, reference: None, proof: None, allow_dirty: false }, |line| Options { published: false, ..line.options() });
        let line = self.answer.typed.with_no_record().over_words("<the copy>").makes(options, false);
        said.push(format!("For a look at these files, import a copy of the folder at another path, without its `{}`: `{line}`.", record::FOLDER));
        Stop::Refused { said, then: Then::Nothing }
    }

    /// Ends a line that gives no kind over the project that stands of its folder, and says
    /// what came of the look for one.
    ///
    /// # Errors
    ///
    /// As [`Run::ends_over`]'s, and what fails of a read.
    pub(super) fn goes_on_with_no_kind(&mut self, health: &Health) -> Result<Look, Stop> {
        let mut held: Option<Held> = None;
        let ended = loop {
            let working = match self.its_project(health)? {
                Ok(working) => *working,
                Err(none) => break Ok(none),
            };
            if self.wanted.act == Act::Plan || !working.owes {
                break self.ends_over(working, None).map(|()| Look::Ended);
            }
            if held.is_some() || !self.takes_the_folder(&mut held)? {
                break self.ends_over(working, held.as_ref()).map(|()| Look::Ended);
            }
        };
        if let Some(held) = held {
            held.leave();
        }
        ended
    }

    /// Returns the project that stands of the folder that the line names; or that none
    /// does, or that nothing was asked of one, with nothing said of what stands then.
    fn its_project(&mut self, health: &Health) -> Result<Result<Box<Working>, Look>, Stop> {
        let SourceAt::Folder(_) = &self.wanted.source else { return Ok(Err(Look::NotAsked)) };
        match self.has_a_home(health) {
            Err(Stop::Refused { .. }) => return Ok(Err(Look::NotAsked)),
            has_one => has_one?,
        }
        self.chain = Some(chain_of(self.board)?);
        // What stands there that no line could go by, the look for a record says.
        let (at, standing) = match self.looks_at_the_folder() {
            Ok(Some(found)) => found,
            Ok(None) | Err(Stop::Refused { .. }) => return Ok(Err(Look::NotAsked)),
            Err(stop) => return Err(stop),
        };
        let stated = self.trees()?;
        let key = key_of_source(&self.wanted.source)?;
        let way = match Run::made_of(&standing, &stated, &key) {
            Some((listed, statement)) => self.stands_here(&at, &standing, &listed, &statement)?,
            None => return Ok(Err(Look::None)),
        };
        Ok(if let Way::Stands(working) = way { Ok(working) } else { Err(Look::NotAsked) })
    }
}

/// What came of the look for the project that a folder is of, at a line that gives no kind.
pub(super) enum Look {
    /// The line ended over it.
    Ended,
    /// None stands of this folder.
    None,
    /// The board was not asked for one, so nobody knows.
    NotAsked,
}

/// Returns the entry of a folder's record for a file that an import read: with no size and
/// no times, since a later run cannot tell by them whether the file is as it was read
/// (SOURCE-CLIENT-1108).
pub(super) fn entered(path: &str, kind: Kind, hash: Hash, version: Option<String>) -> File {
    let document = version.as_deref().and_then(document_of);
    File { path: path.to_string(), document, version, at: None, change: None, sealed: None, kind, stat: None, hash, somebodys: false, unknown: false }
}

/// Names what a folder holds otherwise than its project, each kind of difference by
/// itself. Of a file that the project has otherwise than its import put there, by a `later`
/// state, nobody here can say more than that it is neither.
fn not_in_it(since: &Since, later: Option<&Later>) -> Vec<String> {
    let mut said = Vec::new();
    let named = |files: &[&(String, How)]| files.iter().map(|(path, how)| format!("{} ({})", shown(path.as_bytes()), how.word())).collect::<Vec<_>>().join(", ");
    let (moved, as_they_were): (Vec<_>, Vec<_>) = since.changed.iter().partition(|(path, _)| later.is_some_and(|later| later.has_moved(path)));
    if !as_they_were.is_empty() {
        said.push(format!("Edited here, or gone, since the import read them: {}. The project has them as they were.", named(&as_they_were)));
    }
    if !moved.is_empty() {
        said.push(format!("Changed in the project by what has landed in it since, and here neither as skep knew them nor as the project has them now: {}.", named(&moved)));
    }
    if !since.new.is_empty() {
        said.push(format!("Here, and not in the project: {}.", shown_all(&since.new)));
    }
    if !since.left_out.is_empty() {
        said.push(format!("In the project, and left out here by now: {}.", since.left_out.iter().map(|(path, why)| format!("{} ({why})", shown(path.as_bytes()))).collect::<Vec<_>>().join(", ")));
    }
    said
}
