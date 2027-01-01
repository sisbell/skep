//! What an export will do to a folder, worked out before it does any of it.
//!
//! A plan is made of three things: the state, the folder's record, and each file
//! as it stands; and never of the difference between two states
//! (SOURCE-CLIENT-1074). So a run that was stopped is gone on with by planning
//! again, and nothing has to say that one was (SOURCE-CLIENT-1099).
//!
//! | the state gives the path | its entry | what stands | the export |
//! |---|---|---|---|
//! | the text its entry names | as it is | as entered | does nothing |
//! | the text its entry names | as it is | something else | leaves it, and names it |
//! | the text its entry names | as it is | nothing | writes it again, and says so |
//! | another text, or a new path | any, or none | that text already | enters it |
//! | another text, or a new path | any, or none | anything else | writes it; what stood there is skep's own, or is set aside |
//! | nothing | one | a file or a symlink | takes it out; the same is judged of it |
//! | nothing | one that says it was somebody's | anything | leaves it, and names it; the entry goes, or stays for as long as another change has the file |
//! | nothing | one | nothing, a folder, a pipe | takes out nothing; what of skep's comes back there while it runs goes; another file stays |
//! | nothing | none | anything | touches nothing |
//!
//! **A file that was somebody's** ([`File::somebodys`]) is skep's own only to the change
//! that brought it in, which may write a later text of its own over it (SOURCE-CLIENT-1851).
//! Where the state has nothing at its path it stays (TREE-RECORD-1587, SOURCE-CLIENT-1846);
//! and where the state has another text there, or needs a folder, it is set aside as any file
//! that no export wrote, and never deleted (TREE-RECORD-1592).
//!
//! Where the filesystem takes two names for one, two entries can speak of one
//! file, once a run that was to rename it was killed: it is then the file of the
//! name the state has, and the other entry goes by itself (TREE-RECORD-1589).
//!
//! What it cannot do is found here too, and all of it at once: the names and the
//! modes that the filesystem would not keep, a folder of others' files where the
//! state has a file, a folder beneath that has a record of its own, a path on
//! another filesystem, a folder that takes no write, a file or a folder that
//! is locked, and one that is mounted by itself or is another user's to move
//! ([`Keeps`]; TREE-RECORD-1603, TREE-RECORD-1608, TREE-RECORD-1861). A folder
//! that the act leaves empty goes, so the one it stands in is asked too.
//!
//! What is mounted or another's stops the act only where it has to be moved. A
//! file that holds already what the state gives it stays where it is, and
//! whether it does the board's text alone tells: such a path is answered apart
//! ([`Barred::doubtful`]), and whoever reads the board settles it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;

use super::disk::{self as looks, above, cut, place, One, Seen, Way};
use super::RefusedPath;
use crate::tree::dir::{Dir, Id};
use crate::tree::names::{Entry, File as Named, Names};
use crate::tree::record::{self, Fault, File, Filesystem, Hash, Held, Keeps, Kind, FOLDER, NO_TREES};
use crate::tree::source::shown;

/// The most of the recorded files that may differ from their entries, of all
/// that stand, before the record is taken for another folder's or an old one
/// (SOURCE-CLIENT-1068): the half of them.
const SUSPECT: f64 = 0.5;

/// How many files must differ before that share is asked of: in a folder of a
/// few files a person may well have edited most of them.
const SUSPECT_FROM: usize = 8;

/// Returns whether `differ` of the `stand` files of a record are more than it is believed
/// with.
pub(super) fn is_suspect(differ: usize, stand: usize) -> bool {
    differ > SUSPECT_FROM && differ as f64 > stand as f64 * SUSPECT
}

/// Each path of the folder that its record names, with what stands there.
pub(super) struct Recorded {
    /// The entries, by path.
    pub entries: BTreeMap<String, File>,
    /// What stands at each path of the entries.
    pub seen: BTreeMap<String, Seen>,
    /// Those that are as their entries have them.
    pub as_entered: BTreeSet<String>,
    /// The entries of files whose bytes are as they were and whose figures are
    /// not, with the figures they have now (SOURCE-CLIENT-1063).
    pub righted: Vec<File>,
}

/// A record that is taken for another folder's or an old one.
#[derive(Debug)]
pub(super) struct Suspect {
    pub differ: usize,
    pub stand: usize,
}

impl Recorded {
    /// Looks at every file that the record names, by its figures, and reads
    /// each one whose figures say nothing (TREE-RECORD-1585,
    /// TREE-RECORD-1586). `now` is the moment before the first look.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn looked_at(held: &Held, entries: Vec<File>, now: record::Time) -> Result<Recorded, Fault> {
        let mut recorded = Recorded { entries: BTreeMap::new(), seen: BTreeMap::new(), as_entered: BTreeSet::new(), righted: Vec::new() };
        for entry in entries {
            let seen = looks::look(held, &entry.path)?;
            if let Seen::One(one) = &seen {
                if one.is_believed(&entry) {
                    recorded.as_entered.insert(entry.path.clone());
                } else if one.kind == entry.kind {
                    let (read, holds) = looks::entry_of(held, &entry, now)?;
                    if holds {
                        recorded.as_entered.insert(entry.path.clone());
                        recorded.righted.push(File { unknown: false, ..read });
                    }
                }
            }
            recorded.seen.insert(entry.path.clone(), seen);
            recorded.entries.insert(entry.path.clone(), entry);
        }
        Ok(recorded)
    }

    /// Asks whether the record is this folder's own. An entry that was lost
    /// tells nothing of that.
    pub fn suspect(&self) -> Option<Suspect> {
        let told = |path: &&String| self.seen[*path].stands() && (!self.entries[*path].unknown || self.as_entered.contains(*path));
        let stand = self.entries.keys().filter(told).count();
        let differ = stand - self.as_entered.len();
        is_suspect(differ, stand).then_some(Suspect { differ, stand })
    }

    /// Returns the paths at which a file stands that is not as its entry has
    /// it.
    pub fn edited(&self) -> BTreeSet<String> {
        let differs = |path: &&String| !self.as_entered.contains(*path) && self.seen[*path].stands();
        self.entries.keys().filter(differs).cloned().collect()
    }

    /// Returns whether nothing is known of the file at `path` but that it is not
    /// the text its entry gives.
    pub fn is_unknown(&self, path: &str) -> bool {
        !self.as_entered.contains(path) && self.entries.get(path).is_some_and(|entry| entry.unknown)
    }
}

/// A path to be written, its text still to be read of the board.
#[derive(Debug, Clone)]
pub(super) struct Want<'s> {
    /// What the state has there.
    pub entry: &'s Entry,
    /// The path's own entry.
    pub takes: Option<File>,
    /// Whether the record calls it written and the folder lacks it
    /// (TREE-RECORD-1602).
    pub again: bool,
    /// What stands there and stays there until the new file comes.
    pub stands: Option<One>,
}

/// What is to be done, before the board's bytes are in hand.
#[derive(Debug, Default)]
pub(super) struct Plan<'s> {
    /// The paths to take out, each with its entry: a recorded one that the
    /// state does not name, or someone's file where the state needs a folder.
    pub out: BTreeMap<String, Option<File>>,
    /// The paths to write.
    pub wants: Vec<Want<'s>>,
    /// The edited files that stay, since nothing new is to be written there
    /// (TREE-RECORD-1593).
    pub left: Vec<String>,
    /// The recorded paths at which nothing of skep's stands, and which the
    /// state does not name either.
    pub gone: Vec<String>,
    /// The recorded files that were somebody's and that stand at no path of the state: each
    /// by its path, with whether its entry stays.
    pub stays: BTreeMap<String, bool>,
    /// The recorded paths whose file is somebody's own again, or is about to be set aside as
    /// that: the entry goes, ahead of anything that is done there.
    pub let_go: BTreeSet<String>,
    /// The recorded paths that the state does not name, each another spelling of
    /// a name it has, or of another that goes, whose file is that one's: the
    /// entry goes, and no file.
    pub alias: Vec<String>,
    /// The folders that hold skep's own files or did, and that go where they
    /// come to hold nothing: what a stopped run says of its own among them.
    pub empties: BTreeSet<String>,
    /// Which files are to come out: what stands there now is gone by the time
    /// anything is written.
    leaving: BTreeSet<Id>,
}

/// What the system will not let the run move, though it would have to.
#[derive(Debug, Default)]
pub(super) struct Barred {
    /// Every path that stops the act, by its cause.
    pub refused: Vec<RefusedPath>,
    /// The paths that stop it only where what stands there does not hold the
    /// state's text already.
    pub doubtful: BTreeMap<String, RefusedPath>,
}

/// What says that a path's entry names the text the state gives it.
pub(super) type SameText<'n> = &'n dyn Fn(&File, &Entry) -> bool;

/// What is known of the files that were somebody's.
#[derive(Debug, Default)]
pub(super) struct Somebodys {
    /// The change that is laid over the state.
    pub change: Option<String>,
    /// The paths that it brings files in at.
    pub brought: BTreeSet<String>,
    /// The recorded ones that the folder took in for another change, which has them still or
    /// was not read.
    pub elsewhere: BTreeSet<String>,
}

impl Somebodys {
    /// Returns the entry by which what stands at its path is skep's own to write over:
    /// `own`, but for a file that was somebody's and whose text is none of this very change's.
    fn takes<'e>(&self, own: Option<&'e File>) -> Option<&'e File> {
        own.filter(|own| !own.somebodys || (own.change.is_some() && own.change == self.change && self.brought.contains(&own.path)))
    }

    /// Returns whether the file that holds what `brings` does, and that this run only enters
    /// or puts in the place of `takes`, was somebody's before skep entered it.
    ///
    /// One that `stands` already no export put there, but where its own entry says so of that
    /// very text.
    pub fn marks(&self, brings: &File, takes: Option<&File>, stands: bool) -> bool {
        let is_skeps = |takes: &File| !takes.somebodys && !takes.unknown && takes.hash == brings.hash && takes.kind == brings.kind;
        self.brought.contains(&brings.path) && (takes.is_some_and(|takes| takes.somebodys) || (stands && !takes.is_some_and(is_skeps)))
    }
}

/// Plans what brings the folder to `state`.
pub(super) fn plan<'s>(state: &'s Names, recorded: &Recorded, same_text: SameText<'_>, somebodys: &Somebodys, held: &Held) -> Result<Plan<'s>, Fault> {
    let mut plan = Plan::default();
    let mut named: BTreeMap<Id, Vec<&String>> = BTreeMap::new();
    for path in recorded.entries.keys().filter(|path| state.at(path).is_some()) {
        if let Seen::One(one) = &recorded.seen[path] {
            named.entry(one.id).or_default().push(path);
        }
    }
    // The names of the state whose entry speaks of a file that is leaving under
    // another spelling: it is none of theirs.
    let mut shadowed: BTreeSet<&String> = BTreeSet::new();
    let leave = recorded.entries.values().filter(|entry| state.at(&entry.path).is_none());
    let doubles = looks::doubles(held, leave.filter_map(|entry| if let Seen::One(one) = &recorded.seen[&entry.path] { Some((entry, one.id)) } else { None }))?;
    // Which file each of somebody's is.
    let mut theirs: BTreeMap<Id, &String> = BTreeMap::new();
    for (path, entry) in &recorded.entries {
        if state.at(path).is_some() {
            continue;
        }
        if entry.somebodys {
            let is_elsewhere = somebodys.elsewhere.contains(path);
            match &recorded.seen[path] {
                // It is told of by another name of its own.
                Seen::One(one) if doubles.contains(path) || named.contains_key(&one.id) => plan.alias.push(path.clone()),
                Seen::One(one) => {
                    theirs.insert(one.id, path);
                    plan.stays.insert(path.clone(), is_elsewhere);
                }
                _ => {}
            }
            if !is_elsewhere {
                plan.let_go.insert(path.clone());
            }
            continue;
        }
        match &recorded.seen[path] {
            Seen::One(_) if doubles.contains(path) => plan.alias.push(path.clone()),
            Seen::One(one) => {
                let mut twin = None;
                for name in named.get(&one.id).into_iter().flatten() {
                    if !(looks::is_listed(held, path)? && looks::is_listed(held, name)?) {
                        twin = Some(*name);
                    }
                }
                match twin {
                    // The file is the entry's that has it as it is.
                    Some(name) if recorded.as_entered.contains(name) || !recorded.as_entered.contains(path) => {
                        plan.alias.push(path.clone());
                        continue;
                    }
                    Some(name) => drop(shadowed.insert(name)),
                    None => {}
                }
                plan.leaving.insert(one.id);
                plan.out.insert(path.clone(), Some(entry.clone()));
            }
            // Nothing of skep's is there to take out: what a person put in its
            // place is theirs.
            Seen::Nothing | Seen::Under(_) | Seen::Folder | Seen::Other => plan.gone.push(path.clone()),
        }
    }
    for entry in state.iter() {
        let path = entry.path();
        let own = recorded.entries.get(path).filter(|own| !shadowed.contains(&own.path));
        let named = own.is_some_and(|own| same_text(own, entry));
        let seen = match recorded.seen.get(path) {
            Some(seen) => seen.clone(),
            None => looks::look(held, path)?,
        };
        // A new name that the filesystem takes for one that is leaving: what
        // stands there is the old one's file (TREE-RECORD-1589).
        let stands = match &seen {
            Seen::One(one) if own.is_none() && plan.leaving.contains(&one.id) => None,
            Seen::One(one) => Some(one.clone()),
            _ => None,
        };
        if named {
            match &seen {
                Seen::One(_) if recorded.as_entered.contains(path) => continue,
                Seen::One(_) | Seen::Other => {
                    plan.left.push(path.to_string());
                    continue;
                }
                Seen::Nothing | Seen::Under(_) | Seen::Folder => {}
            }
        }
        let again = own.is_some() && matches!(seen, Seen::Nothing | Seen::Under(_));
        // The state has it under another spelling of its name.
        if let Some(theirs) = stands.as_ref().and_then(|one| theirs.get(&one.id)) {
            plan.is_theirs(theirs);
        }
        let takes = somebodys.takes(own).cloned();
        if takes.is_none() && own.is_some() {
            plan.let_go.insert(path.to_string());
        }
        plan.wants.push(Want { entry, takes, again, stands });
    }
    plan.clear_the_way(recorded, held)?;
    plan.empties = plan.out.keys().chain(&plan.gone).flat_map(|path| above(path)).map(str::to_string).collect();
    Ok(plan)
}

impl Plan<'_> {
    /// Notes that the file at `path`, somebody's, stays no more where it is: it goes the way
    /// of any file that no export wrote.
    fn is_theirs(&mut self, path: &str) {
        self.stays.remove(path);
        self.let_go.insert(path.to_string());
    }

    /// Returns the entry with which the recorded file `entry` is taken out: none for one that
    /// was somebody's, which is then set aside.
    pub fn goes_as(&mut self, entry: &File) -> Option<File> {
        if entry.somebodys {
            self.is_theirs(&entry.path);
            return None;
        }
        Some(entry.clone())
    }

    /// Has each file that stands where a path to be written needs a folder come
    /// out: the state's own names are none of them, since no name of a state
    /// stands inside another.
    fn clear_the_way(&mut self, recorded: &Recorded, held: &Held) -> Result<(), Fault> {
        let paths: Vec<&str> = self.wants.iter().map(|want| want.entry.path()).collect();
        for path in paths {
            if let Seen::Under(name) = looks::look(held, path)? {
                // One that leaves under another spelling of the name is on its
                // way out already.
                let leaves = matches!(looks::look(held, &name)?, Seen::One(one) if self.leaving.contains(&one.id));
                if !leaves && !self.out.contains_key(&name) {
                    let goes = recorded.entries.get(&name).and_then(|entry| self.goes_as(entry));
                    self.out.insert(name, goes);
                }
            }
        }
        Ok(())
    }

    /// Returns every reason why the plan cannot be carried out, each by its
    /// path (TREE-RECORD-1603, and *What refuses an export*).
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn refused(&self, state: &Names, held: &Held, staging: &Dir, filesystem: &dyn Filesystem) -> Result<Barred, Fault> {
        let folder = held.folder();
        let mut refused = Vec::new();
        let touched: BTreeSet<&str> = self.wants.iter().map(|want| want.entry.path()).chain(self.out.keys().map(String::as_str)).collect();

        // A folder beneath with a record of its own: that record alone says
        // which files there are skep's.
        let mut folders: BTreeSet<&str> = BTreeSet::new();
        for path in state.iter().map(Entry::path).chain(touched.iter().copied()) {
            folders.extend(above(path));
        }
        for name in &folders {
            let Way::To(dir) = looks::folder(held, name)? else { continue };
            if dir.enter(OsStr::new(FOLDER)).is_ok_and(|own| own.look(OsStr::new(record::CONFIG)).is_ok()) {
                refused.push(RefusedPath::of(*name, format!("this folder has a record of its own, `{FOLDER}/{}`, which alone says which of the files in it are skep's, and the state has files there. Move it out of this one, or export into a new folder", record::CONFIG)));
            }
        }

        // A folder of others' files where a file is to stand.
        for want in &self.wants {
            let path = want.entry.path();
            if let Way::To(dir) = looks::folder(held, path)? {
                if let Some(other) = self.others_in(&dir, path)? {
                    refused.push(RefusedPath::of(path, format!("a folder stands there that holds {}, which no export wrote. Move that folder out of the way", shown(other.as_bytes()))));
                }
            }
        }

        let apart: BTreeSet<String> = match record::apart(folder, filesystem.device(staging.at(), staging.id().0), filesystem, touched.iter().copied()) {
            Err(Fault::Apart { paths }) => paths.into_iter().collect(),
            other => other.map(|()| BTreeSet::new())?,
        };
        let needed: BTreeSet<&str> = state.iter().flat_map(|entry| above(entry.path())).collect();
        let kept = self.kept_there(&needed, &apart, held, staging, filesystem)?;
        // One that is told of so is told of once.
        let told: BTreeSet<String> = kept.refused.iter().map(|refused| refused.path.clone()).collect();
        refused.extend(apart.into_iter().filter(|path| !told.contains(path)).map(|path| RefusedPath::of(path, format!("it stands on another filesystem than the folder itself, between which no two files can be exchanged. Take that filesystem out of the folder and run the same line again, {OR_A_NEW_FOLDER}"))));
        refused.extend(self.barred(&needed, held, filesystem, &touched)?.into_iter().filter(|refused| !told.contains(&refused.path)));
        refused.extend(kept.refused);
        for path in state.iter().map(Entry::path) {
            if let Err(e) = fs::symlink_metadata(place(folder, path)) {
                if e.kind() == io::ErrorKind::InvalidFilename {
                    refused.push(RefusedPath::of(path, format!("its name in this folder is too long for the filesystem: {e}")));
                }
            }
        }
        Ok(Barred { refused, doubtful: kept.doubtful })
    }

    /// Returns each path at which the run has to move what is mounted by
    /// itself, or what is another user's to move, with what gets past it: among
    /// the files and the folders that go, those that stand in the way of what
    /// comes, and the folders that something comes into or goes out of. `apart`
    /// holds the paths on another filesystem, and `needed` the folders that the
    /// state has files in.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn kept_there(&self, needed: &BTreeSet<&str>, apart: &BTreeSet<String>, held: &Held, staging: &Dir, filesystem: &dyn Filesystem) -> Result<Barred, Fault> {
        let mut barred = Barred::default();
        let keeps = |dir: &Dir, path: &str| {
            let own = OsStr::new(cut(path).1);
            let seen = dir.look(own).ok()?;
            filesystem.keeps(&place(held.folder(), path), dir.keeps(own, &seen)).map(|keeps| (keeps, seen.is_dir()))
        };
        let wants = self.wants.iter().map(|want| (want.entry.path(), want.stands.as_ref().is_some_and(|one| is_of_its_kind(one, want.entry))));
        for (path, may_hold) in wants.chain(self.out.keys().map(|path| (path.as_str(), false))) {
            let mut within = cut(path).0;
            let dir = loop {
                match looks::folder(held, within)? {
                    Way::To(dir) => break Some(dir),
                    _ if within.is_empty() => break None,
                    _ => within = cut(within).0,
                }
            };
            let Some(dir) = dir else { continue };
            let why = match (dir.mount(), staging.mount()) {
                (Some(own), Some(ours)) if own != ours => Some(format!("{}, so no file can be moved into it or out of it. {}", mounted_above(held, within)?, unmounted("that"))),
                _ if within == cut(path).0 => keeps(&dir, path).map(|(keeps, folder)| why_kept(keeps, folder, within)),
                _ => None,
            };
            if let Some(why) = why {
                let row = RefusedPath::of(path, why);
                // On another filesystem it is refused whatever it holds, and so
                // it is in a folder that takes no write.
                if may_hold && !apart.contains(path) && dir.takes_a_write().is_ok() {
                    barred.doubtful.insert(path.to_string(), row);
                } else {
                    barred.refused.push(row);
                }
            }
        }

        // The folders that go: each one left empty, and those that stand empty
        // where a file is to come.
        let mut goes: BTreeSet<String> = self.emptied(needed, held)?;
        for want in &self.wants {
            if let Way::To(dir) = looks::folder(held, want.entry.path())? {
                folders_in(&dir, want.entry.path(), &mut goes)?;
            }
        }
        for name in goes {
            if barred.refused.iter().any(|refused| refused.path == name) {
                continue;
            }
            if let Way::To(dir) = looks::way(held, &name)? {
                if let Some((keeps, folder)) = keeps(&dir, &name) {
                    barred.refused.push(RefusedPath::of(&name, format!("it holds nothing once this state is written, so it is to go, and {}", why_kept(keeps, folder, cut(&name).0))));
                }
            }
        }
        Ok(barred)
    }

    /// Returns the folders that hold nothing once what goes is gone.
    fn emptied(&self, needed: &BTreeSet<&str>, held: &Held) -> Result<BTreeSet<String>, Fault> {
        let mut above_them: Vec<&str> = self.empties.iter().map(String::as_str).filter(|name| !needed.contains(name)).collect();
        above_them.sort_by_key(|name| std::cmp::Reverse(name.matches('/').count()));
        let mut emptied: BTreeSet<String> = BTreeSet::new();
        for name in above_them {
            let Way::To(dir) = looks::folder(held, name)? else { continue };
            let Ok(names) = dir.names() else { continue };
            let mut empty = true;
            for own in names {
                let path = format!("{name}/{}", own.to_string_lossy());
                empty &= match looks::look_in(&dir, &own)? {
                    Seen::Folder => emptied.contains(&path),
                    Seen::One(one) => self.leaving.contains(&one.id) || self.out.contains_key(&path),
                    Seen::Nothing => true,
                    _ => false,
                };
            }
            if empty {
                emptied.insert(name.to_string());
            }
        }
        Ok(emptied)
    }

    /// Returns what the system will not let be changed: a folder that lets no
    /// name in it change, by the path that needs one to, and a file or a folder
    /// that is locked. Each would stop the run among its writes.
    fn barred(&self, needed: &BTreeSet<&str>, held: &Held, filesystem: &dyn Filesystem, touched: &BTreeSet<&str>) -> Result<Vec<RefusedPath>, Fault> {
        let mut barred = Vec::new();
        // The folders that go with the last file in them, each a name that
        // changes in the folder around it.
        let empties: BTreeSet<&str> = self.out.keys().flat_map(|path| above(path)).filter(|name| !needed.contains(name)).collect();
        let mut goes: BTreeSet<&str> = BTreeSet::new();
        for name in empties {
            if let Way::To(dir) = looks::folder(held, name)? {
                if self.others_in(&dir, name)?.is_none() {
                    goes.insert(name);
                }
            }
        }
        let mut asked: BTreeMap<String, Option<String>> = BTreeMap::new();
        for path in touched.iter().chain(&goes) {
            let mut within = cut(path).0;
            // The nearest folder above it that is there: the others are made
            // in it.
            let dir = loop {
                match looks::folder(held, within)? {
                    Way::To(dir) => break Some(dir),
                    _ if within.is_empty() => break None,
                    _ => within = cut(within).0,
                }
            };
            let Some(dir) = dir else { continue };
            let named = if within.is_empty() { "the folder itself".to_string() } else { shown(within.as_bytes()) };
            let shut = asked.entry(within.to_string()).or_insert_with(|| dir.takes_a_write().err().map(|e| e.to_string()));
            if let Some(why) = shut {
                barred.push(RefusedPath::of(*path, format!("the folder it stands in, {named}, takes no write: {why}. Let it be written, by `chmod u+w` where it is yours, and run the same line again")));
                continue;
            }
            // What stands at the path itself is moved, where it stands.
            let own = OsStr::new(cut(path).1);
            if within == cut(path).0 && dir.look(own).is_ok() {
                let locked = dir.is_locked(own).unwrap_or(false);
                if filesystem.locked(&place(held.folder(), path), locked) {
                    barred.push(RefusedPath::of(*path, "it is locked, so nothing may move it or write over it. Unlock it, by its own window in Finder, `chflags nouchg` or, for a list of who may do what with it, `chmod -N` on a Mac, or `chattr -i` on Linux, and run the same line again"));
                }
            }
        }
        Ok(barred)
    }

    /// Returns the first thing in the folder `dir`, by its path from the root,
    /// that is no folder and is not to come out; or a folder whose name says that it is
    /// no tree's, though it hold nothing.
    fn others_in(&self, dir: &Dir, path: &str) -> Result<Option<String>, Fault> {
        // One that cannot be listed may hold anything.
        let Ok(names) = dir.names() else { return Ok(Some(path.to_string())) };
        for name in names {
            let path = format!("{path}/{}", name.to_string_lossy());
            let other = match looks::look_in(dir, &name)? {
                Seen::Folder if NO_TREES.iter().any(|own| name.eq_ignore_ascii_case(own)) => Some(path),
                Seen::Folder => match dir.enter(&name) {
                    Ok(inner) => self.others_in(&inner, &path)?,
                    Err(_) => Some(path),
                },
                Seen::One(one) if self.leaving.contains(&one.id) => None,
                Seen::Nothing => None,
                _ => Some(path),
            };
            if other.is_some() {
                return Ok(other);
            }
        }
        Ok(None)
    }
}

/// The way on for whoever cannot take away what is in the way.
const OR_A_NEW_FOLDER: &str = "or export the tree into a new folder instead, which moves nothing here";

/// Returns what gets past a mount, `what` the thing mounted.
fn unmounted(what: &str) -> String {
    format!("Unmount {what}, or, in a container, start it with no mount there, and run the same line again; {OR_A_NEW_FOLDER}")
}

/// Returns why what stands in the folder `within` is not moved, and what gets
/// past it.
fn why_kept(keeps: Keeps, folder: bool, within: &str) -> String {
    let around = if within.is_empty() { "the folder it stands in".to_string() } else { format!("the folder it stands in, {},", shown(within.as_bytes())) };
    let what = if folder { "folder" } else { "file" };
    match keeps {
        Keeps::Mounted => format!("it is mounted by itself, so nothing may move it or put another file in its place. {}", unmounted("it")),
        Keeps::Sticky { owner } => format!("{around} has the sticky bit, and this {what} is another user's, whose number is {owner}: only they, the owner of that folder or root may move it. Have root give it to you, by `chown`, or have that bit taken off the folder, by `chmod -t`, which the owner of the folder can do and root, and run the same line again; {OR_A_NEW_FOLDER}"),
        Keeps::Unnumbered => format!("this {what} is of a user or a group that has no number in this container, so nobody in it may move it. Have root give it to you from outside the container, by `chown`, and run the same line again; {OR_A_NEW_FOLDER}"),
    }
}

/// Says which folder on the way to `within` is mounted by itself; skep's own,
/// where none of them is.
fn mounted_above(held: &Held, within: &str) -> Result<String, Fault> {
    let top = held.top().mount();
    for name in above(within).chain((!within.is_empty()).then_some(within)) {
        if let Way::To(dir) = looks::folder(held, name)? {
            if dir.mount() != top {
                return Ok(format!("the folder {} is mounted by itself", shown(name.as_bytes())));
            }
        }
    }
    Ok(format!("`{FOLDER}`, where skep makes each file ready, is mounted by itself"))
}

/// Adds each folder in the folder `dir`, which is at `path`, and that one.
fn folders_in(dir: &Dir, path: &str, folders: &mut BTreeSet<String>) -> Result<(), Fault> {
    folders.insert(path.to_string());
    for name in dir.names().unwrap_or_default() {
        if let (Seen::Folder, Some(own)) = (looks::look_in(dir, &name)?, name.to_str()) {
            if let Ok(inner) = dir.enter(&name) {
                folders_in(&inner, &format!("{path}/{own}"), folders)?;
            }
        }
    }
    Ok(())
}

/// Returns whether what stands is of the kind that the state has there, so that
/// it may hold the state's text already.
fn is_of_its_kind(one: &One, entry: &Entry) -> bool {
    match (entry, &one.kind) {
        (Entry::File(file), Kind::File { executable }) => file.executable.is_some() == *executable,
        (Entry::Symlink(symlink), Kind::Symlink { target }) => symlink.target == *target,
        _ => false,
    }
}

impl File {
    /// Returns the same, said to have been somebody's where `is` says so.
    pub(super) fn somebodys_if(self, is: bool) -> File {
        File { somebodys: is, ..self }
    }
}

/// Returns the entry of a file of the state, its text's hash given, with no
/// figures yet. `change` is the one that is laid over the state, whose text a file
/// with no version then is.
pub(super) fn brought(file: &Named, at: Option<u64>, hash: Hash, change: Option<&str>) -> File {
    File {
        path: file.path.clone(),
        document: Some(file.document.clone()),
        version: file.version.clone(),
        at,
        change: change.filter(|_| file.version.is_none()).map(str::to_string),
        sealed: None,
        kind: Kind::File { executable: file.executable.is_some() },
        stat: None,
        hash,
        somebodys: false,
        unknown: false,
    }
}
