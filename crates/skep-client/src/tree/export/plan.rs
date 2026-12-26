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
//! | nothing | one | anything | takes it out; the same is judged of it |
//! | nothing | none | anything | touches nothing |
//!
//! What it cannot do is found here too, and all of it at once: the names and the
//! modes that the filesystem would not keep, a folder of others' files where the
//! state has a file, a folder beneath that has a record of its own, a path on
//! another filesystem, a folder that takes no write, and a file or a folder that
//! is locked (TREE-RECORD-1603, TREE-RECORD-1608). A folder that the act leaves
//! empty goes, so the one it stands in is asked too.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;

use super::disk::{self as looks, above, cut, place, One, Seen, Way};
use super::RefusedPath;
use crate::tree::dir::{Dir, Id};
use crate::tree::names::{Entry, File as Named, Names};
use crate::tree::record::{self, Fault, File, Filesystem, Hash, Held, Kind, FOLDER};
use crate::tree::source::shown;

/// The most of the recorded files that may differ from their entries, of all
/// that stand, before the record is taken for another folder's or an old one
/// (SOURCE-CLIENT-1068): the half of them.
const SUSPECT: f64 = 0.5;

/// How many files must differ before that share is asked of: in a folder of a
/// few files a person may well have edited most of them.
const SUSPECT_FROM: usize = 8;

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
        (differ > SUSPECT_FROM && differ as f64 > stand as f64 * SUSPECT).then_some(Suspect { differ, stand })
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
    /// Which files are to come out: what stands there now is gone by the time
    /// anything is written.
    leaving: BTreeSet<Id>,
}

/// What says that a path's entry names the text the state gives it.
pub(super) type SameText<'n> = &'n dyn Fn(&File, &Entry) -> bool;

/// Plans what brings the folder to `state`.
pub(super) fn plan<'s>(state: &'s Names, recorded: &Recorded, same_text: SameText<'_>, held: &Held) -> Result<Plan<'s>, Fault> {
    let mut plan = Plan::default();
    for (path, entry) in &recorded.entries {
        if state.at(path).is_some() {
            continue;
        }
        match &recorded.seen[path] {
            Seen::One(one) => {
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
        let own = recorded.entries.get(path);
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
        plan.wants.push(Want { entry, takes: own.cloned(), again, stands });
    }
    plan.clear_the_way(recorded, held)?;
    Ok(plan)
}

impl Plan<'_> {
    /// Has each file that stands where a path to be written needs a folder come
    /// out: the state's own names are none of them, since no name of a state
    /// stands inside another.
    fn clear_the_way(&mut self, recorded: &Recorded, held: &Held) -> Result<(), Fault> {
        for want in &self.wants {
            let path = want.entry.path();
            if let Seen::Under(name) = looks::look(held, path)? {
                // One that leaves under another spelling of the name is on its
                // way out already.
                let leaves = matches!(looks::look(held, &name)?, Seen::One(one) if self.leaving.contains(&one.id));
                if !leaves {
                    self.out.entry(name.clone()).or_insert_with(|| recorded.entries.get(&name).cloned());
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
    pub fn refused(&self, state: &Names, held: &Held, staging: &Dir, filesystem: &dyn Filesystem) -> Result<Vec<RefusedPath>, Fault> {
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

        match record::apart(folder, filesystem.device(staging.at(), staging.id().0), filesystem, touched.iter().copied()) {
            Err(Fault::Apart { paths }) => refused.extend(paths.into_iter().map(|path| RefusedPath::of(path, "it stands on another filesystem than the folder itself, between which no two files can be exchanged"))),
            other => other?,
        }

        refused.extend(self.barred(state, held, filesystem, &touched)?);
        for path in state.iter().map(Entry::path) {
            if let Err(e) = fs::symlink_metadata(place(folder, path)) {
                if e.kind() == io::ErrorKind::InvalidFilename {
                    refused.push(RefusedPath::of(path, format!("its name in this folder is too long for the filesystem: {e}")));
                }
            }
        }
        Ok(refused)
    }

    /// Returns what the system will not let be changed: a folder that lets no
    /// name in it change, by the path that needs one to, and a file or a folder
    /// that is locked. Each would stop the run among its writes.
    fn barred(&self, state: &Names, held: &Held, filesystem: &dyn Filesystem, touched: &BTreeSet<&str>) -> Result<Vec<RefusedPath>, Fault> {
        let mut barred = Vec::new();
        // The folders that go with the last file in them, each a name that
        // changes in the folder around it.
        let needed: BTreeSet<&str> = state.iter().flat_map(|entry| above(entry.path())).collect();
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
    /// that is no folder and is not to come out.
    fn others_in(&self, dir: &Dir, path: &str) -> Result<Option<String>, Fault> {
        // One that cannot be listed may hold anything.
        let Ok(names) = dir.names() else { return Ok(Some(path.to_string())) };
        for name in names {
            let path = format!("{path}/{}", name.to_string_lossy());
            let other = match looks::look_in(dir, &name)? {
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

/// Returns the entry of a file of the state, its text's hash given, with no
/// figures yet.
pub(super) fn brought(file: &Named, at: Option<u64>, hash: Hash) -> File {
    File {
        path: file.path.clone(),
        document: Some(file.document.clone()),
        version: file.version.clone(),
        at,
        kind: Kind::File { executable: file.executable.is_some() },
        stat: None,
        hash,
        unknown: false,
    }
}
