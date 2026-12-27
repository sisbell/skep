//! The copies set aside: someone's files that stood in the way of an act.
//!
//! A file that skep did not write is never deleted. It is moved whole under
//! the folder's own `aside`, and is from then on the only one there is of what
//! was written in it (SOURCE-CLIENT-1092, SOURCE-CLIENT-1097). Each copy stands
//! in a folder of its own, under the name it had, and beside that folder a file
//! says which path it stood at, when it was set aside, and its **base**: the
//! version it was made from, or the target of the symlink it stood in the place
//! of (SOURCE-CLIENT-1093, TREE-RECORD-1798). `aside/3/main.rs` is told of by
//! `aside/3.json`.
//!
//! **The base is written before the copy moves** (SOURCE-CLIENT-1094), since
//! once the copy has left its path nothing else keeps it. A run killed between
//! the two leaves the file in the staging folder, and the next one sets it
//! aside with what was written for it.
//!
//! **One copy of the same** (SOURCE-CLIENT-1096). A file that a standing copy of
//! its path already is, is not kept twice, and that copy keeps its base.
//!
//! **Finder's own file is told of by none** ([`Kept::is_finders`]): it is no
//! copy of anything that somebody wrote.
//!
//! **Every copy that stands is told of by every run** ([`every`]), whichever run
//! set it aside and however that one ended: a run that was killed told nobody.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::Path;

use serde_json::{json, Value};

use super::disk::{self as looks, look_in, names_in, read_in, Reading, Seen};
use crate::hex;
use crate::tree::dir::{is_no_folder, Dir};
use crate::tree::record::{disk, is_a_trees, is_finders, put, Config, Doing, Fault, File, Filesystem, Hash, Held, Kind, Time, ASIDE, FOLDER};

/// The version of the form of what is kept with a copy.
const VERSION: u64 = 1;

/// A copy set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Where it stands, from the folder's root.
    pub at: String,
    /// The path it was moved from; `None` for a file that stood among skep's
    /// own with nothing to say what it was.
    pub path: Option<String>,
    /// When it was set aside, by the clock of the folder's filesystem.
    pub when: Time,
    /// What it was made from; `None` for the person's own new file, which was
    /// made from nothing of the tree's (SOURCE-CLIENT-1095).
    pub base: Option<Made>,
    /// Whether it may be an edit of the tree's own file all the same: the
    /// folder's list had been lost, or what is kept with the copy, and nothing
    /// says (SOURCE-CLIENT-1067).
    pub unknown: bool,
    /// What it is.
    pub kind: Kind,
    /// The hash of its bytes, or of its target.
    pub hash: Hash,
}

/// What a copy was made from: what its path's entry held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The board it is of, by the origin and by the first value of its chain:
    /// one address can name other things on two (SOURCE-CLIENT-1655).
    pub board: (String, String),
    /// The entry; its document and its version or position, or its target.
    pub entry: File,
}

impl Kept {
    /// Returns the number of the copy's folder and its name there; `None` for a
    /// place that no copy is given.
    fn stood(&self) -> Option<(u64, &str)> {
        let (number, name) = self.at.strip_prefix(FOLDER)?.strip_prefix('/')?.strip_prefix(ASIDE)?.strip_prefix('/')?.split_once('/')?;
        Some((number_of(number)?, name)).filter(|(_, name)| !name.contains('/') && !["", ".", ".."].contains(name))
    }

    /// Returns whether it is the file that Finder keeps in each folder it
    /// shows, and no edit of a tree's.
    pub(in crate::tree) fn is_finders(&self) -> bool {
        self.base.is_none() && is_finders(self.at.rsplit('/').next().unwrap_or_default().as_bytes())
    }

    fn written(&self) -> String {
        let (executable, target) = match &self.kind {
            Kind::File { executable } => (Some(executable), None),
            Kind::Symlink { target } => (None, Some(hex::encode(target))),
        };
        let base = self.base.as_ref().map(|made| json!({"origin": made.board.0, "chain": made.board.1, "entry": made.entry.value()}));
        let value = json!({
            "version": VERSION,
            "at": self.at,
            "path": self.path,
            "when": self.when,
            "base": base,
            "unknown": self.unknown,
            "executable": executable,
            "target_hex": target,
            "hash": {(self.hash.function.as_str()): self.hash.digest},
        });
        format!("{value}\n")
    }

    /// Reads what [`Kept::written`] gave.
    fn read(bytes: &[u8]) -> Option<Kept> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value["version"] != VERSION {
            return None;
        }
        let text = |value: &Value| value.as_str().map(str::to_string);
        let base = match &value["base"] {
            Value::Null => None,
            base => Some(Made { board: (text(&base["origin"])?, text(&base["chain"])?), entry: File::of(&base["entry"])? }),
        };
        let kind = match (&value["executable"], &value["target_hex"]) {
            (Value::Bool(executable), Value::Null) => Kind::File { executable: *executable },
            (Value::Null, Value::String(target)) => Kind::Symlink { target: hex::decode(target)? },
            _ => return None,
        };
        let (function, digest) = value["hash"].as_object()?.iter().next()?;
        Some(Kept {
            at: text(&value["at"])?,
            path: if value["path"].is_null() { None } else { Some(text(&value["path"]).filter(|path| is_a_trees(path))?) },
            when: (value["when"].get(0)?.as_i64()?, value["when"].get(1)?.as_i64()?),
            base,
            unknown: value["unknown"].as_bool()?,
            kind,
            hash: Hash { function: function.clone(), digest: text(digest)? },
        })
    }
}

/// Returns the number that `name` spells, as skep spells one. One past any that
/// it comes to is none of its own: the next would have no room after it.
pub(super) fn number_of(name: &str) -> Option<u64> {
    name.parse::<u64>().ok().filter(|number| *number < 1 << 48 && number.to_string() == name)
}

/// Returns the place of what is named `name` in the copies' folder `number`.
fn place_in(number: &str, name: &str) -> String {
    format!("{FOLDER}/{ASIDE}/{number}/{name}")
}

/// Opens the folder of the copies that stand in the folder at `folder`; `None`
/// where there is none, and where a symlink leads to one.
fn opened(folder: &Path) -> Option<Dir> {
    Dir::open(folder).ok()?.enter(OsStr::new(FOLDER)).ok()?.enter(OsStr::new(ASIDE)).ok()
}

/// Every copy in the folder of the copies, by its number's name and its own.
/// What stands beside the numbers, and is told of by nothing, is one too.
fn copies(aside: &Dir) -> Vec<(String, Option<String>)> {
    let text = |name: &OsStr| name.to_string_lossy().into_owned();
    let mut found = Vec::new();
    for name in aside.names().unwrap_or_default() {
        let own = name.to_str().and_then(|name| name.strip_suffix(".json").or_else(|| name.strip_suffix(".json.tmp"))).is_some_and(|name| number_of(name).is_some());
        match aside.enter(&name) {
            Ok(dir) => found.extend(dir.names().unwrap_or_default().iter().map(|copy| (text(&name), Some(text(copy))))),
            Err(_) if own => {}
            Err(_) => found.push((text(&name), None)),
        }
    }
    found
}

/// Returns every copy that stands in the folder at `folder`, with what is kept
/// with it. One that nothing readable is kept with is told of by its place, and
/// as one of which nothing is known.
///
/// It is what a person is told of, so what cannot be read is passed over here:
/// it stays where it is.
pub(in crate::tree) fn every(folder: &Path) -> Vec<Kept> {
    let Some(aside) = opened(folder) else { return Vec::new() };
    let mut every: Vec<Kept> = Vec::new();
    for (number, name) in copies(&aside) {
        let at = name.as_ref().map_or_else(|| format!("{FOLDER}/{ASIDE}/{number}"), |name| place_in(&number, name));
        let told = number_of(&number).and_then(|number| told_of(&aside, number).ok().flatten()).filter(|kept| kept.at == at);
        every.push(told.unwrap_or_else(|| {
            let seen = match &name {
                Some(name) => aside.enter(OsStr::new(&number)).map_err(disk(folder, "opened")).and_then(|dir| look_in(&dir, OsStr::new(name))),
                None => look_in(&aside, OsStr::new(&number)),
            };
            let (kind, when) = match seen {
                Ok(Seen::One(one)) => (one.kind, one.stat.changed),
                _ => (Kind::File { executable: false }, (0, 0)),
            };
            Kept { at, path: None, when, base: None, unknown: true, kind, hash: no_hash() }
        }));
    }
    every.retain(|kept| !kept.is_finders());
    every.sort_by_key(|kept| (kept.stood().map_or(u64::MAX, |(number, _)| number), kept.at.clone()));
    every
}

/// Reads what is kept with the copy `number`; `None` where nothing is, or
/// nothing that reads.
fn told_of(aside: &Dir, number: u64) -> Result<Option<Kept>, Fault> {
    let name = format!("{number}.json");
    let mut bytes = Vec::new();
    match aside.file(OsStr::new(&name)).and_then(|mut file| file.read_to_end(&mut bytes)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_no_folder(&e) => Ok(None),
        Err(e) => Err(disk(&aside.at().join(name), "read")(e)),
        Ok(_) => Ok(Kept::read(&bytes).filter(|kept| kept.stood().is_some_and(|(own, _)| own == number))),
    }
}

/// The hash of what holds no bytes that one could be of.
fn no_hash() -> Hash {
    Hash { function: "none".to_string(), digest: String::new() }
}

/// A file to be set aside, which stands in the staging folder.
pub(super) struct Someones<'s> {
    /// The folder it stands in.
    pub from: &'s Dir,
    /// Its name there.
    pub name: &'s OsStr,
    /// The path it came from.
    pub path: Option<&'s str>,
    /// What it is; `None` for a pipe, a socket or a device.
    pub reading: Option<Reading>,
    /// The entry its path had.
    pub entry: Option<&'s File>,
}

/// What is kept with every copy, read once a run and kept true from there on.
#[derive(Debug, Default)]
pub(super) struct Aside {
    /// Each by its number, and whether its copy still stands.
    told: BTreeMap<u64, (Kept, bool)>,
    /// The numbers of the copies of each path, so that one is held against
    /// those alone and not against every copy there is.
    by_path: BTreeMap<Option<String>, Vec<u64>>,
    /// The highest number that anything there has.
    last: u64,
    /// The numbers with nothing written of a copy: a run was killed before it
    /// had, or somebody put something there.
    half: BTreeSet<u64>,
    /// Whether the disk was waited for since the folder of the copies was made,
    /// if this run made it.
    waited: bool,
}

impl Aside {
    /// Reads what is kept with the copies in the folder `held`.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`]; [`Fault::Disk`].
    pub fn read(held: &Held) -> Result<Aside, Fault> {
        let mut read = Aside::default();
        let at = held.skeps().at().join(ASIDE);
        let aside = match held.skeps().enter(OsStr::new(ASIDE)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(read),
            aside => aside.map_err(disk(&at, "opened"))?,
        };
        let mut told = BTreeSet::new();
        for name in names_in(&aside)? {
            let Some(name) = name.to_str() else { continue };
            let Some(number) = number_of(name.split('.').next().unwrap_or_default()) else { continue };
            read.last = read.last.max(number);
            if name != format!("{number}.json") {
                read.half.insert(number);
                continue;
            }
            told.insert(number);
            // One that does not read is left where it is: it may still help a
            // person who finds the copy.
            let Some(kept) = told_of(&aside, number)? else { continue };
            let stands = kept.stood().is_some_and(|(_, name)| aside.enter(OsStr::new(&number.to_string())).is_ok_and(|own| own.look(OsStr::new(name)).is_ok()));
            read.keep(number, kept, stands);
        }
        read.half.retain(|number| !told.contains(number));
        Ok(read)
    }

    fn keep(&mut self, number: u64, kept: Kept, stands: bool) {
        self.by_path.entry(kept.path.clone()).or_default().push(number);
        self.told.insert(number, (kept, stands));
        self.last = self.last.max(number);
    }

    /// Sets a file aside with its base, and returns the copy that stands for it.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`]; [`Fault::Disk`]. The file is then still where it was, or
    /// whole in its new place.
    pub fn set(&mut self, held: &Held, filesystem: &dyn Filesystem, config: Option<&Config>, file: Someones<'_>, when: Time) -> Result<Kept, Fault> {
        let aside = held.own_folder(ASIDE)?;
        let from = file.from.at().join(file.name);
        // An entry that was lost, and made again of the state, says what stood
        // there and not what this was made from.
        let unknown = file.entry.is_some_and(|entry| entry.unknown);
        let base = file.entry.filter(|_| !unknown).zip(config).map(|(entry, config)| Made { board: (config.origin.clone(), config.chain.clone()), entry: File { stat: None, ..entry.clone() } });
        let (kind, hash) = match &file.reading {
            Some(reading) => (reading.kind.clone(), reading.hash.clone()),
            None => (Kind::File { executable: false }, no_hash()),
        };
        let path = file.path.map(str::to_string);
        let of_the_path = self.by_path.get(&path).cloned().unwrap_or_default();
        if file.path.is_some() && file.reading.is_some() {
            for (kept, _) in of_the_path.iter().filter_map(|number| self.told.get(number)).filter(|(_, stands)| *stands) {
                // The copy may have been written in since it was set aside.
                let Some((number, name)) = kept.stood() else { continue };
                let Ok(own) = aside.enter(OsStr::new(&number.to_string())) else { continue };
                if read_in(&own, OsStr::new(name))?.is_some_and(|now| now.kind == kind && now.hash == hash) {
                    filesystem.before(Doing::Remove, &from).and_then(|()| file.from.remove_file(file.name)).map_err(disk(&from, "taken away"))?;
                    return Ok(kept.clone());
                }
            }
        }
        // What a run wrote and was killed before it moved the copy.
        let begun = of_the_path.iter().find(|number| self.told.get(number).is_some_and(|(kept, stands)| !stands && kept.base == base && kept.kind == kind && kept.hash == hash)).copied();
        let failed = |e: io::Error| disk(&from, "set aside")(e);
        let mut numbers = begun.into_iter().chain(self.last + 1..);
        let (number, own) = loop {
            let number = numbers.next().unwrap_or(u64::MAX);
            let name = number.to_string();
            let at = aside.at().join(&name);
            filesystem.before(Doing::SetAside, &at).map_err(failed)?;
            match aside.new_folder(OsStr::new(&name), 0o700) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(disk(&at, "made")(e)),
                _ => {}
            }
            // What is no folder of skep's at that name is left alone, and the
            // next number taken.
            match aside.enter(OsStr::new(&name)) {
                Err(e) if is_no_folder(&e) => {}
                own => break (number, own.map_err(disk(&at, "opened"))?),
            }
        };
        let name = file.path.map_or_else(|| file.name.to_string_lossy().into_owned(), |path| looks::cut(path).1.to_string());
        let kept = Kept { at: place_in(&number.to_string(), &name), path, when, base, unknown, kind, hash };
        let told = format!("{number}.json");
        filesystem.before(Doing::SetAside, &aside.at().join(&told)).map_err(failed)?;
        put(&aside, &told, kept.written().as_bytes())?;
        let to = own.at().join(&name);
        filesystem.before(Doing::SetAside, &to).and_then(|()| filesystem.place(file.from.spot(file.name), own.spot(OsStr::new(&name)))).map_err(failed)?;
        looks::sync(filesystem, &own)?;
        looks::sync(filesystem, &aside)?;
        if !std::mem::replace(&mut self.waited, true) {
            looks::sync(filesystem, held.skeps())?;
        }
        self.keep(number, kept.clone(), true);
        Ok(kept)
    }

    /// Returns whether a copy stands that was set aside from the path of
    /// `entry` since the file it speaks of was last looked at: that file came
    /// out then, and was somebody's by that time.
    pub fn holds_what_stood_at(&self, entry: &File) -> bool {
        let of_it = |kept: &Kept| match &kept.base {
            Some(made) => File { stat: None, ..entry.clone() } == made.entry,
            None => kept.unknown && entry.unknown,
        };
        let numbers = self.by_path.get(&Some(entry.path.clone())).into_iter().flatten();
        numbers.filter_map(|number| self.told.get(number)).any(|(kept, stands)| *stands && of_it(kept) && entry.stat.is_none_or(|(_, looked)| kept.when > looked))
    }

    /// Clears what was kept with a copy that no longer stands, but where an
    /// edited file stands at its path or another copy of the path does: the file
    /// may be that copy, put back by hand (SOURCE-CLIENT-1656,
    /// SOURCE-CLIENT-1665). What a killed run made for a copy that it did not
    /// come to set aside goes too.
    ///
    /// `edited` holds the paths at which someone's file stands.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn clear(&self, held: &Held, filesystem: &dyn Filesystem, edited: &BTreeSet<String>) -> Result<(), Fault> {
        let gone: Vec<(&u64, &Kept)> = self.told.iter().filter(|(_, (_, stands))| !stands).map(|(number, (kept, _))| (number, kept)).collect();
        if gone.is_empty() && self.half.is_empty() {
            return Ok(());
        }
        let aside = held.own_folder(ASIDE)?;
        for number in &self.half {
            // The folder goes where it holds nothing, and the file by the name
            // it has while it is written; what else stands there is a person's.
            let at = aside.at().join(number.to_string());
            filesystem.before(Doing::Remove, &at).map_err(disk(&at, "taken away"))?;
            let _ = aside.remove_file(OsStr::new(&format!("{number}.json.tmp")));
            let _ = aside.remove_folder(OsStr::new(&number.to_string()));
        }
        for (number, kept) in gone {
            let another = kept.path.is_some() && self.by_path[&kept.path].iter().any(|other| self.told[other].1);
            if another || kept.path.as_ref().is_some_and(|path| edited.contains(path)) {
                continue;
            }
            let (own, told) = (number.to_string(), format!("{number}.json"));
            let at = aside.at().join(&own);
            // A folder that holds something of the person's stays, and what was
            // kept with it.
            match filesystem.before(Doing::Remove, &at).and_then(|()| aside.remove_folder(OsStr::new(&own))) {
                Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty || is_no_folder(&e) => continue,
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(disk(&at, "taken away")(e)),
                _ => {}
            }
            aside.remove_file(OsStr::new(&told)).map_err(disk(&aside.at().join(told), "taken away"))?;
        }
        Ok(())
    }
}
