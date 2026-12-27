//! The staging folder: files on their way in or out, and what each of them is.
//!
//! Every file that a run is to write is made whole here first, under a number,
//! with its final mode, and safe on the disk (TREE-RECORD-1599,
//! TREE-RECORD-1604); and every file that a run takes out of the folder comes
//! here, under the number of what took its place or under one of its own.
//!
//! **What a staged file is stands apart from it** (SOURCE-CLIENT-1100,
//! SOURCE-CLIENT-1650). An exchange moves the file and leaves the name, so what
//! is told goes by the name: the path; the text it brings, where it brings one;
//! and the entry it takes over from. It is written before the file is given its
//! number, and lasts until the path is entered and no file stands under the
//! number (SOURCE-CLIENT-1651). A file still being written has its number and
//! `.part` after it: no exchange ever brings one of those out, so it is skep's
//! own and nobody else's. The folders that a run is about to make, or to leave
//! empty, are told of in the same list, so that one it made and put nothing in,
//! or emptied, is known from a person's own.
//!
//! **What is not there says something too, and only for a time.** A number told
//! of, with no file under it, went into the folder, so long as no run has taken
//! a staged file away. So before a run deletes the first of them, the list is
//! given another name ([`Staging::over`]): each path it tells of is entered by
//! then, or was never reached, and what it says from there on is what a file
//! still here is, and nothing of the folder. A run killed among its deletions
//! leaves the next one nothing to conclude from what is gone.
//!
//! **A run begins by judging what an earlier one left** ([`judge`]). A file that
//! holds the text it was to bring never went in; one that holds its entry's
//! text came out, and is skep's own; anything else is someone's, and is set
//! aside with the entry it was made from (SOURCE-CLIENT-1642,
//! SOURCE-CLIENT-1643). Where the file at the path holds the text that went in,
//! it is entered, whatever the tree has come to since. Each step of that can be
//! killed too, and is made again by the next run from what still stands.
//!
//! **A path that was to go, and at which nothing stood, keeps its entry.** The
//! folder it is in may have been moved away for the while, and come back: only
//! what is known to have come out is entered as gone, and the run that ends well
//! looks for the rest once more ([`install`](super::install)).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use super::aside::{number_of, Aside, Kept, Someones};
use super::disk::{self as looks, cut, entry_of, names_in, place, Reading, Way};
use super::keeps::{clear, TRIAL};
use super::spell::Spelling;
use super::Stop;
use crate::tree::dir::Dir;
use crate::tree::record::{disk, is_a_trees, is_a_trials, Config, Doing, Entered, Fault, File, Filesystem, Held, Kind, CLEARED, STAGED, STAGING, TRIALS};

/// How many files are told of, entered or waited for together.
pub(super) const BATCH: usize = 256;

/// What the file under one number is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Staged {
    /// The number it stands under.
    pub number: u64,
    /// The path it is for.
    pub path: String,
    /// The text it brings there; `None` where the path is taken out.
    pub brings: Option<File>,
    /// The entry it takes over from.
    pub takes: Option<File>,
}

/// What a line of the list says.
enum Told {
    /// What the file under a number is.
    Staged(Box<Staged>),
    /// These folders were about to be made, or to be left empty.
    Folders(Vec<String>),
}

impl Staged {
    fn written(&self) -> String {
        json!({"number": self.number, "path": self.path, "brings": self.brings.as_ref().map(File::value), "takes": self.takes.as_ref().map(File::value)}).to_string()
    }

    /// Returns whether `reading` is the text it brings, or its entry's.
    fn is_skeps(&self, reading: &Reading) -> bool {
        self.brings.iter().chain(&self.takes).any(|text| reading.is(text))
    }
}

impl Told {
    fn read(line: &[u8]) -> Option<Told> {
        let value: Value = serde_json::from_slice(line).ok()?;
        let path = |value: &Value| value.as_str().filter(|path| is_a_trees(path)).map(str::to_string);
        if let Some(folders) = value["folders"].as_array() {
            return folders.iter().map(path).collect::<Option<Vec<String>>>().map(Told::Folders);
        }
        let file = |value: &Value| if value.is_null() { Some(None) } else { File::of(value).map(Some) };
        Some(Told::Staged(Box::new(Staged { number: value["number"].as_u64()?, path: path(&value["path"])?, brings: file(&value["brings"])?, takes: file(&value["takes"])? })))
    }
}

/// The staging folder of a run.
pub(super) struct Staging<'h> {
    held: &'h Held,
    filesystem: &'h dyn Filesystem,
    dir: Dir,
    next: u64,
    /// The files written under a `.part`, not told of yet.
    parts: Vec<Staged>,
}

/// Returns the name of the file under `number`.
fn name_of(number: u64) -> OsString {
    OsString::from(number.to_string())
}

fn part_of(number: u64) -> OsString {
    OsString::from(format!("{number}.part"))
}

impl<'h> Staging<'h> {
    /// Opens the staging folder, in which nothing stands but what has been
    /// judged.
    ///
    /// # Errors
    ///
    /// [`Fault::Own`]; [`Fault::Disk`].
    pub fn open(held: &'h Held, filesystem: &'h dyn Filesystem) -> Result<Staging<'h>, Fault> {
        Ok(Staging { held, filesystem, dir: held.staging()?, next: 1, parts: Vec::new() })
    }

    /// Returns the folder itself.
    pub fn dir(&self) -> &Dir {
        &self.dir
    }

    /// Asks that it is the one that stands in the working folder still.
    pub fn is_here(&self) -> bool {
        self.held.is_here().is_ok() && self.held.skeps().look(OsStr::new(STAGING)).is_ok_and(|seen| seen.id == self.dir.id())
    }

    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Writes one file under a new number, its bytes put by `write`, and
    /// returns the number. It is told of with the batch it is in.
    ///
    /// # Errors
    ///
    /// What `write` gives; [`Fault::Disk`].
    pub fn write(&mut self, brings: File, takes: Option<File>, write: impl FnOnce(&mut fs::File) -> Result<(), Stop>) -> Result<u64, Stop> {
        let number = self.number();
        let name = part_of(number);
        let part = self.dir.at().join(&name);
        self.filesystem.before(Doing::Stage, &part).map_err(disk(&part, "written"))?;
        match &brings.kind {
            Kind::Symlink { target } => self.dir.new_symlink(&name, target).map_err(disk(&part, "made"))?,
            Kind::File { executable } => {
                // As git's checkout makes one: what the person's umask leaves
                // of it (TREE-RECORD-1796).
                let mode = if *executable { 0o777 } else { 0o666 };
                let mut file = self.dir.new_file(&name, mode).map_err(disk(&part, "made"))?;
                write(&mut file)?;
                self.filesystem.sync(&part, &file).map_err(disk(&part, "made safe"))?;
            }
        }
        let path = brings.path.clone();
        self.parts.push(Staged { number, path, brings: Some(brings), takes });
        if self.parts.len() >= BATCH {
            self.tell()?;
        }
        Ok(number)
    }

    /// Takes a number for each of the files at `paths` that is to come out,
    /// each with its entry, and tells of them.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn numbers(&mut self, paths: impl Iterator<Item = (String, Option<File>)>) -> Result<Vec<Staged>, Fault> {
        let out: Vec<Staged> = paths.map(|(path, takes)| Staged { number: self.number(), path, brings: None, takes }).collect();
        self.told(out.iter().map(Staged::written).collect())?;
        Ok(out)
    }

    /// Tells of the folders at `paths`, which are about to be made or to be
    /// left empty.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn makes(&self, paths: &BTreeSet<String>) -> Result<(), Fault> {
        if paths.is_empty() { Ok(()) } else { self.told(vec![json!({"folders": paths}).to_string()]) }
    }

    fn told(&self, lines: Vec<String>) -> Result<(), Fault> {
        if !lines.is_empty() {
            let path = self.held.skeps().at().join(STAGED);
            self.filesystem.before(Doing::Tell, &path).map_err(disk(&path, "written"))?;
        }
        self.held.add_lines(STAGED, lines.into_iter())
    }

    /// Tells what each file written since the last call is, and then gives it
    /// its number.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn tell(&mut self) -> Result<(), Fault> {
        let parts = std::mem::take(&mut self.parts);
        self.told(parts.iter().map(Staged::written).collect())?;
        for Staged { number, .. } in &parts {
            let at = self.dir.at().join(name_of(*number));
            self.filesystem.before(Doing::Stage, &at).and_then(|()| self.dir.renamed(&part_of(*number), &name_of(*number))).map_err(disk(&at, "written"))?;
        }
        looks::sync(self.filesystem, &self.dir)
    }

    /// Says that the list tells of the folder no more: each path in it is
    /// entered, or was never reached. It is said before the first of the files
    /// goes, by a name of the list's own, which takes no room on a full disk.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`]. No file may be deleted then.
    pub fn over(&self) -> Result<(), Fault> {
        over(self.held, self.filesystem)
    }

    /// Takes away the files that this run staged and put nowhere, and what was
    /// told of them: an act that is refused leaves the folder as it was. What
    /// cannot be taken away is judged by the next run.
    pub fn abandon(self) {
        let _ = self.abandoned();
    }

    fn abandoned(self) -> Result<(), Fault> {
        let is_a_part = |name: &OsString| name.to_str().and_then(|name| name.strip_suffix(".part")).and_then(number_of).is_some();
        let (parts, numbers): (Vec<OsString>, Vec<OsString>) = names_in(&self.dir)?.into_iter().filter(|name| name != TRIAL).partition(is_a_part);
        let gone = |name: &OsString| {
            let at = self.dir.at().join(name);
            self.filesystem.before(Doing::Remove, &at).and_then(|()| self.dir.remove_file(name)).map_err(disk(&at, "taken away"))
        };
        // Nothing was told of these, and their room is what a full disk lacks.
        parts.iter().try_for_each(gone)?;
        self.over()?;
        numbers.iter().filter(|name| name.to_str().and_then(number_of).is_some()).try_for_each(gone)?;
        self.finish()
    }

    /// Takes the folder away, and then what was told of its files, once every
    /// path is entered and [`Staging::over`] is said.
    ///
    /// Something that was put there meanwhile stays, and is judged by the next
    /// run.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn finish(&self) -> Result<(), Fault> {
        clear(&self.dir)?;
        finish(self.held, self.filesystem)
    }
}

/// Gives the list of what is staged its other name ([`Staging::over`]), where
/// one stands.
fn over(held: &Held, filesystem: &dyn Filesystem) -> Result<(), Fault> {
    let (skeps, path) = (held.skeps(), held.skeps().at().join(CLEARED));
    if skeps.look(OsStr::new(STAGED)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    held.is_here()?;
    filesystem.before(Doing::Tell, &path).and_then(|()| skeps.renamed(OsStr::new(STAGED), OsStr::new(CLEARED))).map_err(disk(&path, "written"))?;
    looks::sync(filesystem, skeps)
}

fn finish(held: &Held, filesystem: &dyn Filesystem) -> Result<(), Fault> {
    held.is_here()?;
    let skeps = held.skeps();
    let at = skeps.at().join(STAGING);
    match filesystem.before(Doing::Remove, &at).and_then(|()| skeps.remove_folder(OsStr::new(STAGING))) {
        Err(e) if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty) => return Err(disk(&at, "taken away")(e)),
        _ => {}
    }
    for name in [STAGED, CLEARED] {
        let at = skeps.at().join(name);
        match skeps.look(OsStr::new(name)).and_then(|_| filesystem.before(Doing::Remove, &at)).and_then(|()| skeps.remove_file(OsStr::new(name))) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(disk(&at, "taken away")(e)),
            _ => {}
        }
    }
    Ok(())
}

/// Writes `bytes` into a staged file.
pub(super) fn whole(bytes: &[u8]) -> impl FnOnce(&mut fs::File) -> Result<(), Stop> + '_ {
    move |file| file.write_all(bytes).map_err(|e| Stop::disk("a file could not be staged", &e))
}

/// What judging the staging folder came to.
#[derive(Debug, Default)]
pub(super) struct Judged {
    /// The files set aside.
    pub kept: Vec<Kept>,
    /// The files and folders given their own spelling, each as it was and as
    /// it is.
    pub respelled: Vec<(String, String)>,
    /// Whether anything stood there that a stopped run left.
    pub met: bool,
    /// Whether anything of the folder or of its list was changed for it.
    pub changed: bool,
    /// The folders that a stopped run was about to make, and those it was to
    /// leave empty: whichever holds nothing when this run ends goes too.
    pub folders: BTreeSet<String>,
}

/// Something in the staging folder that is not skep's.
struct Strangers<'t> {
    name: OsString,
    staged: Option<&'t Staged>,
    reading: Option<Reading>,
}

/// Judges every file that a stopped run left in the staging folder, and leaves
/// none there (SOURCE-CLIENT-1101, SOURCE-CLIENT-1102).
///
/// What was told of the files lasts until all that follows from it is done, and
/// each step gives the same again: so a run killed in the middle of this is
/// made up for by the next one's.
///
/// 1. Each path that the stopped run reached is given its spelling and entered,
///    where the folder has a record to enter it in, and each folder that it left
///    empty goes. One that the system will not let go stays, and what was in it
///    keeps its entry, so that the plan meets it by name (TREE-RECORD-1603).
/// 2. What is someone's is set aside, with its base.
/// 3. The list is said to tell of the folder no more ([`Staging::over`]).
/// 4. Skep's own files go, and then the list.
///
/// # Errors
///
/// [`Fault::Own`]; [`Fault::Disk`].
pub(super) fn judge(held: &Held, filesystem: &dyn Filesystem, config: Option<&Config>, aside: &mut Aside) -> Result<Judged, Fault> {
    let mut judged = Judged::default();
    let dir = held.staging()?;
    // A line that does not read tells nothing, and its file is then nobody's
    // that can be named: it is set aside.
    let told = |name: &str| Ok(held.lines(name)?.iter().filter_map(|line| Told::read(line)).collect::<Vec<Told>>());
    let (now, before): (Vec<Told>, Vec<Told>) = (told(STAGED)?, told(CLEARED)?);
    let staged = |told: &[Told]| told.iter().filter_map(|told| if let Told::Staged(staged) = told { Some((staged.number, (**staged).clone())) } else { None }).collect::<BTreeMap<u64, Staged>>();
    let (tells, over_told) = (staged(&now), staged(&before));

    let mut own: Vec<(OsString, Option<Reading>)> = Vec::new();
    let mut someones: Vec<Strangers<'_>> = Vec::new();
    // Of each number told of: whether what stands under it is the text it
    // brings.
    let mut brings: BTreeMap<u64, bool> = BTreeMap::new();
    let mut parts: BTreeSet<u64> = BTreeSet::new();
    for name in names_in(&dir)? {
        let text = name.to_str().unwrap_or_default();
        if text == TRIAL && clear(&dir)? {
            continue;
        }
        if TRIALS.contains(&text) && is_a_trials(&dir, &name).map_err(disk(&dir.at().join(&name), "read"))? {
            own.push((name, None));
            continue;
        }
        judged.met = true;
        if let Some(number) = text.strip_suffix(".part").and_then(number_of) {
            parts.insert(number);
            own.push((name, None));
            continue;
        }
        let number = number_of(text);
        let reading = looks::read_in(&dir, &name)?;
        if let Some((staged, reading)) = number.and_then(|number| tells.get(&number)).zip(reading.as_ref()) {
            brings.insert(staged.number, staged.brings.as_ref().is_some_and(|text| reading.is(text)));
        } else if let Some(number) = number.filter(|number| tells.contains_key(number)) {
            brings.insert(number, false);
        }
        let of = |list| number.and_then(|number| BTreeMap::get(list, &number));
        let is_skeps = |staged: &&Staged| reading.as_ref().is_some_and(|reading| staged.is_skeps(reading));
        if of(&tells).into_iter().chain(of(&over_told)).any(|staged| is_skeps(&staged)) {
            own.push((name, reading));
        } else {
            someones.push(Strangers { name, staged: of(&tells).or(of(&over_told)), reading });
        }
    }
    judged.met |= !now.is_empty() || !before.is_empty();

    // What the stopped run reached of the folder.
    let when = held.moment()?;
    let mut entered: Vec<Entered> = Vec::new();
    let mut spelling = Spelling::default();
    // Whether the folders above a path that hold nothing went, or none did:
    // `None` where the system keeps one.
    let unless_kept = |went: Result<Option<bool>, Fault>| match went {
        Err(Fault::Disk { kind: io::ErrorKind::ResourceBusy | io::ErrorKind::PermissionDenied, .. }) => Ok(None),
        went => went,
    };
    for staged in tells.values() {
        let stands = looks::look(held, &staged.path)?.stands();
        let under = brings.get(&staged.number);
        match &staged.brings {
            Some(text) => {
                let (entry, holds) = entry_of(held, text, when)?;
                // What stands under its number and is not the text it brings
                // came out as that went in. Under neither of its names, it went
                // in where nothing stood, or what came out was set aside. Where
                // something else stands at the path since, it was written over
                // the text that went in.
                let went_in = under.map_or_else(|| !parts.contains(&staged.number), |brings| !brings);
                if holds || (stands && went_in) {
                    spelling.spell(held, filesystem, &staged.path, &mut judged.respelled)?;
                    entered.push(Entered::Stands(entry));
                }
            }
            // It came out, and stands under its number or was set aside; or it
            // was not there, and may come back.
            None if under.is_some() || !stands => {
                judged.folders.extend(looks::above(&staged.path).map(str::to_string));
                let out = under.is_some() || staged.takes.as_ref().is_none_or(|takes| aside.holds_what_stood_at(takes));
                let went = unless_kept(rid_of_empty(held, filesystem, &staged.path).map(Some))?;
                judged.changed |= went == Some(true);
                if out && went.is_some() {
                    entered.push(Entered::Gone(staged.path.clone()));
                }
            }
            None => {}
        }
    }
    let mut folders: Vec<&String> = now.iter().filter_map(|told| if let Told::Folders(folders) = told { Some(folders) } else { None }).flatten().collect();
    folders.sort_by_key(|path| std::cmp::Reverse(path.matches('/').count()));
    for path in folders {
        judged.changed |= unless_kept(rid_of(held, filesystem, path))? == Some(true);
        judged.folders.insert(path.clone());
    }
    if config.is_some() && !entered.is_empty() {
        let mut synced: BTreeSet<&str> = BTreeSet::new();
        for entered in &entered {
            let (Entered::Stands(File { path, .. }) | Entered::Gone(path)) = entered;
            for name in looks::above(path).chain([""]).filter(|name| synced.insert(name)).collect::<Vec<&str>>() {
                if let Way::To(dir) = looks::folder(held, name)? {
                    looks::sync(filesystem, &dir)?;
                }
            }
        }
        filesystem.before(Doing::Enter, held.folder()).map_err(disk(held.folder(), "entered"))?;
        held.enter(&entered)?;
        judged.changed = true;
    }

    let mut set_aside = |Strangers { name, staged, reading }: Strangers<'_>| -> Result<(), Fault> {
        let someones = Someones { from: &dir, name: &name, path: staged.map(|staged| staged.path.as_str()), reading, entry: staged.and_then(|staged| staged.takes.as_ref()) };
        judged.kept.push(aside.set(held, filesystem, config, someones, when)?);
        judged.changed = true;
        Ok(())
    };
    someones.into_iter().try_for_each(&mut set_aside)?;

    over(held, filesystem)?;
    for (name, judged_by) in own {
        // A program that holds it open may have written on into it since
        // (SOURCE-CLIENT-1088).
        if judged_by.is_some() {
            let reading = looks::read_in(&dir, &name)?;
            if reading != judged_by {
                let number = name.to_str().and_then(number_of);
                let staged = number.and_then(|number| tells.get(&number).or_else(|| over_told.get(&number)));
                set_aside(Strangers { name, staged, reading })?;
                continue;
            }
        }
        let at = dir.at().join(&name);
        match filesystem.before(Doing::Remove, &at).and_then(|()| dir.remove_file(&name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(disk(&at, "taken away")(e)),
            _ => {}
        }
    }
    finish(held, filesystem)?;
    Ok(judged)
}

/// Takes away each folder above `path` that holds nothing, the deepest first
/// (TREE-RECORD-1790); whether one went.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn rid_of_empty(held: &Held, filesystem: &dyn Filesystem, path: &str) -> Result<bool, Fault> {
    let mut any = false;
    for name in looks::above(path).rev() {
        match rid_of(held, filesystem, name)? {
            Some(went) => any |= went,
            None => break,
        }
    }
    Ok(any)
}

/// Takes away the folder at `name` where it holds nothing: whether it went, or
/// `false` where none stood; `None` where something keeps it there.
///
/// One that is reached through a symlink alone is no folder of this one's, and
/// is not looked in.
pub(super) fn rid_of(held: &Held, filesystem: &dyn Filesystem, name: &str) -> Result<Option<bool>, Fault> {
    // One that does not list may hold anything.
    let holds_nothing = |dir: &Dir| dir.names().is_ok_and(|names| names.is_empty());
    match looks::folder(held, name)? {
        Way::To(dir) if holds_nothing(&dir) => {}
        // One that is gone may have stood in one that is empty now.
        Way::Nothing => return Ok(Some(false)),
        _ => return Ok(None),
    }
    let at = place(held.folder(), name);
    filesystem.before(Doing::RemoveFolder, &at).map_err(disk(&at, "taken away"))?;
    let (Way::To(empty), Way::To(within)) = (looks::folder(held, name)?, looks::way(held, name)?) else { return Ok(None) };
    let own = OsStr::new(cut(name).1);
    if !within.look(own).is_ok_and(|seen| seen.id == empty.id()) {
        return Ok(None);
    }
    match within.remove_folder(own) {
        Ok(()) if still(held, cut(name).0, &within)? => Ok(Some(true)),
        // The folder around it was moved away meanwhile, and it with that.
        Ok(()) => within.new_folder(own, 0o777).map(|()| None).map_err(disk(&at, "put back")),
        // Something was put there since.
        Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(None),
        Err(e) => Err(disk(&at, "taken away")(e)),
    }
}

/// Returns whether the folder at `path` is `dir` still, and not one that was
/// put in its place since it was opened.
///
/// # Errors
///
/// [`Fault::Disk`].
pub(super) fn still(held: &Held, path: &str, dir: &Dir) -> Result<bool, Fault> {
    Ok(matches!(looks::folder(held, path)?, Way::To(now) if now.id() == dir.id()))
}

/// Returns the path of the staging folder's file under `number`, for what is
/// said of it.
pub(super) fn at_number(staging: &Staging<'_>, number: u64) -> (OsString, PathBuf) {
    let name = name_of(number);
    let at = staging.dir().at().join(&name);
    (name, at)
}
