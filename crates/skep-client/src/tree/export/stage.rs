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
//! own and nobody else's.
//!
//! **What a run takes away is told of in a list of its own** ([`Staging::goes`]):
//! each file that is to go, with its entry, and the folders that it is about to
//! make or to leave empty, so that one it made and put nothing in, or emptied, is
//! known from a person's own. That list outlasts the staged files and every run
//! that stops. Any of it may be away for as long: a folder, or a file of skep's
//! that somebody had put another in the place of. Only a run that ends well is
//! done with it ([`Staging::forget_what_goes`]).
//!
//! **What is not there says something too, and only for a time.** A number told
//! of, with no file under it, went into the folder, so long as no run has taken
//! a staged file away. So before a run deletes the first of them, the list is
//! given another name ([`Staging::over`]): each path it tells of is entered by
//! then, or was never reached, and what it says from there on is what a file
//! still here is, and nothing of the folder. A run killed among its deletions
//! leaves the next one nothing to conclude from what is gone.
//!
//! **A list in another build's form stops the run** (SOURCE-CLIENT-1734, TREE-RECORD-1894):
//! it says what a file here is, which can be the only copy of an edit. It is read before
//! anything here is touched, and is neither cleared nor gone by. A line that is damaged
//! tells nothing, as ever.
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
//! looks for the rest once more ([`install`](super::install)). So with a file
//! that a stopped run had put in: where its path lacks it now it is entered all
//! the same, and is known for skep's own when it comes back.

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
use crate::tree::record::{disk, is_a_trees, is_a_trials, is_finders, of_another_form, Config, Doing, Entered, Fault, File, Filesystem, Held, Kind, Unlike, CLEARED, GOES, STAGED, STAGING, TRIALS};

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

impl Staged {
    fn written(&self) -> String {
        json!({"number": self.number, "path": self.path, "brings": self.brings.as_ref().map(File::value), "takes": self.takes.as_ref().map(File::value)}).to_string()
    }

    /// Returns whether `reading` is the text it brings, or its entry's.
    fn is_skeps(&self, reading: &Reading) -> bool {
        self.brings.iter().chain(&self.takes).any(|text| reading.is(text))
    }

    /// Reads what [`Staged::written`] gave.
    fn read(line: &[u8]) -> Result<Staged, Unlike> {
        let value: Value = serde_json::from_slice(line).ok().filter(Value::is_object).ok_or(Unlike::Damaged)?;
        of_another_form(&value, &["number", "path", "brings", "takes"]).map_err(Unlike::Another)?;
        let file = |value: &Value| if value.is_null() { Ok(None) } else { File::of(value).map(Some) };
        Ok(Staged { number: value["number"].as_u64().ok_or(Unlike::Damaged)?, path: a_trees(&value["path"]).ok_or(Unlike::Damaged)?, brings: file(&value["brings"])?, takes: file(&value["takes"])? })
    }
}

/// Reads the list `list` of staged files, by their numbers; a line that is damaged tells
/// nothing.
///
/// # Errors
///
/// [`Fault::List`] for one in another build's form; [`Fault::Own`]; [`Fault::Disk`].
fn staged_in(held: &Held, list: &str) -> Result<BTreeMap<u64, Staged>, Fault> {
    let mut staged = BTreeMap::new();
    for line in held.lines(list)? {
        match Staged::read(&line) {
            Ok(one) => drop(staged.insert(one.number, one)),
            Err(Unlike::Damaged) => {}
            Err(Unlike::Another(met)) => return Err(Fault::List { path: held.skeps().at().join(list), met }),
        }
    }
    Ok(staged)
}

/// Returns the path that `value` gives, where it is one that a tree can have.
fn a_trees(value: &Value) -> Option<String> {
    value.as_str().filter(|path| is_a_trees(path)).map(str::to_string)
}

/// What the runs since the last that ended well were to take away.
#[derive(Debug, Default)]
pub(super) struct Goes {
    /// The folders, each where it holds nothing.
    pub folders: BTreeSet<String>,
    /// The texts of skep's own at each path that was to go, the latest last: one
    /// may be away while another is written in its place.
    pub files: Texts,
}

/// What skep had written at a path, each text by the entry it had.
pub(super) type Texts = BTreeMap<String, Vec<File>>;

impl Goes {
    /// Reads the list; a line that is damaged tells nothing.
    ///
    /// # Errors
    ///
    /// [`Fault::List`] for one in another build's form; [`Fault::Own`]; [`Fault::Disk`].
    pub fn read(held: &Held) -> Result<Goes, Fault> {
        let mut goes = Goes::default();
        for line in held.lines(GOES)? {
            let Some(value) = serde_json::from_slice::<Value>(&line).ok().filter(Value::is_object) else { continue };
            let another = |met| Fault::List { path: held.skeps().at().join(GOES), met };
            of_another_form(&value, &[if value.get("folders").is_some() { "folders" } else { "file" }]).map_err(another)?;
            if let Some(folders) = value["folders"].as_array().and_then(|folders| folders.iter().map(a_trees).collect::<Option<Vec<String>>>()) {
                goes.folders.extend(folders);
                continue;
            }
            match File::of(&value["file"]) {
                Ok(file) => goes.files.entry(file.path.clone()).or_default().push(file),
                Err(Unlike::Damaged) => {}
                Err(Unlike::Another(met)) => return Err(another(met)),
            }
        }
        Ok(goes)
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
        self.told(STAGED, out.iter().map(Staged::written).collect())?;
        Ok(out)
    }

    /// Tells of `folders`, which are about to be made or to be left empty, and of
    /// `files`, which are to go. It is remembered until a run has ended well.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn goes<'f>(&self, folders: &BTreeSet<String>, files: impl Iterator<Item = &'f File>) -> Result<(), Fault> {
        told_goes(self.held, self.filesystem, folders, files)
    }

    /// Returns whether anything is told of so, by this run or an earlier.
    pub fn tells_what_goes(&self) -> bool {
        self.held.skeps().look(OsStr::new(GOES)).is_ok()
    }

    /// Takes away what was told so, once a run that ends well has looked for it
    /// the last time.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn forget_what_goes(&self) -> Result<(), Fault> {
        self.held.is_here()?;
        let skeps = self.held.skeps();
        match skeps.remove_file(OsStr::new(GOES)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(disk(&skeps.at().join(GOES), "taken away")(e)),
            _ => Ok(()),
        }
    }

    fn told(&self, list: &str, lines: Vec<String>) -> Result<(), Fault> {
        told(self.held, self.filesystem, list, lines)
    }

    /// Tells what each file written since the last call is, and then gives it
    /// its number.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn tell(&mut self) -> Result<(), Fault> {
        let parts = std::mem::take(&mut self.parts);
        self.told(STAGED, parts.iter().map(Staged::written).collect())?;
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
        // Where the list was written and a file it tells of is a part still, the
        // part says that it went nowhere: the list goes first. On a disk so full
        // that it cannot, the room of the parts is what is lacking.
        let over = self.over();
        parts.iter().try_for_each(gone)?;
        if over.is_err() {
            self.over()?;
        }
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

/// Adds `lines` to the end of one of the lists.
fn told(held: &Held, filesystem: &dyn Filesystem, list: &str, lines: Vec<String>) -> Result<(), Fault> {
    if !lines.is_empty() {
        let path = held.skeps().at().join(list);
        filesystem.before(Doing::Tell, &path).map_err(disk(&path, "written"))?;
    }
    held.add_lines(list, lines.into_iter())
}

fn told_goes<'f>(held: &Held, filesystem: &dyn Filesystem, folders: &BTreeSet<String>, files: impl Iterator<Item = &'f File>) -> Result<(), Fault> {
    let folders = (!folders.is_empty()).then(|| json!({"folders": folders}).to_string());
    told(held, filesystem, GOES, folders.into_iter().chain(files.map(|file| json!({"file": file.value()}).to_string())).collect())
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
    /// What stopped runs were to take away of skep's own files.
    pub files: Texts,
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
///    keeps its entry, so that the plan meets it by name (TREE-RECORD-1603). A
///    file that it had put in, and that is not there now, is entered too.
/// 2. What is someone's is set aside, with its base.
/// 3. The list is said to tell of the folder no more ([`Staging::over`]).
/// 4. Skep's own files go, and then the list.
///
/// # Errors
///
/// [`Fault::List`], with nothing touched; [`Fault::Own`]; [`Fault::Disk`].
pub(super) fn judge(held: &Held, filesystem: &dyn Filesystem, config: Option<&Config>, aside: &mut Aside) -> Result<Judged, Fault> {
    let mut judged = Judged::default();
    // A line that is damaged tells nothing, and its file is then nobody's that can be named:
    // it is set aside. All of them are read before anything is touched.
    let (tells, over_told) = (staged_in(held, STAGED)?, staged_in(held, CLEARED)?);
    let Goes { folders, files } = Goes::read(held)?;
    let dir = held.staging()?;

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
        if is_finders(name.as_encoded_bytes()) && dir.look(&name).is_ok_and(|seen| seen.is_file()) {
            own.push((name, None));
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
        let is_skeps = |staged: &&Staged| reading.as_ref().is_some_and(|reading| staged.is_skeps(reading) || files.get(&staged.path).is_some_and(|texts| texts.iter().any(|text| reading.is(text))));
        if of(&tells).into_iter().chain(of(&over_told)).any(|staged| is_skeps(&staged)) {
            own.push((name, reading));
        } else {
            someones.push(Strangers { name, staged: of(&tells).or(of(&over_told)), reading });
        }
    }
    judged.met |= !(tells.is_empty() && over_told.is_empty() && folders.is_empty() && files.is_empty());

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
                if stands && (holds || went_in) {
                    spelling.spell(held, filesystem, &staged.path, &mut judged.respelled)?;
                }
                // Its folder may be away for the while, and come back with it.
                if holds || went_in {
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
    // The list that tells of the paths is about to go, and a folder above one of
    // them may be away still.
    told_goes(held, filesystem, &judged.folders.difference(&folders).cloned().collect(), std::iter::empty())?;
    let mut deepest: Vec<&String> = folders.iter().collect();
    deepest.sort_by_key(|path| std::cmp::Reverse(path.matches('/').count()));
    for path in deepest {
        judged.changed |= unless_kept(rid_of(held, filesystem, path))? == Some(true);
    }
    judged.folders.extend(folders);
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
        let someones = Someones { from: &dir, name: &name, path: staged.map(|staged| staged.path.as_str()), reading, entry: staged.and_then(|staged| staged.takes.as_ref().or_else(|| files.get(&staged.path)?.last())) };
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
    judged.files = files;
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
