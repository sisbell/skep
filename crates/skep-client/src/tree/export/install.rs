//! The one way a file enters a working folder or leaves it.
//!
//! **Nothing is decided before the step about what stands at the path**
//! (SOURCE-CLIENT-1085). A new file is exchanged with it in one step, or put
//! where nothing stands by a step that fails where something has come to stand
//! (SOURCE-CLIENT-1087); one that is to go is moved into the staging folder.
//! What came out is judged there, by its bytes and never by its figures
//! (SOURCE-CLIENT-1058): it is skep's own where it holds its entry's text or the
//! text just put in, and else someone's, and set aside (SOURCE-CLIENT-1086). So
//! a save made at any moment ends in a file.
//!
//! **Each step is made in the folder that was opened for it**, reached from the
//! working folder's own root through no symlink ([`way`]). That folder can be
//! moved away between the opening and the step, out of the working folder too;
//! so it is asked after the step whether it stands where it did, and where it
//! does not the step is undone, and the path gone about anew
//! (TREE-RECORD-1575, TREE-RECORD-1576).
//!
//! **A batch at a time.** The files of a batch are put in their places, each
//! under its own spelling (`spell`); the disk is waited for; then each is looked
//! at and hashed where it stands, and the batch is entered in one write
//! (SOURCE-CLIENT-1053, SOURCE-CLIENT-1054, SOURCE-CLIENT-1061,
//! SOURCE-CLIENT-1062).
//!
//! **A last look** goes over every path of the state before the folder is said
//! to hold it: a person may have changed one that this run had no cause to
//! touch.
//!
//! **What was not there is looked for until the end.** A folder can be moved
//! away and back while a run is at work. So a path that was to go, and at which
//! nothing stood, keeps its entry, whatever stops the run; what has come back
//! there goes as it would have gone ([`Installer::come_back`]); and only when
//! all else is done is it entered that nothing of skep's stands there. A path
//! that something came out of is looked at till then too: that was somebody's, or
//! a second copy of skep's own, and the first can come back yet. From then
//! on what comes to stand there is somebody's own.
//!
//! **What somebody writes there meanwhile stays.** A build may write its output
//! at a path that the state has just dropped, and nothing is removed that no
//! export wrote (TREE-RECORD-1588). So only what holds a text of skep's own, and
//! was last written before this run began, has come back. Anything else is left
//! where it is. It is named, since it may be an edit of the file that was gone;
//! but not where this run itself took the one file of skep's from there, since
//! what stands there now is then a new one.
//!
//! **What the run wrote has not come back.** Where the filesystem takes two
//! spellings for one name, a path that was to go can find the file that was put
//! at the state's own spelling of it. So what is found at such a path is held to
//! the files that stand at the state's paths, by the folder and the name that
//! each is listed under, and one of those stays (`looks::standing_apart`). A file put
//! back beside them under a folder's older spelling is none of them, and goes.
//!
//! **Skep's own old files go last** (SOURCE-CLIENT-1088), after the folder's
//! record says what the folder now is, and each only where it is still as it was
//! judged: a program that held it open may have written on into it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;

use super::aside::{Aside, Kept, Someones};
use super::disk::{self as looks, above, cut, entry_of, look_in, names_in, place, read_in, way, Reading, Seen, Way};
use super::spell::Spelling;
use super::stage::{at_number, rid_of, rid_of_empty, still, Staged, Staging, Texts, BATCH};
use super::Stop;
use crate::tree::dir::Dir;
use crate::tree::record::{disk, Config, Doing, Entered, Fault, File, Filesystem, Held, Time};
use crate::tree::source::shown;

/// How many times one path is tried where something goes on changing there.
const TRIES: usize = 16;

/// An old file of skep's own, as it was judged.
struct Old {
    number: u64,
    path: String,
    reading: Reading,
    entry: Option<File>,
}

/// What puts files in their places, in one folder, for one run.
pub(super) struct Installer<'i> {
    held: &'i Held,
    /// The entries that the folder's list gave as the run began.
    before: &'i BTreeMap<String, File>,
    /// The paths of the state, without those that are left out.
    state: BTreeSet<&'i str>,
    filesystem: &'i dyn Filesystem,
    pub staging: Staging<'i>,
    pub aside: Aside,
    /// What the folder's record says of the folder now; `None` where the run
    /// leaves none.
    config: Option<Config>,
    /// The files set aside.
    pub kept: Vec<Kept>,
    /// Every path that a file was put at.
    pub written: Vec<String>,
    /// Every path that something of skep's own was taken from.
    pub removed: Vec<String>,
    /// The files that were saved over while the run was at work, and stay.
    pub edited: BTreeSet<String>,
    /// The files and folders given another spelling of their names, each as it
    /// was and as it is.
    pub respelled: Vec<(String, String)>,
    /// The folders that held nothing and stood where a file was to come.
    pub emptied: Vec<String>,
    /// Whether anything of the folder was touched.
    pub touched: bool,
    old: Vec<Old>,
    spelling: Spelling,
    /// The folders whose names changed since the disk was last waited for.
    changed: BTreeSet<String>,
    /// The folders told of as about to be made.
    told: BTreeSet<String>,
    /// What stands at each path that this run entered.
    entered: BTreeMap<String, File>,
    /// The recorded paths that are to go, and at which nothing stood when they
    /// were looked at.
    absent: BTreeSet<String>,
    /// The recorded paths that something was taken out of. Skep's own file may
    /// stand elsewhere all the same: somebody had put another in its place, or it
    /// was written again while it was away.
    taken: BTreeSet<String>,
    /// What skep had written at the paths that earlier runs were to take it from,
    /// and at those where this one writes since it was gone.
    watched: Texts,
    /// The folders that go where they hold nothing: those that this run took
    /// something out of, or would have, and that the state has nothing in.
    empties: BTreeSet<String>,
    /// When the run began to change the folder, by the folder's own clock.
    began: Time,
    /// The files that stand at paths that were to go, and that are left there:
    /// each may be an edit of skep's or somebody's own.
    pub strays: BTreeSet<String>,
}

/// What stands at the paths that were to go, once the run has been there.
struct Back {
    /// Where a file of skep's own has come back.
    own: BTreeSet<String>,
    /// Where somebody's file stands that may be an edit of skep's.
    strays: BTreeSet<String>,
}

/// What a step came to.
enum Step {
    /// It is made.
    Made,
    /// It is undone: the folder it was made in is no longer the one at its path.
    Undone,
}

impl<'i> Installer<'i> {
    /// Returns what puts files in their places, for a run that begins now.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn new(held: &'i Held, before: &'i BTreeMap<String, File>, state: BTreeSet<&'i str>, filesystem: &'i dyn Filesystem, staging: Staging<'i>, aside: Aside, config: Option<Config>) -> Result<Installer<'i>, Fault> {
        Ok(Installer {
            held,
            before,
            state,
            filesystem,
            staging,
            aside,
            config,
            kept: Vec::new(),
            written: Vec::new(),
            removed: Vec::new(),
            edited: BTreeSet::new(),
            respelled: Vec::new(),
            emptied: Vec::new(),
            touched: false,
            old: Vec::new(),
            spelling: Spelling::default(),
            changed: BTreeSet::new(),
            told: BTreeSet::new(),
            entered: BTreeMap::new(),
            absent: BTreeSet::new(),
            taken: BTreeSet::new(),
            watched: Texts::new(),
            empties: BTreeSet::new(),
            began: held.moment()?,
            strays: BTreeSet::new(),
        })
    }

    /// Notes the paths that are to go, and at which nothing of skep's stood when
    /// the plan was made.
    pub fn were_absent(&mut self, paths: &[String]) {
        self.absent.extend(paths.iter().cloned());
    }

    /// Notes what of skep's own may come back yet, by what earlier runs told.
    pub fn watches(&mut self, watched: Texts) {
        self.watched = watched;
    }

    /// Notes folders that go where they hold nothing.
    pub fn go_if_empty(&mut self, folders: impl Iterator<Item = String>) {
        self.empties.extend(folders);
    }

    fn before(&self, doing: Doing, path: &str) -> Result<(), Fault> {
        let at = place(self.held.folder(), path);
        self.filesystem.before(doing, &at).map_err(disk(&at, "changed"))
    }

    /// Notes that the name of `path` changed in its folder.
    fn touch(&mut self, path: &str) {
        self.touched = true;
        self.changed.insert(cut(path).0.to_string());
    }

    /// Asks whether `dir` is the folder that `path` stands in still, and the
    /// staging folder this one's, after a step; undoes it by `undo` where not.
    ///
    /// # Errors
    ///
    /// [`Stop::Failed`] where the step could not be undone, or skep's own folder
    /// was taken away.
    fn stands(&self, path: &str, dir: &Dir, undo: impl FnOnce() -> io::Result<()>) -> Result<Step, Stop> {
        let own = self.staging.is_here();
        if own && still(self.held, cut(path).0, dir)? {
            return Ok(Step::Made);
        }
        let at = shown(path.as_bytes());
        undo().map_err(|e| Stop::Failed(format!("the folder of {at} was moved away while it was written, and what was done there could not be undone: {e}")))?;
        if own { Ok(Step::Undone) } else { Err(self.held.is_here().err().map_or_else(|| Stop::Failed("the staging folder was taken away while this run was at work".to_string()), Stop::from)) }
    }

    /// Tells of what goes, ahead of taking anything out: each of `out`, the
    /// folders that go where they hold nothing, and `gone`, the entries of what is
    /// written again since it was not there. A run that is killed leaves to the
    /// next what comes back later, and what it emptied.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`].
    pub fn tell_what_goes(&mut self, out: &[Staged], gone: &[File]) -> Result<(), Stop> {
        self.staging.goes(&self.empties, out.iter().filter_map(|staged| staged.takes.as_ref()).chain(gone))?;
        for entry in gone {
            self.watched.entry(entry.path.clone()).or_default().push(entry.clone());
        }
        Ok(())
    }

    /// Tells that skep's own text `entry` may stand elsewhere, and come to stand
    /// at its path in a later run; once.
    fn tell_of(&mut self, entry: &File) -> Result<(), Fault> {
        let texts = self.watched.entry(entry.path.clone()).or_default();
        if !texts.contains(entry) {
            self.staging.goes(&BTreeSet::new(), std::iter::once(entry))?;
            texts.push(entry.clone());
        }
        Ok(())
    }

    /// Returns the text of skep's that stands at `path` where the file there is
    /// one that came back under another spelling since the plan was made; and
    /// tells of it for this path too, since it comes out here.
    fn another_name(&mut self, path: &str) -> Result<Option<File>, Fault> {
        let Seen::One(one) = looks::look(self.held, path)? else { return Ok(None) };
        // As its own entry has it, it is none.
        if self.entry(path).is_some_and(|entry| one.kind == entry.kind && entry.stat.is_some_and(|(stat, _)| stat == one.stat)) {
            return Ok(None);
        }
        let others = self.absent.iter().chain(&self.taken).chain(self.watched.keys()).map(String::as_str);
        let other = looks::found_as(self.held, path, others)?.and_then(|other| self.entry(other));
        let Some(entry) = other.map(|entry| File { path: path.to_string(), stat: None, ..entry.clone() }) else { return Ok(None) };
        self.tell_of(&entry)?;
        Ok(Some(entry))
    }

    /// Takes out each of `out`, the deepest first; those at which something of
    /// skep's own stood are in [`Installer::removed`]. `needed` holds the folders
    /// that the state has files in.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`], [`Stop::Failed`].
    pub fn take_out(&mut self, out: &[Staged], needed: &BTreeSet<&str>) -> Result<(), Stop> {
        for batch in out.chunks(BATCH) {
            let mut entered = Vec::new();
            for staged in batch {
                let own = self.kept.len();
                let out = self.out_of(staged)?;
                if out && self.kept.len() == own {
                    self.removed.push(staged.path.clone());
                }
                if staged.takes.is_none() {
                    continue;
                }
                if out {
                    entered.push(Entered::Gone(staged.path.clone()));
                    self.taken.insert(staged.path.clone());
                } else {
                    self.absent.insert(staged.path.clone());
                }
            }
            for staged in batch {
                if above(&staged.path).next_back().is_some_and(|folder| !needed.contains(folder)) {
                    self.rid_of_empty(&staged.path)?;
                }
            }
            self.enter(entered)?;
        }
        Ok(())
    }

    /// Takes away each folder that is to go where it holds nothing, until a look
    /// at all of them finds none to take.
    fn rid_of_the_empties(&mut self, needed: &BTreeSet<&str>) -> Result<(), Stop> {
        let mut empties: Vec<String> = self.empties.iter().filter(|name| !needed.contains(name.as_str())).cloned().collect();
        empties.sort_by_key(|name| std::cmp::Reverse(name.matches('/').count()));
        for _ in 0..TRIES {
            let mut any = false;
            for name in &empties {
                if rid_of(self.held, self.filesystem, name)? == Some(true) {
                    self.touch(name);
                    any = true;
                }
            }
            if !any {
                return Ok(());
            }
        }
        Err(Stop::Failed("folders that this state does not have go on coming back".to_string()))
    }

    /// Returns the entry that `path` had, by the folder's list or by what an
    /// earlier run told of it.
    fn entry(&self, path: &str) -> Option<&File> {
        self.before.get(path).or_else(|| self.watched.get(path)?.last())
    }

    /// Returns what stands by now at the paths that were to go: a file or a
    /// symlink, since a folder or a pipe there is somebody's own. One that is a
    /// file of the state's under another spelling is none of it.
    fn back(&self) -> Result<Back, Fault> {
        let paths: BTreeSet<&str> = self.absent.iter().chain(&self.taken).chain(self.watched.keys()).map(String::as_str).filter(|path| !self.state.contains(path)).collect();
        let mut back = Back { own: BTreeSet::new(), strays: BTreeSet::new() };
        for path in looks::standing_apart(self.held, paths.into_iter().map(|path| (path, self.entry(path))), self.state.iter().copied())? {
            let watched = self.watched.get(&path);
            let is_own = |reading: Reading| reading.stat.modified < self.began && self.before.get(&path).into_iter().chain(watched.into_iter().flatten()).any(|text| reading.is(text));
            if looks::read(self.held, &path)?.is_some_and(is_own) {
                back.own.insert(path);
            } else if watched.is_some() || !self.taken.contains(&path) {
                back.strays.insert(path);
            }
        }
        Ok(back)
    }

    /// Returns where a file of skep's own has come back, and notes the others
    /// that stand at such paths.
    fn come_by_now(&mut self) -> Result<BTreeSet<String>, Fault> {
        let Back { own, strays } = self.back()?;
        self.strays = strays;
        Ok(own)
    }

    /// Returns whether something of skep's that was not there stands at its path
    /// by now. A folder that has come back holding nothing goes at once.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`].
    pub fn has_come_back(&mut self, needed: &BTreeSet<&str>) -> Result<bool, Stop> {
        self.rid_of_the_empties(needed)?;
        Ok(!self.come_by_now()?.is_empty())
    }

    /// Returns whether nothing of what this run was to take away stands in the
    /// folder, for what is said of a run that stopped. It changes nothing; where
    /// it cannot be told, something may.
    pub fn is_rid_of_all(&self, needed: &BTreeSet<&str>) -> bool {
        let stands_empty = |name: &String| match looks::folder(self.held, name) {
            Ok(Way::To(dir)) => dir.names().is_ok_and(|names| names.is_empty()),
            Ok(_) => false,
            Err(_) => true,
        };
        self.back().is_ok_and(|back| back.own.is_empty()) && !self.empties.iter().filter(|name| !needed.contains(name.as_str())).any(stands_empty)
    }

    /// Takes out what of skep's has come back at the paths where nothing stood,
    /// until a look at all of them finds none, and each folder that then holds
    /// nothing.
    ///
    /// # Errors
    ///
    /// As [`Installer::take_out`]'s; [`Stop::Failed`] where something goes on
    /// coming back.
    pub fn come_back(&mut self, needed: &BTreeSet<&str>) -> Result<(), Stop> {
        for _ in 0..TRIES {
            let back = self.come_by_now()?;
            if back.is_empty() {
                return self.rid_of_the_empties(needed);
            }
            self.absent.retain(|path| !back.contains(path));
            let back: Vec<(String, Option<File>)> = back.into_iter().map(|path| (path.clone(), self.entry(&path).cloned())).collect();
            let out = self.staging.numbers(back.into_iter())?;
            self.staging.goes(&BTreeSet::new(), out.iter().filter_map(|staged| staged.takes.as_ref()))?;
            self.take_out(&out, needed)?;
        }
        Err(Stop::Failed("files that this state does not have go on coming back to the folder".to_string()))
    }

    /// Returns whether any path was to go at which nothing stood.
    pub fn looks_for_any(&self) -> bool {
        !self.absent.is_empty()
    }

    /// Enters that nothing of skep's stands at the paths where nothing did, as
    /// the run's last entry.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn stayed_away(&mut self) -> Result<(), Fault> {
        self.held.enter(&self.absent.iter().cloned().map(Entered::Gone).collect::<Vec<Entered>>())?;
        self.absent.clear();
        Ok(())
    }

    /// Takes away each folder above `path` that holds nothing.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`].
    pub fn rid_of_empty(&mut self, path: &str) -> Result<(), Stop> {
        if rid_of_empty(self.held, self.filesystem, path)? {
            for name in above(path) {
                self.touch(name);
            }
        }
        Ok(())
    }

    /// Moves what stands at a path into the staging folder and judges it;
    /// whether anything stood there.
    fn out_of(&mut self, staged: &Staged) -> Result<bool, Stop> {
        let path = staged.path.as_str();
        let at = place(self.held.folder(), path);
        for _ in 0..TRIES {
            if !looks::look(self.held, path)?.stands() {
                return Ok(false);
            }
            self.before(Doing::TakeOut, path)?;
            let Way::To(dir) = way(self.held, path)? else { return Ok(false) };
            let (own, (number, _)) = (OsStr::new(cut(path).1), at_number(&self.staging, staged.number));
            let (here, there) = (dir.spot(own), self.staging.dir().spot(&number));
            match self.filesystem.place(here, there) {
                Ok(()) => {}
                // It went by itself.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(disk(&at, "moved out")(e).into()),
            }
            // A folder came to stand there between the look and the step, with
            // whatever it holds: it goes back.
            let back = || self.filesystem.place(there, here);
            if matches!(look_in(self.staging.dir(), &number)?, Seen::Folder) && back().is_ok() {
                return Ok(false);
            }
            if let Step::Made = self.stands(path, &dir, back)? {
                self.touch(path);
                self.judge(staged, None)?;
                return Ok(true);
            }
        }
        Err(goes_on(path))
    }

    /// Judges the file that came out under `staged`'s number; `other` is the text
    /// that it was made from where it was one of another spelling.
    fn judge(&mut self, staged: &Staged, other: Option<File>) -> Result<(), Stop> {
        let (name, _) = at_number(&self.staging, staged.number);
        let reading = read_in(self.staging.dir(), &name)?;
        let own = reading.clone().filter(|reading| staged.takes.iter().chain(&staged.brings).chain(self.watched.get(&staged.path).into_iter().flatten()).any(|text| reading.is(text)));
        match own {
            Some(reading) => self.old.push(Old { number: staged.number, path: staged.path.clone(), reading, entry: staged.takes.clone() }),
            None => {
                // Its own may be away, and this another that was put there.
                if let Some(entry) = &staged.takes {
                    self.tell_of(entry)?;
                }
                let entry = other.or(staged.takes.clone()).or_else(|| self.entry(&staged.path).cloned());
                self.set_aside(staged.number, &staged.path, reading, entry.as_ref())?;
            }
        }
        Ok(())
    }

    fn set_aside(&mut self, number: u64, path: &str, reading: Option<Reading>, entry: Option<&File>) -> Result<(), Stop> {
        let when = self.held.moment()?;
        let (name, _) = at_number(&self.staging, number);
        let someones = Someones { from: self.staging.dir(), name: &name, path: Some(path), reading, entry };
        let kept = self.aside.set(self.held, self.filesystem, self.config.as_ref(), someones, when)?;
        self.kept.push(kept);
        Ok(())
    }

    /// Puts each of `staged` in its place, the shallowest first, and enters
    /// them batch by batch. `done` is told of each batch.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`]; [`Stop::Failed`] where a folder of somebody's has come
    /// to stand at a path since the plan was made.
    pub fn put_in(&mut self, staged: &[Staged], mut done: impl FnMut(usize)) -> Result<(), Stop> {
        for (k, batch) in staged.chunks(BATCH).enumerate() {
            self.tells_of_the_folders(batch.iter().map(|staged| staged.path.as_str()))?;
            for staged in batch {
                self.into(staged)?;
                self.written.push(staged.path.clone());
                self.spell(&staged.path)?;
            }
            self.settle()?;
            let looked = self.held.moment()?;
            let mut entered = Vec::new();
            for brings in batch.iter().filter_map(|staged| staged.brings.as_ref()) {
                let (entry, holds) = entry_of(self.held, brings, looked)?;
                if !holds {
                    self.edited.insert(brings.path.clone());
                }
                entered.push(Entered::Stands(entry));
            }
            self.enter(entered)?;
            done((k * BATCH + batch.len()).min(staged.len()));
        }
        Ok(())
    }

    /// Tells of the folders above `paths` that are not there, ahead of making
    /// them: a run that is killed before it puts a file in one leaves it empty,
    /// and the next then knows it from a person's own.
    fn tells_of_the_folders<'p>(&mut self, paths: impl Iterator<Item = &'p str>) -> Result<(), Fault> {
        let mut asked: BTreeSet<&str> = BTreeSet::new();
        let mut makes: BTreeSet<String> = BTreeSet::new();
        for name in paths.flat_map(above) {
            if asked.insert(name) && !self.told.contains(name) && !matches!(looks::look(self.held, name)?, Seen::Folder) {
                makes.insert(name.to_string());
            }
        }
        self.staging.goes(&makes, std::iter::empty())?;
        self.told.extend(makes);
        Ok(())
    }

    /// Gives `path`, and each folder above it, the spelling the state has.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`].
    pub fn spell(&mut self, path: &str) -> Result<(), Stop> {
        let changed = self.spelling.spell(self.held, self.filesystem, path, &mut self.respelled)?;
        self.touched |= !changed.is_empty();
        self.changed.extend(changed);
        Ok(())
    }

    /// Makes the folders above `path`, and takes out what stands where one is to
    /// be. Where one goes again meanwhile it ends with less than all of them.
    fn way_to(&mut self, path: &str) -> Result<(), Stop> {
        self.tells_of_the_folders([path].into_iter())?;
        for name in above(path) {
            for tried in 0.. {
                match looks::look(self.held, name)? {
                    Seen::Folder => break,
                    _ if tried >= TRIES => return Err(goes_on(name)),
                    Seen::Nothing => {
                        self.before(Doing::MakeFolder, name)?;
                        let Way::To(dir) = way(self.held, name)? else { continue };
                        let (at, own) = (place(self.held.folder(), name), OsStr::new(cut(name).1));
                        // What the person's umask leaves of it
                        // (TREE-RECORD-1796).
                        match dir.new_folder(own, 0o777) {
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(e) => return Err(disk(&at, "made")(e).into()),
                            Ok(()) => {
                                if let Step::Made = self.stands(name, &dir, || dir.remove_folder(own))? {
                                    self.spelling.made(name);
                                    self.touch(name);
                                }
                            }
                        }
                    }
                    // A folder above it went since: the caller begins again.
                    Seen::Under(_) => return Ok(()),
                    // Something was put there since the plan.
                    Seen::One(_) | Seen::Other => {
                        let entry = self.another_name(name)?.or_else(|| self.entry(name).cloned());
                        if let Some(entry) = &entry {
                            self.tell_of(entry)?;
                        }
                        let out = self.staging.numbers([(name.to_string(), entry)].into_iter())?;
                        self.out_of(&out[0])?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Puts one staged file at its path.
    fn into(&mut self, staged: &Staged) -> Result<(), Stop> {
        let path = staged.path.as_str();
        let (at, own) = (place(self.held.folder(), path), OsStr::new(cut(path).1));
        let (number, _) = at_number(&self.staging, staged.number);
        for _ in 0..TRIES {
            self.way_to(path)?;
            match looks::look(self.held, path)? {
                // A folder above it went again.
                Seen::Under(_) => {}
                Seen::Nothing => {
                    if let Some(entry) = &staged.takes {
                        self.tell_of(entry)?;
                    }
                    self.before(Doing::Place, path)?;
                    let Way::To(dir) = way(self.held, path)? else { continue };
                    let (here, there) = (self.staging.dir().spot(&number), dir.spot(own));
                    match self.filesystem.place(here, there) {
                        Ok(()) => {
                            if let Step::Made = self.stands(path, &dir, || self.filesystem.place(there, here))? {
                                self.spelling.made(path);
                                self.touch(path);
                                return Ok(());
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(disk(&at, "written")(e).into()),
                    }
                }
                Seen::Folder => {
                    // Its files came out before, or it held none.
                    if !self.rid_of(path)? {
                        return Err(Stop::Failed(format!("a folder that holds files has come to stand at {}, where a file is to be written", shown(path.as_bytes()))));
                    }
                    self.emptied.push(path.to_string());
                }
                Seen::One(_) | Seen::Other => {
                    let other = self.another_name(path)?;
                    self.before(Doing::Exchange, path)?;
                    let Way::To(dir) = way(self.held, path)? else { continue };
                    let (here, there) = (self.staging.dir().spot(&number), dir.spot(own));
                    let exchange = || self.filesystem.exchange(here, there);
                    match exchange() {
                        Ok(()) => {
                            // A folder came to stand there between the look and
                            // the step: it goes back.
                            if matches!(look_in(self.staging.dir(), &number)?, Seen::Folder) {
                                exchange().map_err(disk(&at, "written"))?;
                                continue;
                            }
                            if let Step::Made = self.stands(path, &dir, exchange)? {
                                self.touch(path);
                                return self.judge(staged, other);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(disk(&at, "written")(e).into()),
                    }
                }
            }
        }
        Err(goes_on(path))
    }

    /// Takes away the folder at `path` with the folders in it, where none holds
    /// anything else; whether it did.
    fn rid_of(&mut self, path: &str) -> Result<bool, Stop> {
        let Way::To(dir) = looks::folder(self.held, path)? else { return Ok(true) };
        for name in names_in(&dir)? {
            let Some(name) = name.to_str().filter(|_| matches!(look_in(&dir, &name), Ok(Seen::Folder))) else { return Ok(false) };
            if !self.rid_of(&format!("{path}/{name}"))? {
                return Ok(false);
            }
        }
        self.touch(path);
        Ok(rid_of(self.held, self.filesystem, path)?.is_some())
    }

    /// Waits until the disk holds each folder whose names changed.
    fn settle(&mut self) -> Result<(), Fault> {
        for path in std::mem::take(&mut self.changed) {
            // One that has gone since has nothing to be waited for.
            if let Way::To(dir) = looks::folder(self.held, &path)? {
                looks::sync(self.filesystem, &dir)?;
            }
        }
        looks::sync(self.filesystem, self.staging.dir())
    }

    /// Enters what was done, once the disk holds it (SOURCE-CLIENT-1053). A run
    /// that leaves no record enters nothing.
    ///
    /// # Errors
    ///
    /// [`Fault::Disk`].
    pub fn enter(&mut self, entered: Vec<Entered>) -> Result<(), Fault> {
        self.settle()?;
        if entered.is_empty() {
            return Ok(());
        }
        if self.config.is_some() {
            self.before(Doing::Enter, "")?;
            self.held.enter(&entered)?;
        }
        for entered in entered {
            match entered {
                Entered::Stands(file) => drop(self.entered.insert(file.path.clone(), file)),
                Entered::Gone(path) => drop(self.entered.remove(&path)),
            }
        }
        Ok(())
    }

    /// Looks once more at each of `paths`, the state's, by the entries that this
    /// run made or else found; the edited ones among them are noted.
    ///
    /// # Errors
    ///
    /// [`Stop::Failed`] where the folder lacks one, or is itself no longer at its
    /// path; [`Stop::Disk`].
    pub fn last_look<'p>(&mut self, paths: impl Iterator<Item = &'p str>) -> Result<(), Stop> {
        let mut lacks: Vec<String> = Vec::new();
        for path in paths {
            let Some(entry) = self.entered.get(path).or_else(|| self.before.get(path)) else { continue };
            match looks::look(self.held, path)? {
                Seen::One(one) if one.kind == entry.kind && entry.stat.is_some_and(|(stat, _)| stat == one.stat) => {}
                Seen::One(_) | Seen::Other => {
                    if !looks::read(self.held, path)?.is_some_and(|reading| reading.is(entry)) {
                        self.edited.insert(path.to_string());
                    }
                }
                Seen::Nothing | Seen::Under(_) | Seen::Folder => lacks.push(shown(path.as_bytes())),
            }
        }
        let folder = self.held.folder();
        if !Dir::open(folder).is_ok_and(|dir| dir.id() == self.held.top().id()) {
            return Err(Stop::Failed(format!("while this run was at work the folder {} was moved, or another put in its place", folder.display())));
        }
        match lacks.len() {
            0 => Ok(()),
            n => Err(Stop::Failed(format!("while this run was at work somebody took away {}", if n > 3 { format!("{} and {} more", lacks[..3].join(", "), n - 3) } else { lacks.join(", ") }))),
        }
    }

    /// Deletes what came out as skep's own, each where it is still as it was
    /// judged, and sets aside each that is not.
    ///
    /// # Errors
    ///
    /// [`Stop::Disk`].
    pub fn delete_old(&mut self) -> Result<(), Stop> {
        self.staging.over()?;
        for Old { number, path, reading, entry } in std::mem::take(&mut self.old) {
            let (name, at) = at_number(&self.staging, number);
            match read_in(self.staging.dir(), &name)? {
                Some(now) if now == reading => {
                    self.filesystem.before(Doing::Remove, &at).and_then(|()| self.staging.dir().remove_file(&name)).map_err(disk(&at, "taken away"))?;
                }
                now => self.set_aside(number, &path, now, entry.as_ref())?,
            }
        }
        Ok(())
    }
}

fn goes_on(path: &str) -> Stop {
    Stop::Failed(format!("something goes on changing at {} while it is written", shown(path.as_bytes())))
}
