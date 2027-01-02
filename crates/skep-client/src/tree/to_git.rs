//! Landings put into git: each state of a project that the branch lacks as one commit, the
//! oldest first, on a branch that is checked out nowhere.
//!
//! Until skep is proven git holds the code that counts, so what lands has to stand there
//! too, with the files it made, who made it and their words. [`run`] does it, and `skep
//! to-git` is its one line.
//!
//! **What is in git already is read from the branch** each time and kept nowhere
//! (TREE-RECORD-2048). The last line of each commit names the state that it holds
//! ([`message`]), and a commit *stands for* that state only where it holds what a commit of
//! it has to hold (`states`). The commit that the branch stands at has to stand for one;
//! each state after that one waits.
//!
//! **Nothing is written at a refusal** (TREE-RECORD-2068). The commits are made and looked
//! at in a scratch repository (`repo`); git lists each, and the list has to be the
//! state's files and what was left out of them, and nothing else (TREE-RECORD-2053). Each
//! file that the landing changed is held to the SHA-256 in its record (TREE-RECORD-2054),
//! and no other path may differ from the commit before (TREE-RECORD-2055). Only then do the
//! objects come over, and last of all the branch moves, once, under git's own lock
//! (TREE-RECORD-2064). So a run that ends at any moment leaves the branch where it was or
//! where it was to come, and the same line typed again does the rest.
//!
//! **The same commit wherever it is made** (TREE-RECORD-2057): both its dates are the
//! landing's, and nothing in it comes from the run or the environment (`who`).
//!
//! **What is not done.** No merge, no push, no other branch moved (TREE-RECORD-2066); no
//! hook, filter or other program of the repository's run (TREE-RECORD-2067), and no commit
//! signed. A branch that is checked out anywhere is refused (TREE-RECORD-2076), and so is a
//! state that no landing and no whole commit made (TREE-RECORD-2077).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

use crate::address::account_of;
use crate::board::answers::TimeFrom;
use crate::board::Board;
use crate::change::sealed;
use crate::change::sealed_for::{at_its_position, SealedFor};
use crate::halt::Halt;
use crate::hex;
use crate::tree::landed::{FileNow, Landed};
use crate::tree::names::Entry;
use crate::tree::read::{Found, Reader, Refusal};
use crate::tree::source::{shown, Refused};
use crate::verify::reader::Reader as Signatures;
use crate::verify::word::{Covers, Word};

pub mod message;
mod refused;
mod repo;
mod states;
mod who;

pub use repo::{Setting, Who};
pub use who::{setting_of, Owner, CO_AUTHOR_EMAIL};

use message::{Message, Names};
use repo::{Branch, Moved, Repo, Scratch};
use states::{Cannot, States};
use who::{Lands, People};

/// What a line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    /// The project, by its address.
    pub tree: &'a str,
    /// The landing up to which they go in, by the address of the state that it made; `None`
    /// for the project's current state.
    pub upto: Option<&'a str>,
    /// The branch, by its name.
    pub branch: &'a str,
    /// A folder of the repository.
    pub folder: &'a Path,
    /// Whether nothing is to be written.
    pub is_dry: bool,
    /// What stands behind each line of skep's that a refusal gives to be typed: the board
    /// and the key, as [`Settings::words`](crate::tree::typed::Settings::words) gives them.
    pub settings: &'a str,
}

/// A run that refused nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The project.
    pub tree: String,
    /// The repository's root.
    pub repository: PathBuf,
    /// The branch, by its short name.
    pub branch: String,
    /// The commit that it stood at.
    pub before: String,
    /// The commit that it stands at now, or would after a run that is none for show.
    pub after: String,
    /// Whether nothing was written since none was to be.
    pub is_dry: bool,
    /// Each commit that was made, in their order: none where nothing waited.
    pub made: Vec<Made>,
    /// Where nothing waited: the state that was asked for, and its commit on the branch
    /// where it has one of its own.
    pub stands: Option<(String, Option<String>)>,
    /// What may want an act of the person's.
    pub notes: Vec<String>,
    /// Who the project's person is by the settings; `None` where no commit was made.
    pub owner: Option<Owner>,
    /// Whether the branch stood at a commit that the project was brought in from.
    pub is_first: bool,
}

/// A commit that was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The commit.
    pub commit: String,
    /// The state.
    pub state: String,
    /// The first line of its message.
    pub title: String,
    /// The word by which the landing's signature reads.
    pub signature: &'static str,
    /// Its author.
    pub author: Who,
}

/// Why nothing goes into git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct No {
    /// What it is, as one word for a program.
    pub is: &'static str,
    /// What is the matter.
    pub said: String,
    /// What gets past it, each as sentences of its own.
    pub ways: Vec<String>,
    /// What is known of it besides, by name.
    pub facts: Vec<(&'static str, String)>,
}

impl No {
    fn new(is: &'static str, said: impl Into<String>) -> No {
        No { is, said: said.into(), ways: Vec::new(), facts: Vec::new() }
    }

    fn way(mut self, way: impl Into<String>) -> No {
        self.ways.push(way.into());
        self
    }

    fn knowing(mut self, name: &'static str, value: &str) -> No {
        self.facts.push((name, value.to_string()));
        self
    }
}

/// What stops a run. Nothing was written, but at [`Stop::Late`].
#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    /// It is refused.
    No(Box<No>),
    /// A read of the board failed, or the board refused it.
    Read(Refusal),
    /// The repository could not be read.
    Repository(Box<Refused>),
    /// A git failed.
    Git(Box<skep_git::Error>),
    /// The disk refused.
    Disk {
        /// Where.
        at: PathBuf,
        /// The system's error.
        said: String,
    },
    /// Something failed once the objects were to come over: the branch stands where it did,
    /// and the same line does the rest.
    Late(Box<Stop>),
}

impl From<No> for Stop {
    fn from(no: No) -> Stop {
        Stop::No(Box::new(no))
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        Stop::Read(refusal)
    }
}

impl From<Halt> for Stop {
    fn from(halt: Halt) -> Stop {
        Stop::Read(Refusal::Halt(halt))
    }
}

impl From<Refused> for Stop {
    fn from(refused: Refused) -> Stop {
        Stop::Repository(Box::new(refused))
    }
}

impl From<skep_git::Error> for Stop {
    fn from(error: skep_git::Error) -> Stop {
        Stop::Git(Box::new(error))
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stop::No(no) => f.write_str(&no.said),
            Stop::Read(refusal) => write!(f, "{refusal}"),
            Stop::Repository(refused) => write!(f, "{refused}"),
            Stop::Git(error) => write!(f, "{error}"),
            Stop::Disk { at, said } => write!(f, "{} could not be read or written: {said}", at.display()),
            Stop::Late(stop) => write!(f, "{stop}"),
        }
    }
}

/// A commit of the run that was made in the scratch repository.
struct Ready {
    id: String,
    time: u64,
}

/// What is known of the branch and of the commits that stand for states.
struct Git {
    commits: HashMap<String, repo::Commit>,
    /// The states that a commit was brought in as, by the commit's id, the newest last.
    brought: HashMap<String, Vec<usize>>,
    /// The state that a commit stands for, as far as it was asked.
    stands: HashMap<String, Option<usize>>,
    board: [u8; 32],
}

/// What a commit's last line gives.
enum Says {
    Nothing,
    /// This state of the tree.
    State(usize),
    /// A state that this board does not hold, or another board's.
    Elsewhere(Names),
    /// A value that this build cannot read.
    Unread(String),
}

impl Git {
    /// Returns what the last line of the commit `id` names.
    fn says(&self, states: &States<'_, '_>, id: &str) -> Says {
        let Some(commit) = self.commits.get(id) else { return Says::Nothing };
        // Two that differ name none (TREE-RECORD-2062).
        let value = match commit.values.as_slice() {
            [] => return Says::Nothing,
            [first, rest @ ..] if rest.iter().all(|other| other == first) => first,
            _ => return Says::Nothing,
        };
        let Some(names) = Names::of(value) else { return Says::Unread(value.clone()) };
        let place = states.place(&names.state).filter(|k| names.board == self.board && states.all[*k].hash() == names.statement);
        place.map_or(Says::Elsewhere(names), Says::State)
    }

    /// Returns the state that the commit `id` stands for, the newest of several.
    fn stands(&mut self, states: &mut States<'_, '_>, id: &str) -> Result<Option<usize>, Stop> {
        // A merge stands for what one of its parents does whose files it has, and that may
        // be a merge itself.
        let (mut path, mut at) = (Vec::new(), id.to_string());
        let found = loop {
            if let Some(known) = self.stands.get(&at) {
                break *known;
            }
            path.push(at.clone());
            let named = if let Says::State(k) = self.says(states, &at) { Some(k) } else { None };
            let mut may: Vec<usize> = self.brought.get(&at).into_iter().flatten().copied().chain(named).collect();
            may.sort_unstable();
            let Some(commit) = self.commits.get(&at).cloned() else { break None };
            let mut own = None;
            while let Some(k) = may.pop() {
                if states.holds(k, &at, &commit.tree)? {
                    own = Some(k);
                    break;
                }
            }
            if own.is_some() {
                break own;
            }
            let mut same = commit.parents.iter().filter(|parent| commit.parents.len() > 1 && self.commits.get(*parent).is_some_and(|parent| parent.tree == commit.tree));
            match same.next() {
                Some(parent) => at = parent.clone(),
                None => break None,
            }
        };
        self.stands.extend(path.into_iter().map(|id| (id, found)));
        Ok(found)
    }

    /// Returns every commit that `tips` reach, themselves among them.
    fn reached(&self, tips: &[&str]) -> BTreeSet<String> {
        let mut met: BTreeSet<String> = BTreeSet::new();
        let mut open: Vec<String> = tips.iter().map(|tip| tip.to_string()).collect();
        while let Some(id) = open.pop() {
            if let Some(commit) = self.commits.get(&id).filter(|_| !met.contains(&id)) {
                open.extend(commit.parents.iter().cloned());
                met.insert(id);
            }
        }
        met
    }

    /// Returns the commits that may stand for a state, each with that state by its own word:
    /// of a merge's, that of its parent, is not among them.
    fn naming(&self, states: &States<'_, '_>) -> Vec<(usize, String)> {
        let named = self.commits.iter().filter(|(_, commit)| !commit.values.is_empty()).filter_map(|(id, _)| if let Says::State(k) = self.says(states, id) { Some((k, id.clone())) } else { None });
        let brought = self.brought.iter().filter(|(id, _)| self.commits.contains_key(*id)).flat_map(|(id, all)| all.iter().map(|k| (*k, id.clone())));
        let mut all: Vec<(usize, String)> = named.chain(brought).collect();
        all.sort();
        all
    }
}

/// Puts each landing that waits into the repository, as `asked` says.
///
/// **Cost.** The project's states by lists, and their records' statements; each file of the
/// newest state once, and of every other state that waits what differs; for each landing its
/// signature, its seal with the files beneath it, and the judgments of it. Of the
/// repository the line of every commit that a branch reaches.
///
/// # Errors
///
/// [`Stop`]. The branch and every other ref then stand where they stood; and but for
/// [`Stop::Late`], and a branch that another moved meanwhile, nothing was written at all.
pub fn run(board: &Board, reader: &mut Reader<'_>, asked: &Asked<'_>) -> Result<Answer, Stop> {
    let current = reader.current(asked.tree);
    let tree = match &current {
        Ok(found) => found.acted.tree.clone(),
        // The state is not well formed; the project all the same is one.
        Err(Refusal::Broken { .. }) => reader.honored(asked.tree)?.0,
        Err(refusal) => return Err(refusal.clone().into()),
    };
    if !tree.published {
        return Err(No::new("private", format!("{} is a private look at a project, on which nothing lands", tree.address)).into());
    }
    let chain = board.board_term()?.ok_or_else(|| No::new("no_first_record", "the board has no first record yet, by which a commit would name it"))?.chain;
    let repo = Repo::at(asked.folder).map_err(|stop| match stop {
        Stop::Repository(refused) => match *refused {
            Refused::NoRepository { path } => No::new("no_repository", format!("no git repository stands at {} or above it", path.display())).way("The line is typed in a folder of the repository that the project was brought in from, or of a clone of it.").into(),
            refused => refused.into(),
        },
        stop => stop,
    })?;
    let branch = asked.branch.strip_prefix("refs/heads/").unwrap_or(asked.branch);
    let reference = format!("refs/heads/{branch}");
    if branch.starts_with('-') || !repo.is_a_name(&reference)? {
        return Err(No::new("no_branchs_name", format!("git takes `{}` for the name of no branch", shown(branch.as_bytes()))).into());
    }
    let scratch = Scratch::beside(&repo)?;
    let mut states = States::of(reader, &tree.address, &repo, &scratch, asked.folder)?;
    let upto = match asked.upto {
        None => states.all.len() - 1,
        Some(state) => states.place(state).ok_or_else(|| No::new("no_state", format!("{state} never was a state that the project {} had: no landing made it", tree.address)))?,
    };
    // What the run cannot go by at all is told ahead of where the branch stands.
    states.brought(upto)?;

    let mut brought: HashMap<String, Vec<usize>> = HashMap::new();
    for (k, state) in states.all.iter().enumerate() {
        if let Some(commit) = state.commit() {
            brought.entry(commit.to_string()).or_default().push(k);
        }
    }
    let mut git = Git { commits: repo.commits()?, brought, stands: HashMap::new(), board: chain };
    let on = refused::On { repo: &repo, tree: &tree.address, branch, reference: &reference, upto, settings: asked.settings };
    let tip = match repo.branch(&reference)? {
        Branch::At(id) => id,
        Branch::Another(other) => return Err(No::new("another_name", format!("the branch {branch} is another name of {other}, and a commit on it would move that one")).way(format!("Name that branch itself, or begin another: `git branch {} {}`.", on.free_name()?, shown(other.as_bytes()))).into()),
        Branch::Nothing => return Err(on.no_branch(&mut git, &mut states)?),
    };
    on.is_held_nowhere(&tip)?;
    let Some(stands) = git.stands(&mut states, &tip)? else { return Err(on.has_moved(&mut git, &mut states, &tip)?) };
    let own = git.reached(&[&tip]);
    let naming = git.naming(&states);
    let mut notes = on.parted(&git, &states, &own, &naming)?;

    // What was made of it already, here or elsewhere.
    on.has_later(&mut git, &mut states, &own, &naming, stands)?;
    let answer = |after: &str, made: Vec<Made>, stands: Option<(String, Option<String>)>, notes: Vec<String>, owner: Option<Owner>, is_first: bool| Answer {
        tree: tree.address.clone(),
        repository: repo.root.clone(),
        branch: branch.to_string(),
        before: tip.clone(),
        after: after.to_string(),
        is_dry: asked.is_dry,
        made,
        stands,
        notes,
        owner,
        is_first,
    };
    if upto <= stands {
        let mut commit = None;
        for (_, id) in naming.iter().filter(|(k, id)| *k == upto && own.contains(id)) {
            if git.stands(&mut states, id)? == Some(upto) {
                commit = Some(id.clone());
            }
        }
        return Ok(answer(&tip, Vec::new(), Some((states.all[upto].snapshot.clone(), commit)), notes, None, false));
    }
    if let Some(k) = (stands + 1..=upto).rev().find(|k| states.all[*k].commit().is_some()) {
        return Err(on.brought_in_since(&mut git, &mut states, &tip, k)?);
    }
    on.is_elsewhere(&mut git, &mut states, &own, &naming, &tip, stands)?;
    on.is_not_locked()?;

    let owner = who::owner(&repo)?;
    let project_owner = account_of(&tree.address).unwrap_or_else(|| tree.owner.clone());
    let mut people = People::of(board, &repo, chain, &project_owner, &owner)?;
    let signatures = Signatures::new(board, None);
    let first_time = git.commits.get(&tip).map_or(0, |commit| commit.time);
    let mut before = Ready { id: tip.clone(), time: first_time };
    let mut made = Vec::new();
    let mut passed: Vec<(usize, Cannot)> = Vec::new();
    for k in stands + 1..=upto {
        let mut makes = Makes { board, states: &mut states, people: &mut people, signatures: &signatures, scratch: &scratch, chain, project_owner: &project_owner, notes: &mut notes };
        match makes.commit(k, &before, &passed)? {
            Ok((ready, one)) => {
                notes.extend(passed.drain(..).map(|(k, Cannot(why))| format!("The state {} was passed over, and the commit after it says so: {why}.", states.all[k].snapshot)));
                before = ready;
                made.push(one);
            }
            Err(cannot) => passed.push((k, cannot)),
        }
    }
    if let Some((k, Cannot(why))) = passed.first() {
        let no = No::new("cannot_be_made", format!("no commit can be made of the state {}, and none came after it that could stand in its place: {why}", states.all[*k].snapshot));
        let no = match k.checked_sub(1).filter(|before| *before > stands) {
            Some(before) => no.way(format!("The landings before it go in by themselves: `{}`.", on.line(&states.all[before].snapshot, &on.word()))),
            None => no,
        };
        return Err(no.way("It is mended in the project, by a landing after it.").knowing("state", &states.all[*k].snapshot).into());
    }

    if !asked.is_dry {
        repo.takes(&scratch).map_err(|stop| Stop::Late(Box::new(stop)))?;
        let look = || on.is_held_nowhere(&tip);
        match repo.moves(&reference, &before.id, &tip, look) {
            Ok(Moved::Done) => {}
            Ok(Moved::NotLocked(said)) => match repo.branch(&reference)? {
                Branch::At(now) if now == before.id => return Ok(answer(&now, Vec::new(), Some((states.all[upto].snapshot.clone(), Some(now.clone()))), notes, None, false)),
                Branch::At(now) if now == tip => {
                    on.is_not_locked()?;
                    return Err(Stop::Late(Box::new(No::new("not_locked", format!("git would not lock the branch {branch}: {said}")).into())));
                }
                _ => return Err(No::new("moved", format!("the branch {branch} was moved by somebody else while this ran, and stands at {tip} no more")).way("Type the same line again: it looks anew at where the branch stands.").into()),
            },
            Err(stop @ Stop::No(_)) => return Err(stop),
            Err(stop) => match repo.branch(&reference)? {
                // Git moved it, and its word did not come.
                Branch::At(now) if now == before.id => {}
                _ => return Err(Stop::Late(Box::new(stop))),
            },
        }
    }
    let is_first = git.brought.contains_key(&tip);
    Ok(answer(&before.id, made, None, notes, Some(owner), is_first))
}

/// What a commit says, who its author is, how the landing's signature reads, and its date.
struct Words {
    message: Message,
    author: Who,
    signature: &'static str,
    time: u64,
}

/// What makes one commit after another.
struct Makes<'m, 'r, 'b, 'p> {
    board: &'m Board,
    states: &'m mut States<'r, 'b>,
    people: &'m mut People<'p>,
    signatures: &'m Signatures<'m>,
    scratch: &'m Scratch,
    chain: [u8; 32],
    project_owner: &'m str,
    notes: &'m mut Vec<String>,
}

impl Makes<'_, '_, '_, '_> {
    /// Makes the commit of the state at `k` over `before`, `passed` the states between the
    /// two that none could be made of.
    ///
    /// # Errors
    ///
    /// The inner one says why none can be made of it.
    fn commit(&mut self, k: usize, before: &Ready, passed: &[(usize, Cannot)]) -> Result<Result<(Ready, Made), Cannot>, Stop> {
        let snapshot = self.states.all[k].snapshot.clone();
        let landed = self.states.landed(k)?;
        let expected = match self.states.expected(k)? {
            Ok(expected) => expected,
            Err(cannot) => return Ok(Err(cannot)),
        };
        // Each path is held to the newest record that names it.
        let mut files: BTreeMap<String, Option<FileNow>> = BTreeMap::new();
        let mut gave_way: BTreeSet<Vec<u8>> = expected.gave_way.iter().cloned().collect();
        for (j, _) in passed {
            files.extend(self.states.landed(*j)?.files.into_iter().map(|file| (file.path, file.now)));
            if let Ok(passed) = self.states.expected(*j)? {
                gave_way.extend(passed.gave_way.iter().cloned());
            }
        }
        files.extend(landed.files.iter().map(|file| (file.path.clone(), file.now)));
        if let Err(cannot) = self.states.is_as_recorded(k, &files)? {
            return Ok(Err(cannot));
        }

        let Words { message, author, signature, time } = match self.words(k, before, passed, &landed)? {
            Ok(words) => words,
            Err(cannot) => return Ok(Err(cannot)),
        };
        let owner = self.people.owner().who.clone();
        let id = self.scratch.commit(&expected.tree, &before.id, &author, &owner, time, &message.text())?;
        if let Some(path) = states::differing(&self.scratch.paths(&id)?, &expected.paths) {
            return Err(No::new("not_as_listed", format!("git lists {} in the commit made of the state {snapshot} otherwise than the state has it, so nothing was made", shown(&path))).into());
        }
        let mut symlinks = Vec::new();
        for path in self.scratch.differing(&before.id, &id)? {
            let is_named = std::str::from_utf8(&path).is_ok_and(|path| files.contains_key(path)) || gave_way.contains(&path);
            if is_named {
                continue;
            }
            if !self.is_a_symlink(k, &path)? {
                return Ok(Err(Cannot(format!("its {} is another than before, and the landing's record does not name it", shown(&path)))));
            }
            symlinks.push(shown(&path).to_string());
        }
        if !symlinks.is_empty() {
            self.notes.push(format!("At the landing {snapshot} a symlink changed, which no record of a landing vouches for: {}.", symlinks.join(", ")));
        }
        for path in &expected.gave_way {
            self.notes.push(format!("{} was in git alone, left out as the project was brought in. It gave way to a file that the landing {snapshot} brought.", shown(path)));
        }
        if signature != "signed" {
            self.notes.push(format!("The signature of the landing {snapshot} reads: {signature}."));
        }
        Ok(Ok((Ready { id: id.clone(), time }, Made { commit: id, state: snapshot, title: message.title, signature, author })))
    }

    /// Returns whether a symlink stands at `path` in the state at `k` or in the one before.
    fn is_a_symlink(&mut self, k: usize, path: &[u8]) -> Result<bool, Stop> {
        let Ok(path) = std::str::from_utf8(path) else { return Ok(false) };
        for j in [Some(k), k.checked_sub(1)].into_iter().flatten() {
            if let Ok(found) = self.states.found(j)? {
                if matches!(found.state.names().at(path), Some(Entry::Symlink(_))) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Returns the words of the commit of the state at `k`, over `before`.
    fn words(&mut self, k: usize, before: &Ready, passed: &[(usize, Cannot)], landed: &Landed) -> Result<Result<Words, Cannot>, Stop> {
        let (snapshot, at) = (self.states.all[k].snapshot.clone(), self.states.all[k].at);
        let Some(under) = k.checked_sub(1) else { return Err(No::new("no_commit", "the project was brought in from no commit of git's").into()) };
        let not_known = |why: String| Stop::from(No::new("not_known", format!("what was sealed for the landing {snapshot} is not known, so its commit would lack the change's own words: {why}")));
        let made = self.states.reader.made(&snapshot)?;
        let seal = match made.record.as_deref().map(|record| at_its_position(self.states.reader, self.signatures, &snapshot, at, record, self.project_owner)).transpose()? {
            Some(SealedFor::One(seal)) => seal,
            Some(SealedFor::Unknown(why)) => return Err(not_known(why)),
            Some(SealedFor::Nothing) | None => return Err(not_known("no link that was made with it leads from its record to a seal".to_string())),
        };
        let sealed = sealed::read(self.states.reader, &seal)?.map_err(|no| not_known(refused::no_seal(&no)))?;
        let paths = sealed.says.paths();
        if !paths.is_empty() {
            return Err(No::new("files_come_or_go", format!("the landing {snapshot} is of the seal {seal}, and {}. This build of skep cannot take that into a commit yet, and a commit without it would stand so for good. A later build can", paths.said())).into());
        }
        // The words that the judge had before them, and no others.
        let digest = sealed::look(self.states.reader, &sealed)?.map_err(|no| not_known(refused::no_seal(&no)))?.1.digest;
        if digest != hex::encode(&landed.read) {
            return Err(not_known(format!("the board serves another seal at {seal} than the one that was read as it landed")));
        }
        let title = message::line(&sealed.title);
        if title.is_empty() {
            return Err(No::new("no_title", format!("the seal {seal} of the landing {snapshot} gives no title, and a commit without one would stand so for good. This build of skep reads a title from the seal alone")).into());
        }
        let time = match made.time {
            Some(time) => {
                if time.from == TimeFrom::Anchor {
                    self.notes.push(format!("The board gives the time of the landing {snapshot} to the hour alone, and its commit has that date."));
                }
                time.time / 1000
            }
            None => {
                self.notes.push(format!("The board gives no time for the landing {snapshot}, so its commit has the date of the commit before it."));
                before.time
            }
        };
        let mut beneath = None;
        for j in (0..=under).rev() {
            if let Ok(found) = self.states.found(j)? {
                beneath = Some(found);
                break;
            }
        }
        let Some(beneath) = beneath else { return Ok(Err(Cannot("no state beneath it reads".to_string()))) };
        let here = self.states.found(k)?;
        let document = |path: &str| {
            let of = |found: &Found| if let Some(Entry::File(file)) = found.state.names().at(path) { Some(file.document.clone()) } else { None };
            of(&beneath).or_else(|| here.as_ref().ok().and_then(|here| of(here))).unwrap_or_default()
        };
        let files: Vec<(String, String)> = landed.files.iter().map(|file| (file.path.clone(), document(&file.path))).collect();
        let stand = self.people.stand(self.states.reader, &beneath, &Lands { state: &snapshot, at, seal: &seal, maker: &sealed.says.maker, files: &files })?;
        self.notes.extend(stand.lacking.iter().map(|lacks| format!("The landing {snapshot} lacked a yes that it needed: {lacks}. Its commit says so.")));
        if let Some(from) = &stand.author_from {
            self.notes.push(format!("The author of the landing {snapshot} is {} <{}>, whose address is from {from}.", stand.author.name, stand.author.email));
        }
        let passed = passed.iter().map(|(k, Cannot(why))| {
            let state = &self.states.all[*k].snapshot;
            message::words(format!("The state {state} of the project, which the account {} made by a landing, has no commit of its own here: {why}.", self.project_owner).as_bytes())
        });
        let names = Names { board: self.chain, state: snapshot.clone(), statement: self.states.all[k].hash() };
        let message = Message { title, summary: message::words(&sealed.summary), passed: passed.collect(), co_authors: stand.co_authors, accepted_by: stand.accepted_by, names };
        let signature = self.signature(k)?;
        Ok(Ok(Words { message, author: stand.author, signature, time }))
    }

    /// Returns the word by which the signature of the landing reads that made the state at
    /// `k` (SIGNED-OPS-1492).
    fn signature(&self, k: usize) -> Result<&'static str, Stop> {
        let _patiently = self.board.patiently();
        let state = &self.states.all[k];
        Ok(match self.signatures.word_of(&state.snapshot)?.word {
            Word::BeforeAttestation => "before attestation",
            Word::Unsigned(_) => "unsigned",
            Word::Signed(signed) => match &signed.covers {
                // What was signed is the very record that this run went by.
                Covers::Landing { landing, .. } if landing.state == state.snapshot && landing.statement() == state.stored.as_deref() => "signed",
                _ => "not determinable here",
            },
            _ => "not determinable here",
        })
    }
}
