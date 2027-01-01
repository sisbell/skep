//! A git commit, read by its committed objects.
//!
//! The commit comes in whole and as git stores it, from whichever folder of
//! its repository is named, a bare one among them, and one whose files stand in
//! another folder (TREE-RECORD-1003, TREE-RECORD-1004, TREE-RECORD-1007,
//! TREE-RECORD-1012). Nothing of a working tree is read. Each `.skepignore` in
//! the commit's own tree is gone by as a folder's is, so that one file means
//! one thing wherever a project is read from; and no `.gitignore` there is,
//! since what the commit holds, git holds already (TREE-RECORD-1008).
//!
//! The paths are git's listing, ended by NUL and never quoted, and each object
//! is asked for by the id that listing gives and never by a name. Its id is
//! worked out again from the bytes that came. An object past [`HELD`] is read
//! as a stream, so a long file is held no more than a short one is; an object
//! the repository lacks refuses, and is not fetched (TREE-RECORD-1099). A git
//! that could not be told so is asked nothing of a partial clone, its commit's
//! id among it (TREE-RECORD-1100).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use skep_cell::Cell;
use skep_git::{Answer, Kind, Repository};

use super::class::{blob_id, Format, IgnoredBy, LeftOut, Reading, Rule, TargetFault, Why};
use super::ignore::{Decision, Ignores, Name, folders_above};
use super::{Capped, Content, Entry, Git, Idle, Origin, Place, Refused, Source, Unreached, repository_of};
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::{Own, NO_SECRETS};
use crate::media::MAX_FILE_BYTES;
use crate::tree::state::name_form;

/// The most bytes of one object that are held at a time.
pub const HELD: u64 = 8 << 20;

/// A commit, as a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The root of the repository it was read from: its working tree's, or
    /// the git directory where it has none.
    pub root: PathBuf,
    /// The commit's full id.
    pub commit: String,
    /// The full name of the ref the revision came through, where it is one a
    /// later act may follow: a branch's, and none for a tag, an id, an
    /// expression or a HEAD on no branch (TREE-RECORD-1736); or the branch that
    /// the import's `--ref` names, in place of any other (TREE-RECORD-1961).
    pub reference: Option<Vec<u8>>,
    /// What the revision was.
    pub named_by: NamedBy,
    /// The version of the git that read it, where it says one that reads.
    pub git_version: Option<String>,
    /// Whether its tree holds a `.skepignore`, which was gone by.
    pub skepignore: bool,
    /// Whether it holds a `.gitignore`, which was not.
    pub gitignore: bool,
}

/// What a revision was that named a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedBy {
    /// A branch, of the clone's own or a remote's, HEAD on one among them.
    Branch,
    /// The commit's id, or as much of it as tells it.
    Id,
    /// A tag.
    Tag,
    /// HEAD, which is on no branch.
    Head,
    /// Any other way git has to say a commit.
    Expression,
}

/// Reads the commit `revision` names in the repository that `folder` stands
/// in, by `rule`.
///
/// Each path left out is told by itself, but what stands under a folder of
/// skep's own or under one that has a key store's name, which is told as that
/// folder.
///
/// # Errors
///
/// - Those of [`place`](super::place) but that the files stand elsewhere, and
///   [`Refused::NoRepository`] where none is found.
/// - [`Refused::MayFetch`] in a partial clone under an older git.
/// - [`Refused::SeveralRefs`] where more than one ref bears the name, and
///   [`Refused::NoCommit`] where `revision` names no commit.
/// - [`Refused::Git`] where git fails.
/// - [`Refused::Lacking`] where the repository lacks objects, each named by
///   its path, and [`Refused::LinkedList`] at an ignore file that is a symlink.
pub fn read(folder: &Path, revision: &str, rule: &Rule) -> Result<Source, Refused> {
    read_beside(folder, revision, rule, NO_SECRETS.beside(None))
}

/// Reads the commit as [`read`] does, its files compared with `own`, the
/// secrets that the person's own client holds.
///
/// # Errors
///
/// [`read`]'s.
pub fn read_beside(folder: &Path, revision: &str, rule: &Rule, own: Own<'_>) -> Result<Source, Refused> {
    read_within(folder, revision, rule, own, b"")
}

/// Reads what the commit holds at `within`, one file or all beneath a folder,
/// by its path from the repository's root; the whole of it where that is empty.
///
/// # Errors
///
/// [`read`]'s. A path that the commit does not hold gives no entry.
pub(in crate::tree) fn read_within(folder: &Path, revision: &str, rule: &Rule, own: Own<'_>, within: &[u8]) -> Result<Source, Refused> {
    let Opened { git, root, format, version: git_version, partial } = opened(folder)?;
    let commit = id_of(&git, revision)?;
    let (reference, named_by) = git.reference(revision, &commit)?;
    let listing = git.repository.listing(&commit).map_err(|failure| git.refusal(failure))?;
    let holds = |name: Name| listing.iter().any(|entry| last_of(&entry.path) == name.as_str().as_bytes());
    let (skepignore, gitignore) = (holds(Name::Skepignore), holds(Name::Gitignore));
    let lists = lists_of(&git, &listing, rule, &root, partial)?;

    let mut left_out: BTreeMap<Vec<u8>, LeftOut> = BTreeMap::new();
    let mut leave = |path: Vec<u8>, folder: bool, why: Why| {
        left_out.insert(path.clone(), LeftOut { path, folder, why });
    };
    // The lines that take back in what comes in.
    let mut used: BTreeSet<(Vec<u8>, usize)> = BTreeSet::new();
    // A symlink's target is judged ahead of the patterns, so it is read
    // whether one takes it or not.
    let mut asked: Vec<(skep_git::Entry, Option<Why>)> = Vec::new();
    let lies_within = |path: &[u8]| within.is_empty() || path.strip_prefix(within).is_some_and(|rest| rest.is_empty() || rest[0] == b'/');
    for entry in listing.into_iter().filter(|entry| lies_within(&entry.path)) {
        if let Some((folder, why)) = kept_out(&entry.path) {
            leave(folder.to_vec(), true, why);
        } else if let Err(fault) = name_form(&entry.path, is_symlink(&entry)) {
            leave(entry.path, false, Why::Name(fault));
        } else if entry.kind != Kind::Blob {
            leave(entry.path, false, Why::Gitlink);
        } else {
            let out = excluded(rule, &entry.path).or_else(|| ignored(&lists, &entry.path, &mut used));
            match out {
                Some(why) if !is_symlink(&entry) => leave(entry.path, false, why),
                out => asked.push((entry, out)),
            }
        }
    }

    let (mut entries, mut capped) = (Vec::new(), Vec::new());
    let mut lacking = Vec::new();
    let ids: Vec<String> = asked.iter().map(|(entry, _)| entry.id.clone()).collect();
    let mut answers = git.repository.objects(ids, HELD).map_err(|failure| git.refusal(failure))?;
    for ((entry, out), answer) in asked.into_iter().zip(answers.by_ref()) {
        let content = match content_of(&git, &entry, answer.map_err(|failure| git.refusal(failure))?, rule, format, own)? {
            Of::Content(content) => content,
            Of::Out(why) => {
                leave(entry.path, false, why);
                continue;
            }
            Of::Capped(why, cell) => {
                let path = String::from_utf8_lossy(&entry.path).into_owned();
                if out.is_none() {
                    capped.push(Capped { path, executable: entry.mode & 0o100 != 0, cell });
                }
                leave(entry.path, false, out.unwrap_or(why));
                continue;
            }
            Of::Nothing => {
                match out {
                    Some(why) => leave(entry.path, false, why),
                    None => lacking.push(entry.path),
                }
                continue;
            }
        };
        match out {
            Some(why) => leave(entry.path, false, why),
            None => entries.push(Entry { path: String::from_utf8_lossy(&entry.path).into_owned(), id: Some(entry.id), content, seen: None }),
        }
    }
    // Git may fail once the last object is answered, and this is its word.
    if let Some(Err(failure)) = answers.next() {
        return Err(git.refusal(failure));
    }
    if !lacking.is_empty() {
        return Err(Refused::Lacking { root, paths: lacking, partial });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let idle = if within.is_empty() { idle_of(&lists, &entries, &left_out, used) } else { Idle::default() };
    let origin = Origin::Commit(Committed { root, commit, reference, named_by, git_version, skepignore, gitignore });
    Ok(Source { entries, left_out: left_out.into_values().collect(), capped, idle, format: Some(format), origin })
}

/// Returns the bytes of the file whose id is `id` in the repository that `folder`
/// stands in; nothing where they could not be read, or are more than one file may have.
pub(in crate::tree) fn bytes_of(folder: &Path, id: &str) -> Option<Vec<u8>> {
    let git = opened(folder).ok()?.git;
    let mut answers = git.repository.objects(vec![id.to_string()], MAX_FILE_BYTES).ok()?;
    match answers.next()?.ok()? {
        Answer::Object(object) => Some(object.bytes),
        _ => None,
    }
}

/// A repository whose commits may be asked for.
struct Opened {
    git: Git,
    /// The folder that its `.git` stands in, or the git directory.
    root: PathBuf,
    format: Format,
    version: Option<String>,
    /// Whether it is a partial clone.
    partial: bool,
}

/// Finds the repository that `folder` stands in, and holds its git to fetching
/// nothing.
fn opened(folder: &Path) -> Result<Opened, Refused> {
    let (real, found, root, format) = match repository_of(folder)? {
        Place::Plain { real } => return Err(Refused::NoRepository { path: real }),
        Place::WorkTree { real, found, root, format, .. } | Place::GitDirectory { real, found, root, format } | Place::Elsewhere { real, found, root, format, .. } => (real, found, root, format),
    };
    let git = Git { repository: Repository::at(real), found };
    let version = git.version()?;
    let partial = git.held_whole(version.as_deref())?;
    Ok(Opened { git, root, format, version, partial })
}

/// Returns the last name of a path.
fn last_of(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}

/// Reads each `.skepignore` of a commit's tree, but one in a folder that an
/// `--exclude` leaves out, which a walk would not come to.
///
/// One beneath a folder that another list leaves out is read and decides
/// nothing: whoever asks goes from the top down.
fn lists_of(git: &Git, listing: &[skep_git::Entry], rule: &Rule, root: &Path, partial: bool) -> Result<Ignores, Refused> {
    let folder_of = |path: &[u8]| folders_above(path).next().map(<[u8]>::to_vec).unwrap_or_default();
    let reached = |path: &[u8]| {
        let mut above = folders_above(path).filter(|folder| !folder.is_empty());
        kept_out(path).is_none() && !above.any(|folder| rule.excludes(folder, true).is_some() || name_form(folder, false).is_err())
    };
    let lists: Vec<&skep_git::Entry> = listing.iter().filter(|entry| entry.kind == Kind::Blob && last_of(&entry.path) == Name::Skepignore.as_str().as_bytes() && reached(&entry.path)).collect();
    if let Some(linked) = lists.iter().find(|entry| is_symlink(entry)) {
        return Err(Refused::LinkedList { path: linked.path.clone() });
    }
    let mut ignores = Ignores::default();
    if lists.is_empty() {
        return Ok(ignores);
    }
    let answers = git.repository.objects(lists.iter().map(|entry| entry.id.clone()).collect::<Vec<String>>(), u64::MAX).map_err(|failure| git.refusal(failure))?;
    for (entry, answer) in lists.iter().zip(answers) {
        match answer.map_err(|failure| git.refusal(failure))? {
            Answer::Object(object) => ignores.add(&folder_of(&entry.path), &object.bytes),
            _ => return Err(Refused::Lacking { root: root.to_path_buf(), paths: vec![entry.path.clone()], partial }),
        }
    }
    Ok(ignores)
}

/// Returns where the line of a decision stands.
fn line_of(lists: &Ignores, decision: Decision<'_>) -> IgnoredBy {
    IgnoredBy { file: lists.file_at(Name::Skepignore, decision.folder), line: decision.pattern.line, pattern: decision.pattern.text.clone() }
}

/// Returns the line of a `.skepignore` that leaves `path` out, or a folder
/// above it, the topmost first; the lines that take back in what comes in go to
/// `used`.
fn ignored(lists: &Ignores, path: &[u8], used: &mut BTreeSet<(Vec<u8>, usize)>) -> Option<Why> {
    let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
    above.reverse();
    let mut met = Vec::new();
    for (path, folder) in above.into_iter().map(|folder| (folder, true)).chain([(path, false)]) {
        let Some(decision) = lists.deciding(path, folder) else { continue };
        let line = line_of(lists, decision);
        if !decision.pattern.takes_back {
            return Some(Why::Ignored(line));
        }
        met.push((line.file, line.line));
    }
    used.extend(met);
    None
}

/// Returns the lines that did nothing, `used` being the ones that took back in
/// what comes in.
fn idle_of(lists: &Ignores, entries: &[Entry], left_out: &BTreeMap<Vec<u8>, LeftOut>, mut used: BTreeSet<(Vec<u8>, usize)>) -> Idle {
    // At a commit each file is told by itself, so the folders that a line
    // leaves out are asked of the lines.
    let mut out: BTreeSet<&[u8]> = BTreeSet::new();
    for path in left_out.values().filter(|left| matches!(left.why, Why::Ignored(_))).map(|left| &left.path) {
        out.extend(folders_above(path).filter(|folder| !folder.is_empty() && lists.deciding(folder, true).is_some_and(|decision| !decision.pattern.takes_back)));
    }
    let mut unreached = Vec::new();
    for folder in out {
        for decision in lists.taking_back_beneath(folder) {
            let line = line_of(lists, decision);
            if used.insert((line.file.clone(), line.line)) {
                unreached.push(Unreached { line, beneath: Some(folder.to_vec()) });
            }
        }
    }
    for decision in lists.within().filter(|decision| decision.pattern.takes_back) {
        let line = line_of(lists, decision);
        if used.insert((line.file.clone(), line.line)) {
            unreached.push(Unreached { line, beneath: None });
        }
    }
    let paths = entries.iter().map(|entry| (entry.path.as_bytes(), false)).chain(left_out.values().map(|left| (&left.path[..], left.folder)));
    let unmet = lists.unmet(paths).into_iter().map(|decision| line_of(lists, decision)).collect();
    Idle { unmet, unreached }
}

/// Returns the root of the repository that `folder` stands in: its working tree's, or
/// the git directory where it has none.
///
/// # Errors
///
/// Those of the look for the repository, and [`Refused::NoRepository`].
pub(in crate::tree) fn root_of(folder: &Path) -> Result<PathBuf, Refused> {
    match repository_of(folder)? {
        Place::Plain { real } => Err(Refused::NoRepository { path: real }),
        Place::WorkTree { root, .. } | Place::GitDirectory { root, .. } | Place::Elsewhere { root, .. } => Ok(root),
    }
}

/// A repository that a caller writes into: git started at the folder that was named, its
/// root, and the format of its ids.
pub(in crate::tree) struct Found {
    /// The start of git in it.
    pub(in crate::tree) repository: Repository,
    /// Its root, as [`root_of`] gives it.
    pub(in crate::tree) root: PathBuf,
    /// The format of its ids.
    pub(in crate::tree) format: Format,
}

/// Finds the repository that `folder` stands in, with git held to fetching nothing.
///
/// # Errors
///
/// Those of the look for the repository, [`Refused::NoRepository`], and
/// [`Refused::MayFetch`].
pub(in crate::tree) fn found(folder: &Path) -> Result<Found, Refused> {
    let Opened { git, root, format, .. } = opened(folder)?;
    Ok(Found { repository: git.repository, root, format })
}

/// Returns the full id of the commit `revision` names in the repository that
/// `folder` stands in, and reads none of it.
///
/// # Errors
///
/// [`read`]'s, but those of the commit's files.
pub fn named(folder: &Path, revision: &str) -> Result<String, Refused> {
    id_of(&opened(folder)?.git, revision)
}

/// Returns the full name of the branch that `reference` names, on whose line of
/// first parents the commit `id` stands (TREE-RECORD-1831, TREE-RECORD-1961).
///
/// # Errors
///
/// [`Refused::SeveralRefs`]; [`Refused::NoBranch`] where it names no branch;
/// [`Refused::NotOnBranch`] where its line lacks the commit, as a sync would find;
/// and where git fails.
pub(in crate::tree) fn branch_holding(folder: &Path, reference: &str, id: &str) -> Result<Vec<u8>, Refused> {
    let git = opened(folder)?.git;
    let full = branch_called(&git, reference)?;
    let name = String::from_utf8(full.clone()).map_err(|_| Refused::NoBranch { reference: reference.to_string() })?;
    if on_its_line(&git, &name, id)? { Ok(full) } else { Err(Refused::NotOnBranch { reference: name, commit: id.to_string() }) }
}

/// Returns whether the commit `id` stands on the line of first parents of the
/// branch called `name` in full.
fn on_its_line(git: &Git, name: &str, id: &str) -> Result<bool, Refused> {
    let line = git.run(["rev-list", "--first-parent", "--end-of-options", name])?;
    Ok(line.split(|byte| *byte == b'\n').any(|commit| commit == id.as_bytes()))
}

/// The branches of a repository, beside a commit of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Branches {
    /// Whether the repository has a remote.
    pub has_a_remote: bool,
    /// A branch of the clone's own that holds the commit on its line of first
    /// parents, by its full name: the one that HEAD is on, where that does.
    pub own: Option<String>,
    /// One of a remote's that does so: the one that `own` is set to follow, where
    /// that does.
    pub remote: Option<String>,
}

/// How many branches at the most are asked for one that holds a commit.
const ASKED: usize = 64;

/// Returns which branches hold the commit `id`, `beside` being the one that is
/// named already.
///
/// # Errors
///
/// Those of the look for the repository; and where git fails.
pub(in crate::tree) fn branches_of(folder: &Path, id: &str, beside: Option<&[u8]>) -> Result<Branches, Refused> {
    let git = opened(folder)?.git;
    let has_a_remote = !git.run(["remote"])?.is_empty();
    let lines = |said: Vec<u8>| String::from_utf8_lossy(&said).lines().filter(|line| !line.is_empty()).map(str::to_string).collect::<Vec<String>>();
    let first_of = |above: &str, first: Option<String>| -> Result<Option<String>, Refused> {
        let all = lines(git.run(["for-each-ref", "--format=%(refname)", "--contains", id, above])?);
        // A remote's HEAD is another name of one of its branches.
        let all = first.into_iter().filter(|name| all.contains(name)).chain(all.iter().filter(|name| !name.ends_with("/HEAD")).cloned());
        for name in all.take(ASKED) {
            if on_its_line(&git, &name, id)? {
                return Ok(Some(name));
            }
        }
        Ok(None)
    };
    let quiet = |args: &[&str]| git.asked(args, b"").ok().flatten().and_then(|said| lines(said).into_iter().next());
    let head = quiet(&["symbolic-ref", "-q", "HEAD"]);
    let own = beside.filter(|name| name.starts_with(b"refs/heads/")).and_then(|name| String::from_utf8(name.to_vec()).ok());
    let own = match own {
        Some(own) => Some(own),
        None => first_of("refs/heads/", head)?,
    };
    let followed = own.as_ref().and_then(|own| quiet(&["for-each-ref", "--format=%(upstream)", own]));
    let remote = first_of("refs/remotes/", followed)?;
    Ok(Branches { has_a_remote, own, remote })
}

/// Returns those of `ids`, full ids of commits, that the repository `folder`
/// stands in holds: none of them where it stands in no repository, which is
/// found with no git run (TREE-RECORD-1011).
///
/// # Errors
///
/// Those of the look for the repository, and where git fails: a repository that
/// stands and does not read is never taken for one that holds none of them, nor
/// its folder for one in no repository (SP-14).
pub(in crate::tree) fn holds(folder: &Path, ids: &BTreeSet<String>) -> Result<BTreeSet<String>, Refused> {
    if ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let git = match opened(folder) {
        Err(Refused::NoRepository { .. }) => return Ok(BTreeSet::new()),
        opened => opened?.git,
    };
    let asked: String = ids.iter().map(|id| format!("{id}\n")).collect();
    let said = git.asked(&["cat-file", "--batch-check=%(objectname) %(objecttype)"], asked.as_bytes())?.unwrap_or_default();
    let held = String::from_utf8_lossy(&said).lines().filter_map(|line| line.strip_suffix(" commit")).map(str::to_string).collect::<BTreeSet<String>>();
    Ok(held.intersection(ids).cloned().collect())
}

/// Returns what [`named`] does, with the full name of the branch that the revision
/// goes through, where it goes through one.
///
/// # Errors
///
/// [`named`]'s.
pub(in crate::tree) fn named_with_its_branch(folder: &Path, revision: &str) -> Result<(String, Option<Vec<u8>>), Refused> {
    let git = opened(folder)?.git;
    let id = id_of(&git, revision)?;
    let reference = git.reference(revision, &id)?.0;
    Ok((id, reference))
}

/// Returns the full name of the branch that `reference` names, whatever it holds.
///
/// # Errors
///
/// [`Refused::SeveralRefs`]; [`Refused::NoBranch`]; and where git fails.
pub(in crate::tree) fn full_name(folder: &Path, reference: &str) -> Result<Vec<u8>, Refused> {
    let git = opened(folder)?.git;
    branch_called(&git, reference)
}

fn branch_called(git: &Git, reference: &str) -> Result<Vec<u8>, Refused> {
    git.one_ref(reference)?;
    let no_branch = || Refused::NoBranch { reference: reference.to_string() };
    match git.reference(reference, "") {
        Ok((Some(full), _)) => Ok(full),
        Ok((None, _)) | Err(Refused::Git { failure: skep_git::Error::Failed { .. }, .. }) => Err(no_branch()),
        Err(refused) => Err(refused),
    }
}

fn id_of(git: &Git, revision: &str) -> Result<String, Refused> {
    git.one_ref(revision)?;
    match git.run(["rev-parse", "--verify", "--end-of-options", &format!("{revision}^{{commit}}")]) {
        Ok(id) => Ok(String::from_utf8_lossy(&id).trim().to_string()),
        Err(Refused::Git { failure: skep_git::Error::Failed { said, .. }, .. }) => Err(Refused::NoCommit { revision: revision.to_string(), said }),
        Err(refused) => Err(refused),
    }
}

/// What an entry is by git's answer.
enum Of {
    /// It would come in.
    Content(Content),
    /// It is of a kind that no tree holds.
    Out(Why),
    /// It is a binary past the cap for one file.
    Capped(Why, Cell),
    /// The repository lacks it.
    Nothing,
}

/// Returns what `entry` is by git's `answer`.
fn content_of(git: &Git, entry: &skep_git::Entry, answer: Answer, rule: &Rule, format: Format, own: Own<'_>) -> Result<Of, Refused> {
    if is_symlink(entry) {
        let target = match answer {
            Answer::Missing { .. } => return Ok(Of::Nothing),
            Answer::TooLong { .. } => return Ok(Of::Out(Why::Target(TargetFault::Long))),
            Answer::Object(object) => object.bytes,
        };
        return Ok(match TargetFault::of(&target) {
            Some(fault) => Of::Out(Why::Target(fault)),
            None => {
                held_to(entry, Some(&blob_id(format, &target)))?;
                Of::Content(Content::Symlink { target })
            }
        });
    }
    let by_byte = rule.per_byte().contains(&entry.path);
    let reading = match answer {
        Answer::Missing { .. } => return Ok(Of::Nothing),
        Answer::TooLong { size, .. } => streamed(git, entry, size, format, by_byte, own)?,
        Answer::Object(object) => {
            let size = object.bytes.len() as u64;
            Reading::of(&object.bytes[..], size, Some(format), by_byte, own, holds_keys_by_name(&entry.path, false)).ok().flatten()
        }
    };
    let Some(reading) = reading else {
        return Err(unread(entry, "git answered fewer bytes than it stated"));
    };
    held_to(entry, reading.id.as_ref())?;
    Ok(match rule.upload(&entry.path, &reading) {
        Ok(upload) => Of::Content(Content::File { executable: entry.mode & 0o100 != 0, upload, reading }),
        Err(why) => Of::Capped(why, reading.cell),
    })
}

/// Reads an object of `size` bytes as git writes it, holding a buffer of it.
fn streamed(git: &Git, entry: &skep_git::Entry, size: u64, format: Format, by_byte: bool, own: Own<'_>) -> Result<Option<Reading>, Refused> {
    let command = format!("git cat-file blob {}", entry.id);
    let failed = |said: String| git.refusal(skep_git::Error::Failed { command: command.clone(), said });
    let mut child = git.repository.git().args(["cat-file", "blob", &entry.id]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| failed(e.to_string()))?;
    let reading = child.stdout.take().map(|bytes| Reading::of(bytes, size, Some(format), by_byte, own, holds_keys_by_name(&entry.path, false)));
    // The reader's end is dropped by now, so a git that still writes ends.
    let ended = child.wait().map_err(|e| failed(e.to_string()))?;
    match reading {
        Some(Ok(reading)) if ended.success() => Ok(reading),
        Some(Err(e)) => Err(failed(e.to_string())),
        _ => Err(failed(ended.to_string())),
    }
}

/// Refuses bytes whose own id is not the one the listing gave. The id is no
/// part of what is said: the file may hold a secret.
fn held_to(entry: &skep_git::Entry, id: Option<&String>) -> Result<(), Refused> {
    if id == Some(&entry.id) { Ok(()) } else { Err(unread(entry, "git answered other bytes for it than its id is of")) }
}

/// Returns the refusal over one entry that did not read.
fn unread(entry: &skep_git::Entry, said: &str) -> Refused {
    Refused::Unread { paths: vec![(entry.path.clone(), said.to_string())] }
}

/// Returns whether git lists `entry` as a symlink.
fn is_symlink(entry: &skep_git::Entry) -> bool {
    entry.mode == 0o120_000
}

/// Returns the topmost folder that `path` stands under whose name keeps all in it
/// out, and why ([`Why::by_a_folders_name`]).
fn kept_out(path: &[u8]) -> Option<(&[u8], Why)> {
    folders_above(path).filter_map(|folder| Some((folder, Why::by_a_folders_name(folder)?))).last()
}

/// Returns the `--exclude` pattern that leaves `path` out, or a folder above
/// it, the topmost first.
fn excluded(rule: &Rule, path: &[u8]) -> Option<Why> {
    let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
    above.reverse();
    above.into_iter().find_map(|folder| rule.excludes(folder, true)).or_else(|| rule.excludes(path, false))
}
