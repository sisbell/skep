//! A project's files, read for an import: a folder, or a git commit.
//!
//! Two readers make a [`Source`], [`folder::read`] and [`commit::read`]: the
//! files that come in, each read once, and every path left out with the reason
//! (TREE-RECORD-1001). Neither writes anything, in the folder or on a board,
//! and neither knows what is done with the answer.
//!
//! **What a folder is, is settled first ([`place`]), and a failure settles
//! nothing.** A folder that is git's is read by git's own set, since git keeps
//! files out by lists that stand nowhere in the folder; read as a plain one it
//! would give those files away, and a published import cannot be taken back
//! (TREE-RECORD-1027, TREE-RECORD-1016). So it is judged in four steps, each on
//! the path the system resolves and never on the one typed:
//!
//! 1. The folder and each one above it is looked at for a `.git`, and for a
//!    git directory's own shape. A look that fails for any cause but that
//!    nothing is there refuses. Where nothing is found the folder is plain,
//!    and git is never started.
//! 2. Where something is found, git is asked. Any failure refuses, a machine
//!    with no git among them, and says what was found and git's own words; so
//!    does a git that answers for another repository than the one found.
//! 3. A git directory is no folder to import, and the refusal names the way
//!    in that there is, `--git HEAD` (TREE-RECORD-1013).
//! 4. The root is asked for by itself, once git has said that this is a
//!    working tree: in a git directory that question alone fails.
//!
//! **Nothing that a repository names is run by a look at it**
//! (TREE-RECORD-1820). Its settings may be another's, as in an archive that was
//! unpacked. The start of git keeps its file monitor off ([`skep_git`]), and no
//! question here asks what a filter, a text converter or an outside diff would
//! make of a file: of a file with a filter it is said that nobody knows.
//!
//! **Each refusal names what gets past it** (TREE-RECORD-1863), and where that
//! is a command of git's, or git's own words advise one, that it runs what the
//! repository's settings name.
//!
//! Its parts, each knowing the ones before it alone:
//!
//! - [`ignore`]: what the lines of an ignore file leave out.
//! - [`class`]: what one reading of a file gives, and the arms that leave a
//!   path out.
//! - [`folder`]: the walk of a folder, plain or git's.
//! - [`commit`]: a commit's files, by its committed objects.
//!
//! Of the rest of the tree's modules it uses the form of a name, which
//! [`state`](crate::tree::state) judges, and the test for an e-mail address in
//! [`plan::addresses`](crate::tree::plan::addresses), a leaf that knows no
//! other module.

pub mod class;
pub mod commit;
pub mod folder;
pub mod ignore;
#[cfg(test)]
pub(super) mod tests;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use skep_cell::Cell;
use skep_git::Repository;

use crate::sheet::{render_inert, shell_path};
use class::{Format, IgnoredBy, LeftOut, Reading};
use commit::NamedBy;

/// What a source holds for an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The files and symlinks that come in, in the order of their paths'
    /// bytes.
    pub entries: Vec<Entry>,
    /// The paths left out, in the same order.
    pub left_out: Vec<LeftOut>,
    /// The binaries among them that the cap alone keeps out, in the same order:
    /// each was read, so that a change of one can be told (TREE-RECORD-1836).
    pub capped: Vec<Capped>,
    /// The lines of the `.skepignore` files in what was read that did nothing.
    pub idle: Idle,
    /// The format of the entries' ids; `None` where they have none.
    pub format: Option<Format>,
    /// Where they were read from.
    pub origin: Origin,
}

impl Source {
    /// Returns whether `path` is left out, by itself or with a folder above it.
    pub fn leaves_out(&self, path: &[u8]) -> bool {
        self.left_out_at(path).is_some()
    }

    /// Returns what leaves out `path`: its own row, or that of a folder above
    /// it that is left out whole.
    pub fn left_out_at(&self, path: &[u8]) -> Option<&LeftOut> {
        let row = |at: &[u8]| self.left_out.binary_search_by(|left| left.path[..].cmp(at)).ok().map(|k| &self.left_out[k]);
        row(path).or_else(|| ignore::folders_above(path).filter(|folder| !folder.is_empty()).find_map(|folder| row(folder).filter(|left| left.folder)))
    }
}

/// One file or symlink that comes in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path from the top of what was read, of the form a tree may hold.
    pub path: String,
    /// Git's id of its bytes, or of its target, where a repository holds it or
    /// stands around it: for the compare with git's own ids alone
    /// (TREE-RECORD-1022).
    pub id: Option<String>,
    /// What it is.
    pub content: Content,
    /// What the disk said of it just before it was read; `None` of a
    /// commit's, which stands on none.
    pub seen: Option<Seen>,
}

/// What the disk says of a file or a symlink, by a look that opens nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// Its size and its times.
    pub stat: Stat,
    /// Which filesystem it stands on, by the system's number for it.
    pub device: u64,
    /// Whether git's index said what it is, the disk not being trusted there:
    /// whether it runs (`core.fileMode`), and that a small file is a symlink
    /// (`core.symlinks`). Whoever looks again asks the disk for neither
    /// (TREE-RECORD-1029, TREE-RECORD-1030).
    pub by_index: bool,
}

/// A binary that the cap for one file keeps out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped {
    /// Its path.
    pub path: String,
    /// Whether it may be run.
    pub executable: bool,
    /// Its hash and its size, as a cell gives them.
    pub cell: Cell,
}

/// The lines of the `.skepignore` files in what was read that did nothing, for
/// whoever wrote one and believes that it did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Idle {
    /// Those that leave out, and match nothing (TREE-RECORD-1875).
    pub unmet: Vec<IgnoredBy>,
    /// Those that take back in, and decide for nothing that comes in
    /// (TREE-RECORD-1051).
    pub unreached: Vec<Unreached>,
}

/// A line that takes back in, and reaches nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreached {
    /// The line.
    pub line: IgnoredBy,
    /// The first folder left out whole that it could match beneath; `None`
    /// where it could match beneath none.
    pub beneath: Option<Vec<u8>>,
}

/// The three figures by which a later look tells whether a file moved: a
/// record of the folder keeps them (SOURCE-CLIENT-1050).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// Its size in bytes.
    pub size: u64,
    /// When it was last written, in seconds since the Unix epoch and
    /// nanoseconds past them.
    pub modified: (i64, i64),
    /// When anything of it last changed, the same way: the filesystem sets
    /// this at every change.
    pub changed: (i64, i64),
}

/// What an entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A file.
    File {
        /// Whether it may be run: its owner's bit, git's rule
        /// (TREE-RECORD-1019).
        executable: bool,
        /// Whether it goes by the media upload, or a byte a value.
        upload: bool,
        /// What its one reading gave.
        reading: Reading,
    },
    /// A symlink.
    Symlink {
        /// Its target, as the source holds it.
        target: Vec<u8>,
    },
}

impl Entry {
    /// Returns whether `other` is the same thing, byte for byte and of the same
    /// mode, that comes in by the same way: what the disk says of either beside
    /// that is no matter (TREE-RECORD-1866).
    pub fn is_as(&self, other: &Entry) -> bool {
        let same = match (&self.content, &other.content) {
            (Content::File { executable, upload, reading }, Content::File { executable: runs, upload: goes, reading: now }) => executable == runs && upload == goes && reading.cell == now.cell,
            (Content::Symlink { target }, Content::Symlink { target: now }) => target == now,
            _ => false,
        };
        same && self.path == other.path
    }

    /// Returns git's mode of it.
    pub fn mode(&self) -> u32 {
        match self.content {
            Content::File { executable: false, .. } => 0o100_644,
            Content::File { executable: true, .. } => 0o100_755,
            Content::Symlink { .. } => 0o120_000,
        }
    }

    /// Returns how many bytes it holds, a symlink its target's.
    pub fn size(&self) -> u64 {
        match &self.content {
            Content::File { reading, .. } => reading.size(),
            Content::Symlink { target } => target.len() as u64,
        }
    }
}

/// Where a source's files were read from.
#[derive(Debug, Clone, PartialEq, Eq)]
// A source holds one, so the room the larger takes is of no weight.
#[allow(clippy::large_enum_variant)]
pub enum Origin {
    /// A folder, by [`folder::read`].
    Folder(folder::Folder),
    /// A commit, by [`commit::read`].
    Commit(commit::Committed),
}

/// Why a source is not read.
///
/// Nothing is ever read in the place of what is refused: the caller has no
/// files at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The folder cannot be resolved, or is no folder.
    NoFolder {
        /// The path as given.
        path: PathBuf,
        /// What the system said of it.
        said: String,
    },
    /// The look for a repository failed, so what the folder is stands
    /// unknown.
    Look {
        /// What was looked for.
        at: PathBuf,
        /// What the system said.
        said: String,
    },
    /// A repository stands there, and git failed, or could not be run.
    Git {
        /// What was found: a `.git`, or a git directory.
        found: PathBuf,
        /// Git's failure, in its own words.
        failure: skep_git::Error,
        /// What of the repository another user owns, by a look at it, and never
        /// by git's words, which come in the person's own language.
        theirs: Option<PathBuf>,
    },
    /// A repository stands there, and git answered in no form that reads.
    Answer {
        /// What was found.
        found: PathBuf,
        /// What was asked.
        asked: &'static str,
        /// What git answered.
        answer: String,
    },
    /// What was found is no repository to git, which went on to another above.
    Other {
        /// What was found.
        found: PathBuf,
        /// The root of the repository git answered for.
        root: PathBuf,
    },
    /// The repository's `core.worktree` names another folder than the one it
    /// stands in, so git answers for that folder's files (TREE-RECORD-1012). A
    /// commit is read there all the same.
    Elsewhere {
        /// What was found.
        found: PathBuf,
        /// The folder the setting names.
        root: PathBuf,
    },
    /// An ignore file above the folder leaves out the folder itself, so
    /// nothing of it would come in (TREE-RECORD-1042).
    LeftOut {
        /// The folder.
        path: PathBuf,
        /// The line that does.
        line: class::IgnoredBy,
    },
    /// The folder is a git directory, a bare repository or a `.git`
    /// (TREE-RECORD-1013).
    GitDirectory {
        /// The folder.
        path: PathBuf,
    },
    /// A commit is asked for where no repository stands.
    NoRepository {
        /// The folder.
        path: PathBuf,
    },
    /// The revision names no commit of the repository.
    NoCommit {
        /// The revision, as given.
        revision: String,
        /// Git's words.
        said: String,
    },
    /// The revision goes by a name that more than one ref bears, of which git
    /// would take one unsaid (TREE-RECORD-1830).
    SeveralRefs {
        /// The revision, as given.
        revision: String,
        /// The full name of each.
        refs: Vec<String>,
    },
    /// What `--ref` names is no branch (TREE-RECORD-1831).
    NoBranch {
        /// What was given.
        reference: String,
    },
    /// The branch that `--ref` names does not hold the commit on its line of
    /// first parents, so no sync could go on from it (TREE-RECORD-1831).
    NotOnBranch {
        /// The branch's full name.
        reference: String,
        /// The commit.
        commit: String,
    },
    /// The repository is a partial clone, and this git may fetch what it
    /// lacks (TREE-RECORD-1100).
    MayFetch {
        /// Git's version, where it reads.
        version: Option<String>,
    },
    /// A listing of git's ended well and warned: something in it was not read
    /// (TREE-RECORD-1002).
    Warned {
        /// What was found.
        found: PathBuf,
        /// Git's words.
        said: String,
        /// Git's own exclude file there, where git told it.
        excludes: Option<PathBuf>,
    },
    /// The index holds paths in the middle of a merge (TREE-RECORD-1028).
    Unmerged {
        /// Each of them.
        paths: Vec<Vec<u8>>,
    },
    /// Something could not be read (TREE-RECORD-1002).
    Unread {
        /// Each path, with why.
        paths: Vec<(Vec<u8>, String)>,
    },
    /// An ignore file of the commit is a symlink, which is not followed.
    LinkedList {
        /// Its path.
        path: Vec<u8>,
    },
    /// The repository lacks objects that the commit names (TREE-RECORD-1002).
    Lacking {
        /// The root of the repository.
        root: PathBuf,
        /// The path of each.
        paths: Vec<Vec<u8>>,
        /// Whether the repository is a partial clone, which a fetch completes.
        partial: bool,
    },
    /// An export of a folder beneath did not finish, and no line leaves that
    /// folder out (TREE-RECORD-1864).
    Unfinished {
        /// The folder.
        folder: PathBuf,
        /// The tree it is of.
        tree: String,
        /// The state that it was being brought to.
        at: String,
    },
    /// Files went on changing while they were read (TREE-RECORD-1020).
    Changed {
        /// Each of them.
        paths: Vec<Vec<u8>>,
    },
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::NoFolder { path, said } => write!(f, "{} is no folder to import: {said}", path.display()),
            Refused::Look { at, said } => write!(
                f,
                "whether a git repository stands here is not known: {} could not be looked for: {said}. Let it be looked at, or import a copy of the folder, made where nothing is closed to you",
                at.display()
            ),
            Refused::Git { found, failure, theirs } => {
                write!(f, "a git repository stands here, by {}, and git would not read it, so which files it keeps out is not known: {failure}. ", found.display())?;
                match (failure, theirs) {
                    (skep_git::Error::NotRun { .. }, _) => f.write_str("Install git, and run the same line again"),
                    (_, Some(theirs)) => write!(
                        f,
                        "Another user owns {}. A copy of the folder without its `.git`, made as your own, can be imported, and is read by the ignore files in it. To trust the repository in its place, as git's own words may advise, lets the programs that its settings name run at each later git command of yours there",
                        theirs.display()
                    ),
                    _ => f.write_str(NO_ANSWER),
                }
            }
            Refused::Answer { found, asked, answer } => {
                write!(f, "a git repository stands here, by {}, and git's answer to `{asked}` does not read: `{answer}`. {NO_ANSWER}", found.display())
            }
            Refused::Other { found, root } => write!(
                f,
                "{} stands here, and git does not take it for a repository: it answers for the one at {}. Mend it, so that git reads it as a repository, or take it out of the folder",
                found.display(),
                root.display()
            ),
            Refused::Elsewhere { found, root } => write!(
                f,
                "{} stands here, and its `core.worktree` says that its files stand in another folder, {}: which files it keeps out of this one is not known. `--git HEAD` brings in the commit it holds, which reads no folder",
                found.display(),
                root.display()
            ),
            Refused::LeftOut { path, line } => write!(
                f,
                "{} is itself left out of an import, by {}:{}: {}. That line can stand: import a copy of the folder, made outside the repository",
                path.display(),
                shown(&line.file),
                line.line,
                shown(&line.pattern)
            ),
            Refused::GitDirectory { path } => {
                write!(f, "{} is a git directory and no folder of files: `--git HEAD` brings in the commit it holds", path.display())
            }
            Refused::NoRepository { path } => write!(f, "no git repository stands at {} or above it, so `--git` names no commit: without `--git` the folder comes in as it stands", path.display()),
            Refused::NoCommit { revision, said } => write!(f, "`{revision}` names no commit here: {said}. `git log --all` lists the commits there are"),
            Refused::NoBranch { reference } => write!(f, "`--ref {reference}` names no branch here, and a tree follows a branch alone. `git branch --all` lists them. Without `--ref` the tree follows none"),
            Refused::NotOnBranch { reference, commit } => write!(
                f,
                "{reference} does not hold commit {commit} on its line of first parents, so a tree of that commit could never be brought on by a sync of that branch. Name a commit that `git log --first-parent {reference}` lists, or leave `--ref` out: the tree then follows no branch"
            ),
            Refused::SeveralRefs { revision, refs } => {
                write!(f, "`{revision}` goes by a name that {} refs bear, and git would take one of them unsaid. Give the full name of the one that is meant: {}", refs.len(), refs.join(", "))
            }
            Refused::MayFetch { version } => {
                f.write_str("this repository is a partial clone, and git would fetch what it lacks: git 2.45.0 or later can be told not to, and this one ")?;
                match version {
                    Some(version) => write!(f, "is {version}")?,
                    None => f.write_str("gives no version that reads")?,
                }
                f.write_str(". Use a later git, or import from a clone that is whole")
            }
            Refused::Warned { found, said, excludes } => {
                write!(f, "a git repository stands here, by {}, and git could not read all of it: {said}. `--git HEAD` brings in the commit, which reads no folder. Where git could not open a folder that is to stay out, give it a line of its own in ", found.display())?;
                match excludes {
                    Some(excludes) => write!(f, "{}", excludes.display())?,
                    None => f.write_str("git's own exclude file (`git rev-parse --git-path info/exclude`)")?,
                }
                f.write_str("; where git tracks a file in that folder, or it is another file that did not read, let it be opened. An `--exclude` or a `.skepignore` tells git nothing")
            }
            Refused::Unmerged { paths } => write!(
                f,
                "git holds these unmerged, in the middle of a merge or of another act that met a conflict: {}. Settle each and `git add` it, which runs what a filter of the repository's names, or bring in the commit by `--git HEAD`, which reads no working tree",
                Names(paths)
            ),
            Refused::Unread { paths } => {
                let (lists, others): (Vec<_>, Vec<_>) = paths.iter().partition(|(path, _)| is_ignore_file(path));
                f.write_str("not read, and nothing is passed over unsaid: ")?;
                for (n, (path, said)) in lists.iter().chain(&others).enumerate() {
                    write!(f, "{}{} ({said})", if n == 0 { "" } else { ", " }, shown(path))?;
                }
                if !others.is_empty() {
                    f.write_str(". `--exclude` leaves out what is to stay out")?;
                }
                if !lists.is_empty() {
                    f.write_str(". The lines of an ignore file hold though an `--exclude` takes the file itself, so it has to be read: let it be opened, put a file in the place of a symlink, or take it out of the folder")?;
                }
                Ok(())
            }
            Refused::LinkedList { path } => write!(f, "{} is a symlink in this commit, and an ignore file that is one is not followed, though its lines were to be gone by. Put a file in its place by a commit, and import that commit", shown(path)),
            Refused::Lacking { root, paths, partial } => {
                write!(f, "the repository lacks the objects of these files, so none of them can be read: {}. ", Names(paths))?;
                if *partial {
                    write!(f, "`git -C {} fetch --refetch --no-filter` brings them, and runs what the repository's own settings name for a fetch", shell_path(root))
                } else {
                    f.write_str("`git fsck` names what it lacks. Import from a clone that is whole")
                }
            }
            Refused::Unfinished { folder, tree, at } => write!(
                f,
                "{} is a folder of the tree {tree}, and an export that was bringing it to {at} has not ended: its files may be of two states, or not all there. That export is to be finished first, or `--exclude` leaves the folder out",
                folder.display()
            ),
            Refused::Changed { paths } => write!(f, "changed again while it was read: {}. Run the same line again once nothing writes there, or leave out by `--exclude` what is written all the time", Names(paths)),
        }
    }
}

/// What gets past a git that gives no answer that serves.
const NO_ANSWER: &str = "Mend the repository, so that `git status` answers there, or import a copy of the folder without its `.git`, which is read by the ignore files in it alone";

/// Returns whether `path` is an ignore file's.
pub(super) fn is_ignore_file(path: &[u8]) -> bool {
    [ignore::Name::Gitignore, ignore::Name::Skepignore].iter().any(|name| path.rsplit(|b| *b == b'/').next() == Some(name.as_str().as_bytes()))
}

impl std::error::Error for Refused {}

/// Some paths, joined for a person.
struct Names<'p>(&'p [Vec<u8>]);

impl fmt::Display for Names<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.iter().map(|path| shown(path)).collect::<Vec<String>>().join(", "))
    }
}

/// Returns a path as a person is shown it: its text, or, where it is no UTF-8
/// or holds a control or a bidi character, every byte past ASCII's printable
/// ones escaped.
///
/// A person goes by these rows to say what may be published, and either kind
/// of character could make one row look like another.
pub fn shown(path: &[u8]) -> String {
    match std::str::from_utf8(path) {
        Ok("") => ".".to_string(),
        Ok(text) if !text.contains(char::is_control) && render_inert(text) == text => text.to_string(),
        _ => path.escape_ascii().to_string(),
    }
}

// ── WHAT THE FOLDER IS ────────────────────────────────────────────────────

/// What stands at a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// No repository, here or above.
    Plain {
        /// The folder, as the system resolves it.
        real: PathBuf,
    },
    /// A folder of a git working tree.
    WorkTree {
        /// The folder, as the system resolves it.
        real: PathBuf,
        /// What was found: the `.git` of the root.
        found: PathBuf,
        /// The root of the working tree.
        root: PathBuf,
        /// The folder's path from the root, with no slash at its end; empty
        /// at the root.
        prefix: Vec<u8>,
        /// The format of the repository's ids.
        format: Format,
    },
    /// A git directory: a bare repository, a `.git`, or a folder of either.
    GitDirectory {
        /// The folder, as the system resolves it.
        real: PathBuf,
        /// What was found.
        found: PathBuf,
        /// The git directory.
        root: PathBuf,
        /// The format of the repository's ids.
        format: Format,
    },
    /// A repository whose `core.worktree` names another folder: a commit of it
    /// can be read, and no folder ([`place`] answers no such place).
    Elsewhere {
        /// The folder, as the system resolves it.
        real: PathBuf,
        /// What was found: the `.git`.
        found: PathBuf,
        /// The folder that the `.git` stands in.
        root: PathBuf,
        /// The folder that the setting names.
        names: PathBuf,
        /// The format of the repository's ids.
        format: Format,
    },
}

/// The question that says what kind of folder git takes one for.
const KIND_ASKED: [&str; 6] = ["rev-parse", "--is-bare-repository", "--is-inside-git-dir", "--is-inside-work-tree", "--show-prefix", "--show-object-format"];

/// Says what stands at `folder`, by the four steps of the module's page.
///
/// # Errors
///
/// - [`Refused::NoFolder`] where the path cannot be resolved, or is no folder.
/// - [`Refused::Look`] where a look above it fails.
/// - [`Refused::Git`], [`Refused::Answer`] and [`Refused::Other`] where a
///   repository was found and git did not answer for it.
/// - [`Refused::Elsewhere`] where its files stand in another folder.
pub fn place(folder: &Path) -> Result<Place, Refused> {
    match repository_of(folder)? {
        Place::Elsewhere { found, names, .. } => Err(Refused::Elsewhere { found, root: names }),
        place => Ok(place),
    }
}

/// Says the same for whoever reads a commit, to whom it is nothing where the
/// repository's files stand: [`Place::Elsewhere`] is an answer.
///
/// # Errors
///
/// [`place`]'s, but [`Refused::Elsewhere`].
pub(super) fn repository_of(folder: &Path) -> Result<Place, Refused> {
    let no_folder = |said: String| Refused::NoFolder { path: folder.to_path_buf(), said };
    let real = std::fs::canonicalize(folder).map_err(|e| no_folder(e.to_string()))?;
    if !std::fs::metadata(&real).map_err(|e| no_folder(e.to_string()))?.is_dir() {
        return Err(no_folder("it is a file".to_string()));
    }
    let Some(found) = repository_at_or_above(&real)? else {
        return Ok(Place::Plain { real });
    };
    let git = Git { repository: Repository::at(&real), found: found.clone() };
    let answer = git.run(KIND_ASKED)?;
    let unread = || Refused::Answer { found: found.clone(), asked: "git rev-parse --is-inside-work-tree --show-prefix", answer: answer.escape_ascii().to_string() };
    // A folder's name may hold a line break, so what stands between the three
    // answers at the start and the one at the end is the prefix.
    let lines: Vec<&[u8]> = answer.strip_suffix(b"\n").unwrap_or(&answer).split(|b| *b == b'\n').collect();
    let [bare, inside_git, work_tree, prefix @ .., format] = &lines[..] else { return Err(unread()) };
    let format = std::str::from_utf8(format).ok().and_then(Format::of).ok_or_else(unread)?;
    let prefix = prefix.join(&b'\n');
    if [*bare, *inside_git].contains(&&b"true"[..]) {
        let root = path_of(git.run(["rev-parse", "--absolute-git-dir"])?);
        return Ok(Place::GitDirectory { real, found, root, format });
    }
    let root = path_of(git.run(["rev-parse", "--show-toplevel"])?);
    let resolved = |path: &Path| std::fs::canonicalize(path).map_err(|e| Refused::Look { at: path.to_path_buf(), said: e.to_string() });
    if !found.ends_with(".git") || found.parent() != Some(&resolved(&root)?) {
        // Git passes over a `.git` that is no repository to it, and answers
        // for one further up, by whose lists this one's files would come in;
        // or it goes by the one found, whose own setting names that folder. It
        // passes over no file called `.git`: one that leads nowhere fails.
        let gits = path_of(git.run(["rev-parse", "--absolute-git-dir"])?);
        let named = found.ends_with(".git");
        let its_own = named && found.is_file() || resolved(&gits)? == resolved(&found)?;
        if !its_own {
            return Err(Refused::Other { found, root });
        }
        // A git directory of another name stands for itself.
        let stands = if named { found.parent().unwrap_or(&real) } else { &found }.to_path_buf();
        return Ok(Place::Elsewhere { real, found, root: stands, names: root, format });
    }
    if *work_tree != b"true" {
        return Err(unread());
    }
    Ok(Place::WorkTree { real, found, root, prefix: prefix.strip_suffix(b"/").unwrap_or(&prefix).to_vec(), format })
}

/// Returns what shows a git repository at `real` or in a folder above it: the
/// nearest `.git`, a file or a folder, or a folder of a git directory's shape.
fn repository_at_or_above(real: &Path) -> Result<Option<PathBuf>, Refused> {
    let not_looked = |(at, e): (PathBuf, io::Error)| Refused::Look { at, said: e.to_string() };
    for folder in real.ancestors() {
        if stands(folder.join(".git")).map_err(not_looked)? {
            return Ok(Some(folder.join(".git")));
        }
        if is_git_directory(folder).map_err(not_looked)? {
            return Ok(Some(folder.to_path_buf()));
        }
    }
    Ok(None)
}

/// Returns whether `folder` has a git directory's shape: `HEAD`, `objects` and
/// `refs` side by side. A look that fails gives the path with the failure,
/// and is no answer that nothing is there.
pub(crate) fn is_git_directory(folder: &Path) -> Result<bool, (PathBuf, io::Error)> {
    Ok(stands(folder.join("HEAD"))? && stands(folder.join("objects"))? && stands(folder.join("refs"))?)
}

/// Returns whether anything stands at `at`.
fn stands(at: PathBuf) -> Result<bool, (PathBuf, io::Error)> {
    match std::fs::symlink_metadata(&at) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err((at, e)),
    }
}

/// Returns what of the repository found at `found` a user other than `own`
/// owns, of the three things whose owner git itself asks: the folder that the
/// `.git` stands in, the `.git`, and the git directory that a `.git` file leads
/// to (TREE-RECORD-1863).
fn anothers(found: &Path, own: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let leads_to = || {
        let text = std::fs::read(found).ok().filter(|_| found.is_file())?;
        let named = path_of(text.strip_prefix(b"gitdir: ")?.to_vec());
        Some(found.parent()?.join(named))
    };
    let folder = found.parent().filter(|_| found.ends_with(".git")).map(Path::to_path_buf);
    folder.into_iter().chain([found.to_path_buf()]).chain(leads_to()).find(|at| std::fs::metadata(at).is_ok_and(|seen| seen.uid() != own))
}

/// Returns the path git answered, its line's break taken off.
fn path_of(mut answer: Vec<u8>) -> PathBuf {
    answer.pop_if(|last| *last == b'\n');
    PathBuf::from(OsString::from_vec(answer))
}

// ── GIT, ASKED WHERE A REPOSITORY WAS FOUND ───────────────────────────────

/// The git of a repository that was found, every failure of which refuses.
#[derive(Debug, Clone)]
pub(crate) struct Git {
    repository: Repository,
    found: PathBuf,
}

impl Git {
    /// Returns the refusal that a failure of git's makes.
    fn refusal(&self, failure: skep_git::Error) -> Refused {
        Refused::Git { theirs: anothers(&self.found, rustix::process::geteuid().as_raw()), found: self.found.clone(), failure }
    }

    /// Asks git, and returns its answer.
    fn run<A: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = A>) -> Result<Vec<u8>, Refused> {
        self.repository.run(args).map(|output| output.stdout).map_err(|failure| self.refusal(failure))
    }

    /// Asks git for a listing, and returns it.
    ///
    /// Git ends well where it could not open a folder or a list of patterns,
    /// and says so on stderr alone. Which it was is told in the person's own
    /// language, so any word there refuses.
    fn listing<A: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = A>) -> Result<Vec<u8>, Refused> {
        let output = self.repository.run(args).map_err(|failure| self.refusal(failure))?;
        if output.stderr.trim_ascii().is_empty() { Ok(output.stdout) } else { Err(self.warned(&output.stderr)) }
    }

    /// Returns the refusal of an answer beside which git said `stderr`.
    fn warned(&self, stderr: &[u8]) -> Refused {
        let excludes = self.repository.run(["rev-parse", "--path-format=absolute", "--git-path", "info/exclude"]).ok().map(|output| path_of(output.stdout));
        Refused::Warned { found: self.found.clone(), said: String::from_utf8_lossy(stderr).trim().to_string(), excludes }
    }

    /// Asks a question git answers by its exit status, fed `input`: `None`
    /// where it ends with 1 and says nothing.
    fn asked(&self, args: &[&str], input: &[u8]) -> Result<Option<Vec<u8>>, Refused> {
        self.asked_aloud(args, input).map(|(answer, _)| answer)
    }

    /// Asks as [`Git::asked`] does, and refuses where git says any word beside
    /// its answer: it ends well where it could not open a list of patterns on
    /// the way, and answers by the lists above it (TREE-RECORD-1101).
    fn asked_with_no_word(&self, args: &[&str], input: &[u8]) -> Result<Option<Vec<u8>>, Refused> {
        let (answer, said) = self.asked_aloud(args, input)?;
        if said.trim_ascii().is_empty() { Ok(answer) } else { Err(self.warned(&said)) }
    }

    /// Asks as [`Git::asked`] does; beside the answer is what git said on
    /// stderr.
    fn asked_aloud(&self, args: &[&str], input: &[u8]) -> Result<(Option<Vec<u8>>, Vec<u8>), Refused> {
        let command = format!("git {}", args.join(" "));
        let not_run = |e: io::Error| self.refusal(skep_git::Error::NotRun { command: command.clone(), said: e.to_string() });
        let mut child = self.repository.git().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(not_run)?;
        let stdin = child.stdin.take();
        let input = input.to_vec();
        // Written beside the read of the answer, so neither waits on the
        // other. A git that ends early says why itself.
        let writer = std::thread::spawn(move || stdin.map(|mut stdin| stdin.write_all(&input)));
        let Output { status, stdout, stderr } = child.wait_with_output().map_err(not_run)?;
        let _ = writer.join();
        match status.code() {
            Some(0) => Ok((Some(stdout), stderr)),
            Some(1) if stderr.trim_ascii().is_empty() => Ok((None, stderr)),
            _ => {
                let said = String::from_utf8_lossy(&stderr).trim().to_string();
                Err(self.refusal(skep_git::Error::Failed { command, said: if said.is_empty() { status.to_string() } else { said } }))
            }
        }
    }

    /// Returns git's version, where its answer reads.
    fn version(&self) -> Result<Option<String>, Refused> {
        Ok(version_in(&self.run(["version"])?))
    }

    /// Refuses a partial clone that this git, of `version`, may fetch into, and
    /// returns whether the repository is a partial clone.
    ///
    /// It is asked ahead of any question that names an object, the one for a
    /// commit's id among them: an older git answers that one by a fetch.
    fn held_whole(&self, version: Option<&str>) -> Result<bool, Refused> {
        let partial = self.asked(&["config", "-z", "--get-regexp", r"^(remote\..*\.promisor|extensions\.partialclone)$"], b"")?.is_some();
        if may_fetch(partial, version) {
            return Err(Refused::MayFetch { version: version.map(str::to_string) });
        }
        Ok(partial)
    }

    /// Refuses a revision that goes by a name which more than one ref bears:
    /// git takes the tag before the branch, and the branch before a remote's,
    /// and says so in a warning at the most (TREE-RECORD-1830).
    fn one_ref(&self, revision: &str) -> Result<(), Refused> {
        let ends = ["~", "^", ":", "@{"].iter().filter_map(|sign| revision.find(sign)).min().unwrap_or(revision.len());
        let name = &revision[..ends];
        if name.is_empty() || name == "@" {
            return Ok(());
        }
        // The places git looks a name up in, in its own order.
        let named: Vec<String> = ["", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"].iter().map(|above| format!("{above}{name}")).chain([format!("refs/remotes/{name}/HEAD")]).collect();
        let args = ["for-each-ref", "--format=%(refname)"].into_iter().chain(named.iter().filter(|name| name.starts_with("refs/")).map(String::as_str));
        let stand = self.run(args)?;
        let mut refs: Vec<String> = String::from_utf8_lossy(&stand).lines().filter(|stands| named.iter().any(|name| name == stands)).map(str::to_string).collect();
        // It stands outside of `refs/`, and no other name of it can be typed
        // than the commit's own.
        if name == "HEAD" && !refs.is_empty() {
            refs.insert(0, String::from_utf8_lossy(&self.run(["rev-parse", "--verify", "HEAD"])?).trim().to_string());
        }
        if refs.len() > 1 { Err(Refused::SeveralRefs { revision: revision.to_string(), refs }) } else { Ok(()) }
    }

    /// Returns the full name of the ref that `revision` is, where a later act
    /// may follow it: a branch's or a remote's, and none for a tag, an id, an
    /// expression or a HEAD that is on no branch (TREE-RECORD-1736); and what the
    /// revision is, `id` being the commit that it names.
    fn reference(&self, revision: &str, id: &str) -> Result<(Option<Vec<u8>>, NamedBy), Refused> {
        let mut named = self.run(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", revision])?;
        named.pop_if(|last| *last == b'\n');
        if named.starts_with(b"refs/heads/") || named.starts_with(b"refs/remotes/") {
            return Ok((Some(named), NamedBy::Branch));
        }
        let by = match &named[..] {
            [] if !revision.is_empty() && id.starts_with(&revision.to_ascii_lowercase()) => NamedBy::Id,
            b"HEAD" => NamedBy::Head,
            named if named.starts_with(b"refs/tags/") => NamedBy::Tag,
            _ => NamedBy::Expression,
        };
        Ok((None, by))
    }
}

/// Returns the version in what `git version` says, `2.54.0` say.
fn version_in(said: &[u8]) -> Option<String> {
    let said = std::str::from_utf8(said).ok()?.trim().strip_prefix("git version ")?;
    let number: String = said.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let number = number.trim_end_matches('.');
    parts_of(number).map(|_| number.to_string())
}

/// Returns the first two numbers of a version.
fn parts_of(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.split('.').map(str::parse);
    Some((parts.next()?.ok()?, parts.next()?.ok()?))
}

/// Returns whether a git of `version` may fetch what a repository lacks,
/// `partial` where it is a partial clone.
///
/// Git can be told not to from 2.45.0 on, and the start tells it; an older
/// one passes the word over in silence.
fn may_fetch(partial: bool, version: Option<&str>) -> bool {
    partial && version.and_then(parts_of).is_none_or(|version| version < (2, 45))
}
