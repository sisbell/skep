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

use skep_git::Repository;

use crate::sheet::render_inert;
use class::{Format, LeftOut, Reading};

/// What a source holds for an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The files and symlinks that come in, in the order of their paths'
    /// bytes.
    pub entries: Vec<Entry>,
    /// The paths left out, in the same order.
    pub left_out: Vec<LeftOut>,
    /// The format of the entries' ids.
    pub format: Format,
    /// Where they were read from.
    pub origin: Origin,
}

/// One file or symlink that comes in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path from the top of what was read, of the form a tree may hold.
    pub path: String,
    /// Git's id of its bytes, or of its target.
    pub id: String,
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
    /// stands in, so git answers for that folder's files (TREE-RECORD-1012).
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
            Refused::Look { at, said } => write!(f, "whether a git repository stands here is not known: {} could not be looked for: {said}", at.display()),
            Refused::Git { found, failure } => {
                write!(f, "a git repository stands here, by {}, and git would not read it, so which files it keeps out is not known: {failure}", found.display())
            }
            Refused::Answer { found, asked, answer } => {
                write!(f, "a git repository stands here, by {}, and git's answer to `{asked}` does not read: `{answer}`", found.display())
            }
            Refused::Other { found, root } => {
                write!(f, "{} stands here, and git does not take it for a repository: it answers for the one at {}", found.display(), root.display())
            }
            Refused::Elsewhere { found, root } => {
                write!(f, "{} stands here, and its `core.worktree` says that its files stand in another folder, {}: which files it keeps out of this one is not known", found.display(), root.display())
            }
            Refused::LeftOut { path, line } => write!(f, "{} is itself left out of an import, by {}:{}: {}", path.display(), shown(&line.file), line.line, shown(&line.pattern)),
            Refused::GitDirectory { path } => {
                write!(f, "{} is a git directory and no folder of files: `--git HEAD` brings in the commit it holds", path.display())
            }
            Refused::NoRepository { path } => write!(f, "no git repository stands at {} or above it, so `--git` names no commit", path.display()),
            Refused::NoCommit { revision, said } => write!(f, "`{revision}` names no commit here: {said}"),
            Refused::MayFetch { version } => {
                f.write_str("this repository is a partial clone, and git would fetch what it lacks: git 2.45.0 or later can be told not to, and this one ")?;
                match version {
                    Some(version) => write!(f, "is {version}"),
                    None => f.write_str("gives no version that reads"),
                }
            }
            Refused::Warned { found, said } => {
                write!(f, "a git repository stands here, by {}, and git could not read all of it: {said}", found.display())
            }
            Refused::Unmerged { paths } => write!(f, "in the middle of a merge: {}", Names(paths)),
            Refused::Unread { paths } => {
                f.write_str("not read, and nothing is passed over unsaid (`--exclude` leaves one out): ")?;
                for (n, (path, said)) in paths.iter().enumerate() {
                    write!(f, "{}{} ({said})", if n == 0 { "" } else { ", " }, shown(path))?;
                }
                Ok(())
            }
            Refused::Changed { paths } => write!(f, "changed again while it was read: {}", Names(paths)),
        }
    }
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
pub fn place(folder: &Path) -> Result<Place, Refused> {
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
        let its_own = found.ends_with(".git") && (found.is_file() || resolved(&gits)? == resolved(&found)?);
        return Err(if its_own { Refused::Elsewhere { found, root } } else { Refused::Other { found, root } });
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
        Refused::Git { found: self.found.clone(), failure }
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
        if output.stderr.trim_ascii().is_empty() {
            Ok(output.stdout)
        } else {
            Err(Refused::Warned { found: self.found.clone(), said: String::from_utf8_lossy(&output.stderr).trim().to_string() })
        }
    }

    /// Asks a question git answers by its exit status, fed `input`: `None`
    /// where it ends with 1 and says nothing.
    fn asked(&self, args: &[&str], input: &[u8]) -> Result<Option<Vec<u8>>, Refused> {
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
            Some(0) => Ok(Some(stdout)),
            Some(1) if stderr.trim_ascii().is_empty() => Ok(None),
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

    /// Refuses a partial clone that this git, of `version`, may fetch into.
    fn held_whole(&self, version: Option<&str>) -> Result<(), Refused> {
        let partial = self.asked(&["config", "-z", "--get-regexp", r"^(remote\..*\.promisor|extensions\.partialclone)$"], b"")?;
        if may_fetch(partial.is_some(), version) {
            return Err(Refused::MayFetch { version: version.map(str::to_string) });
        }
        Ok(())
    }

    /// Returns the full name of the ref that `revision` is, where a later act
    /// may follow it: a branch's or a remote's, and none for a tag, an id, an
    /// expression or a HEAD that is on no branch (TREE-RECORD-1736).
    fn reference(&self, revision: &str) -> Result<Option<Vec<u8>>, Refused> {
        let mut named = self.run(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", revision])?;
        named.pop_if(|last| *last == b'\n');
        Ok(Some(named).filter(|name| name.starts_with(b"refs/heads/") || name.starts_with(b"refs/remotes/")))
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
