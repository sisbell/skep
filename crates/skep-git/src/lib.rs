//! # skep-git — the one start of git, and its readers
//!
//! A git repository is asked through the `git` on the path. What git
//! answers can be changed from outside the call: by a variable the
//! environment exports, by a ref one machine alone holds, by the folder git
//! is started in, by a setting that quotes a name, by an object fetched
//! while git answers. This crate starts git so that none of those moves an
//! answer, and reads the two answers every caller needs: what a tree lists,
//! and what an object holds.
//!
//! **The start**, [`Repository::git`], is `git --no-replace-objects -c
//! core.fsmonitor= -C <repository>` without the variables of
//! [`CLEARED_VARIABLES`], and a caller gives it the arguments. `-C` moves only
//! where git starts: an exported `GIT_DIR` names a repository whatever `-C`
//! says, and `GIT_COMMON_DIR` and the object directories steer refs and objects
//! the same way. A hook runs with them exported, and githooks(5) tells a hook
//! that runs git in another repository to clear them. A replace ref has one
//! object's id read as another's, on the machine that holds the ref and on no
//! other, so the start follows none. A pattern of paths a caller gives means
//! what git's own manual says it means, whatever an exported
//! `GIT_LITERAL_PATHSPECS` or one of its three fellows asks. The settings a
//! person gives by `git -c` still reach git. [`Repository::run`] runs a call to
//! its end.
//!
//! **No program that the repository names is run by the start**
//! (TREE-RECORD-1820). A repository's own settings can name a file monitor,
//! which git starts whenever it reads the index, a listing's read among them;
//! and where they say `true` git starts one of its own, which goes on running.
//! In an archive that somebody unpacked those settings are its maker's. So the
//! start turns the monitor off, by the empty value: a git from before that
//! `true` takes any other for the name of a program. What else runs one is a
//! caller's to leave unasked: what a filter, a text converter or an outside
//! diff would make of a file.
//!
//! The start sets one variable, `GIT_NO_LAZY_FETCH`. In a clone made without
//! all its objects, git would else fetch the one it is asked for: a read
//! would go to the network, and write to the repository it reads. With it
//! set such an object is missing, and is answered so. Git knows the variable
//! from its version 2.45.0; an older one reads past it, and a caller that
//! may meet a partial clone asks git's version first.
//!
//! **An interrupt at the keyboard is the caller's to answer.** A terminal sends
//! it to every process of the group that stands in front, so git would end by
//! it while its caller goes on to put itself in order, and that caller would
//! read of a failure of git's. So the start gives git a process group of its
//! own. A caller that ends leaves none at work that writes for it to read: such
//! a git ends once nobody reads it. One that writes nothing to anybody, as
//! where it moves a branch or brings a folder along, goes on to its end.
//!
//! **A start that runs no hook**, [`Hookless::git`], is the same start for a
//! caller whose git writes. Git runs a hook at many a write, at the move of a
//! branch by `git update-ref` too. A hook is a file in the folder of hooks or,
//! from git 2.54 on, a command that a setting names, `hook.<name>.command`, and
//! to set that folder aside keeps none of the second kind off. So this start
//! sets the folder aside and turns each hook that a setting names off by its
//! name; [`Repository::hookless`] asks git which those are. It is started
//! without the variables of [`IDENTITY_VARIABLES`] as well, by which a caller's
//! environment would give a commit its author, its committer and its dates.
//!
//! **The reader of a listing**, [`Repository::listing`], answers every file
//! of a tree as an [`Entry`]. It asks for names ended by NUL, since git
//! otherwise quotes a name that holds a tab, a quotation mark, a backslash,
//! a control character or a byte above 0x7f, and for the whole tree, since
//! git otherwise lists the folder it is started in alone. A name is bytes,
//! as git holds it, and is never decoded here. [`records`] is the cut at
//! NUL alone, for a listing of another form.
//!
//! **The reader of objects**, [`Repository::objects`], reads each object by
//! the size git states for it, whatever its bytes are, and hands it on
//! before it asks for the next: one object is held at a time, beside a
//! fixed buffer. The caller says the most bytes it will hold. An object past
//! that is an answer, [`Answer::TooLong`], its bytes read past and held
//! nowhere; one the repository lacks is an answer too, [`Answer::Missing`];
//! and those after either are still read.
//!
//! **What belongs here.** The starts and the readers, and no other call of
//! git by name: which commits, refs or differences a caller asks for is the
//! caller's, given to the start. The crate names nothing of skep, depends
//! on `std` alone and writes no stream. Every failure is an [`Error`] a
//! caller renders, and nothing a repository holds makes it panic.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::prelude::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::thread::{self, JoinHandle};

/// The environment variables cleared from every git the crate starts.
///
/// The first thirteen are git's own list of its repository-local variables,
/// as `git rev-parse --local-env-vars` prints it and in its order, less
/// `GIT_CONFIG_PARAMETERS` and `GIT_CONFIG_COUNT`. Each locates a repository
/// or a part of one — its directory, its common directory, its objects and
/// their alternates, its index, its work tree — or says which objects stand
/// in for others, and an exported one overrides `git -C`. The two left out
/// carry the configuration a person gave (`git -c`, or counted
/// `GIT_CONFIG_KEY_n` pairs such as a container's `safe.directory`) and
/// locate nothing; git keeps the same two when it runs a command in another
/// repository (`prepare_other_repo_env`).
///
/// The last five are no part of git's list. `GIT_DIFF_OPTS` is cleared
/// because git takes the number of context lines it holds over the
/// `--unified` a call gives, so an exported one would change the hunks of a
/// diff that pins them. The four that end in `PATHSPECS` say how every
/// pattern of paths on a command line is read: letter for letter, by its
/// wildcards, or whatever its case. An exported one would change which paths
/// a call's own pattern takes, and `git check-ignore` refuses to run under
/// any of them.
pub const CLEARED_VARIABLES: [&str; 18] = [
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
    "GIT_DIFF_OPTS",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
];

/// The environment variables that a [`Hookless`] start clears besides: who made
/// a commit, who committed it, and when.
///
/// Each wins over git's settings, and a hook is run with those of another
/// commit exported. A caller that makes a commit sets them on its own call.
pub const IDENTITY_VARIABLES: [&str; 7] = [
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "EMAIL",
];

/// The setting that puts the folder of hooks where none stands.
const NO_HOOKS_FOLDER: &str = "core.hooksPath=/dev/null";

/// The variable through which a hook is turned off whose name holds a `=`,
/// where `-c` would end that name.
const OFF: &str = "SKEP_GIT_OFF";

/// The variable the start sets, so that no read fetches an object.
const NO_LAZY_FETCH: &str = "GIT_NO_LAZY_FETCH";

/// The setting the start gives, so that git starts no file monitor.
///
/// It is empty and not `false`, which an older git would start as a program.
const NO_FILE_MONITOR: &str = "core.fsmonitor=";

/// The buffer git's answers are read through, in bytes.
///
/// It is all the reader of objects holds beside the one object it hands on.
const BUFFER: usize = 8 << 10;

/// The most bytes a header holds beyond the ask it answers.
///
/// An object's header is its id, its kind and its size, within 100 bytes;
/// one that runs past this is no header, and is read no further.
const HEADER_ROOM: usize = 256;

/// The most bytes kept of what git writes to stderr while objects are read.
///
/// The rest is read and dropped, so git never waits on a full pipe.
const SAID_KEPT: u64 = 64 << 10;

/// The kind of a git object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A file's bytes, or a symlink's target.
    Blob,
    /// A folder.
    Tree,
    /// A commit; in a listing, a gitlink: another repository's commit.
    Commit,
    /// An annotated tag.
    Tag,
}

impl Kind {
    /// Returns the kind git names by `word`, where it names one.
    fn named(word: &[u8]) -> Option<Kind> {
        match word {
            b"blob" => Some(Kind::Blob),
            b"tree" => Some(Kind::Tree),
            b"commit" => Some(Kind::Commit),
            b"tag" => Some(Kind::Tag),
            _ => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Blob => "blob",
            Kind::Tree => "tree",
            Kind::Commit => "commit",
            Kind::Tag => "tag",
        })
    }
}

/// One file of a tree, as git lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Git's mode: `0o100644`, `0o100755`, `0o120000` for a symlink,
    /// `0o160000` for a gitlink.
    pub mode: u32,
    /// The kind of the object it names.
    pub kind: Kind,
    /// The object's id, in hexadecimal.
    pub id: String,
    /// The object's size in bytes, where sizes were asked for; none for a
    /// gitlink, whose object is another repository's.
    pub size: Option<u64>,
    /// The path from the listed tree's root, as git holds it: bytes, in no
    /// stated encoding.
    pub path: Vec<u8>,
}

/// One object, read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The object's id, in hexadecimal.
    pub id: String,
    /// What it is.
    pub kind: Kind,
    /// Its bytes, as many as git stated.
    pub bytes: Vec<u8>,
}

/// What git answers one ask with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The object asked for.
    Object(Object),
    /// The repository holds no object of that name.
    Missing {
        /// The ask, as given.
        ask: Vec<u8>,
    },
    /// The object is longer than the most the caller holds.
    ///
    /// Its bytes were read past, and are held nowhere.
    TooLong {
        /// The object's id, in hexadecimal.
        id: String,
        /// What it is.
        kind: Kind,
        /// Its size in bytes, as git stated it.
        size: u64,
    },
}

/// What git would not do, or answered in no form the crate reads.
///
/// Text drawn from a name or an answer is shown as it stands where it is
/// UTF-8, and with every other byte escaped where it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Git could not be started.
    NotRun {
        /// The command line, for the reader.
        command: String,
        /// The system's error.
        said: String,
    },
    /// Git was started, and failed.
    Failed {
        /// The command line, for the reader.
        command: String,
        /// What git said on stderr, or how it ended where it said nothing.
        said: String,
    },
    /// A listing holds a record the reader cannot take: one of another form,
    /// one whose size git could not read, or a last one cut short.
    Unreadable {
        /// The record.
        record: String,
    },
    /// An ask holds a line break, which git would read as two asks.
    LineBreak {
        /// The ask.
        ask: String,
    },
    /// An ask ends in a carriage return, which git would take off it, and so
    /// answer for another name.
    CarriageReturn {
        /// The ask, without its carriage return.
        ask: String,
    },
    /// Git answered an ask with neither an object nor its absence.
    Header {
        /// The ask.
        ask: String,
        /// The line answered.
        header: String,
    },
    /// Git ended, saying nothing was wrong, inside its answer to an ask.
    Ended {
        /// The command line, for the reader.
        command: String,
        /// The ask.
        ask: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotRun { command, said } => {
                write!(f, "`{command}` could not be run: {}", said.trim())
            }
            Error::Failed { command, said } => write!(f, "`{command}` failed: {}", said.trim()),
            Error::Unreadable { record } => {
                write!(f, "git listed a record the reader cannot take: `{record}`")
            }
            Error::LineBreak { ask } => {
                write!(f, "no object is asked for by a name that holds a line break: `{ask}`")
            }
            Error::CarriageReturn { ask } => write!(
                f,
                "no object is asked for by a name that ends in a carriage return: `{ask}`, and \
                 then one"
            ),
            Error::Header { ask, header } => {
                write!(f, "git answered `{header}` when asked for the object `{ask}`")
            }
            Error::Ended { command, ask } => {
                write!(f, "`{command}` ended inside its answer to `{ask}`")
            }
        }
    }
}

impl std::error::Error for Error {}

/// A git repository, asked through the one start.
///
/// It is a path and no more: nothing is read or judged until a call is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    path: PathBuf,
}

impl Repository {
    /// Names the repository at `path`: its root, a folder of it, or a bare one.
    pub fn at(path: impl Into<PathBuf>) -> Repository {
        Repository { path: path.into() }
    }

    /// Returns the path as given.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the start of git, to be given its arguments.
    ///
    /// It is `git --no-replace-objects -c core.fsmonitor= -C <path>`, without
    /// the variables of [`CLEARED_VARIABLES`] and with `GIT_NO_LAZY_FETCH` set,
    /// whatever the environment holds for it, in a process group of its own. A
    /// variable set on the command afterwards reaches git.
    pub fn git(&self) -> Command {
        let mut command = Command::new("git");
        command.args(["--no-replace-objects", "-c", NO_FILE_MONITOR, "-C"]).arg(&self.path);
        for name in CLEARED_VARIABLES {
            command.env_remove(name);
        }
        command.env(NO_LAZY_FETCH, "1");
        #[cfg(unix)]
        command.process_group(0);
        command
    }

    /// Runs git with `args` to its end and returns what it wrote.
    ///
    /// Both streams are held whole. What git says on stderr while it
    /// succeeds, a warning, is the caller's to read in the answer.
    ///
    /// # Errors
    ///
    /// - [`Error::NotRun`] where git cannot be started.
    /// - [`Error::Failed`] where it ends in failure. A call that answers by
    ///   its exit status is one of these; a caller that must tell the
    ///   statuses apart runs [`Repository::git`] itself.
    pub fn run<I, A>(&self, args: I) -> Result<Output, Error>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<OsStr>,
    {
        let mut git = self.git();
        git.args(args);
        let command = line_of(&git);
        match git.output() {
            Err(e) => Err(Error::NotRun { command, said: e.to_string() }),
            Ok(output) if output.status.success() => Ok(output),
            Ok(output) => Err(failed(command, &output.stderr, output.status)),
        }
    }

    /// Lists every file of the tree `treeish` names, in git's order.
    ///
    /// The paths are from that tree's root, whichever folder of the
    /// repository this is: a commit lists the whole of it, and `HEAD:./`,
    /// git's name for the folder it is started in, lists that folder.
    ///
    /// # Errors
    ///
    /// - [`Error::NotRun`] and [`Error::Failed`] as [`Repository::run`]
    ///   gives them, the second where `treeish` names no tree.
    /// - [`Error::Unreadable`] at the first record of another form.
    pub fn listing(&self, treeish: &str) -> Result<Vec<Entry>, Error> {
        self.list(treeish, false)
    }

    /// Lists as [`Repository::listing`] does, each file with its size.
    ///
    /// Git looks up every object to answer its size, so this is the dearer
    /// of the two.
    ///
    /// # Errors
    ///
    /// Those of [`Repository::listing`]; a file whose object git cannot read
    /// has no size, and is [`Error::Unreadable`].
    pub fn listing_with_sizes(&self, treeish: &str) -> Result<Vec<Entry>, Error> {
        self.list(treeish, true)
    }

    /// Lists the files of `treeish`, each with its size where `sized`.
    fn list(&self, treeish: &str, sized: bool) -> Result<Vec<Entry>, Error> {
        let mut args = vec!["ls-tree", "-r", "-z", "--full-tree"];
        if sized {
            args.push("-l");
        }
        args.push(treeish);
        records(&self.run(args)?.stdout)?
            .into_iter()
            .map(|record| {
                entry(record, sized).ok_or_else(|| Error::Unreadable { record: shown(record) })
            })
            .collect()
    }

    /// Asks for `asks`, each by an id or by any name git resolves to one.
    ///
    /// The answers come in the order of the asks, one for each, through one
    /// `git cat-file --batch`. An ask is taken and sent only as its answer
    /// is wanted. An object of more than `most` bytes is told by its size and
    /// not held ([`Answer::TooLong`]); a caller that will hold whatever the
    /// repository holds says `u64::MAX`.
    ///
    /// # Errors
    ///
    /// [`Error::NotRun`] where git cannot be started. A repository git will
    /// not read is the first answer's failure ([`Objects`]).
    pub fn objects<I>(&self, asks: I, most: u64) -> Result<Objects<I::IntoIter>, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut git = self.git();
        git.args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let command = line_of(&git);
        let not_run =
            |e: io::Error| Error::NotRun { command: command.clone(), said: e.to_string() };
        let mut child = git.spawn().map_err(not_run)?;
        let answers = child.stdout.take().map(Answers::over);
        let stderr = child.stderr.take();
        // Built before the thread is started, so a start that fails still
        // ends the child.
        let mut objects = Objects {
            asks: asks.into_iter(),
            most,
            command: command.clone(),
            child,
            answers,
            said: None,
            over: false,
        };
        if let Some(stderr) = stderr {
            let thread = thread::Builder::new().name("git-stderr".into());
            objects.said = Some(thread.spawn(move || drained(stderr)).map_err(not_run)?);
        }
        Ok(objects)
    }
}

/// The start of git in a repository, with every hook of it kept off.
///
/// It knows the hooks that the settings named when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hookless {
    repository: Repository,
    /// The name of each hook that a setting names.
    named: Vec<Vec<u8>>,
}

impl Repository {
    /// Returns the start of git here that runs no hook, neither one that stands
    /// as a file nor one that a setting names.
    ///
    /// # Errors
    ///
    /// [`Error::NotRun`], and [`Error::Failed`] where the settings do not read:
    /// a hook that could not be told is never taken for none.
    pub fn hookless(&self) -> Result<Hookless, Error> {
        let mut git = self.git();
        git.args(["config", "-z", "--name-only", "--get-regexp", "^hook\\."]);
        let command = line_of(&git);
        let output = match git.output() {
            Err(e) => return Err(Error::NotRun { command, said: e.to_string() }),
            Ok(output) => output,
        };
        // It ends with 1 where no setting is called so.
        let none = output.status.code() == Some(1) && output.stderr.trim_ascii().is_empty();
        if !output.status.success() && !none {
            return Err(failed(command, &output.stderr, output.status));
        }
        let mut named: Vec<Vec<u8>> = records(&output.stdout)?.into_iter().filter_map(hook_of).map(<[u8]>::to_vec).collect();
        named.sort();
        named.dedup();
        Ok(Hookless { repository: self.clone(), named })
    }
}

impl Hookless {
    /// Returns the repository.
    pub fn repository(&self) -> &Repository {
        &self.repository
    }

    /// Returns the start of git, to be given its arguments.
    ///
    /// It is [`Repository::git`]'s with the folder of hooks set aside, with
    /// each hook that a setting names turned off, and without the variables of
    /// [`IDENTITY_VARIABLES`].
    pub fn git(&self) -> Command {
        let mut command = self.repository.git();
        command.args(["-c", NO_HOOKS_FOLDER]);
        for name in &self.named {
            let key = [b"hook.", &name[..], b".enabled="].concat();
            if name.contains(&b'=') {
                // Git reads what stands behind the last `=` as the variable.
                command.arg(os(&[b"--config-env=", &key[..], OFF.as_bytes()].concat()));
                command.env(OFF, "false");
            } else {
                command.arg("-c").arg(os(&[&key[..], b"false"].concat()));
            }
        }
        for name in IDENTITY_VARIABLES {
            command.env_remove(name);
        }
        command
    }

    /// Runs git with `args` to its end, as [`Repository::run`] does.
    ///
    /// # Errors
    ///
    /// Those of [`Repository::run`].
    pub fn run<I, A>(&self, args: I) -> Result<Output, Error>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<OsStr>,
    {
        let mut git = self.git();
        git.args(args);
        fed(git, &[])
    }
}

/// Runs the start `git`, given its arguments, to its end with `input` on its
/// standard input, and returns what it wrote.
///
/// # Errors
///
/// Those of [`Repository::run`].
pub fn fed(mut git: Command, input: &[u8]) -> Result<Output, Error> {
    let command = line_of(&git);
    let not_run = |e: io::Error| Error::NotRun { command: command.clone(), said: e.to_string() };
    let mut child = git
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(not_run)?;
    let stdin = child.stdin.take();
    // Written beside the read of the answer, so neither waits on the other. A
    // git that ends before it has read all of it says why itself.
    let output = thread::scope(|scope| {
        scope.spawn(move || stdin.map(|mut stdin| stdin.write_all(input)));
        child.wait_with_output()
    });
    let output = output.map_err(not_run)?;
    if output.status.success() {
        return Ok(output);
    }
    Err(failed(command, &output.stderr, output.status))
}

/// Returns the name of the hook that the setting `key` is of, `hook.<name>.<what>`:
/// the name alone keeps its case, and may hold any sign.
fn hook_of(key: &[u8]) -> Option<&[u8]> {
    let rest = key.strip_prefix(b"hook.")?;
    let end = rest.iter().rposition(|&b| b == b'.')?;
    Some(&rest[..end])
}

/// Returns `bytes` as an argument, byte for byte where the system takes them so.
fn os(bytes: &[u8]) -> std::ffi::OsString {
    #[cfg(unix)]
    let arg = <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(bytes).to_os_string();
    #[cfg(not(unix))]
    let arg = String::from_utf8_lossy(bytes).into_owned().into();
    arg
}

/// Objects as git answers them, one for each ask, in order.
///
/// Each ask is sent, and its answer read whole, before the next: git waits
/// on the reader and the reader on git, and nothing is read ahead but what
/// the buffer holds. A caller may stop at any point; dropping this ends git
/// and leaves nothing running.
///
/// # Errors
///
/// An item is a failure, and the last, where:
///
/// - the ask holds a line break ([`Error::LineBreak`]) or ends in a
///   carriage return ([`Error::CarriageReturn`]), each judged before any of
///   it is sent;
/// - git answers in another form ([`Error::Header`]), as it does for a name
///   that is ambiguous or a gitlink's;
/// - git fails ([`Error::Failed`]), which may be known only after the last
///   ask is answered, or ends short ([`Error::Ended`]).
#[derive(Debug)]
pub struct Objects<I> {
    asks: I,
    most: u64,
    command: String,
    child: Child,
    answers: Option<Answers<ChildStdout>>,
    said: Option<JoinHandle<Vec<u8>>>,
    over: bool,
}

impl<I> Iterator for Objects<I>
where
    I: Iterator,
    I::Item: AsRef<[u8]>,
{
    type Item = Result<Answer, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.over {
            return None;
        }
        let answer = match self.asks.next() {
            Some(ask) => Some(self.answer(ask.as_ref())),
            None => self.finish().err().map(Err),
        };
        self.over = !matches!(answer, Some(Ok(_)));
        answer
    }
}

impl<I> Objects<I> {
    /// Sends one ask and reads its answer.
    fn answer(&mut self, ask: &[u8]) -> Result<Answer, Error> {
        if ask.contains(&b'\n') {
            return Err(Error::LineBreak { ask: shown(ask) });
        }
        if let Some(named) = ask.strip_suffix(b"\r") {
            return Err(Error::CarriageReturn { ask: shown(named) });
        }
        match self.exchange(ask) {
            Ok(answer) => Ok(answer),
            Err(Fault::Header(header)) => {
                Err(Error::Header { ask: shown(ask), header: shown(&header) })
            }
            // Git is gone. Its own words say why, where it failed.
            Err(Fault::Ended) => {
                self.finish()?;
                Err(Error::Ended { command: self.command.clone(), ask: shown(ask) })
            }
            Err(Fault::Io(e)) => {
                Err(Error::Failed { command: self.command.clone(), said: e.to_string() })
            }
        }
    }

    /// Writes the ask on a line of its own and reads what git answers.
    fn exchange(&mut self, ask: &[u8]) -> Result<Answer, Fault> {
        let (Some(stdin), Some(answers)) = (&mut self.child.stdin, &mut self.answers) else {
            return Err(Fault::Ended);
        };
        let mut line = ask.to_vec();
        line.push(b'\n');
        stdin.write_all(&line)?;
        answers.next(ask, self.most)
    }

    /// Closes git's input, waits for its end and judges it.
    fn finish(&mut self) -> Result<(), Error> {
        // Closed first, so git can never wait on a reader that waits on it.
        self.answers = None;
        let ended = self.child.wait();
        let said = self.said();
        match ended {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(failed(self.command.clone(), &said, status)),
            Err(e) => Err(Error::Failed { command: self.command.clone(), said: e.to_string() }),
        }
    }

    /// Returns what git said on stderr, once it has ended.
    fn said(&mut self) -> Vec<u8> {
        self.said.take().and_then(|said| said.join().ok()).unwrap_or_default()
    }
}

impl<I> Drop for Objects<I> {
    fn drop(&mut self) {
        // Neither call signals or waits again for a git already waited for,
        // and neither has a caller to tell a failure to.
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.said();
    }
}

/// Why an answer could not be read off its source.
#[derive(Debug)]
enum Fault {
    /// The line where a header stood: in no form of one, or one whose size
    /// is not its object's.
    Header(Vec<u8>),
    /// The source ended before the answer did.
    Ended,
    /// The source could not be read, or the object held.
    Io(io::Error),
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Fault {
        match e.kind() {
            io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe => Fault::Ended,
            _ => Fault::Io(e),
        }
    }
}

/// The answers of `git cat-file --batch`, read off any source.
#[derive(Debug)]
struct Answers<R> {
    source: BufReader<R>,
}

impl<R: Read> Answers<R> {
    /// Reads the answers `source` holds.
    fn over(source: R) -> Answers<R> {
        Answers { source: BufReader::with_capacity(BUFFER, source) }
    }

    /// Reads the answer to `ask`, and nothing after it but into the buffer.
    ///
    /// A header line states the object's id, kind and size; that many bytes
    /// follow, whatever they are, and a line break ends them. For an object
    /// the repository lacks, the line is the ask and `missing`. The bytes of
    /// an object of more than `most` are read past, a buffer at a time.
    fn next(&mut self, ask: &[u8], most: u64) -> Result<Answer, Fault> {
        let room = ask.len() + HEADER_ROOM;
        let mut line = Vec::new();
        self.source.by_ref().take(room as u64).read_until(b'\n', &mut line)?;
        let Some(header) = line.strip_suffix(b"\n") else {
            return Err(if line.len() < room { Fault::Ended } else { Fault::Header(line) });
        };
        if header.strip_suffix(b" missing") == Some(ask) {
            return Ok(Answer::Missing { ask: ask.to_vec() });
        }
        let Some((id, kind, size)) = stated(header) else {
            return Err(Fault::Header(header.to_vec()));
        };
        let mut object = self.source.by_ref().take(size);
        let (answer, read) = if size > most {
            let read = io::copy(&mut object, &mut io::sink())?;
            (Answer::TooLong { id, kind, size }, read)
        } else {
            let mut bytes = Vec::new();
            let held = usize::try_from(size).map_err(|_| io::ErrorKind::OutOfMemory);
            bytes.try_reserve_exact(held.map_err(io::Error::from)?).map_err(io::Error::from)?;
            let read = object.read_to_end(&mut bytes)?;
            (Answer::Object(Object { id, kind, bytes }), read as u64)
        };
        if read < size {
            return Err(Fault::Ended);
        }
        let mut end = [0];
        self.source.read_exact(&mut end)?;
        if end != *b"\n" {
            return Err(Fault::Header(header.to_vec()));
        }
        Ok(answer)
    }
}

/// Reads an object's header: its id, its kind and its size.
fn stated(header: &[u8]) -> Option<(String, Kind, u64)> {
    let mut fields = header.split(|&b| b == b' ');
    let stated = (id(fields.next()?)?, Kind::named(fields.next()?)?, number(fields.next()?)?);
    fields.next().is_none().then_some(stated)
}

/// Cuts a listing asked for with `-z` into its records.
///
/// Each is the bytes before its NUL, whatever they are; an empty listing has
/// none.
///
/// # Errors
///
/// [`Error::Unreadable`] where the last record has no NUL: a listing cut
/// short, never a shorter record.
pub fn records(listing: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut records: Vec<&[u8]> = listing.split(|&b| b == 0).collect();
    match records.pop() {
        Some(torn) if !torn.is_empty() => Err(Error::Unreadable { record: shown(torn) }),
        _ => Ok(records),
    }
}

/// Reads one record of `ls-tree`, with its size where `sized`.
///
/// The fields stand apart by spaces, a size set to the right among them; the
/// path is all that follows the first tab.
fn entry(record: &[u8], sized: bool) -> Option<Entry> {
    let tab = record.iter().position(|&b| b == b'\t')?;
    let (fields, path) = (&record[..tab], &record[tab + 1..]);
    let mut fields = fields.split(|&b| b == b' ').filter(|field| !field.is_empty());
    let mode = u32::from_str_radix(std::str::from_utf8(fields.next()?).ok()?, 8).ok()?;
    let kind = Kind::named(fields.next()?)?;
    let id = id(fields.next()?)?;
    let size = match (sized, fields.next()) {
        (false, None) => None,
        (true, Some(b"-")) if kind != Kind::Blob => None,
        (true, Some(size)) => Some(number(size)?),
        _ => return None,
    };
    if fields.next().is_some() || path.is_empty() {
        return None;
    }
    Some(Entry { mode, kind, id, size, path: path.to_vec() })
}

/// Reads an object's id: hexadecimal, of whichever length git's hash has.
fn id(field: &[u8]) -> Option<String> {
    if field.is_empty() || !field.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    String::from_utf8(field.to_vec()).ok()
}

/// Reads a number in decimal.
fn number<N: std::str::FromStr>(field: &[u8]) -> Option<N> {
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// Reads stderr to its end and returns its first [`SAID_KEPT`] bytes.
fn drained(mut stderr: impl Read) -> Vec<u8> {
    let mut said = Vec::new();
    // A stderr that cannot be read says no more; git's exit still judges it.
    let _ = stderr.by_ref().take(SAID_KEPT).read_to_end(&mut said);
    let _ = io::copy(&mut stderr, &mut io::sink());
    said
}

/// Returns the failure of a git that ran: its words, or how it ended.
fn failed(command: String, stderr: &[u8], status: ExitStatus) -> Error {
    let said = String::from_utf8_lossy(stderr);
    let said = if said.trim().is_empty() { status.to_string() } else { said.into_owned() };
    Error::Failed { command, said }
}

/// Returns the command's own line, for a reader: git and each argument.
fn line_of(command: &Command) -> String {
    let mut line = command.get_program().display().to_string();
    for arg in command.get_args() {
        line.push(' ');
        line.push_str(&arg.display().to_string());
    }
    line
}

/// Returns bytes as text: as they stand where they are UTF-8, else escaped.
fn shown(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.escape_ascii().to_string(),
    }
}

#[cfg(test)]
mod tests;
