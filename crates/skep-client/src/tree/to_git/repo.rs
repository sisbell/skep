//! The repository that landings go into, and the scratch one in which their commits are
//! made.
//!
//! Every git is started by [`Hookless`]: none of them runs a hook (TREE-RECORD-2067). What
//! is asked of the repository writes nothing into it. Two calls alone do: [`Repo::takes`],
//! which brings the new objects over, and [`Repo::moves`], the one move of the branch.
//!
//! **The scratch repository** ([`Scratch`]) stands in the system's folder for such things
//! and reads the other's objects beside its own (TREE-RECORD-2068). What is written there is
//! what the other lacks, so a run that refuses leaves nothing behind in it.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use skep_git::{fed, records, Error, Hookless, Repository};

use super::message::STATE;
use super::Stop;
use crate::tree::source::class::Format;
use crate::tree::source::commit;

/// What a commit of the repository says, of what is gone by here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Commit {
    pub(super) tree: String,
    pub(super) parents: Vec<String>,
    /// The committer's date, in seconds since the Unix epoch.
    pub(super) time: u64,
    /// The value of each line of its last paragraph that names a state.
    pub(super) values: Vec<String>,
}

/// What a tree of git's holds at each path: the mode and the object's id.
pub(super) type Paths = BTreeMap<Vec<u8>, (u32, String)>;

/// What stands under the name of a branch.
pub(super) enum Branch {
    /// Nothing.
    Nothing,
    /// A commit.
    At(String),
    /// Another name of this ref.
    Another(String),
}

/// A value of git's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The value.
    pub value: String,
    /// The file that gives it.
    pub file: String,
}

/// Where a branch is held.
pub(super) struct Holder {
    pub(super) folder: String,
    /// What holds it there beside a checkout: a rebase, or a bisect.
    pub(super) unfinished: Option<&'static str>,
}

/// What came of the move of a branch.
pub(super) enum Moved {
    /// It stands at the new commit.
    Done,
    /// Git would not lock it: its words.
    NotLocked(String),
}

/// The repository that the landings go into.
pub(super) struct Repo {
    pub(super) git: Hookless,
    pub(super) root: PathBuf,
    pub(super) format: Format,
    common: PathBuf,
}

/// Returns the line that git answered, without its line break.
fn line_of(mut answer: Vec<u8>) -> Vec<u8> {
    answer.pop_if(|last| *last == b'\n');
    answer
}

fn path_of(answer: Vec<u8>) -> PathBuf {
    PathBuf::from(<OsString as std::os::unix::ffi::OsStringExt>::from_vec(line_of(answer)))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn disk(at: &Path) -> impl FnOnce(io::Error) -> Stop + '_ {
    move |e| Stop::Disk { at: at.to_path_buf(), said: e.to_string() }
}

/// Reads a file that may not be there.
fn read_if_any(at: &Path) -> Result<Option<Vec<u8>>, Stop> {
    match fs::read(at) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(disk(at)(e)),
    }
}

impl Repo {
    /// Opens the repository that `folder` stands in.
    pub(super) fn at(folder: &Path) -> Result<Repo, Stop> {
        let commit::Found { repository, root, format } = commit::found(folder)?;
        let git = repository.hookless()?;
        let common = path_of(git.run(["rev-parse", "--path-format=absolute", "--git-common-dir"])?.stdout);
        Ok(Repo { git, root, format, common })
    }

    /// Asks git a question that it answers by its exit: `None` where it ends with 1.
    fn asked(&self, args: &[&str]) -> Result<Option<Vec<u8>>, Stop> {
        let mut git = self.git.git();
        let output = git.args(args).stdin(Stdio::null()).output().map_err(|e| Error::NotRun { command: format!("git {}", args.join(" ")), said: e.to_string() })?;
        match output.status.code() {
            Some(0) => Ok(Some(output.stdout)),
            Some(1) => Ok(None),
            _ => Err(Error::Failed { command: format!("git {}", args.join(" ")), said: text(&output.stderr) }.into()),
        }
    }

    /// Returns whether git takes `reference` for the name of a ref.
    pub(super) fn is_a_name(&self, reference: &str) -> Result<bool, Stop> {
        Ok(self.asked(&["check-ref-format", reference])?.is_some())
    }

    /// Returns what stands under `reference`, a branch's full name.
    pub(super) fn branch(&self, reference: &str) -> Result<Branch, Stop> {
        // A name of another branch would move that one.
        if let Some(other) = self.asked(&["symbolic-ref", "-q", reference])? {
            return Ok(Branch::Another(text(&line_of(other))));
        }
        let at = self.asked(&["rev-parse", "--verify", "-q", "--end-of-options", reference])?;
        Ok(at.map_or(Branch::Nothing, |id| Branch::At(text(&line_of(id)))))
    }

    /// Returns where the branch `reference` is checked out, or held by a rebase or a bisect
    /// that is not finished.
    pub(super) fn holder(&self, reference: &str) -> Result<Option<Holder>, Stop> {
        // An older git knows no `-z` here, and a folder's name seldom holds a line break.
        let (listed, end) = match self.git.run(["worktree", "list", "--porcelain", "-z"]) {
            Ok(output) => (output.stdout, b'\0'),
            Err(Error::Failed { .. }) => (self.git.run(["worktree", "list", "--porcelain"])?.stdout, b'\n'),
            Err(error) => return Err(error.into()),
        };
        let (mut folder, mut main) = (String::new(), None);
        for line in listed.split(|b| *b == end) {
            if let Some(path) = line.strip_prefix(b"worktree ") {
                folder = text(path);
                main.get_or_insert_with(|| folder.clone());
            } else if line.strip_prefix(b"branch ") == Some(reference.as_bytes()) {
                return Ok(Some(Holder { folder, unfinished: None }));
            }
        }
        let mut places = vec![(self.common.clone(), main.unwrap_or_default())];
        let linked = self.common.join("worktrees");
        let entries = match fs::read_dir(&linked) {
            Ok(entries) => entries.collect::<Result<Vec<_>, _>>().map_err(disk(&linked))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(disk(&linked)(e)),
        };
        for entry in entries {
            let gits = read_if_any(&entry.path().join("gitdir"))?.map(path_of);
            let folder = gits.as_deref().and_then(Path::parent).map(|folder| folder.display().to_string());
            places.push((entry.path(), folder.unwrap_or_else(|| entry.path().display().to_string())));
        }
        let short = reference.strip_prefix("refs/heads/").unwrap_or(reference);
        for (at, folder) in places {
            let holds = |file: &str, name: &str| -> Result<bool, Stop> { Ok(read_if_any(&at.join(file))?.is_some_and(|held| held.split(|b| *b == b'\n').any(|line| line == name.as_bytes()))) };
            if holds("rebase-merge/head-name", reference)? || holds("rebase-apply/head-name", reference)? || holds("rebase-merge/update-refs", reference)? {
                return Ok(Some(Holder { folder, unfinished: Some("a rebase") }));
            }
            if holds("BISECT_START", short)? || holds("BISECT_START", reference)? {
                return Ok(Some(Holder { folder, unfinished: Some("a bisect") }));
            }
        }
        Ok(None)
    }

    /// Returns the lock that somebody holds on `reference`, where one stands.
    pub(super) fn lock(&self, reference: &str) -> Option<PathBuf> {
        let lock = self.common.join(format!("{reference}.lock"));
        fs::symlink_metadata(&lock).is_ok().then_some(lock)
    }

    /// Returns every commit that a branch of the repository or of a remote's reaches, each
    /// with the lines that name a state, as git's own parser has them.
    pub(super) fn commits(&self) -> Result<HashMap<String, Commit>, Stop> {
        let format = format!("--format=%T%n%P%n%ct%n%(trailers:key={STATE},valueonly,unfold,separator=%x0A)%x00");
        let listed = self.git.run(["-c", "trailer.separators=:", "rev-list", "--encoding=UTF-8", &format, "--branches", "--remotes"])?.stdout;
        let unread = |record: &[u8]| Error::Unreadable { record: text(record) };
        let mut commits = HashMap::new();
        for record in listed.split(|b| *b == 0) {
            let record = record.strip_prefix(b"\n").unwrap_or(record);
            if record.is_empty() {
                continue;
            }
            let record_text = text(record);
            let mut lines = record_text.split('\n');
            let mut next = || lines.next().map(str::to_string).ok_or_else(|| unread(record));
            let id = next()?.strip_prefix("commit ").map(str::to_string).ok_or_else(|| unread(record))?;
            let (tree, parents, time) = (next()?, next()?, next()?);
            let values = lines.filter(|value| !value.is_empty()).map(str::to_string).collect();
            commits.insert(id, Commit { tree, parents: parents.split(' ').filter(|parent| !parent.is_empty()).map(str::to_string).collect(), time: time.parse().unwrap_or_default(), values });
        }
        Ok(commits)
    }

    /// Returns the branches, a remote's among them, each with the commit it stands at.
    pub(super) fn branches(&self) -> Result<Vec<(String, String)>, Stop> {
        let listed = text(&self.git.run(["for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/", "refs/remotes/"])?.stdout);
        // A remote's HEAD is another name of one of its branches.
        Ok(listed.lines().filter_map(|line| line.split_once(' ')).filter(|(_, name)| !(name.starts_with("refs/remotes/") && name.ends_with("/HEAD"))).map(|(id, name)| (name.to_string(), id.to_string())).collect())
    }

    /// Returns the messages of `ids`, each whole.
    pub(super) fn messages(&self, ids: &[String]) -> Result<Vec<String>, Stop> {
        let mut messages = Vec::new();
        for answer in self.git.repository().objects(ids, u64::MAX)? {
            if let skep_git::Answer::Object(object) = answer? {
                messages.push(text(&object.bytes));
            } else {
                messages.push(String::new());
            }
        }
        Ok(messages)
    }

    /// Returns what the commit or the tree `id` holds.
    pub(super) fn paths(&self, id: &str) -> Result<Paths, Stop> {
        paths(self.git.repository(), id)
    }

    /// Returns the setting `key` as the files of settings give it that git reads here, and
    /// never as the command line or the environment does (TREE-RECORD-2056).
    pub(super) fn setting(&self, key: &str) -> Result<Option<Setting>, Stop> {
        let Some(listed) = self.asked(&["config", "-z", "--show-scope", "--show-origin", "--get-all", key])? else { return Ok(None) };
        let listed = records(&listed)?;
        let mut found = None;
        for entry in listed.chunks_exact(3) {
            let [scope, origin, value] = entry else { continue };
            let Some(file) = origin.strip_prefix(b"file:").filter(|_| *scope != b"command") else { continue };
            let file = self.git.repository().path().join(text(file));
            found = Some(Setting { value: text(value), file: file.display().to_string() });
        }
        Ok(found.filter(|found| !found.value.trim().is_empty()))
    }

    /// Takes the objects that `scratch` made.
    pub(super) fn takes(&self, scratch: &Scratch) -> Result<(), Stop> {
        let mut made = String::new();
        let objects = scratch.at.join("objects");
        for folder in fs::read_dir(&objects).map_err(disk(&objects))? {
            let folder = folder.map_err(disk(&objects))?;
            let Some(first) = folder.file_name().to_str().filter(|name| name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_string) else { continue };
            for rest in fs::read_dir(folder.path()).map_err(disk(&objects))? {
                let rest = rest.map_err(disk(&objects))?.file_name();
                made += &format!("{first}{}\n", rest.to_string_lossy());
            }
        }
        let mut pack = scratch.git.git();
        pack.args(["pack-objects", "--stdout", "-q", "--window=0"]);
        let pack = fed(pack, made.as_bytes())?.stdout;
        let mut unpack = self.git.git();
        unpack.args(["unpack-objects", "-q"]);
        fed(unpack, &pack)?;
        Ok(())
    }

    /// Moves `reference` from `old` to `new`. Git locks it first, and then `look` looks once
    /// more for what refuses (TREE-RECORD-2064): where that gives a stop, nothing moves.
    pub(super) fn moves(&self, reference: &str, new: &str, old: &str, look: impl FnOnce() -> Result<(), Stop>) -> Result<Moved, Stop> {
        let mut git = self.git.git();
        git.args(["update-ref", "--no-deref", "-m", "skep to-git", "--stdin"]);
        // What the log of the branch has for whoever moved it is no commit's.
        for (name, value) in [("GIT_COMMITTER_NAME", "skep to-git"), ("GIT_COMMITTER_EMAIL", "")] {
            git.env(name, value);
        }
        let command = "git update-ref --stdin".to_string();
        let failed = |said: String| Stop::from(Error::Failed { command: command.clone(), said });
        let mut child = git.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| Error::NotRun { command: command.clone(), said: e.to_string() })?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else { return Err(failed("it took no words".to_string())) };
        let mut answers = BufReader::new(stdout);
        let mut comes_to = |word: &str| {
            let mut line = String::new();
            while answers.read_line(&mut line).is_ok_and(|read| read > 0) {
                if line.trim_end() == word {
                    return true;
                }
                line.clear();
            }
            false
        };
        // A git that has ended takes no word, and why is told by its own.
        let _ = stdin.write_all(format!("start\nupdate {reference} {new} {old}\nprepare\n").as_bytes()).and_then(|()| stdin.flush());
        if !comes_to("prepare: ok") {
            drop(stdin);
            let output = child.wait_with_output().map_err(|e| failed(e.to_string()))?;
            return Ok(Moved::NotLocked(text(&output.stderr).trim().to_string()));
        }
        let looked = look();
        let word = if looked.is_ok() { "commit" } else { "abort" };
        let _ = stdin.write_all(format!("{word}\n").as_bytes()).and_then(|()| stdin.flush());
        let went = comes_to(&format!("{word}: ok"));
        drop(stdin);
        let output = child.wait_with_output().map_err(|e| failed(e.to_string()))?;
        looked?;
        match went && output.status.success() {
            true => Ok(Moved::Done),
            false => Err(failed(text(&output.stderr).trim().to_string())),
        }
    }
}

fn paths(git: &Repository, id: &str) -> Result<Paths, Stop> {
    Ok(git.listing(id)?.into_iter().map(|entry| (entry.path, (entry.mode, entry.id))).collect())
}

/// Who a commit names, as its author or as who committed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    /// The name.
    pub name: String,
    /// The e-mail address.
    pub email: String,
}

/// A repository of its own for the commits of a run, gone once the run is over.
pub(super) struct Scratch {
    at: PathBuf,
    git: Hookless,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // What stays is this run's alone, in the system's folder for such things.
        let _ = fs::remove_dir_all(&self.at);
    }
}

impl Scratch {
    /// Makes one that reads the objects of `repo` beside its own.
    pub(super) fn beside(repo: &Repo) -> Result<Scratch, Stop> {
        let at = new_folder()?;
        let here = Repository::at(&at);
        // Held from here on, so that a failure takes the folder away.
        let mut scratch = Scratch { git: here.hookless()?, at };
        scratch.git.run(["init", "-q", "--bare", "--template=", &format!("--object-format={}", repo.format.name()), "."])?;
        let objects = path_of(repo.git.run(["rev-parse", "--path-format=absolute", "--git-path", "objects"])?.stdout);
        // In quotes, since a bare name that opens with `#` or `"` is read as another.
        let mut alternate = b"\"".to_vec();
        for byte in objects.as_os_str().as_encoded_bytes() {
            match byte {
                b'\n' => alternate.extend(b"\\n"),
                b'"' | b'\\' => alternate.extend([b'\\', *byte]),
                _ => alternate.push(*byte),
            }
        }
        alternate.extend(b"\"\n");
        let info = scratch.at.join("objects/info");
        fs::create_dir_all(&info).map_err(disk(&info))?;
        fs::write(info.join("alternates"), alternate).map_err(disk(&info))?;
        scratch.git = here.hookless()?;
        Ok(scratch)
    }

    /// Stores `bytes` as a file, as they are, and returns its id.
    pub(super) fn blob(&self, bytes: &[u8]) -> Result<String, Stop> {
        let mut git = self.git.git();
        git.args(["hash-object", "-w", "--stdin"]);
        Ok(text(&line_of(fed(git, bytes)?.stdout)))
    }

    /// Makes the tree of `paths` and returns its id.
    pub(super) fn tree(&self, paths: &Paths) -> Result<String, Stop> {
        let index = self.at.join("index-of-a-commit");
        if let Err(e) = fs::remove_file(&index) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(disk(&index)(e));
            }
        }
        let mut listed = Vec::new();
        for (path, (mode, id)) in paths {
            listed.extend_from_slice(format!("{mode:o} {id}\t").as_bytes());
            listed.extend_from_slice(path);
            listed.push(0);
        }
        let mut git = self.git.git();
        git.args(["update-index", "-z", "--index-info"]).env("GIT_INDEX_FILE", &index);
        fed(git, &listed)?;
        let mut git = self.git.git();
        git.arg("write-tree").env("GIT_INDEX_FILE", &index);
        Ok(text(&line_of(fed(git, b"")?.stdout)))
    }

    /// Makes a commit of `tree` over `parent` and returns its id. Everything in it is given
    /// here, and nothing by a setting or by the run (TREE-RECORD-2057).
    pub(super) fn commit(&self, tree: &str, parent: &str, author: &Who, committer: &Who, time: u64, message: &str) -> Result<String, Stop> {
        let mut git = self.git.git();
        git.args(["-c", "i18n.commitEncoding=UTF-8", "commit-tree", "--no-gpg-sign", tree, "-p", parent]);
        let date = format!("@{time} +0000");
        for (role, who) in [("AUTHOR", author), ("COMMITTER", committer)] {
            git.env(format!("GIT_{role}_NAME"), &who.name).env(format!("GIT_{role}_EMAIL"), &who.email).env(format!("GIT_{role}_DATE"), &date);
        }
        Ok(text(&line_of(fed(git, message.as_bytes())?.stdout)))
    }

    /// Returns what the commit `id` holds, by git's own listing.
    pub(super) fn paths(&self, id: &str) -> Result<Paths, Stop> {
        paths(self.git.repository(), id)
    }

    /// Returns the paths by which two commits differ, by git's own word.
    pub(super) fn differing(&self, one: &str, other: &str) -> Result<Vec<Vec<u8>>, Stop> {
        let listed = self.git.run(["diff-tree", "-r", "-z", "--no-renames", "--name-only", one, other])?.stdout;
        Ok(records(&listed)?.into_iter().map(<[u8]>::to_vec).collect())
    }
}

/// Makes a folder that nobody else can enter, under a name that nothing has.
fn new_folder() -> Result<PathBuf, Stop> {
    use std::os::unix::fs::DirBuilderExt as _;
    let above = std::env::temp_dir();
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    for k in 0..100u32 {
        let at = above.join(format!("skep-to-git-{}-{since}-{k}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&at) {
            Ok(()) => return fs::canonicalize(&at).map_err(disk(&at)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(disk(&at)(e)),
        }
    }
    Err(Stop::Disk { at: above, said: "no folder could be made there".to_string() })
}
