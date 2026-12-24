//! # skep-corpus — the prose corpus a dev board is seeded from
//!
//! ONE RULE IN ONE PLACE: THE CUT of a git repository's prose into
//! documents of 1–10 KiB, read at ONE PINNED COMMIT through `git` alone —
//! the commit's listing for the tier, its objects for the bytes — never from
//! the working tree, and nothing of the repository copied anywhere. Two callers
//! take it: the search index's budgets suite
//! (`crates/skep-search/tests/it/budgets.rs`), which measures `search.md`
//! §7's pins over the design repository's prose, and the dev board's seeding
//! tool (`skep-dev seed`, a binary of `skep-cli`), which lands the same
//! documents on a running claimed board as editions, citation links, second
//! versions and drafts. The repository's path and the pin are the callers'
//! — the suite reads its `SKEP_SEARCH_CORPUS`, the tool its `--repo` and
//! `--pin` — and this crate reads no environment variable of its own.
//!
//! **The repository read is the one handed in.** Every read goes through
//! `skep-git`, which starts git in the repository the caller named, whatever
//! the environment exports, and follows no replace ref, so a pin is the same
//! commit on every machine. A listing is the whole commit's from any folder
//! of the repository, and a file's name is the one git holds, never git's
//! quoted form of it. A name is text here: a commit that holds one that is not
//! UTF-8 is refused by that name ([`Error::Unreadable`]), never decoded to
//! another and never left out unsaid.
//!
//! THE RECORDS TIER ([`in_tier`]): every file tracked at the pin whose
//! basename is not `_context.*` and whose extension is not an image's or a
//! video's ([`MEDIA_EXTENSIONS`], compared case-insensitively) — the set the
//! index's ceiling was sized on (`search.md` §7.3: "the project's RECORDS
//! WITHOUT the generated `_context.*` bundles"; at the design repository's
//! `b17656e9`, 3,598 files and 93,075,924 bytes — two figures the budgets
//! suite asserts and this crate does not know).
//!
//! THE CUT, `cut-v1` ([`CUT_RULE`]), made deterministic so every run cuts
//! the same documents: the paragraph source is the tier's `.md` files in
//! `ls-tree` order, each split at BLANK LINES into paragraphs, trimmed, the
//! empty dropped, each paragraph capped at [`PARAGRAPH_CAP`] bytes on a
//! character boundary. Document `i` (from 0) has the TARGET `1 KiB × (1 +
//! 7·i mod 10)` — the ten sizes 1..10 KiB in a fixed cycle — and takes
//! paragraphs in order, joined by one blank line, until its size reaches the
//! target, or the next paragraph would carry it past [`CUT_MAX`]; so every
//! document holds between [`CUT_MIN`] and [`CUT_MAX`] bytes, and the first
//! `n` documents of a cut are the first `n` of every longer one (the 10³ cut
//! is the first thousand documents of the 10⁴ cut). A document is named
//! `cut-NNNNN`, from `cut-00001`.
//!
//! THE SUBTREE, `cut-v2` ([`CUT_RULE_SUBTREE`]): the same rule with the
//! paragraph source restricted to the tier's `.md` files under one path
//! ([`Corpus::under`]), `ls-tree` order kept — so a caller can cut the UX
//! designs or the client design into its first documents, where `cut-v1`'s
//! first thousand are the AUTH reviews. The rule's name follows the source:
//! the budgets suite keys its cache by the rule, so a cut over a subtree
//! never reads a cache cut over the whole tier, and the suite's own
//! documents never change.
//!
//! The cut comes in two shapes: [`Corpus::cut`], the documents alone —
//! [`Document`], a name and its bytes, the shape the budgets suite feeds —
//! and [`Corpus::cut_sourced`], each document with the PARAGRAPHS it was
//! joined from ([`Paragraph`]: the source file, the byte range, the heading
//! the paragraph opens where it is one), which the seeding tool reads to
//! anchor a citation's link, choose a version's paragraph and send a cited
//! section to the document holding it.
//!
//! Membership: `std` and `skep-git`, nothing else — no other crate of
//! skep's, no feature, no platform call, and no git started here. Every
//! `git` failure and every shortfall is an [`Error`] a caller renders;
//! nothing here panics on what a repository holds.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use skep_git::{Answer, Kind, Repository};

/// The cut's smallest document: 1 KiB.
pub const CUT_MIN: usize = 1 << 10;

/// The cut's largest document: 10 KiB.
pub const CUT_MAX: usize = 10 << 10;

/// A paragraph longer than this is cut here, on a character boundary.
pub const PARAGRAPH_CAP: usize = 8 << 10;

/// The cut rule's name over the whole tier — part of the budgets suite's
/// cache key, so a rule change never reads a cache cut under the old one.
pub const CUT_RULE: &str = "cut-v1";

/// The cut rule's name over a chosen subtree ([`Corpus::under`]): the same
/// rule, another paragraph source, another name.
pub const CUT_RULE_SUBTREE: &str = "cut-v2";

/// The image and video extensions the tier excludes (SR-1's exclusion list),
/// compared case-insensitively.
pub const MEDIA_EXTENSIONS: [&str; 8] =
    ["png", "jpg", "jpeg", "gif", "webp", "avif", "mp4", "webm"];

/// Whether a tracked path belongs to the records tier.
pub fn in_tier(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path);
    if basename.starts_with("_context.") {
        return false;
    }
    match basename.rsplit_once('.') {
        Some((_, ext)) => !MEDIA_EXTENSIONS.iter().any(|m| m.eq_ignore_ascii_case(ext)),
        None => true,
    }
}

/// Whether `path` lies under `subtree`: the subtree's own path, or any path
/// beneath it by whole components — `ux/a.md` is under `ux`, `uxx/a.md` is
/// not — a trailing slash on the subtree ignored, and the empty subtree
/// holding everything.
pub fn under_subtree(path: &str, subtree: &str) -> bool {
    let subtree = subtree.trim_end_matches('/');
    if subtree.is_empty() {
        return true;
    }
    path == subtree || path.strip_prefix(subtree).is_some_and(|rest| rest.starts_with('/'))
}

/// One document of the corpus: its name — a tier file's path, or `cut-NNNNN`
/// — and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// A tier file's path, or `cut-NNNNN` from `cut-00001`.
    pub name: String,
    /// The bytes at the pin, or the paragraphs joined by one blank line.
    pub bytes: Vec<u8>,
}

/// One tracked file of the records tier at the pin: its path and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The path from the repository's root, as git holds it.
    pub path: String,
    /// The blob's size in bytes.
    pub size: u64,
}

/// One paragraph as a cut document holds it: where it came from, where it
/// lies in the document's bytes, and the heading it opens where it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    /// The tier file the paragraph was read from.
    pub file: String,
    /// The paragraph's first byte in the document's bytes.
    pub offset: usize,
    /// The paragraph's length in bytes, as capped.
    pub len: usize,
    /// Where the paragraph's first line is a heading — it opens with `#` —
    /// the heading's text after the marks, trimmed; else none.
    pub heading: Option<String>,
}

/// A cut document with the paragraphs it was joined from, in order: the
/// bytes at each paragraph's range are its text, and two neighbours are
/// parted by one blank line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sourced {
    /// The document as [`Corpus::cut`] answers it.
    pub document: Document,
    /// Its paragraphs, in order.
    pub paragraphs: Vec<Paragraph>,
}

/// THE CUT WITH ITS SOURCES: the documents, each with its paragraphs, and
/// the paragraph source's files — the tier's `.md` files, or those under the
/// subtree — in `ls-tree` order, every one whether or not the cut reached it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// The documents, `cut-00001` first.
    pub documents: Vec<Sourced>,
    /// The paragraph source's files, in `ls-tree` order.
    pub sources: Vec<String>,
}

/// What the corpus could not do — a caller renders it; nothing is a panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `git` could not be run, or answered a failure: the command and what
    /// it said.
    Git {
        /// The command line, for the reader.
        command: String,
        /// Its stderr, or the spawn's error.
        said: String,
    },
    /// The pin names no commit of the repository.
    NoCommit {
        /// The repository's path.
        repo: PathBuf,
        /// The pin as given.
        pin: String,
    },
    /// A path asked for is not a blob at the pin.
    NotABlob {
        /// The path asked.
        path: String,
        /// What git answered for it: the header of another object, or that
        /// the object is missing.
        header: String,
    },
    /// The pin's listing holds a line the tier cannot take: one of another
    /// form, one with no size, as a gitlink has none, or one whose path is
    /// not UTF-8.
    Unreadable {
        /// The line, its path escaped where it is not UTF-8.
        line: String,
    },
    /// The paragraph source ran out before `wanted` documents were cut.
    Short {
        /// The documents the source yielded.
        cut: usize,
        /// The documents asked for.
        wanted: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Git { command, said } => write!(f, "`{command}` failed: {}", said.trim()),
            Error::NoCommit { repo, pin } => {
                write!(f, "{pin} is not a commit of the repository at {}", repo.display())
            }
            Error::NotABlob { path, header } => {
                write!(f, "`{path}` is not a blob at the pin: `{header}`")
            }
            Error::Unreadable { line } => {
                write!(f, "git ls-tree answered a line the reader cannot parse: `{line}`")
            }
            Error::Short { cut, wanted } => write!(
                f,
                "the paragraph source ran out at {cut} documents, short of the {wanted} asked"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// A git repository at one pinned commit, and the paragraph source the cut
/// reads — the whole tier, or one subtree of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corpus {
    repository: Repository,
    pin: String,
    subtree: Option<String>,
}

/// One paragraph of the source, before the cut places it.
struct Source {
    file: String,
    text: String,
    heading: Option<String>,
}

impl Corpus {
    /// Opens the repository at `repo`, to be read at `pin`.
    ///
    /// Both are judged now, and nothing else is read: the repository first
    /// (`git rev-parse --git-dir`), then the pin (`git cat-file -e
    /// <pin>^{commit}`).
    ///
    /// # Errors
    ///
    /// In the order judged:
    ///
    /// 1. [`Error::Git`] where `git` cannot be run, or will not read `repo`
    ///    as a repository — absent, no repository, or one git does not
    ///    trust — with what git said, its `safe.directory` advice included.
    /// 2. [`Error::NoCommit`] where the pin names no commit of it.
    pub fn open(repo: impl Into<PathBuf>, pin: &str) -> Result<Corpus, Error> {
        let repository = Repository::at(repo);
        repository.run(["rev-parse", "--git-dir"]).map_err(|e| refusal(e, None))?;
        match repository.run(["cat-file", "-e", &format!("{pin}^{{commit}}")]) {
            Ok(_) => Ok(Corpus { repository, pin: pin.to_string(), subtree: None }),
            Err(skep_git::Error::Failed { .. }) => {
                Err(Error::NoCommit { repo: repository.path().into(), pin: pin.to_string() })
            }
            Err(e) => Err(refusal(e, None)),
        }
    }

    /// The same repository and pin with the paragraph source restricted to
    /// the tier's `.md` files under `subtree` ([`under_subtree`]) — the cut
    /// then named [`CUT_RULE_SUBTREE`]. The tier itself is unchanged: a
    /// caller resolving a name against the repository's files still sees
    /// them all ([`Corpus::markdown`]).
    pub fn under(mut self, subtree: &str) -> Corpus {
        self.subtree = Some(subtree.trim_end_matches('/').to_string());
        self
    }

    /// The repository's path.
    pub fn repo(&self) -> &Path {
        self.repository.path()
    }

    /// The pin as given.
    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// The subtree the paragraph source is restricted to, where one is.
    pub fn subtree(&self) -> Option<&str> {
        self.subtree.as_deref()
    }

    /// The cut rule's name for this source: [`CUT_RULE`] over the whole
    /// tier, [`CUT_RULE_SUBTREE`] under a subtree.
    pub fn rule(&self) -> &'static str {
        if self.subtree.is_some() {
            CUT_RULE_SUBTREE
        } else {
            CUT_RULE
        }
    }

    /// The records tier's entries at the pin, in `ls-tree` order, with their
    /// sizes.
    ///
    /// # Errors
    ///
    /// - [`Error::Git`] where git fails.
    /// - [`Error::Unreadable`] at the first line of the pin's listing the
    ///   tier cannot take, whether or not its file would be in the tier.
    pub fn tier(&self) -> Result<Vec<Entry>, Error> {
        let listed = self.repository.listing_with_sizes(&self.pin).map_err(|e| refusal(e, None))?;
        let mut entries = Vec::new();
        for entry in listed {
            let (Some(size), Ok(path)) = (entry.size, std::str::from_utf8(&entry.path)) else {
                return Err(Error::Unreadable { line: line_of(&entry) });
            };
            if in_tier(path) {
                entries.push(Entry { path: path.to_string(), size });
            }
        }
        Ok(entries)
    }

    /// Every `.md` file of the tier at the pin, in `ls-tree` order — the
    /// whole tier's, whatever the subtree: the set a cited name is resolved
    /// against.
    pub fn markdown(&self) -> Result<Vec<String>, Error> {
        Ok(self.tier()?.into_iter().map(|e| e.path).filter(|p| p.ends_with(".md")).collect())
    }

    /// The paragraph source's files: the tier's `.md` files, under the
    /// subtree where one is set, in `ls-tree` order.
    pub fn sources(&self) -> Result<Vec<String>, Error> {
        let files = self.markdown()?;
        Ok(match &self.subtree {
            Some(subtree) => files.into_iter().filter(|p| under_subtree(p, subtree)).collect(),
            None => files,
        })
    }

    /// The bytes of `paths` at the pin, in order, through one `git cat-file
    /// --batch`.
    ///
    /// Each file is asked for by the id the pin's listing gives it, so a
    /// path is read whatever it holds, a line break included. A path the
    /// listing has no file at is asked for by its name, and what git answers
    /// is the refusal's.
    ///
    /// # Errors
    ///
    /// - [`Error::Git`] where git fails.
    /// - [`Error::NotABlob`] at the first path that is no file of the pin,
    ///   or whose object the repository lacks.
    pub fn blobs(&self, paths: &[String]) -> Result<Vec<Vec<u8>>, Error> {
        let listed = self.repository.listing(&self.pin).map_err(|e| refusal(e, None))?;
        let ids: HashMap<&[u8], &str> =
            listed.iter().map(|entry| (entry.path.as_slice(), entry.id.as_str())).collect();
        let asks: Vec<String> = paths
            .iter()
            .map(|path| match ids.get(path.as_bytes()) {
                Some(id) => id.to_string(),
                None => format!("{}:{path}", self.pin),
            })
            .collect();
        let mut blobs = Vec::with_capacity(paths.len());
        // A file of the pin is read whatever its size.
        let answers = self.repository.objects(&asks, u64::MAX).map_err(|e| refusal(e, None))?;
        for answer in answers {
            // One answer for each path, in order. Git may still fail once
            // the last is read, and that failure is no path's.
            let at = blobs.len();
            let header = match answer {
                Ok(Answer::Object(object)) if object.kind == Kind::Blob => {
                    blobs.push(object.bytes);
                    continue;
                }
                Ok(Answer::Object(object)) => {
                    format!("{} {} {}", object.id, object.kind, object.bytes.len())
                }
                Ok(Answer::TooLong { id, kind, size }) => format!("{id} {kind} {size}"),
                Ok(Answer::Missing { .. }) => format!("{} missing", asks[at]),
                Err(e) => return Err(refusal(e, paths.get(at))),
            };
            return Err(Error::NotABlob { path: paths[at].clone(), header });
        }
        Ok(blobs)
    }

    /// THE RECORDS TIER as it stands: each file one document, in `ls-tree`
    /// order, named by its path.
    pub fn records(&self) -> Result<Vec<Document>, Error> {
        let paths: Vec<String> = self.tier()?.into_iter().map(|e| e.path).collect();
        let blobs = self.blobs(&paths)?;
        Ok(paths.into_iter().zip(blobs).map(|(name, bytes)| Document { name, bytes }).collect())
    }

    /// THE PARAGRAPH SOURCE over `files`: each split at blank lines, trimmed,
    /// the empty dropped, each paragraph capped; a lossily decoded file is
    /// UTF-8 text by construction.
    fn paragraphs(&self, files: &[String]) -> Result<Vec<Source>, Error> {
        let mut out = Vec::new();
        for (file, blob) in files.iter().zip(self.blobs(files)?) {
            let text = String::from_utf8_lossy(&blob);
            let mut current = String::new();
            let mut flush = |current: &mut String| {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    let text = capped(trimmed);
                    let heading = heading_of(&text);
                    out.push(Source { file: file.clone(), text, heading });
                }
                current.clear();
            };
            for line in text.lines() {
                if line.trim().is_empty() {
                    flush(&mut current);
                } else {
                    if !current.is_empty() {
                        current.push('\n');
                    }
                    current.push_str(line);
                }
            }
            flush(&mut current);
        }
        Ok(out)
    }

    /// THE CUT WITH ITS SOURCES: the first `n` documents of the rule the
    /// crate doc states, each with the paragraphs it was joined from, and
    /// the source's files; [`Error::Short`] where the source yields fewer.
    pub fn cut_sourced(&self, n: usize) -> Result<Cut, Error> {
        let sources = self.sources()?;
        let paragraphs = self.paragraphs(&sources)?;
        let mut documents: Vec<Sourced> = Vec::with_capacity(n);
        let mut current = String::new();
        let mut taken: Vec<Paragraph> = Vec::new();
        let mut k = 0usize;
        let close =
            |documents: &mut Vec<Sourced>, current: &mut String, taken: &mut Vec<Paragraph>| {
                let bytes = std::mem::take(current).into_bytes();
                debug_assert!((CUT_MIN..=CUT_MAX).contains(&bytes.len()));
                let name = format!("cut-{:05}", documents.len() + 1);
                documents.push(Sourced {
                    document: Document { name, bytes },
                    paragraphs: std::mem::take(taken),
                });
            };
        while documents.len() < n && k < paragraphs.len() {
            let target = CUT_MIN * (1 + (7 * documents.len()) % 10);
            let paragraph = &paragraphs[k];
            let added =
                if current.is_empty() { paragraph.text.len() } else { 2 + paragraph.text.len() };
            if !current.is_empty() && current.len() + added > CUT_MAX {
                close(&mut documents, &mut current, &mut taken);
                continue;
            }
            if !current.is_empty() {
                current.push_str("\n\n");
            }
            taken.push(Paragraph {
                file: paragraph.file.clone(),
                offset: current.len(),
                len: paragraph.text.len(),
                heading: paragraph.heading.clone(),
            });
            current.push_str(&paragraph.text);
            k += 1;
            if current.len() >= target {
                close(&mut documents, &mut current, &mut taken);
            }
        }
        if documents.len() < n {
            return Err(Error::Short { cut: documents.len(), wanted: n });
        }
        Ok(Cut { documents, sources })
    }

    /// THE CUT: the first `n` documents of the rule the crate doc states —
    /// [`Corpus::cut_sourced`]'s documents alone.
    pub fn cut(&self, n: usize) -> Result<Vec<Document>, Error> {
        Ok(self.cut_sourced(n)?.documents.into_iter().map(|s| s.document).collect())
    }
}

/// Returns the corpus's own refusal for what `skep-git` could not do.
///
/// `path` is the file whose object was asked for, where one was: the refusal
/// names it, whatever git was asked by.
fn refusal(failed: skep_git::Error, path: Option<&String>) -> Error {
    use skep_git::Error as Failed;
    let named = |ask: String| path.cloned().unwrap_or(ask);
    match failed {
        Failed::NotRun { command, said } | Failed::Failed { command, said } => {
            Error::Git { command, said }
        }
        Failed::Unreadable { record } => Error::Unreadable { line: record },
        Failed::Header { ask, header } => Error::NotABlob { path: named(ask), header },
        Failed::LineBreak { ref ask } | Failed::CarriageReturn { ref ask } => {
            Error::NotABlob { path: named(ask.clone()), header: failed.to_string() }
        }
        Failed::Ended { command, ask } => {
            Error::Git { command, said: format!("the batch ended inside `{}`", named(ask)) }
        }
    }
}

/// Returns an entry as the line `ls-tree -l` prints for it.
///
/// The path is shown as it stands where it is UTF-8, else escaped, so the
/// line names the file either way.
fn line_of(entry: &skep_git::Entry) -> String {
    let size = entry.size.map_or_else(|| "-".to_string(), |size| size.to_string());
    let path = match std::str::from_utf8(&entry.path) {
        Ok(path) => path.to_string(),
        Err(_) => entry.path.escape_ascii().to_string(),
    };
    format!("{:06o} {} {} {size:>7}\t{path}", entry.mode, entry.kind, entry.id)
}

/// `text` cut to at most [`PARAGRAPH_CAP`] bytes on a character boundary.
fn capped(text: &str) -> String {
    if text.len() <= PARAGRAPH_CAP {
        return text.to_string();
    }
    let mut end = PARAGRAPH_CAP;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// The heading a paragraph opens, where its first line is one: the text
/// after the `#` marks, trimmed — `None` where the line is no heading, or
/// the marks stand alone.
fn heading_of(paragraph: &str) -> Option<String> {
    let line = paragraph.lines().next()?;
    if !line.starts_with('#') {
        return None;
    }
    let text = line.trim_start_matches('#').trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// The sum of the documents' bytes.
pub fn total_bytes(docs: &[Document]) -> u64 {
    docs.iter().map(|d| d.bytes.len() as u64).sum()
}

#[cfg(test)]
mod tests;
