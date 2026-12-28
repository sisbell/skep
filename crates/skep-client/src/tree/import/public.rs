//! What of a published import is public, and what stays in a private draft: said
//! wherever a run ends, and before a continue or a giving up.
//!
//! **A word is said to be public as soon as it is**, whether or not its project has
//! a state: whoever stops a run to keep words in would else take the stop for what
//! keeps them in (TREE-RECORD-1457). First goes out what the record says of the
//! project, with the names of all its files, and then the files' words, in the
//! order of their paths; so one path says how far they are out.
//!
//! **Of a write with no answer it is said that it is not known**, by what it was to
//! make: a part of the record, a page, or the project's place on the list.

use serde_json::{json, Value};

use super::ask::Makes;
use crate::tree::plan::editions::{PathWords, Words};
use crate::tree::plan::said::{files as several_files, sentence, who_reads};
use crate::tree::source::{Content, Entry};

/// What stands of a published import, as far as a run knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Public {
    /// Whether this is of an import that publishes.
    pub(super) publishes: bool,
    /// How many positions of the record are public.
    pub words: u64,
    /// How many it will have; 0 where that is not known.
    pub of: u64,
    /// How many files have all their words public.
    pub files: u64,
    /// How many files and symlinks the project has.
    pub of_files: u64,
    /// The last path whose words are all public.
    pub upto: Option<String>,
    /// The path whose words are public in part.
    pub part_of: Option<String>,
    /// Whether the names of all the files are public.
    pub names: bool,
    /// How many files have their page.
    pub pages: u64,
    /// How many positions of the record stand in the draft and are not public.
    pub staged: u64,
    /// The staging draft, where one was made or found.
    pub draft: Option<String>,
    /// Whether the board trusts the machine that it runs on, by which it is said who
    /// can read a draft.
    pub(super) trusts_its_machine: Option<bool>,
}

impl Public {
    /// Notes that a record is public as far as its position `extent`: `words` says
    /// where the words of each of `entries` stand in it, and `told` gives the path of
    /// one as it is told.
    pub(super) fn reaches(&mut self, entries: &[Entry], words: &Words, extent: u64, told: &dyn Fn(usize) -> String) {
        self.of_files = entries.len() as u64;
        (self.words, self.of) = (extent, words.positions);
        let named = words.entries.iter().filter_map(|entry| if let PathWords::Here(at) = &entry.path { Some(at.end) } else { None }).max().unwrap_or(0);
        self.names = extent > named;
        // An empty file has no words of its own, and a symlink's stand by the names.
        let is_file = |k: &usize| matches!(entries[*k].content, Content::File { .. }) && !words.entries[*k].content.is_empty();
        let out: Vec<usize> = (0..entries.len()).filter(is_file).filter(|k| words.entries[*k].content.end <= extent).collect();
        self.files = if extent >= words.positions { self.of_files } else { out.len() as u64 };
        self.upto = out.last().map(|k| told(*k));
        self.part_of = (0..entries.len()).filter(is_file).find(|k| words.entries[*k].content.start < extent && extent < words.entries[*k].content.end).map(told);
    }

    /// Returns whether any word of the project is public.
    pub(super) fn has_words(&self) -> bool {
        self.words > 0
    }

    /// Says what is public of the project whose tree is `tree`, `listed` where it is
    /// on its account's list; `unanswered` is what a write with no answer was to make.
    pub(super) fn said(&self, tree: Option<&str>, listed: bool, record: Option<&str>, unanswered: Option<Makes>) -> Vec<String> {
        let mut said = Vec::new();
        match (tree, self.has_words()) {
            (None, _) if unanswered == Some(Makes::PublicPage) => said.push("Whether an empty page went out is not known, since the write that makes it has no answer. No word of the project is public.".to_string()),
            (None, _) => said.push("Nothing was published.".to_string()),
            (Some(tree), false) => {
                let page = match (listed, unanswered) {
                    (true, _) => format!("An empty page is public, {tree}, and is listed as a project of yours."),
                    (false, Some(Makes::Listing)) => format!("An empty page is public, {tree}. Whether it is listed as a project of yours is not known: the write that lists it has no answer."),
                    (false, _) => format!("An empty page is public, {tree}, which is on no list."),
                };
                said.push(match unanswered {
                    Some(Makes::Part) => format!("{page} Whether the first words of the project are public too is not known, since the write that publishes them has no answer: what the record says of the project, with the names of its files, and the first of their words."),
                    _ => format!("{page} No word of the project is public."),
                });
            }
            (Some(tree), true) => {
                let record = record.unwrap_or("its record");
                let whole = self.of > 0 && self.words >= self.of;
                let words = match (&self.upto, &self.part_of, whole) {
                    (_, _, true) => "the names of all its files and all their words".to_string(),
                    // Nothing that was read says how far the names go.
                    _ if self.of == 0 => "and as many of its words as had gone out, the names of its files first".to_string(),
                    (_, _, false) if !self.names => "some of the names of its files, and none of their words".to_string(),
                    (None, None, _) => "the names of all its files, and none of their words".to_string(),
                    (upto, part, _) => {
                        let upto = upto.as_ref().map_or_else(|| "the names of all its files".to_string(), |path| format!("the names of all its files, and the words of each up to and with {path}, in the order of their paths"));
                        upto + &part.as_ref().map_or_else(String::new, |path| format!(", and a part of {path}"))
                    }
                };
                said.push(format!("Public for good, of the project {tree}: what its record {record} says of it, {words}. That is {}.", if self.of == 0 { format!("{} positions", self.words) } else { format!("{} of {} positions", self.words, self.of) }));
                if unanswered == Some(Makes::Part) {
                    said.push("Whether the next part of its words is public too is not known, since the write that publishes it has no answer.".to_string());
                }
                if self.pages > 0 {
                    let files = if self.of_files == 0 { several_files(self.pages) } else { format!("{} of {}", self.pages, several_files(self.of_files)) };
                    said.push(format!("{files} {} a page.", if self.pages == 1 { "has" } else { "have" }));
                }
                if unanswered == Some(Makes::File) {
                    said.push("Whether one page more stands is not known, since the write that makes it has no answer. It shows words that are public already.".to_string());
                }
            }
        }
        said.extend(self.stays_private(unanswered));
        said
    }

    /// Says what stays in the private draft for good, and who can read it.
    pub(super) fn stays_private(&self, unanswered: Option<Makes>) -> Option<String> {
        let draft = self.draft.as_ref()?;
        let words = match (self.staged, unanswered) {
            (0, Some(Makes::Words)) => "whether it holds words of the project that are not public is not known, since the write that puts them there has no answer".to_string(),
            (0, _) => return None,
            (n, _) => format!("it holds {n} positions of the project's words that are not public"),
        };
        Some(format!("The draft {draft} stays on this board for good, private: {words}. {}", sentence(&format!("{} can read it", who_reads(self.trusts_its_machine)))))
    }

    /// Returns it as the document has it.
    pub(super) fn value(&self) -> Value {
        json!({
            "positions": self.words,
            "of": self.of,
            "files": self.files,
            "of_files": self.of_files,
            "upto": self.upto,
            "part_of": self.part_of,
            "names": self.names,
            "pages": self.pages,
            "staged": self.staged,
            "draft": self.draft,
        })
    }
}
