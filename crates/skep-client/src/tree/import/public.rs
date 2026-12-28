//! What of a published import is public, and what stays in a private draft: said
//! wherever a run ends, and before a continue or a giving up.
//!
//! **A word is said to be public as soon as it is**, whether or not its project has
//! a state: whoever stops a run to keep words in would else take the stop for what
//! keeps them in (TREE-RECORD-1457). First goes out what the record says of the
//! project, with the names of all its files, and then the files' words, in the
//! order of their paths; so one path says how far they are out.
//!
//! **What was not read is said to be not read**, and never to be nothing. A run knows
//! what it made itself; of what an earlier run of the same import left it knows what
//! it has read off the board, and until then nothing at all ([`Stands`]). So a count
//! that was not read is none, in the words and in the document, and "nothing was
//! published" stands only where the account's projects were read, those that it gave
//! up among them, and none of this commit is there. And a project that a run met, and
//! did not make, is never told as a page of this run's: a folder can be another one's,
//! which stands whole and public.
//!
//! **Of a write with no answer it is said that it is not known**, by what it was to
//! make: a part of the record, a page, or the project's place on the list.

use serde_json::{json, Value};

use super::ask::Makes;
use crate::tree::plan::editions::{PathWords, Words};
use crate::tree::plan::said::{files as several_files, sentence, who_reads};
use crate::tree::source::{Content, Entry};

/// Which kind of import an answer is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Of {
    /// One that makes a private look.
    #[default]
    ALook,
    /// One that publishes.
    AProject,
    /// A continue or a giving up, whose line does not say which, until the tree that
    /// it is of was read.
    NotRead,
}

/// What a run knows to stand on the board of the project that its line means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Stands {
    /// Whether an earlier run of this import left anything was not read.
    #[default]
    NotRead,
    /// None that an earlier run left: whatever stands this run made.
    OfThisRun,
    /// None of this import that is known: the folder is of a published project which it is
    /// not of, or is not known to be.
    Another,
    /// One whose import stopped, and that has words: how far they go is known once
    /// it was read.
    Stopped,
    /// One that has its state.
    Whole,
    /// One that was given up: what stays of it is said, and not counted.
    GivenUp,
}

/// What stands of a published import, as far as a run knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Public {
    pub(super) import: Of,
    pub(super) stands: Stands,
    /// How many positions of the record are public; `None` where that was not read,
    /// as each of these is.
    pub words: Option<u64>,
    /// How many it will have.
    pub of: Option<u64>,
    /// How many files have all their words public.
    pub files: Option<u64>,
    /// How many files and symlinks the project has.
    pub of_files: Option<u64>,
    /// The last path whose words are all public.
    pub upto: Option<String>,
    /// The path whose words are public in part.
    pub part_of: Option<String>,
    /// Whether the names of all the files are public.
    pub names: Option<bool>,
    /// How many pages of its files stand.
    pub pages: Option<u64>,
    /// How many files are to have one: a symlink has none.
    pub of_pages: Option<u64>,
    /// How many positions stand in the draft and are not public, the list of what was
    /// taken of a folder among them.
    pub staged: Option<u64>,
    /// Whether those were counted off the draft, words of another hand among them.
    counted: bool,
    /// How many positions at the draft's beginning are the list of what was taken of a
    /// folder: none of a commit's.
    pub(super) lists: u64,
    /// The staging draft, where one was made or found.
    pub draft: Option<String>,
    /// The empty pages that are listed as projects and that an earlier run of this
    /// import may have left.
    left: Vec<String>,
    /// Whether no other project of this commit is known: none that was given up or taken
    /// off the list, whose words are public still.
    pub(super) alone: bool,
    /// Whether this run made the project's page: until then a tree that the answer names
    /// is one that it met, and says nothing of what this import made public.
    pub(super) made: bool,
    /// Whether the run's own words say already all that is public.
    pub(super) told: bool,
    /// Whether the board trusts the machine that it runs on, by which it is said who
    /// can read a draft.
    pub(super) trusts_its_machine: Option<bool>,
}

impl Public {
    /// Returns whether this is of an import that publishes.
    pub(super) fn publishes(&self) -> bool {
        self.import == Of::AProject
    }

    /// Returns whether a program is told of it: also where whose tree the line is of was
    /// not read.
    pub(super) fn is_told(&self) -> bool {
        self.import != Of::ALook
    }

    /// Returns what a run made anew under another session knows: of what this is, and
    /// nothing that was read.
    pub(super) fn anew(&self) -> Public {
        Public { import: self.import, trusts_its_machine: self.trusts_its_machine, ..Public::default() }
    }

    /// Notes that no project of an earlier run stands: what is public from here on
    /// this run makes public. `left` are the empty pages that are listed.
    pub(super) fn begins(&mut self, left: Vec<String>) {
        self.stands = Stands::OfThisRun;
        (self.words, self.pages, self.staged) = (Some(0), Some(0), Some(0));
        self.left = left;
    }

    /// Notes that a project of this commit stands whole: how far its words go was not
    /// counted, and is no zero.
    pub(super) fn is_whole(&mut self) {
        *self = Public { import: Of::AProject, stands: Stands::Whole, ..self.anew() };
    }

    /// Notes that the folder is of a published project which this import is not of, or is
    /// not known to be: that one is public, and nothing of it is this run's or was counted.
    pub(super) fn is_anothers(&mut self) {
        *self = Public { stands: Stands::Another, ..self.anew() };
    }

    /// Notes that all that is known of a project that was given up is said already, and
    /// nothing of it counted.
    pub(super) fn was_given_up(&mut self) {
        *self = Public { import: Of::AProject, stands: Stands::GivenUp, told: true, ..self.anew() };
    }

    /// Returns whether an empty page is listed that an earlier run may have left.
    pub(super) fn left_a_page(&self) -> bool {
        !self.left.is_empty()
    }

    /// Notes that a project of an earlier run stands whose import stopped, before its
    /// first word where it is `empty`. How far it came is still to be read.
    pub(super) fn stopped(&mut self, empty: bool) {
        *self = Public { import: Of::AProject, stands: Stands::Stopped, ..self.anew() };
        if empty {
            (self.words, self.pages, self.staged) = (Some(0), Some(0), Some(0));
        }
    }

    /// Notes how many positions of the record are public, read off the board alone.
    pub(super) fn has_come(&mut self, extent: u64) {
        self.words = Some(extent);
    }

    /// Notes the staging draft that was read, and how many positions of its own it
    /// holds that are not public.
    pub(super) fn holds(&mut self, draft: Option<String>, own: u64) {
        (self.draft, self.staged, self.counted) = (draft, Some(own), true);
    }

    /// Notes the staging draft of this run, and how many positions of the record it
    /// has there that are not public, beside the list ahead of them.
    pub(super) fn stages(&mut self, draft: &str, width: u64) {
        (self.draft, self.staged, self.counted) = (Some(draft.to_string()), Some(width + self.lists), false);
    }

    /// Returns whether all that is said of what is public was read.
    pub(super) fn is_read(&self) -> bool {
        match self.stands {
            Stands::NotRead => false,
            Stands::Stopped => self.words.is_some() && self.pages.is_some() && self.staged.is_some(),
            Stands::OfThisRun | Stands::Another | Stands::Whole | Stands::GivenUp => true,
        }
    }

    /// Notes that a record is public as far as its position `extent`: `words` says
    /// where the words of each of `entries` stand in it, and `told` gives the path of
    /// one as it is told.
    pub(super) fn reaches(&mut self, entries: &[Entry], words: &Words, extent: u64, told: &dyn Fn(usize) -> String) {
        self.of_files = Some(entries.len() as u64);
        self.of_pages = Some(entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).count() as u64);
        (self.words, self.of) = (Some(extent), Some(words.positions));
        let named = words.entries.iter().filter_map(|entry| if let PathWords::Here(at) = &entry.path { Some(at.end) } else { None }).max().unwrap_or(0);
        self.names = Some(extent > named);
        // An empty file has no words of its own, and a symlink's stand by the names.
        let is_file = |k: &usize| matches!(entries[*k].content, Content::File { .. }) && !words.entries[*k].content.is_empty();
        let out: Vec<usize> = (0..entries.len()).filter(is_file).filter(|k| words.entries[*k].content.end <= extent).collect();
        self.files = if extent >= words.positions { self.of_files } else { Some(out.len() as u64) };
        self.upto = out.last().map(|k| told(*k));
        self.part_of = (0..entries.len()).filter(is_file).find(|k| words.entries[*k].content.start < extent && extent < words.entries[*k].content.end).map(told);
    }

    /// Returns whether any word of the project is public.
    pub(super) fn has_words(&self) -> bool {
        match self.words {
            Some(words) => words > 0,
            // It has its title, which went out with its first words.
            None => self.stands == Stands::Stopped,
        }
    }

    /// Says what is public of the project whose tree is `tree`, `listed` where it is
    /// on its account's list; `unanswered` is what a write with no answer was to make.
    pub(super) fn said(&self, tree: Option<&str>, listed: bool, record: Option<&str>, unanswered: Option<Makes>) -> Vec<String> {
        let mut said = match (self.stands, tree) {
            (Stands::NotRead, _) => vec![THIS_RUN.to_string(), NOT_READ.to_string()],
            (Stands::Whole, tree) => vec![format!("The project {} is whole, and is public for good.", tree.unwrap_or_default())],
            (Stands::Another, Some(tree)) => vec![THIS_RUN.to_string(), format!("The project {tree}, which this folder is of, is public for good.")],
            (_, None) => self.before_a_page(unanswered),
            (Stands::OfThisRun, _) if !self.made => self.before_a_page(unanswered),
            (_, Some(tree)) if self.has_words() => self.words_said(tree, record, unanswered),
            (_, Some(tree)) => vec![empty_page(tree, listed, unanswered)],
        };
        said.extend(self.stays_private(unanswered));
        said
    }

    /// Says what is public where this run has made no page.
    fn before_a_page(&self, unanswered: Option<Makes>) -> Vec<String> {
        let mut said = vec![match (unanswered, self.left.is_empty()) {
            (Some(Makes::PublicPage), _) => "Whether an empty page went out is not known, since the write that makes it has no answer. No word of the project is public.".to_string(),
            (_, true) if self.alone => NOTHING.to_string(),
            _ => THIS_RUN.to_string(),
        }];
        said.extend(self.left.iter().map(|page| format!("An empty page is public, {page}, and is listed as a project of yours: an earlier run of this import may have left it.")));
        said
    }

    /// Says how far the words of the project are public, and how many pages stand.
    fn words_said(&self, tree: &str, record: Option<&str>, unanswered: Option<Makes>) -> Vec<String> {
        let says = format!("Public for good, of the project {tree}: what its record {} says of it", record.unwrap_or("that its title leads from"));
        let Some(words) = self.words else {
            return vec![format!("{says}, the names of its files, and their words as far as they had gone out, in the order of their paths. How far that is, how many of its files have a page, and what stays in its private draft, was not read.")];
        };
        let whole = self.of.is_some_and(|of| words >= of);
        let upto = match (&self.upto, &self.part_of) {
            _ if whole => "the names of all its files and all their words".to_string(),
            // Nothing that was read says where the names end.
            _ if self.of.is_none() => "the names of its files first, and then their words, as far as they had gone out".to_string(),
            _ if self.names != Some(true) => "some of the names of its files, and none of their words".to_string(),
            (None, None) => "the names of all its files, and none of their words".to_string(),
            (upto, part) => {
                let upto = upto.as_ref().map_or_else(|| "the names of all its files".to_string(), |path| format!("the names of all its files, and the words of each up to and with {path}, in the order of their paths"));
                upto + &part.as_ref().map_or_else(String::new, |path| format!(", and a part of {path}"))
            }
        };
        let of = self.of.map_or_else(String::new, |of| format!(" of {of}"));
        let mut said = vec![format!("{says}, {upto}. That is {words}{of} positions.")];
        if unanswered == Some(Makes::Part) {
            said.push("Whether the next part of its words is public too is not known, since the write that publishes it has no answer.".to_string());
        }
        said.extend(match (self.pages, self.of_pages) {
            (None, _) => Some("How many of its files have a page was not read.".to_string()),
            (Some(0), _) => None,
            (Some(1), None) => Some("1 page of its files stands.".to_string()),
            (Some(pages), None) => Some(format!("{pages} pages of its files stand.")),
            (Some(pages), Some(of)) => Some(self.made_again().unwrap_or_else(|| format!("{pages} of {} {} a page.", several_files(of), if pages == 1 { "has" } else { "have" }))),
        });
        if unanswered == Some(Makes::File) {
            said.push("Whether one page more stands is not known, since the write that makes it has no answer. It shows words that are public already.".to_string());
        }
        if self.staged.is_none() {
            said.push("What stays in its private draft was not read.".to_string());
        }
        said
    }

    /// Says that more pages stand than the project has files, where that is so: runs at
    /// work side by side each make what they do not find yet.
    pub(super) fn made_again(&self) -> Option<String> {
        let (pages, of) = self.pages.zip(self.of_pages).filter(|(pages, of)| pages > of)?;
        Some(format!("{pages} pages stand for its {}: runs side by side made some of them more than once, and each shows words that are public already.", several_files(of)))
    }

    /// Says what stays in the private draft for good, and who can read it.
    pub(super) fn stays_private(&self, unanswered: Option<Makes>) -> Option<String> {
        let draft = self.draft.as_ref()?;
        const LIST: &str = "the list of the folder's files, each by its path, its size and a fingerprint";
        let words = match (self.staged?.saturating_sub(self.lists), unanswered) {
            (0, Some(Makes::Words)) => "whether it holds words of the project that are not public is not known, since the write that puts them there has no answer".to_string(),
            (0, _) if self.lists > 0 => format!("it holds {LIST}, and none of their words"),
            (0, _) => return None,
            (n, Some(Makes::Part)) => format!("it holds {n} positions of the project's words, and whether they are public by now is not known, since the write that publishes them has no answer"),
            (n, _) if self.lists > 0 => format!("it holds {LIST}, and {n} positions{} that are not public", if self.counted { "" } else { " of the project's words" }),
            (n, _) if self.counted => format!("it holds {n} positions that are not public"),
            (n, _) => format!("it holds {n} positions of the project's words that are not public"),
        };
        Some(format!("The draft {draft} stays on this board for good, private: {words}. {}", sentence(&format!("{} can read it", who_reads(self.trusts_its_machine)))))
    }

    /// Returns it as the document has it, a null for what was not read. Until a page of
    /// the project stands none are counted where another project of this commit may
    /// stand, which was given up: this run has read of none how far it came.
    pub(super) fn value(&self) -> Value {
        let counted = self.made || self.alone || self.stands != Stands::OfThisRun;
        json!({
            "positions": self.words.filter(|_| counted),
            "of": self.of,
            "files": self.files,
            "of_files": self.of_files,
            "upto": self.upto,
            "part_of": self.part_of,
            "names": self.names,
            "pages": self.pages.filter(|_| counted),
            "of_pages": self.of_pages,
            "staged": self.staged,
            "draft": self.draft,
            "draft_lists_the_folder": self.lists > 0,
        })
    }
}

/// What is said where nothing at all is public.
pub(super) const NOTHING: &str = "Nothing was published.";

/// What is said where something may be that this run did not make.
pub(super) const THIS_RUN: &str = "This run published nothing.";

/// What is said where the account's projects were not read.
pub(super) const NOT_READ: &str = "Whether anything is public of an earlier run of this import was not read.";

/// Says that the project is one empty page.
fn empty_page(tree: &str, listed: bool, unanswered: Option<Makes>) -> String {
    let page = match (listed, unanswered) {
        (true, _) => format!("An empty page is public, {tree}, and is listed as a project of yours."),
        (false, Some(Makes::Listing)) => format!("An empty page is public, {tree}. Whether it is listed as a project of yours is not known: the write that lists it has no answer."),
        (false, _) => format!("An empty page is public, {tree}, which is on no list."),
    };
    match unanswered {
        Some(Makes::Part) => format!("{page} Whether the first words of the project are public too is not known, since the write that publishes them has no answer: what the record says of the project, with the names of its files, and the first of their words."),
        _ => format!("{page} No word of the project is public."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "1.0.1.0.65";
    const RECORD: &str = "1.0.1.0.66";

    /// A stopped project of 7 files and a symlink, of which that much was read.
    fn stopped(words: Option<u64>, of: Option<u64>, pages: Option<u64>, staged: Option<u64>) -> Public {
        let mut public = Public::default();
        public.stopped(false);
        let of_pages = of.map(|_| 7);
        Public { words, of, pages, of_pages, staged, names: of.map(|_| true), draft: staged.map(|_| "1.0.1.0.64".to_string()), ..public }
    }

    fn said(public: &Public, unanswered: Option<Makes>) -> String {
        public.said(Some(TREE), true, Some(RECORD), unanswered).join(" ")
    }

    /// WHAT WAS NOT READ IS SAID TO BE NOT READ, thing by thing, and is none in the
    /// document. None of it is ever said to be nothing, and none to be counted.
    #[test]
    fn what_was_not_read_is_never_said_to_be_nothing() {
        for (public, tells, not_read) in [
            (Public::default(), "This run published nothing.", "Whether anything is public of an earlier run of this import was not read."),
            (stopped(None, None, None, None), "the names of its files, and their words as far as they had gone out", "How far that is, how many of its files have a page, and what stays in its private draft, was not read."),
            (stopped(Some(148), None, None, None), "That is 148 positions.", "How many of its files have a page was not read."),
            (stopped(Some(148), None, Some(3), None), "3 pages of its files stand.", "What stays in its private draft was not read."),
        ] {
            let said = said(&public, None);
            assert!(said.contains(tells) && said.contains(not_read), "{said}");
            for untrue in [NOTHING, "No word of the project is public", "empty page"] {
                assert!(!said.contains(untrue), "`{untrue}` of {said}");
            }
            let value = public.value();
            assert!(value["staged"].is_null() && value["positions"].as_u64() == public.words && value["pages"].as_u64() == public.pages, "{value}");
        }
    }

    /// Each number stands beside what it is one of: a symlink has no page, and more pages
    /// than files are runs that worked side by side.
    #[test]
    fn the_pages_are_told_beside_the_files_that_have_one() {
        let of = |pages| said(&stopped(Some(148), Some(148), Some(pages), Some(0)), None);
        assert!(of(7).contains("the names of all its files and all their words. That is 148 of 148 positions. 7 of 7 files have a page."), "{}", of(7));
        assert!(of(1).contains("1 of 7 files has a page."), "{}", of(1));
        assert!(of(19).contains("19 pages stand for its 7 files: runs side by side made some of them more than once"), "{}", of(19));
        assert!(!of(0).contains("a page"), "{}", of(0));
    }

    /// What the draft holds that is not public is told by its number, and of a write with
    /// no answer that it is not known.
    #[test]
    fn what_stays_in_the_draft_is_what_is_not_public() {
        let of = |staged, unanswered| said(&stopped(Some(60), Some(148), Some(0), Some(staged)), unanswered);
        assert!(!of(0, None).contains("The draft"), "it holds none: {}", of(0, None));
        assert!(of(88, None).contains("private: it holds 88 positions of the project's words that are not public."), "{}", of(88, None));
        let lost = of(60, Some(Makes::Part));
        assert!(lost.contains("it holds 60 positions of the project's words, and whether they are public by now is not known") && !lost.contains("that are not public"), "{lost}");
        assert!(of(0, Some(Makes::Words)).contains("whether it holds words of the project that are not public is not known"), "{}", of(0, Some(Makes::Words)));
    }

    /// Where the projects were read and none is there, nothing is public; and an empty
    /// page that is listed may be of an earlier run.
    #[test]
    fn nothing_is_said_where_nothing_is() {
        let mut public = Public::default();
        public.begins(Vec::new());
        assert_eq!(public.said(None, false, None, None), [THIS_RUN], "one that was given up is on no list");
        assert!(public.value()["positions"].is_null());
        // A tree that the run met, and did not make, is no empty page of this import's.
        assert_eq!(public.said(Some(TREE), false, None, None), [THIS_RUN]);
        let made = Public { made: true, ..public.clone() };
        assert!(made.value()["positions"] == json!(0) && said(&made, None).contains("An empty page is public"), "{}", said(&made, None));
        let mut anothers = public.clone();
        anothers.is_anothers();
        assert!(said(&anothers, None).contains("The project 1.0.1.0.65, which this folder is of, is public for good."), "{}", said(&anothers, None));
        assert!(["positions", "pages", "staged"].iter().all(|count| anothers.value()[*count].is_null()), "{}", anothers.value());
        public.alone = true;
        assert_eq!(public.said(None, false, None, None), [NOTHING]);
        assert_eq!(public.value()["positions"], json!(0));
        public.begins(vec![TREE.to_string()]);
        let said = public.said(None, false, None, None).join(" ");
        assert!(said.contains(TREE) && said.contains("an earlier run of this import may have left it") && !said.contains(NOTHING), "{said}");
        public.stopped(true);
        assert_eq!(public.said(Some(TREE), true, None, None), [format!("An empty page is public, {TREE}, and is listed as a project of yours. No word of the project is public.")]);
        public.stands = Stands::Whole;
        assert_eq!(public.said(Some(TREE), true, None, None), [format!("The project {TREE} is whole, and is public for good.")]);
    }
}
