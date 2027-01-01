//! The lines that an answer gives a person to type.
//!
//! **Each can be typed as it stands, from any folder**: a folder by its whole
//! path, a commit by its full id and never by a name that may move
//! (TREE-RECORD-1839), each word as a shell reads it back. A line holds what a
//! flag gave of the board, the key store and the principal, and what the
//! folder's own record gave; of a variable it holds nothing, since what a
//! variable says is the shell's and holds for the next line too. Where nothing
//! gave a board, as at a plan that asked none, the board is a word to be filled in
//! ([`A_BOARD`]).
//!
//! **A line for where no record of skep's stands holds all of it**
//! ([`Typed::with_no_record`], SOURCE-CLIENT-1787): in a folder whose record was taken
//! out, or in a copy without one, nothing else says which board and whose project it
//! is. Such a line may be typed long after, in another shell, so it names the board
//! and the person of the run that gave it, whatever told that run of them: under
//! another account it would not find the project, and make a second one.
//!
//! **A line for somebody else** names the board as they reach it, and nothing of the
//! settings of whom the answer is for ([`for_another`]).
//!
//! They are spelled here and nowhere else, so that the plan, the answer's words
//! and the next command of one run cannot differ. What a word may give away is
//! no matter of theirs: whoever prints one strikes the secrets out of it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::source::class::Rule;
use crate::sheet::{shell_path, shell_word};

/// What stands in a line for the board, where the run that gives it was told of none.
pub(super) const A_BOARD: &str = "<the board's address>";

/// Where a line's act goes, and by whose key: what stands behind each line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The board's origin, where a flag or the folder's record gave it.
    pub board: Option<String>,
    /// The folder of the key store, where a flag gave it.
    pub dir: Option<PathBuf>,
    /// The key's file, where a flag gave it.
    pub key: Option<PathBuf>,
    /// The principal, where a flag or the folder's record gave it.
    pub principal: Option<u64>,
    /// What else the run goes by.
    pub besides: Besides,
}

/// What a run goes by that neither a flag nor the folder's record gave: what a line
/// leaves out, but where it is to hold in another shell too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Besides {
    /// The board's origin, as a variable gave it.
    pub board: Option<String>,
    /// The folder of the key store, as a variable gave it.
    pub dir: Option<PathBuf>,
    /// The key's file, as a variable gave it.
    pub key: Option<PathBuf>,
    /// The principal, as a variable gave it.
    pub principal: Option<u64>,
    /// The principal that the run signed in as, whatever named it: the one that the key
    /// store holds, say. The library fills it in.
    pub signed_in: Option<u64>,
}

impl Settings {
    /// Returns the board alone, for a line that names nothing else.
    pub fn at_the_board(origin: impl ToString) -> Settings {
        Settings { board: Some(origin.to_string()), ..Settings::default() }
    }

    /// Returns their words, with a space ahead of each: with a board to be filled in
    /// where none is known.
    pub fn words(&self) -> String {
        let to_fill_in = (self.board.is_none() && self.besides.board.is_none()).then(|| format!(" --board {A_BOARD}"));
        to_fill_in.unwrap_or_default() + &self.known()
    }

    /// Returns the words of what is known alone, for a line that asks no board.
    fn known(&self) -> String {
        let Settings { board, dir, key, principal, .. } = self;
        let path = |flag: &str, path: &Option<PathBuf>| path.as_ref().map(|path| format!(" {flag} {}", shell_path(path)));
        let words = [board.as_ref().map(|board| format!(" --board {}", shell_word(board))), path("--dir", dir), path("--key", key), principal.map(|principal| format!(" --principal {principal}"))];
        words.into_iter().flatten().collect()
    }

    /// Returns the same with all that the run went by, so that they hold in any shell.
    pub fn whole(&self) -> Settings {
        let Besides { board, dir, key, principal, signed_in } = &self.besides;
        Settings {
            board: self.board.clone().or_else(|| board.clone()),
            dir: self.dir.clone().or_else(|| dir.clone()),
            key: self.key.clone().or_else(|| key.clone()),
            principal: self.principal.or(*principal).or(*signed_in),
            besides: self.besides.clone(),
        }
    }
}

/// Returns `act`, a line's words but its settings, as a line for somebody else, who
/// reaches the board at `reached_at`: none of whoever is given it has a part in it.
pub fn for_another(act: &str, reached_at: &str) -> String {
    format!("{act}{}", Settings::at_the_board(reached_at).words())
}

/// The options of an import, as a line gives them.
#[derive(Debug, Clone, Copy)]
pub struct Options<'o> {
    /// Whether the tree is published, or private.
    pub published: bool,
    /// What is left out and how a file is classed.
    pub rule: &'o Rule,
    /// What the tree is called, where the line says so.
    pub name: Option<&'o [u8]>,
    /// The branch that a published tree is to follow, where `--ref` names it. A look
    /// follows none, whatever its record says, and no line for one gives it.
    pub reference: Option<&'o [u8]>,
    /// The folder that the proof of a published import is made in, where the
    /// line names one.
    pub proof: Option<&'o Path>,
    /// Whether a folder is published as it stands, with what HEAD does not hold. No
    /// line for a look and none over a commit gives it.
    pub allow_dirty: bool,
}

impl Options<'_> {
    /// Returns their words, but the kind's, with a space ahead of each.
    fn words(&self) -> String {
        let dirty = (self.allow_dirty && self.published).then(|| " --allow-dirty".to_string());
        let exclude = self.rule.exclude().iter().map(|pattern| format!(" --exclude {}", word(pattern)));
        let per_byte = self.rule.per_byte().iter().map(|path| format!(" --per-byte {}", word(path)));
        let name = self.name.map(|name| format!(" --name {}", word(name)));
        let reference = self.reference.filter(|_| self.published).map(|reference| format!(" --ref {}", word(reference)));
        let proof = self.proof.map(|proof| format!(" --proof {}", shell_path(proof)));
        dirty.into_iter().chain(exclude).chain(per_byte).chain(name).chain(reference).chain(proof).collect()
    }
}

/// The lines of one run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Typed {
    /// The source: a folder's whole path, and the commit of a repository.
    at: PathBuf,
    commit: Option<String>,
    /// What stands in the commit's place, as it is to be read.
    revision: Option<String>,
    /// What stands in the folder's place so.
    words: Option<String>,
    /// What stands behind each.
    pub settings: Settings,
}

impl Typed {
    /// Returns the lines over the folder at `at`, or over the commit whose id
    /// is `commit` in the repository there.
    pub fn over(at: &Path, commit: Option<&str>, settings: Settings) -> Typed {
        Typed { at: at.to_path_buf(), commit: commit.map(str::to_string), revision: None, words: None, settings }
    }

    /// Returns the same lines over the commit whose id is `commit`.
    pub fn over_commit(&self, commit: &str) -> Typed {
        Typed { commit: Some(commit.to_string()), ..self.clone() }
    }

    /// Returns the same lines over what `words` name, given as they stand: a revision
    /// that a person puts in, or that moves.
    pub(super) fn over_revision(&self, words: &str) -> Typed {
        Typed { revision: Some(words.to_string()), ..self.clone() }
    }

    /// Returns the same lines over the folder at `at`, and no commit.
    pub(super) fn over_folder(&self, at: &Path) -> Typed {
        Typed { at: at.to_path_buf(), commit: None, revision: None, words: None, ..self.clone() }
    }

    /// Returns the same lines over the folder that `words` stand for, which a person
    /// puts in, and no commit.
    pub(super) fn over_words(&self, words: &str) -> Typed {
        Typed { words: Some(words.to_string()), commit: None, revision: None, ..self.clone() }
    }

    /// Returns the name of the folder that the lines are over.
    pub(super) fn name(&self) -> Vec<u8> {
        self.at.file_name().map_or_else(Vec::new, |name| name.as_bytes().to_vec())
    }

    /// Returns the same lines, each naming the board `origin`: for a folder whose record
    /// names none, or another.
    pub(super) fn on_board(&self, origin: &str) -> Typed {
        Typed { settings: Settings { board: Some(origin.to_string()), ..self.settings.clone() }, ..self.clone() }
    }

    /// Returns the same lines for a folder in which no record of skep's stands by the time
    /// that they are typed: each names the board and the person that this run went by,
    /// also where a variable or the key store alone told of them (SOURCE-CLIENT-1787).
    pub(super) fn with_no_record(&self) -> Typed {
        Typed { settings: self.settings.whole(), ..self.clone() }
    }

    /// Notes that the run dials the board at `origin`, where nothing said so to it but
    /// whoever called it.
    pub(super) fn dials(&mut self, origin: impl ToString) {
        if self.settings.board.is_none() {
            self.settings.besides.board.get_or_insert_with(|| origin.to_string());
        }
    }

    /// Notes that the run is signed in as `principal`.
    pub(super) fn signs_in_as(&mut self, principal: u64) {
        self.settings.besides.signed_in = Some(principal);
    }

    /// Returns the same lines as `principal`.
    pub fn as_principal(&self, principal: u64) -> Typed {
        Typed { settings: Settings { principal: Some(principal), ..self.settings.clone() }, ..self.clone() }
    }

    /// Returns an import's line of `words`, over the source.
    fn import(&self, words: &str) -> String {
        self.import_behind(words, &self.settings.words())
    }

    fn import_behind(&self, words: &str, settings: &str) -> String {
        let commit = self.revision.clone().or_else(|| self.commit.as_ref().map(|id| shell_word(id))).map_or_else(String::new, |named| format!(" --git {named}"));
        let at = self.words.clone().unwrap_or_else(|| shell_path(&self.at));
        format!("skep import {at}{commit}{words}{settings}")
    }

    /// Returns the line that makes an import of the source by `options`, or its
    /// plan alone where `plans`.
    pub fn makes(&self, options: Options<'_>, plans: bool) -> String {
        self.makes_without(options, plans, &[])
    }

    /// Returns the same with `more` patterns left out too.
    pub fn makes_without(&self, options: Options<'_>, plans: bool, more: &[Vec<u8>]) -> String {
        let kind = if options.published { " --published" } else { " --private" };
        let options = Options { allow_dirty: options.allow_dirty && self.commit.is_none() && self.revision.is_none(), ..options };
        let more: String = more.iter().map(|pattern| format!(" --exclude {}", word(pattern))).collect();
        // A plan is made with no board too.
        let settings = if plans { self.settings.known() } else { self.settings.words() };
        self.import_behind(&format!("{kind}{}{}{more}", if plans { " --dry-run" } else { "" }, options.words()), &settings)
    }

    /// Returns the line that goes on with the stopped import of the source: it
    /// gives no option, since the record has them (TREE-RECORD-1426).
    pub fn goes_on(&self) -> String {
        self.import(" --continue")
    }

    /// Returns the line that goes on with it under the options that a line
    /// gave.
    pub fn goes_on_by(&self, options: Options<'_>) -> String {
        self.import(&format!(" --continue{}", options.words()))
    }

    /// Returns the line that gives up the stopped import of the source.
    pub fn gives_up(&self) -> String {
        self.import(" --abandon")
    }

    /// Returns the line that gives up `tree`, by its address.
    pub fn gives_up_tree(&self, tree: &str) -> String {
        format!("skep import --abandon --tree {}{}", shell_word(tree), self.settings.words())
    }

    /// Returns the same line with the address to be filled in, for an import whose tree
    /// is not made yet.
    pub(super) fn gives_up_a_tree(&self) -> String {
        format!("skep import --abandon --tree <address>{}", self.settings.words())
    }

    /// Returns the line that brings the source into the tree that stands there.
    pub fn into_the_tree(&self) -> String {
        self.import("")
    }

    /// Returns the line that makes a look of the folder at `at`, by its own
    /// record's board.
    pub fn looks_at(&self, at: &Path) -> String {
        format!("skep import {} --private{}", shell_path(at), self.settings.words())
    }

    /// Returns the line that lists the account's trees. The list goes by the
    /// folder it is typed in, so what a variable gave of the board and the person is
    /// spelled too: in the folder of another tree the variables would else not hold.
    pub fn trees(&self) -> String {
        let besides = &self.settings.besides;
        let spelled = Settings { board: self.settings.board.clone().or_else(|| besides.board.clone()), principal: self.settings.principal.or(besides.principal), ..self.settings.clone() };
        format!("skep trees{}", spelled.words())
    }

    /// Returns the lines that list the account's grants and that end the one of them whose
    /// address a person fills in.
    pub(super) fn grants(&self) -> [String; 2] {
        ["--list", "--revoke <the grant>"].map(|act| format!("skep share {act}{}", self.settings.words()))
    }

    /// Returns the line by which an owner lets a value pass that stands in `what`, of
    /// the commit `commit` where it is one's. `another` is where the owner reaches the
    /// board, where they are not whom these lines are for: to another the line names that,
    /// and no key store that is not theirs.
    pub fn allows(&self, what: &str, commit: Option<&str>, another: Option<&str>) -> String {
        let commit = commit.map_or_else(String::new, |commit| format!(" --git {}", shell_word(commit)));
        let act = format!("skep allow {}{commit}", shell_word(what));
        another.map_or_else(|| format!("{act}{}", self.settings.words()), |at| for_another(&act, at))
    }

    /// Returns the line that makes the home of `account`, whose principal is `principal`
    /// where that is known: the act takes both off its line and neither from a store.
    pub fn binds(&self, account: &str, principal: Option<u64>) -> String {
        let settings = Settings { principal: principal.or(self.settings.principal), ..self.settings.clone() };
        format!("skep bind --account {}{}", shell_word(account), settings.words())
    }

    /// Returns the line that claims the board, or finishes a claim of it: a claim
    /// reads the store, and neither a key's file nor a principal of an account that
    /// stands.
    pub fn claims(&self) -> String {
        let Settings { board, dir, besides, .. } = self.settings.clone();
        format!("skep claim{}", Settings { board, dir, besides, ..Settings::default() }.words())
    }

    /// Returns the line that makes a key in the store that a claim reads.
    pub(super) fn makes_a_key(&self) -> String {
        format!("skep keygen{}", Settings { dir: self.settings.dir.clone(), ..Settings::default() }.known())
    }

    /// Returns the line that exports `tree` into a new folder, which a person names, at the
    /// state that `which`, the words of the line that was typed, names.
    pub(super) fn exports_anew(&self, tree: &str, which: &str) -> String {
        format!("skep export {} <a new folder>{which}{}", shell_word(tree), self.settings.words())
    }

    /// Returns the same line with the tree to be filled in too, `which` saying what it is.
    pub(super) fn exports_one_anew(&self, which: &str) -> String {
        format!("skep export <{which}> <a new folder>{}", self.settings.words())
    }

    /// Returns the line that brings the folder that it is typed in, whose record names its
    /// tree, to the state `at`.
    pub(super) fn exports_here(&self, at: &str) -> String {
        format!("skep export --at {}{}", shell_word(at), self.settings.words())
    }

    /// Returns the line that brings the folder that it is typed in into the change at
    /// `change`.
    pub fn exports_change(&self, change: &str) -> String {
        format!("skep export --change {}{}", shell_word(change), self.settings.words())
    }

    /// Returns the line that shows what keeps the change at `change`, of the project
    /// `tree`, from being whole.
    pub fn mends(&self, change: &str, tree: &str) -> String {
        format!("skep change mend --change {} --tree {}{}", shell_word(change), shell_word(tree), self.settings.words())
    }

    /// Returns the line that moves the change at `change`, of the project `tree`, to that
    /// project's current state.
    pub fn moves(&self, change: &str, tree: &str) -> String {
        format!("skep change update --change {} --tree {}{}", shell_word(change), shell_word(tree), self.settings.words())
    }

    /// Returns what stands behind each line.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Returns the line that begins a change in the project's folder, its title to be
    /// filled in.
    pub fn begins_a_change(&self) -> String {
        format!("skep change new --hidden -m <title>{}", self.settings.words())
    }

    /// Returns the line that edits the file at `path`, as a shell takes it, in the
    /// change `change`, or with `None` in that of the folder that it is typed in; the words
    /// are to be filled in.
    pub fn edits(&self, path: &str, change: Option<&str>) -> String {
        let change = change.map_or_else(String::new, |change| format!(" --change {change}"));
        format!("skep edit-text {path}{change} --old <words> --new <words>{}", self.settings.words())
    }

    /// Returns the line that brings the new file at `path`, as a shell takes it, into the
    /// change `change`.
    pub fn brings_in(&self, path: &str, change: &str) -> String {
        format!("skep import {path} --change {change}{}", self.settings.words())
    }

    /// Returns the line that hands the change `change` in, its summary to be filled in.
    pub fn hands_in(&self, change: &str) -> String {
        format!("skep seal -m <summary> --change {change}{}", self.settings.words())
    }

    /// Returns the line that exports `tree` into the folder at `into`, at the
    /// snapshot `at` where one is named.
    pub fn exports(&self, tree: &str, into: &Path, at: Option<&str>) -> String {
        let at = at.map_or_else(String::new, |at| format!(" --at {}", shell_word(at)));
        format!("skep export {} {}{at}{}", shell_word(tree), shell_path(into), self.settings.words())
    }
}

/// Returns `bytes` as one word of a shell's line.
fn word(bytes: &[u8]) -> String {
    shell_path(Path::new(OsStr::from_bytes(bytes)))
}

/// Returns the `--exclude` pattern that takes `path` and nothing else: from the
/// top of what is read, with each character that a pattern gives a sense to as
/// itself. `folder` where it is a folder with all beneath it.
///
/// A line break, and a carriage return at the end, stand in no pattern, so each
/// goes as `?`, which takes any one character.
pub(super) fn pattern_of(path: &[u8], folder: bool) -> Vec<u8> {
    let mut pattern = vec![b'/'];
    let last = path.len().saturating_sub(1);
    for (k, &byte) in path.iter().enumerate() {
        match byte {
            b'\n' => pattern.push(b'?'),
            b'\r' if k == last && !folder => pattern.push(b'?'),
            b'*' | b'?' | b'[' | b']' | b'\\' => pattern.extend([b'\\', byte]),
            b' ' | b'\t' if k == last && !folder => pattern.extend([b'\\', byte]),
            _ => pattern.push(byte),
        }
    }
    if folder {
        pattern.push(b'/');
    }
    pattern
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::source::ignore::Patterns;

    fn rule(exclude: &[&str], per_byte: &[&str]) -> Rule {
        let bytes = |texts: &[&str]| texts.iter().map(|text| text.as_bytes().to_vec()).collect();
        Rule::new(bytes(exclude), bytes(per_byte), 80).expect("a rule")
    }

    fn settings() -> Settings {
        Settings { board: Some("http://127.0.0.1:4000".into()), dir: Some("/keys of mine".into()), key: None, principal: Some(3), ..Settings::default() }
    }

    /// Each line names all that it needs: the folder by its whole path, the
    /// commit by its id, and what a flag gave.
    #[test]
    fn each_line_holds_what_it_needs_to_be_typed_anywhere() {
        const BEHIND: &str = "--board http://127.0.0.1:4000 --dir '/keys of mine' --principal 3";
        let of_folder = Typed::over(Path::new("/it's here"), None, settings());
        let rule = rule(&["*.log", "a b"], &["c.bin"]);
        let options = Options { published: false, rule: &rule, name: Some(b"x y"), reference: None, proof: None, allow_dirty: false };
        assert_eq!(of_folder.makes(options, false), format!(r"skep import '/it'\''s here' --private --exclude '*.log' --exclude 'a b' --per-byte c.bin --name 'x y' {BEHIND}"));
        assert_eq!(of_folder.goes_on(), format!(r"skep import '/it'\''s here' --continue {BEHIND}"));
        assert_eq!(of_folder.gives_up_tree("1.1.0.7.0.4"), format!("skep import --abandon --tree 1.1.0.7.0.4 {BEHIND}"));
        assert_eq!(of_folder.trees(), format!("skep trees {BEHIND}"));
        assert_eq!(of_folder.claims(), "skep claim --board http://127.0.0.1:4000 --dir '/keys of mine'", "a claim makes its own principal");
        assert_eq!(of_folder.makes_a_key(), "skep keygen --dir '/keys of mine'", "in the store that the claim reads");
        assert_eq!(of_folder.allows("a b", None, None), format!("skep allow 'a b' {BEHIND}"));
        assert_eq!(of_folder.allows("a", Some("abc123"), Some("http://10.0.0.7:4000")), "skep allow a --git abc123 --board http://10.0.0.7:4000", "no key store of another's, and the board where they reach it");
        let besides = Besides { board: Some("http://127.0.0.1:5000".into()), ..Besides::default() };
        let of_commit = Typed::over(Path::new("/r"), Some("abc123"), Settings { besides, ..Settings::default() });
        let follows = Options { published: true, rule: &Rule::default(), name: None, reference: Some(b"refs/heads/a b"), proof: Some(Path::new("/disk")), allow_dirty: true };
        assert_eq!(of_commit.makes(follows, false), "skep import /r --git abc123 --published --ref 'refs/heads/a b' --proof /disk", "a commit is as it is");
        assert_eq!(of_commit.over_folder(Path::new("/r")).makes(Options { reference: None, ..follows }, true), "skep import /r --published --dry-run --allow-dirty --proof /disk");
        assert_eq!(of_commit.over_words("<the copy>").makes(Options { reference: None, proof: None, allow_dirty: false, ..follows }, false), "skep import <the copy> --published");
        let look = Options { published: false, proof: None, ..follows };
        assert_eq!(of_commit.makes(look, false), "skep import /r --git abc123 --private", "a look follows no branch");
        assert_eq!(of_commit.over_folder(Path::new("/r")).makes(look, false), "skep import /r --private", "and takes a folder as it stands anyway");
        assert_eq!(of_commit.gives_up(), "skep import /r --git abc123 --abandon");
        assert_eq!(of_commit.as_principal(9).goes_on(), "skep import /r --git abc123 --continue --principal 9");
        assert_eq!(of_commit.exports("1.1.0.7.0.4", Path::new("/new"), None), "skep export 1.1.0.7.0.4 /new");
    }

    /// What a variable gave is spelled where a line goes by the folder it is typed in,
    /// and where no record of skep's will stand by then: there the key store is named too,
    /// and the person that the run signed in as, whatever told of them. In no other line
    /// is it.
    #[test]
    fn a_line_for_where_no_record_stands_holds_all_that_the_run_went_by() {
        let besides = Besides { board: Some("http://127.0.0.1:5000".into()), dir: Some("/away/keys".into()), key: None, principal: Some(4), signed_in: Some(4) };
        let of_a_shell = Typed::over(Path::new("/p"), None, Settings { besides, ..Settings::default() });
        assert_eq!(of_a_shell.trees(), "skep trees --board http://127.0.0.1:5000 --principal 4");
        assert_eq!(of_a_shell.goes_on(), "skep import /p --continue");
        assert_eq!(of_a_shell.with_no_record().over_words(".").into_the_tree(), "skep import . --board http://127.0.0.1:5000 --dir /away/keys --principal 4");
        // The key store's one account is named as well: it may hold two by then.
        let mut by_the_store = Typed::over(Path::new("/p"), None, Settings::at_the_board("http://127.0.0.1:4000"));
        by_the_store.signs_in_as(1);
        assert_eq!(by_the_store.with_no_record().over_words("<the copy>").goes_on(), "skep import <the copy> --continue --board http://127.0.0.1:4000 --principal 1");
        assert_eq!(by_the_store.goes_on(), "skep import /p --continue --board http://127.0.0.1:4000");
    }

    /// A run that was told of no board gives lines in which the board alone is to be filled
    /// in; a plan is made with none, and its line has none.
    #[test]
    fn a_run_with_no_board_leaves_that_word_to_be_filled_in() {
        let mut none = Typed::over(Path::new("/p"), None, Settings { principal: Some(3), ..Settings::default() });
        let options = Options { published: true, rule: &Rule::default(), name: None, reference: None, proof: None, allow_dirty: false };
        assert_eq!(none.makes(options, false), "skep import /p --published --board <the board's address> --principal 3");
        assert_eq!(none.makes(options, true), "skep import /p --published --dry-run --principal 3");
        assert_eq!(none.gives_up_a_tree(), "skep import --abandon --tree <address> --board <the board's address> --principal 3");
        assert_eq!(none.grants(), ["skep share --list --board <the board's address> --principal 3", "skep share --revoke <the grant> --board <the board's address> --principal 3"]);
        none.dials("http://127.0.0.1:4000");
        assert_eq!(none.makes(options, false), "skep import /p --published --principal 3", "whoever called the library dials one");
    }

    /// The pattern made of a path takes that path, whatever stands in it, and
    /// none that only looks like it.
    #[test]
    fn a_pattern_made_of_a_path_takes_that_path_alone() {
        for path in ["a.bin", "d/a.bin", "#a", "!a", "a*", "a[b]c", r"a\b", "a ", "a\t", "a\nb", "a\r", "d /b", " a"] {
            let pattern = pattern_of(path.as_bytes(), false);
            let patterns = Patterns::given(&[pattern.clone()]).unwrap_or_else(|fault| panic!("{path:?}: {fault}"));
            assert!(patterns.deciding(path.as_bytes(), false).is_some(), "{path:?} by {}", pattern.escape_ascii());
            // A line break is written as `?`, which another character fits.
            let near: &[&str] = if path.contains(['\n', '\r']) { &[] } else { &["axb", "ab"] };
            for other in [format!("x/{path}"), format!("{path}x")].into_iter().chain(near.iter().map(ToString::to_string)) {
                assert!(patterns.deciding(other.as_bytes(), false).is_none(), "{other:?} by {}", pattern.escape_ascii());
            }
        }
        let folder = Patterns::given(&[pattern_of(b"d/pics", true)]).expect("a pattern");
        assert!(folder.deciding(b"d/pics", true).is_some() && folder.deciding(b"pics", true).is_none());
    }
}
