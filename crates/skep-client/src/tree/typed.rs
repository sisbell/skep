//! The lines that an answer gives a person to type.
//!
//! **Each can be typed as it stands, from any folder**: a folder by its whole
//! path, a commit by its full id and never by a name that may move
//! (TREE-RECORD-1839), each word as a shell reads it back. A line holds what a
//! flag gave of the board, the key store and the principal, and what the
//! folder's own record gave; of a variable it holds nothing, since what a
//! variable says is the shell's and holds for the next line too.
//!
//! They are spelled here and nowhere else, so that the plan, the answer's words
//! and the next command of one run cannot differ. What a word may give away is
//! no matter of theirs: whoever prints one strikes the secrets out of it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::source::class::Rule;
use crate::sheet::{shell_path, shell_word};

/// Where a line's act goes, and by whose key: what stands behind each line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The board's origin, where a flag or the folder's record gave it.
    pub board: Option<String>,
    /// The folder of the key store.
    pub dir: Option<PathBuf>,
    /// The key's file.
    pub key: Option<PathBuf>,
    /// The principal.
    pub principal: Option<u64>,
    /// The board and the principal, where a variable gave them. A line that
    /// goes by the folder it is typed in spells these too: in the folder of
    /// another look the variables would else not hold.
    pub by_variable: (Option<String>, Option<u64>),
}

impl Settings {
    /// Returns their words, with a space ahead of each.
    fn words(&self) -> String {
        let Settings { board, dir, key, principal, .. } = self;
        let path = |flag: &str, path: &Option<PathBuf>| path.as_ref().map(|path| format!(" {flag} {}", shell_path(path)));
        let words = [board.as_ref().map(|board| format!(" --board {}", shell_word(board))), path("--dir", dir), path("--key", key), principal.map(|principal| format!(" --principal {principal}"))];
        words.into_iter().flatten().collect()
    }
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

    /// Returns the same lines as `principal`.
    pub fn as_principal(&self, principal: u64) -> Typed {
        Typed { settings: Settings { principal: Some(principal), ..self.settings.clone() }, ..self.clone() }
    }

    /// Returns an import's line of `words`, over the source.
    fn import(&self, words: &str) -> String {
        let commit = self.revision.clone().or_else(|| self.commit.as_ref().map(|id| shell_word(id))).map_or_else(String::new, |named| format!(" --git {named}"));
        let at = self.words.clone().unwrap_or_else(|| shell_path(&self.at));
        format!("skep import {at}{commit}{words}{}", self.settings.words())
    }

    /// Returns the line that makes an import of the source by `options`, or its
    /// plan alone where `plans`.
    pub fn makes(&self, options: Options<'_>, plans: bool) -> String {
        let kind = if options.published { " --published" } else { " --private" };
        let options = Options { allow_dirty: options.allow_dirty && self.commit.is_none() && self.revision.is_none(), ..options };
        self.import(&format!("{kind}{}{}", if plans { " --dry-run" } else { "" }, options.words()))
    }

    /// Returns the same with `more` patterns left out too.
    pub fn makes_without(&self, options: Options<'_>, plans: bool, more: &[Vec<u8>]) -> String {
        let kind = if options.published { " --published" } else { " --private" };
        let options = Options { allow_dirty: options.allow_dirty && self.commit.is_none() && self.revision.is_none(), ..options };
        let more: String = more.iter().map(|pattern| format!(" --exclude {}", word(pattern))).collect();
        self.import(&format!("{kind}{}{}{more}", if plans { " --dry-run" } else { "" }, options.words()))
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
    /// folder it is typed in, so what a variable gave is spelled too.
    pub fn trees(&self) -> String {
        let Settings { board, principal, by_variable, .. } = self.settings.clone();
        let spelled = Settings { board: board.or(by_variable.0), principal: principal.or(by_variable.1), ..self.settings.clone() };
        format!("skep trees{}", spelled.words())
    }

    /// Returns the line by which an owner lets a value pass that stands in `what`, of
    /// the commit `commit` where it is one's; `own` where the owner is whom these lines
    /// are for. To another it names the board, and no key store that is not theirs.
    pub fn allows(&self, what: &str, commit: Option<&str>, own: bool) -> String {
        let settings = if own { self.settings.clone() } else { Settings { board: self.settings.board.clone(), ..Settings::default() } };
        let commit = commit.map_or_else(String::new, |commit| format!(" --git {}", shell_word(commit)));
        format!("skep allow {}{commit}{}", shell_word(what), settings.words())
    }

    /// Returns the line by which somebody else writes out `tree`, into a new folder of
    /// theirs: called what the tree is, or `folder`. It names the board alone, since
    /// whoever types it has none of the settings of whom these lines are for.
    pub(super) fn exports_for_another(&self, tree: &str, folder: Option<&str>) -> String {
        let folder = folder.map_or_else(String::new, |folder| format!(" {}", shell_word(folder)));
        format!("skep export {}{folder}{}", shell_word(tree), Settings { board: self.settings.board.clone(), ..Settings::default() }.words())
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
        let Settings { board, dir, .. } = self.settings.clone();
        format!("skep claim{}", Settings { board, dir, ..Settings::default() }.words())
    }

    /// Returns the line that exports `tree` into a new folder, which a person names.
    pub(super) fn exports_anew(&self, tree: &str) -> String {
        format!("skep export {} <a new folder>{}", shell_word(tree), self.settings.words())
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
        assert_eq!(of_folder.allows("a b", None, true), format!("skep allow 'a b' {BEHIND}"));
        assert_eq!(of_folder.allows("a", Some("abc123"), false), "skep allow a --git abc123 --board http://127.0.0.1:4000", "no key store of another's");
        // What a variable gave is spelled where a line goes by the folder it is
        // typed in, and nowhere else.
        let by_variable = Settings { by_variable: (Some("http://127.0.0.1:5000".into()), Some(4)), ..Settings::default() };
        let of_a_shell = Typed::over(Path::new("/p"), None, by_variable);
        assert_eq!(of_a_shell.trees(), "skep trees --board http://127.0.0.1:5000 --principal 4");
        assert_eq!(of_a_shell.goes_on(), "skep import /p --continue");
        let of_commit = Typed::over(Path::new("/r"), Some("abc123"), Settings::default());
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
