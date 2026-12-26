//! The check for secrets, run on the person's own machine before an act that
//! publishes sends anything.
//!
//! Whatever is published is public for good, so what an act would make public
//! for the first time is looked through before its first public write
//! (PUB-2831), and at a match nothing of it goes out (PUB-2832). The check
//! judges by plain code and by a short list of kinds it can be sure of
//! ([`kinds`]). It takes no board and opens no socket: nothing it reads leaves
//! the machine to be judged (PUB-2976).
//!
//! **An answer is a value that only the check makes** (`PATTERNS.md`, SP-41).
//! [`look`] gives an [`Answer`] where nothing stops the act, or a [`Stopped`]
//! where something does, and the frame of a publication takes what comes of
//! comparing an answer with the words that frame sends ([`Judged`]). So no
//! publication is built that was not judged, and none whose words, their
//! order or what stands beside them have changed since (PUB-2840, PUB-2920).
//!
//! **What is judged.** New words as they will stand together with the old words
//! around them (`crate::publication::around`), in two looks:
//!
//! 1. The lines that new words stand on, each whole, by the whole list: a
//!    secret typed over part of a line could go unseen in the new words alone
//!    (PUB-2843). Words that are all new are judged so from end to end.
//! 2. All that was read around them, for the kinds that run over more than one
//!    line (`over_lines`): the body of a private key set under an opening line
//!    that is public already is met (PUB-2831).
//!
//! The second only adds to the first. A match counts where a new word is a part
//! of it, and one that lies in public words alone stops nothing. A new cell is
//! no text: the file it names is what readers are served, so its file is
//! judged, and a cell whose file was not handed in is refused (PUB-2928).
//! Beside those an act's own secrets are compared exactly ([`own_keys`]).
//!
//! **What is told** (PUB-2836, PUB-2847): every match at once, by its kind and
//! its place; what the check could not judge, and what it did not look into;
//! the list it judged by; and what can be done. Never the value, a fingerprint
//! of it, or how its kind is recognized. The words stand here once, and each
//! surface says them in its own frame (`PATTERNS.md`, SP-10).
//!
//! **What goes by unseen**, beside a secret of a kind that is not on the list,
//! and one split in two or written in another code, such as a private key in
//! .NET's XML, in a JWK or, with no opening line before it, in base64 once more:
//!
//! - a private key in lines shorter than 40 characters, or with no opening line
//!   before it, or put more than some 4,000 characters below an opening line
//!   that is public already. In a file, which the list alone is asked of, also one in lines
//!   shorter than 60 characters, or whose body begins more than 300 characters
//!   after the opening line. A key file of PuTTY's is known by a file's first
//!   bytes; in a page it is met as a private key, under an opening line alone;
//! - a private key that does not begin as one, by its first bytes or by the
//!   header right above it, and is put among old words: under the closing line
//!   of a template, where there is no closing line, or with more than 300
//!   characters between the opening line and it, long runs not counted;
//! - one new line of a key whose other lines are old: the last, shorter than 40
//!   characters, where no closing line follows or the key does not begin as
//!   one; one that stands more than 80 characters after the line before it,
//!   where the same is so; and one more than 65,536 characters into the key;
//! - a secret parted by a passage that the board withholds or by a value that
//!   is no text. The passage is named in the answer ([`Unlooked`]), but no
//!   surface says so where nothing stops the act;
//! - one that old words alone make up: what stood between them was taken out,
//!   they were moved, or a merge brought two halves together;
//! - a token that something runs into, where its form asks for a word's edge,
//!   but for the `x`s or noughts that are left of a placeholder behind it.
//!   Before the token such a rest hides it too, right behind the form's opening
//!   as well, and so does any rest one of OpenAI's project keys. A token without
//!   its opening typed right against a filler that is public already is none of
//!   that filler's words, and is not met either;
//! - a key file of skep's with more than some thousand characters of white
//!   space in it;
//! - what a board that lies keeps back: where it withholds a published page of
//!   another document that is quoted beside new words, that is let stand; and
//!   words that another hand writes over in the draft while it is published,
//!   since the neighbours of new words are read there.
//!
//! So where nothing was found the check says which kinds it looked for, and
//! never that there is no secret (PUB-2838).
//!
//! **What is stopped and is no secret**, since it cannot be told from one or
//! may hide one:
//!
//! - in words that are all new, a file, and the lines of new words: a run of 60
//!   letters and digits within 300 characters after the opening line of a
//!   private key, be it a public key, a certificate, a hash or a path;
//! - among old words: such a run put between the opening and the closing line of
//!   a template, and an edit between the first line of a public sample key and
//!   its closing line;
//! - a filler that is not plain: of two characters, with a word right against
//!   it, or as the password in an address; and the address that posts to
//!   Microsoft Teams with the name of a tenant in it;
//! - text in base64, or any other, that has a token's form by chance: of pieces
//!   of 10 KB of a compiled program some one in a hundred.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::ops::Range;

use serde_json::Value;
use skep_address::Address;
use skep_cell::{classify, Cell, Class};

use crate::board::Token;
use crate::publication::{Ispan, Piece};

mod filler;
pub mod kinds;
pub(crate) mod over_lines;
pub mod own_keys;
#[cfg(test)]
pub(crate) mod tests;

pub use kinds::{Kind, LIST, LOOKED_FOR};
#[cfg(any(feature = "tree", test))]
pub(crate) use own_keys::NO_SECRETS;
pub use own_keys::{Own, OwnSecrets, UnreadKey};

use kinds::{line_breaks, Failed, Found, Scan, Secret};

/// The version of the program that judges, said beside the list's name.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where a match stands.
///
/// It spells no secret: a thing whose own name holds the match is told by
/// what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In a draft.
    Draft {
        /// The draft.
        draft: Address,
        /// The line, where the board said it.
        line: Option<u64>,
        /// The position of the first value of the match that the draft holds,
        /// where it is known.
        position: Option<u64>,
    },
    /// In a file of a project.
    File {
        /// The file's path, as it is shown.
        path: String,
        /// The line, where the match stands on one and not in the name.
        line: Option<u64>,
        /// The commit the file was read from, where it was.
        commit: Option<String>,
    },
    /// In a text of the caller's.
    Text {
        /// What the text is, in words.
        what: String,
        /// The line.
        line: u64,
    },
    /// In a thing with no lines, by what it is.
    Thing(String),
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Draft { draft, line, position } => {
                write!(f, "draft {draft}")?;
                line.map_or(Ok(()), |line| write!(f, ", line {line}"))?;
                position.map_or(Ok(()), |position| write!(f, ", position {position}"))
            }
            Place::File { path, line, commit } => {
                f.write_str(path)?;
                line.map_or(Ok(()), |line| write!(f, ", line {line}"))?;
                commit.as_ref().map_or(Ok(()), |commit| write!(f, ", at commit {commit}"))
            }
            Place::Text { what, line } => write!(f, "{what}, line {line}"),
            Place::Thing(what) => f.write_str(what),
        }
    }
}

/// A secret that was found: its kind, its place, and its exact bytes, which
/// print as none of themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Its kind.
    pub kind: Kind,
    /// Its place.
    pub place: Place,
    secret: Secret,
}

impl Match {
    pub(crate) fn of(found: Found, place: Place) -> Match {
        Match { kind: found.kind, place, secret: found.secret }
    }

    /// Returns the match of a thing that is known by its name alone, and whose
    /// name is no secret.
    #[cfg(feature = "tree")]
    pub(crate) fn by_its_name(kind: Kind, place: Place) -> Match {
        Match { kind, place, secret: Secret::default() }
    }

    /// Returns the bytes of a value that a name holds, for whoever says that
    /// name to strike them out of it.
    #[cfg(feature = "tree")]
    pub(crate) fn in_a_name(&self) -> Option<&[u8]> {
        matches!(self.place, Place::Thing(_)).then(|| self.secret.bytes())
    }
}

/// The kind and the place, as every surface tells a match.
impl fmt::Display for Match {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.place, self.kind.told())
    }
}

/// A thing the check was to read and could not judge.
///
/// It stops an act as a match does (PUB-2837), and is told without a word of
/// what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unjudged {
    /// The check itself failed on a text, whose place this is.
    Failed(Place),
    /// A cell names a stored file that the check was not handed.
    File {
        /// Where the cell stands.
        place: Place,
        /// The cell.
        cell: Cell,
    },
    /// A value names the kind of a cell and reads as no cell of it.
    Cell(Place),
    /// A key file of this machine's that could not be read.
    Key(UnreadKey),
}

impl Unjudged {
    /// Returns the place, where what was not judged stands in one.
    pub fn place(&self) -> Option<&Place> {
        match self {
            Unjudged::Failed(place) | Unjudged::File { place, .. } | Unjudged::Cell(place) => Some(place),
            Unjudged::Key(_) => None,
        }
    }

    fn place_mut(&mut self) -> Option<&mut Place> {
        match self {
            Unjudged::Failed(place) | Unjudged::File { place, .. } | Unjudged::Cell(place) => Some(place),
            Unjudged::Key(_) => None,
        }
    }
}

/// What was not judged, and why; a key file by its name alone, where that is
/// no secret.
impl fmt::Display for Unjudged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unjudged::Failed(place) => write!(f, "{place}: the check failed on this text"),
            Unjudged::File { place, cell } => write!(
                f,
                "{place}: a stored file that skep was not handed and so has not looked through, {}:{} of {} bytes",
                skep_cell::DESIGNATION,
                crate::hex::encode(&cell.hash),
                cell.size
            ),
            Unjudged::Cell(place) => write!(f, "{place}: a value that names a stored file in a form this skep does not know"),
            Unjudged::Key(key) => write!(f, "{key}; skep compares what goes out with every key this machine holds, the ones not in use too, and could not with this one"),
        }
    }
}

/// A thing the check did not look into, which stops no act.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unlooked {
    /// Words near new ones, on their line or close past it, in a document that
    /// the board does not let the publisher read.
    Withheld(Address),
    /// A file that is no text, by its path as it is shown. Its bytes were
    /// looked through as they stand, and nothing packed in it was (PUB-2850).
    Packed(String),
}

impl fmt::Display for Unlooked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unlooked::Withheld(document) => write!(f, "words of document {document} near new ones, which the board does not let you read; the act makes none of them public"),
            Unlooked::Packed(path) => write!(f, "{path}: it is not text, so its bytes were looked through as they stand and nothing that is packed in it was"),
        }
    }
}

/// Whether a line said to a person may hold a path of this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paths {
    /// It may: the reader is at this machine's terminal.
    Told,
    /// It may not: the words go into an answer or a log.
    Kept,
}

/// What stopped an act: the matches, and what the check could not judge.
///
/// Nothing of the act was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// Every match, in the order they stand in.
    pub matches: Vec<Match>,
    /// What could not be judged.
    pub unjudged: Vec<Unjudged>,
    /// What was not looked into.
    pub unlooked: Vec<Unlooked>,
}

/// What an agent does first at a match, ahead of any act (PUB-2952).
///
/// It is said to every reader: at the command nothing shows whether a person
/// or an agent ran it.
pub const AGENT_FIRST: &str = "an agent first reports this to the person who answers for it — each kind and place above and nothing else of the secret, and that it has not gone out; which of the acts below to take is that person's to say";

/// Says that no value can be let through (PUB-2834).
pub const NONE_LET_BY: &str = "skep has no way yet to let one such value through";

impl Stopped {
    /// Returns what can be done, in the order to do it (PUB-2848).
    ///
    /// A secret is made useless before it is taken out, since it still stands
    /// in the draft's past.
    pub fn acts(&self) -> Vec<String> {
        self.acts_by("take the secret out of what is to be published; what is taken out still stands in the draft's past, so do this after it is useless")
    }

    /// Returns the same for files of a project, which an import would bring in:
    /// what is taken out of them still stands in the commits that held it.
    #[cfg(feature = "tree")]
    pub(crate) fn acts_on_files(&self) -> Vec<String> {
        self.acts_by("take the secret out of the files, or leave the file out with `--exclude`; a commit that held it holds it still, so do this after it is useless")
    }

    fn acts_by(&self, take_out: &str) -> Vec<String> {
        let is = |kind: Kind| self.matches.iter().any(|one| one.kind == kind);
        let own = is(Kind::OwnKey) || is(Kind::KeyFile);
        let issued = self.matches.iter().any(|one| !matches!(one.kind, Kind::OwnKey | Kind::KeyFile | Kind::OwnSession));
        let mut acts = Vec::new();
        if issued {
            acts.push("make the secret useless where it was issued: revoke it there, or change it".to_string());
        }
        if own {
            acts.push("retire the key of skep's, and enroll a new one first where it is the account's only key".to_string());
        }
        if is(Kind::OwnSession) {
            acts.push("end that session, which makes its token useless".to_string());
        }
        if !self.matches.is_empty() {
            acts.push(take_out.to_string());
        }
        if self.unjudged.iter().any(|one| matches!(one, Unjudged::File { .. })) {
            acts.push("leave the cell of the file that was not looked through out of what is published".to_string());
        }
        if self.unjudged.iter().any(|one| matches!(one, Unjudged::Failed(_) | Unjudged::Cell(_))) {
            acts.push("leave what could not be judged out of what is published".to_string());
        }
        for key in self.unread_keys() {
            acts.push(format!("for {}: {}", key.told().trim_end_matches(','), key.way_on()));
        }
        acts
    }

    fn unread_keys(&self) -> impl Iterator<Item = &UnreadKey> {
        self.unjudged.iter().filter_map(|one| if let Unjudged::Key(key) = one { Some(key) } else { None })
    }

    /// Returns the whole of what is told, a line each: that nothing was
    /// published, every match, what could not be judged, what was not looked
    /// into, the list, and what can be done.
    pub fn lines(&self, paths: Paths) -> Vec<String> {
        let found = match self.matches.len() {
            0 => "nothing was published: there is something the check for secrets could not judge".to_string(),
            1 => "nothing was published: the check for secrets found one in it".to_string(),
            n => format!("nothing was published: the check for secrets found {n} in it"),
        };
        let mut lines = vec![found];
        lines.extend(self.matches.iter().map(|one| format!("  {one}")));
        lines.extend(self.unjudged.iter().map(|one| match one {
            Unjudged::Key(key) if paths == Paths::Told => format!("  not judged — {one} ({})", key.path.display()),
            _ => format!("  not judged — {one}"),
        }));
        lines.extend(self.unlooked.iter().map(|one| format!("  not looked into — {one}")));
        lines.push(judged_by());
        lines.push(AGENT_FIRST.to_string());
        lines.extend(self.acts().iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        if !self.matches.is_empty() {
            lines.push(NONE_LET_BY.to_string());
        }
        lines
    }

    /// Returns the drafts' positions that no line is known of yet.
    pub(crate) fn positions(&self) -> Vec<u64> {
        let places = self.matches.iter().map(|one| &one.place).chain(self.unjudged.iter().filter_map(Unjudged::place));
        let unplaced: BTreeSet<u64> = places.filter_map(|place| if let Place::Draft { line: None, position, .. } = place { *position } else { None }).collect();
        unplaced.into_iter().collect()
    }

    /// Fills in the line of each position of a draft that `line_of` knows.
    pub(crate) fn on_lines(&mut self, line_of: impl Fn(u64) -> Option<u64>) {
        for place in self.matches.iter_mut().map(|one| &mut one.place).chain(self.unjudged.iter_mut().filter_map(Unjudged::place_mut)) {
            if let Place::Draft { line, position: Some(position), .. } = place {
                *line = line.or_else(|| line_of(*position));
            }
        }
    }
}

/// The lines, with no path of this machine in them.
impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.lines(Paths::Kept).join("\n"))
    }
}

/// Returns by what a text was judged: the list's name and the program's
/// version (PUB-2836).
pub fn judged_by() -> String {
    format!("judged by the list {LIST} of skep {VERSION}")
}

/// Returns what is said where nothing was found: the kinds that were looked
/// for, and never that there is no secret (PUB-2838).
pub fn none_found() -> String {
    format!(
        "none of the kinds of secret that skep looks for was found: {}; one of another kind, split in two or written in another code goes by unseen ({})",
        LOOKED_FOR.join(", "),
        judged_by()
    )
}

/// Values as the check keeps them: each run of text whole, and each composite
/// value by itself.
#[derive(Clone, PartialEq, Eq)]
struct Values(Vec<Stretch>);

/// A stretch of [`Values`].
#[derive(Clone, PartialEq, Eq)]
enum Stretch {
    /// Values of one byte each, a text's.
    Text(Vec<u8>),
    /// One value of another length.
    Composite(Vec<u8>),
}

impl Values {
    fn of<'v>(values: impl IntoIterator<Item = &'v [u8]>) -> Values {
        let mut stretches: Vec<Stretch> = Vec::new();
        for value in values {
            match (value, stretches.last_mut()) {
                ([byte], Some(Stretch::Text(text))) => text.push(*byte),
                ([byte], _) => stretches.push(Stretch::Text(vec![*byte])),
                (value, _) => stretches.push(Stretch::Composite(value.to_vec())),
            }
        }
        Values(stretches)
    }

    /// Returns how many positions they fill.
    fn width(&self) -> u64 {
        self.0.iter().map(Stretch::width).sum()
    }

    fn composites(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().filter_map(|stretch| if let Stretch::Composite(value) = stretch { Some(value.as_slice()) } else { None })
    }
}

impl Stretch {
    fn width(&self) -> u64 {
        match self {
            Stretch::Text(text) => text.len() as u64,
            Stretch::Composite(_) => 1,
        }
    }
}

/// How the words of a passage stand to the act.
#[derive(Clone, PartialEq, Eq)]
enum Words {
    /// They go public for the first time.
    New(Values),
    /// They are public already, and stand near new ones.
    Beside(Values),
    /// They stand near new ones, and the board does not let the publisher read
    /// them.
    Withheld,
    /// They are public already or stay private, and stand too far from new ones
    /// to matter: no one read them.
    Apart,
}

/// One stretch of what an act would leave standing, as the check is handed it.
#[derive(Clone, PartialEq, Eq)]
pub struct Passage {
    /// The positions it stands for, where they have addresses yet.
    ispan: Option<Ispan>,
    /// Where its first value stands in the draft, or among the words handed in.
    at: Option<u64>,
    words: Words,
}

impl Passage {
    /// Returns a passage of new words.
    pub fn new_words(ispan: Ispan, at: Option<u64>, values: &[Vec<u8>]) -> Passage {
        Passage { ispan: Some(ispan), at, words: Words::New(Values::of(values.iter().map(Vec::as_slice))) }
    }

    /// Returns a passage of words that are public already and stand near new
    /// ones.
    pub fn beside(ispan: Ispan, at: Option<u64>, values: &[Vec<u8>]) -> Passage {
        Passage { ispan: Some(ispan), at, words: Words::Beside(Values::of(values.iter().map(Vec::as_slice))) }
    }

    /// Returns a passage near new words that the publisher may not read.
    pub fn withheld(ispan: Ispan) -> Passage {
        Passage { ispan: Some(ispan), at: None, words: Words::Withheld }
    }

    /// Returns a passage that no new word stands near.
    pub fn apart(ispan: Ispan) -> Passage {
        Passage { ispan: Some(ispan), at: None, words: Words::Apart }
    }

    fn is_new(&self) -> bool {
        matches!(self.words, Words::New(_))
    }
}

/// What a passage's place is told by.
#[derive(Debug, Clone, Copy)]
pub enum Of<'a> {
    /// A draft, whose lines the board counts.
    Draft(&'a Address),
    /// A text of the caller's, by what it is in words, such as `the policy`.
    Text(&'a str),
}

/// A stored file that a new cell names, with its bytes.
pub struct File<'a> {
    cell: Cell,
    bytes: &'a [u8],
}

impl<'a> File<'a> {
    /// Returns the file that holds `bytes`, its hash worked out from them.
    #[cfg(feature = "tree")]
    pub fn of(bytes: &'a [u8]) -> File<'a> {
        File { cell: Cell { hash: *blake3::hash(bytes).as_bytes(), size: bytes.len() as u64 }, bytes }
    }
}

/// What one act would make public, as the check is handed it.
pub struct Matter<'a> {
    of: Of<'a>,
    passages: Vec<Passage>,
    files: &'a [File<'a>],
    own: &'a OwnSecrets,
    token: Option<&'a Token>,
}

impl<'a> Matter<'a> {
    /// Returns the matter of a version of `draft`: `passages`, in the order
    /// they will stand in.
    ///
    /// Which of them are new is the caller's word, and no answer rests on it:
    /// a request that sends words of a draft which were not judged as new ones
    /// makes no frame ([`Unanswered`]).
    pub fn of_version(draft: &'a Address, passages: Vec<Passage>, own: &'a OwnSecrets, token: &'a Token) -> Matter<'a> {
        Matter { of: Of::Draft(draft), passages, files: &[], own, token: Some(token) }
    }

    /// Returns the matter of words that stand in no document yet, every one of
    /// them new: `values`, one a position, in the order they will stand in.
    ///
    /// `what` says in words what they are, for a match's place.
    pub fn of_values<'v>(what: &'a str, values: impl IntoIterator<Item = &'v [u8]>, own: &'a OwnSecrets) -> Matter<'a> {
        let words = Words::New(Values::of(values));
        Matter { of: Of::Text(what), passages: vec![Passage { ispan: None, at: Some(1), words }], files: &[], own, token: None }
    }

    /// Returns the matter of a text that stands in no document yet, a value a
    /// byte ([`Matter::of_values`]).
    pub fn of_text(what: &'a str, text: &[u8], own: &'a OwnSecrets) -> Matter<'a> {
        Matter::of_values(what, text.chunks(1), own)
    }

    /// Adds the session the act is made under, whose token is looked for too.
    pub fn under(mut self, token: &'a Token) -> Matter<'a> {
        self.token = Some(token);
        self
    }

    /// Adds the files that the new cells name.
    pub fn with_files(mut self, files: &'a [File<'a>]) -> Matter<'a> {
        self.files = files;
        self
    }
}

/// What searches one text: the list, or in a test one that fails.
type Judge<'j> = &'j dyn Fn(Own<'_>, &[&[u8]]) -> Result<Vec<Found>, Failed>;

/// Looks a text through by the list.
fn by_the_list(own: Own<'_>, parts: &[&[u8]]) -> Result<Vec<Found>, Failed> {
    let mut scan = Scan::of_text(own);
    for part in parts {
        scan.part(part)?;
    }
    scan.end()
}

/// Looks through what an act would make public for the first time.
///
/// # Errors
///
/// [`Stopped`], with every match that touches a new word, and with everything
/// the check could not judge: a text it failed on, a cell whose file it was
/// not handed, and a key file of this machine's that could not be read.
pub fn look(matter: Matter<'_>) -> Result<Answer, Stopped> {
    look_by(matter, &by_the_list)
}

/// Looks through `matter` as [`look`] does, by `judge`.
fn look_by(matter: Matter<'_>, judge: Judge<'_>) -> Result<Answer, Stopped> {
    let Matter { of, passages, files, own, token } = matter;
    let mut seen = Seen { of, own: own.beside(token), judge, files, run: Run::default(), breaks: 0, stopped: Stopped { matches: Vec::new(), unjudged: Vec::new(), unlooked: Vec::new() } };
    for passage in &passages {
        seen.passage(passage);
    }
    seen.close();
    for file in files {
        seen.file(file);
    }
    let mut stopped = seen.stopped;
    // The session's token is known here alone, and may be a file's name too.
    stopped.unjudged.extend(own.unread().iter().cloned().map(|mut key| {
        key.unnamed_if_secret(own.beside(token));
        Unjudged::Key(key)
    }));
    if !stopped.matches.is_empty() || !stopped.unjudged.is_empty() {
        return Err(stopped);
    }
    Ok(Answer { passages, files: files.iter().map(|file| file.cell.clone()).collect(), unlooked: stopped.unlooked })
}

/// A text under way: passages that stand side by side, with nothing between.
#[derive(Default)]
struct Run {
    text: Vec<u8>,
    parts: Vec<Part>,
}

/// One part of a [`Run`].
struct Part {
    /// Where it stands in the run.
    stands: Range<usize>,
    /// Where its first byte stands, as its passage counts.
    at: Option<u64>,
    new: bool,
}

impl Run {
    /// Returns the parts that a stretch of the text lies over.
    fn under(&self, stretch: &Range<usize>) -> impl Iterator<Item = &Part> {
        let (first, end) = (self.parts.partition_point(|part| part.stands.end <= stretch.start), stretch.end);
        self.parts[first..].iter().take_while(move |part| part.stands.start < end)
    }

    /// Returns whether a new word is a part of a stretch of the text.
    fn is_new(&self, stretch: &Range<usize>) -> bool {
        self.under(stretch).any(|part| part.new)
    }

    /// Returns the lines that new words stand on, each whole; those that stand
    /// right under one another, or with one empty line between them, are one
    /// stretch, since a form that runs over lines may reach from one to the
    /// other.
    ///
    /// A new line break stands on two lines, the one it ends and the one after.
    fn new_lines(&self) -> Vec<Range<usize>> {
        let is_break = |byte: &u8| *byte == b'\n';
        let mut lines: Vec<Range<usize>> = Vec::new();
        for Part { stands, .. } in self.parts.iter().filter(|part| part.new) {
            let read = lines.last().map_or(0, |line| line.end);
            if stands.end < read {
                continue;
            }
            let from = self.text[read.min(stands.start)..stands.start].iter().rposition(is_break).map_or(read, |at| read + at + 1);
            let upto = self.text[stands.end..].iter().position(is_break).map_or(self.text.len(), |at| stands.end + at + 1);
            match lines.last_mut() {
                Some(line) if from <= read + 1 => line.end = upto,
                _ => lines.push(from..upto),
            }
        }
        lines
    }
}

/// One look, under way.
struct Seen<'a> {
    of: Of<'a>,
    own: Own<'a>,
    judge: Judge<'a>,
    files: &'a [File<'a>],
    run: Run,
    /// The line breaks of the texts ended already.
    breaks: u64,
    stopped: Stopped,
}

impl Seen<'_> {
    fn passage(&mut self, passage: &Passage) {
        let (values, new) = match &passage.words {
            Words::New(values) => (values, true),
            Words::Beside(values) => (values, false),
            Words::Withheld => {
                self.close();
                let document = passage.ispan.iter().map(|ispan| Unlooked::Withheld(ispan.origin.clone()));
                self.stopped.unlooked.extend(document);
                self.stopped.unlooked.sort();
                self.stopped.unlooked.dedup();
                return;
            }
            Words::Apart => return self.close(),
        };
        let mut at = passage.at;
        for stretch in &values.0 {
            match stretch {
                Stretch::Text(text) => {
                    let from = self.run.text.len();
                    self.run.text.extend_from_slice(text);
                    self.run.parts.push(Part { stands: from..self.run.text.len(), at, new });
                }
                Stretch::Composite(value) => {
                    self.close();
                    if new {
                        self.composite(value, at);
                    }
                }
            }
            at = at.map(|at| at + stretch.width());
        }
    }

    /// Ends the text under way, and judges it where a word of it is new.
    ///
    /// The lines that new words stand on are judged by the whole list, each
    /// stretch of them as a text by itself; and the text whole for the secrets
    /// that run over more lines than those ([`over_lines`]). Of either a match
    /// counts where a new word is a part of it, and of those of one kind that
    /// lie over one another the first is told.
    fn close(&mut self) {
        let run = std::mem::take(&mut self.run);
        let (before, mut met) = (self.breaks, Vec::new());
        self.breaks += line_breaks(&run.text);
        let lines = run.new_lines();
        let Some(first) = lines.first().cloned() else { return };
        let (mut line, mut counted) = (0, 0);
        for lines in lines {
            line += line_breaks(&run.text[counted..lines.start]);
            counted = lines.start;
            match (self.judge)(self.own, &[&run.text[lines.clone()]]) {
                Ok(all) => met.extend(all.into_iter().map(|found| Found { at: found.at + lines.start as u64, line: found.line + line, ..found }).filter(|found| run.is_new(&found.stands()))),
                Err(Failed) => self.failed(&run, &lines, before + line + 1),
            }
        }
        match over_lines::search(self.own, &run.text, |stretch| run.is_new(stretch)) {
            Ok(all) => met.extend(all),
            Err(Failed) => self.failed(&run, &first, before + 1),
        }
        let mut told: HashMap<Kind, u64> = HashMap::new();
        met.sort_by_key(|found| found.at);
        met.retain(|found| {
            let upto = told.entry(found.kind).or_default();
            let apart = found.at >= *upto;
            *upto = found.end().max(*upto);
            apart
        });
        for found in met {
            let stands = found.stands();
            let at = run.under(&stands).find_map(|part| part.at.map(|at| at + stands.start.saturating_sub(part.stands.start) as u64));
            let place = self.place(at, before + found.line);
            self.stopped.matches.push(Match::of(found, place));
        }
    }

    /// Notes that the check failed on `lines` of `run`, whose first new word
    /// they are told by.
    fn failed(&mut self, run: &Run, lines: &Range<usize>, line: u64) {
        let at = run.under(lines).find(|part| part.new).and_then(|part| part.at);
        let place = self.place(at, line);
        self.stopped.unjudged.push(Unjudged::Failed(place));
    }

    /// Judges a new composite value that stands at `at`: a cell by its file,
    /// and any other by its own bytes, as they stand.
    fn composite(&mut self, value: &[u8], at: Option<u64>) {
        let place = self.place(at, self.breaks + 1);
        match classify(value) {
            Class::Picture(Ok(cell)) if self.files.iter().any(|file| file.cell == cell) => {}
            Class::Picture(Ok(cell)) => self.stopped.unjudged.push(Unjudged::File { place, cell }),
            Class::Picture(Err(_)) | Class::Blind(Err(_)) => self.stopped.unjudged.push(Unjudged::Cell(place)),
            // Its file is on its owner's own machine, and the act gives none
            // of it out (PUB-2929).
            Class::Blind(Ok(_)) => {}
            Class::None(_) => match (self.judge)(self.own, &[value]) {
                Err(Failed) => self.stopped.unjudged.push(Unjudged::Failed(place)),
                Ok(all) => self.stopped.matches.extend(all.into_iter().map(|found| Match::of(found, place.clone()))),
            },
        }
    }

    /// Judges a stored file by its bytes.
    fn file(&mut self, file: &File<'_>) {
        let what = format!("the stored file {}:{}", skep_cell::DESIGNATION, crate::hex::encode(&file.cell.hash));
        let mut through = FileLook::new(self.own);
        through.part(file.bytes);
        match through.end() {
            Finds { failed: true, .. } => self.stopped.unjudged.push(Unjudged::Failed(Place::Thing(what))),
            Finds { found, .. } => self.stopped.matches.extend(found.into_iter().map(|found| {
                let line = found.line;
                Match::of(found, Place::Text { what: what.clone(), line })
            })),
        }
    }

    /// Returns the place at `at`, on `line` of a text whose lines are counted
    /// here.
    fn place(&self, at: Option<u64>, line: u64) -> Place {
        match self.of {
            Of::Draft(draft) => Place::Draft { draft: draft.clone(), line: None, position: at },
            Of::Text(what) => Place::Text { what: what.to_string(), line },
        }
    }
}

/// What a look through one file gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Finds {
    /// The values found, in order.
    pub(crate) found: Vec<Found>,
    /// Whether the check failed on the file, and so did not judge it.
    pub(crate) failed: bool,
}

impl Finds {
    /// Returns whether nothing was found and the file was judged.
    pub fn is_empty(&self) -> bool {
        self.found.is_empty() && !self.failed
    }
}

/// A look through one file, whose bytes come in buffers.
///
/// A file marked as UTF-16 is read as the text it is, and any other as it
/// stands. Its opening bytes are looked at too, by which a file made to hold
/// keys is told.
pub(crate) struct FileLook<'o> {
    scan: Scan<'o>,
    /// Nothing until the first bytes came.
    text: Option<Option<Utf16>>,
    failed: bool,
}

impl<'o> FileLook<'o> {
    pub(crate) fn new(own: Own<'o>) -> FileLook<'o> {
        FileLook { scan: Scan::of_file(own), text: None, failed: false }
    }

    /// Looks through the next buffer of the file; the first holds its byte
    /// order mark whole, where it has one.
    pub(crate) fn part(&mut self, bytes: &[u8]) {
        let marked = self.text.get_or_insert_with(|| Utf16::marked(bytes));
        self.failed |= match marked {
            None => self.scan.part(bytes),
            Some(utf16) => self.scan.part(&utf16.read(bytes)),
        }
        .is_err();
    }

    /// Ends the file, and returns what was found.
    pub(crate) fn end(self) -> Finds {
        match self.scan.end() {
            Ok(found) => Finds { found, failed: self.failed },
            Err(Failed) => Finds { found: Vec::new(), failed: true },
        }
    }
}

/// A text in UTF-16, read into UTF-8 as its bytes come.
struct Utf16 {
    low_first: bool,
    /// The first byte of a unit whose second has not come.
    half: Option<u8>,
    /// The first unit of a pair whose second has not come.
    high: Option<u16>,
}

impl Utf16 {
    /// Returns the reader of a text that opens with a byte order mark, and
    /// nothing for any other.
    fn marked(opening: &[u8]) -> Option<Utf16> {
        let low_first = opening.starts_with(b"\xff\xfe");
        (low_first || opening.starts_with(b"\xfe\xff")).then_some(Utf16 { low_first, half: None, high: None })
    }

    /// Returns the next bytes in UTF-8. A unit with no other half is written
    /// as the replacement character, as every decoder writes it.
    fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut units: Vec<u16> = self.high.take().into_iter().collect();
        for byte in bytes {
            match self.half.take() {
                None => self.half = Some(*byte),
                Some(first) => units.push(if self.low_first { u16::from_le_bytes([first, *byte]) } else { u16::from_be_bytes([first, *byte]) }),
            }
        }
        self.high = units.pop_if(|last| (0xd800..0xdc00).contains(last));
        String::from_utf16_lossy(&units).into_bytes()
    }
}

/// Looks through the name of a thing: a path, a label or a link's target.
///
/// # Errors
///
/// [`Failed`] where the check could not judge it.
#[cfg(feature = "tree")]
pub(crate) fn look_at_name(own: Own<'_>, name: &[u8]) -> Result<Vec<Found>, Failed> {
    by_the_list(own, &[name])
}

/// The check's answer for the words of one act: nothing in them stops it.
///
/// Only the check makes one ([`look`]). It holds the words it judged in their
/// order, what stood around them, and each cell's file by its
/// hash, the function that made it and its size, so that it answers for those
/// words, in that order and beside those neighbours, and for no others
/// (PUB-2920). It is no answer for any other act.
///
/// Nobody writes one by hand:
///
/// ```compile_fail,E0451
/// use skep_client::leak_gate::Answer;
///
/// let answer = Answer { passages: Vec::new(), files: Vec::new(), unlooked: Vec::new() };
/// ```
///
/// Nor is there one by default:
///
/// ```compile_fail,E0277
/// fn by_default<T: Default>() -> T {
///     T::default()
/// }
/// let answer: skep_client::leak_gate::Answer = by_default();
/// ```
///
/// The check gives one:
///
/// ```
/// use skep_client::leak_gate::{look, Answer, Matter, OwnSecrets};
///
/// let own = OwnSecrets::none();
/// let answer: Answer = look(Matter::of_text("a page", b"plain words", &own)).expect("nothing stops it");
/// assert!(answer.unlooked().is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    passages: Vec<Passage>,
    files: Vec<Cell>,
    unlooked: Vec<Unlooked>,
}

/// It prints counts, and nothing of the words: they are not public yet.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let new = self.passages.iter().filter(|passage| passage.is_new()).count();
        write!(f, "Answer({} passages, {new} of new words, {} files, {} not looked into, {LIST})", self.passages.len(), self.files.len(), self.unlooked.len())
    }
}

/// An answer that is not one for the words to be sent.
///
/// The words, their order, what stands beside them or a cell's file is not
/// what the check was handed, or no check was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unanswered;

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the words to be published are not those the check for secrets answered for")
    }
}

impl std::error::Error for Unanswered {}

/// The ispans of one publication, whose words an [`Answer`] was compared with.
///
/// The frame of a publication takes its ispans from it and from nowhere else,
/// and only a comparison makes one ([`Answer::over_values`]):
///
/// ```compile_fail,E0451
/// let judged = skep_client::leak_gate::Judged { ispans: Vec::new() };
/// ```
#[derive(Debug, Clone)]
pub struct Judged {
    ispans: Vec<Value>,
}

impl Judged {
    /// Returns the ispans, as the frame spells them.
    pub(crate) fn ispans(&self) -> &[Value] {
        &self.ispans
    }
}

impl Answer {
    /// Returns what was not looked into.
    pub fn unlooked(&self) -> &[Unlooked] {
        &self.unlooked
    }

    /// Returns `ispans` as what this answer judged, where the new words they
    /// place are `values`: those it judged, each of them and in their order.
    ///
    /// It is the comparison of a caller that typed the words itself; a
    /// publication's request makes its own.
    ///
    /// # Errors
    ///
    /// [`Unanswered`] where they are any others.
    pub fn over_values<'v>(&self, values: impl IntoIterator<Item = &'v [u8]>, ispans: Vec<Value>) -> Result<Judged, Unanswered> {
        let [Passage { ispan: None, words: Words::New(judged), .. }] = self.passages.as_slice() else { return Err(Unanswered) };
        let same = *judged == Values::of(values) && self.has_files(judged);
        same.then_some(Judged { ispans }).ok_or(Unanswered)
    }

    /// Returns `ispans` as what this answer judged, for a text of a value a
    /// byte ([`Answer::over_values`]).
    ///
    /// # Errors
    ///
    /// As [`Answer::over_values`]'s.
    pub fn over_text(&self, text: &[u8], ispans: Vec<Value>) -> Result<Judged, Unanswered> {
        self.over_values(text.chunks(1), ispans)
    }

    /// Returns the ispans of a request as what this answer judged.
    ///
    /// `version` is the version whole, as it will stand; `sent` the ispans of
    /// it that the request carries, each with its piece of the signed body;
    /// and `trunk` the document whose own words are public already.
    ///
    /// # Errors
    ///
    /// [`Unanswered`] where the answer's passages are not `version`, stretch
    /// for stretch; where a new one is not sent, or its bytes are not the ones
    /// judged; where an ispan is sent that `version` does not hold there, or
    /// one with words of its own that are not the trunk's and were not judged
    /// as new; and where a new cell's file is not one that was judged.
    pub(crate) fn over_version<'r>(&self, version: &[Ispan], trunk: Option<&Address>, sent: impl IntoIterator<Item = (&'r Ispan, &'r Piece)>) -> Result<Judged, Unanswered> {
        let mut passages = self.passages.iter();
        let mut sent = sent.into_iter().peekable();
        let mut ispans = Vec::new();
        for ispan in version {
            // The passages that stand for this ispan: a new one whole, or old
            // words, which the edge of a line may part.
            let mut upto = ispan.i_start;
            let mut new = None;
            while upto < ispan.reach() {
                let passage = passages.next().ok_or(Unanswered)?;
                let stands = passage.ispan.as_ref().filter(|part| part.origin == ispan.origin && part.i_start == upto && part.width > 0 && part.reach() <= ispan.reach());
                let stands = stands.ok_or(Unanswered)?;
                if let Words::New(values) = &passage.words {
                    if stands != ispan || values.width() != ispan.width {
                        return Err(Unanswered);
                    }
                    new = Some(values);
                }
                upto = stands.reach();
            }
            let piece = sent.next_if(|(carried, _)| *carried == ispan).map(|(_, piece)| piece);
            match (new, piece) {
                (Some(judged), Some(Piece::Values(values))) if *judged == Values::of(values.iter().map(Vec::as_slice)) && self.has_files(judged) => {}
                (None, None | Some(Piece::Window { .. })) => {}
                (None, Some(Piece::Values(_))) if Some(&ispan.origin) == trunk => {}
                _ => return Err(Unanswered),
            }
            if piece.is_some() {
                ispans.push(crate::board::frames::shot_ispan(&ispan.origin.to_string(), &ispan.i_start_text(), ispan.width));
            }
        }
        (passages.next().is_none() && sent.next().is_none()).then_some(Judged { ispans }).ok_or(Unanswered)
    }

    /// Returns whether the file of each cell among `values` was judged.
    fn has_files(&self, values: &Values) -> bool {
        values.composites().all(|value| match classify(value) {
            Class::Picture(Ok(cell)) => self.files.contains(&cell),
            _ => true,
        })
    }
}
