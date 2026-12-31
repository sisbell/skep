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
//! **What the owner lets pass.** One thing lets a match through: a line that the
//! account's owner signed for that one exact value ([`crate::allow`], PUB-2834,
//! PUB-2846). [`look_past`] asks for the owner's lines, and only where something
//! was found, so an act with nothing in it asks a board nothing. The lines are a
//! value that only their reading makes ([`Lines`]). A match let pass is told all
//! the same, with the line it is let pass by ([`LetPass`], PUB-2951); and each
//! match counts by itself, before it is decided which of two that lie over one
//! another is told, so that none goes by behind one let pass.
//!
//! **What is told** (PUB-2836, PUB-2847): every match at once, by its kind and
//! its place; what the check could not judge, and what it did not look into;
//! the list it judged by; and what can be done. Never the value, a fingerprint
//! of it, or how its kind is recognized. The words stand here once, and each
//! surface says them in its own frame (`PATTERNS.md`, SP-10).
//!
//! One reader is shown more: the owner who picks a value that may pass, at their own
//! terminal, sees the words around each, with every value left out (the `near` module).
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
//!   is no text. The passage is named in the answer ([`Unlooked`]);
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

use crate::allow::Lines;
use crate::board::Token;
use crate::publication::{Ispan, Piece};
use crate::sheet::shell_word;

mod filler;
pub mod kinds;
pub(crate) mod near;
pub(crate) mod over_lines;
pub mod own_keys;
#[cfg(test)]
pub(crate) mod tests;

pub use kinds::{Kind, LIST, LOOKED_FOR};
pub use near::WordsAround;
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
    /// From the end of one file of a project to the beginning of another that stands
    /// behind it in the project's record: the next one, or one after files that lie
    /// whole in the match.
    Between {
        /// The file it begins in, or what else stands there in the record.
        first: String,
        /// The one it ends in.
        last: String,
        /// The commit the two were read from, where they were.
        commit: Option<String>,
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
            Place::Between { first, last, commit } => {
                write!(f, "from the end of {first} to the beginning of {last}, as they stand one behind the other in the project's record")?;
                commit.as_ref().map_or(Ok(()), |commit| write!(f, ", at commit {commit}"))
            }
            Place::Thing(what) => f.write_str(what),
        }
    }
}

/// How `skep allow` comes to what stands at a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ToAllow {
    /// By this line.
    Line(String),
    /// By a line that whoever types it completes: the place does not say which.
    Unnamed,
    /// By none: it looks through nothing that holds the whole value.
    Nowhere,
}

/// What is said of a file whose path holds a secret, behind which one it is.
#[cfg(feature = "tree")]
pub(crate) const UNSPELLED: &str = ", whose path is not spelled here";

impl Place {
    /// Returns how `skep allow` finds what stands here, a draft by its address and a
    /// file by the path that was typed. What lies over two files it finds in neither.
    fn to_allow(&self) -> ToAllow {
        match self {
            Place::Draft { draft, .. } => ToAllow::Line(format!("skep allow {draft}")),
            Place::File { path, commit: None, .. } => ToAllow::Line(format!("skep allow {}", shell_word(path))),
            Place::File { .. } | Place::Text { .. } | Place::Thing(_) => ToAllow::Unnamed,
            Place::Between { .. } => ToAllow::Nowhere,
        }
    }

    /// Fills in the line of a draft's position that `line_of` knows.
    fn on_line(&mut self, line_of: impl Fn(u64) -> Option<u64>) {
        if let Place::Draft { line, position: Some(position), .. } = self {
            *line = line.or_else(|| line_of(*position));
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
    /// The bytes it was met by.
    secret: Secret,
    /// The whole secret, where its end was seen (PUB-2996).
    whole: Option<Secret>,
    /// How far into its text it stands, which tells two on one line apart.
    at: u64,
}

impl Match {
    pub(crate) fn of(found: Found, place: Place) -> Match {
        Match { kind: found.kind, place, secret: found.secret, whole: found.whole.map(|(_, whole)| whole), at: found.at }
    }

    /// Returns the match of a file that is known by its name alone, whose name
    /// is no secret: `file` is all it holds, where that was kept.
    #[cfg(feature = "tree")]
    pub(crate) fn by_its_name(kind: Kind, place: Place, file: Option<Secret>) -> Match {
        Match { kind, place, secret: Secret::default(), whole: file, at: 0 }
    }

    /// Returns the bytes that were found: the whole secret where its end was seen, for
    /// whoever tells the words around it to strike them out.
    pub(crate) fn value(&self) -> &[u8] {
        self.whole.as_ref().unwrap_or(&self.secret).bytes()
    }

    /// Returns the whole secret, which the owner's line is made over.
    pub(crate) fn whole(&self) -> Option<&Secret> {
        self.whole.as_ref()
    }

    /// Returns how far into its text it stands.
    pub(crate) fn at(&self) -> u64 {
        self.at
    }

    /// Returns whether both are of one kind and one value lies in the other: a
    /// secret that two looks met is told once.
    #[cfg(feature = "tree")]
    pub(crate) fn is_one_with(&self, other: &Match) -> bool {
        let [own, others] = [self, other].map(|one| one.whole.as_ref().unwrap_or(&one.secret).bytes());
        let lies_in = |part: &[u8], of: &[u8]| !part.is_empty() && of.windows(part.len()).any(|words| words == part);
        self.kind == other.kind && (lies_in(own, others) || lies_in(others, own))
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

/// A match that a line of the owner's lets pass, told all the same (PUB-2951).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LetPass {
    /// Its kind; nothing at a text that the check failed on, which a line lets
    /// pass as it stands (PUB-2837).
    pub kind: Option<Kind>,
    /// Its place.
    pub place: Place,
    /// The address of the line that lets it pass.
    pub by: Address,
    secret: Secret,
    /// How far into its text it stands.
    at: u64,
}

impl LetPass {
    /// Returns what it is, in plain words.
    pub fn told(&self) -> &'static str {
        self.kind.map_or("a text that the check for secrets fails on", Kind::told)
    }

    /// Returns the value let pass.
    pub(crate) fn whole(&self) -> &Secret {
        &self.secret
    }

    /// Returns how far into its text it stands.
    pub(crate) fn at(&self) -> u64 {
        self.at
    }

    /// Returns the bytes of a value that a name holds, for whoever says that name
    /// to strike them out of it: let pass, it is a secret still.
    #[cfg(feature = "tree")]
    pub(crate) fn in_a_name(&self) -> Option<&[u8]> {
        matches!(self.place, Place::Thing(_)).then(|| self.secret.bytes())
    }
}

/// Its place, its kind and the line it is let pass by.
impl fmt::Display for LetPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}, let pass by the owner's line {}", self.place, self.told(), self.by)
    }
}

/// What is said of matches that a line lets pass, ahead of them.
pub const LET_PASS: &str = "what follows looks like a secret and goes out all the same, since the owner let it pass; the line named takes that back, with `skep allow --undo` and its address";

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
/// Nothing of the act was sent, but for what [`Stopped::out`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// Every match, in the order they stand in.
    pub matches: Vec<Match>,
    /// What could not be judged.
    pub unjudged: Vec<Unjudged>,
    /// What was not looked into.
    pub unlooked: Vec<Unlooked>,
    /// What the owner lets pass, which stops nothing.
    pub let_pass: Vec<LetPass>,
    /// Whose lines it was judged by.
    pub lines: LinesRead,
    /// What of it is public already.
    pub out: Out,
    /// Whether a match stands in what a merge would make of its sides, and whole in
    /// neither: `skep allow` finds it in no document yet.
    pub only_merged: bool,
}

/// What of a thing that was stopped is public already, as far as is known.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Out {
    /// Nothing: the act sent none of it.
    #[default]
    Nothing,
    /// The same words stand published, at these addresses.
    Published(Vec<String>),
    /// Whether they do could not be read, for this reason.
    NotKnown(String),
    /// They were sent once, and the answer to that was lost: whether they went out
    /// is not known, though this is.
    Sent(String),
    /// None of the words, and this that the act made ahead of them.
    Made(String),
}

/// Whose lines a match was held against (PUB-2836).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinesRead {
    /// The account whose lines count for the act; nothing where nobody read
    /// them.
    pub owner: Option<Address>,
    /// The document they stand in, that account's first.
    pub document: Option<Address>,
    /// Why they, or the key they are made under, could not be read, where they
    /// could not (PUB-2849).
    pub unread: Option<String>,
    /// Whether that was for want of an answer, and no refusal of the board's.
    pub unanswered: bool,
    /// Those that stand and let nothing pass, since no key stands where they name
    /// theirs, or none that this account may read.
    pub without_key: Vec<Address>,
}

impl LinesRead {
    /// Returns what of them could not be read, and nothing where all of it was.
    fn not_read(&self) -> Option<String> {
        let named = || self.without_key.iter().map(ToString::to_string).collect::<Vec<_>>().join(" and ");
        self.unread.clone().or_else(|| (!self.without_key.is_empty()).then(|| format!("no key that this account may read stands where {} names its own, so it lets nothing pass", named())))
    }
}

/// Returns whose lines a match was held against, as every surface's document
/// gives it; `null` where nobody asked for them.
pub fn lines_read(lines: &LinesRead) -> Value {
    if lines.owner.is_none() && lines.unread.is_none() {
        return Value::Null;
    }
    let text = |address: &Option<Address>| address.as_ref().map(ToString::to_string);
    serde_json::json!({"account": text(&lines.owner), "document": text(&lines.document), "not_read": lines.not_read()})
}

/// For how many values a refusal gives the line of `skep allow`: whoever has more to let
/// pass meets the others at the next plan.
const MOST_LINES: usize = 8;

/// Returns what an agent does first at a match, ahead of any act (PUB-2952).
///
/// It is said to every reader: at the command nothing shows whether a person
/// or an agent ran it.
pub fn agent_first(out: &Out) -> String {
    let gone = match out {
        Out::Nothing | Out::Made(_) => "that it has not gone out",
        Out::Published(_) => "that it is public already",
        Out::NotKnown(_) => "that it is not known whether it is public already",
        Out::Sent(_) => "that it may have gone out, since the answer to a send was lost",
    };
    format!("an agent first reports this to the person who answers for it — each kind and place above and nothing else of the secret, and {gone}; which of the acts below to take is that person's to say")
}

impl Stopped {
    /// Returns what can be done, in the order to do it (PUB-2848).
    ///
    /// A secret is made useless before it is taken out, since it still stands
    /// in the draft's past.
    pub fn acts(&self) -> Vec<String> {
        self.acts_by(&["take the secret out of what is to be published; what is taken out still stands in the draft's past, so do this after it is useless".to_string()], &Place::to_allow, false)
    }

    /// Returns the same for files of a project, which an import would bring in:
    /// what is taken out of them still stands in the commits that held it.
    /// `take_out` says how that is done, each way by itself, and `to_allow` how `skep
    /// allow` finds what stands at a place, for whoever knows where the files are: a
    /// line for each file, since one line looks through one.
    #[cfg(feature = "tree")]
    pub(crate) fn acts_on_files(&self, take_out: &[String], to_allow: &dyn Fn(&Place) -> ToAllow) -> Vec<String> {
        self.acts_by(take_out, to_allow, true)
    }

    fn acts_by(&self, take_out: &[String], to_allow: &dyn Fn(&Place) -> ToAllow, each: bool) -> Vec<String> {
        let is = |kind: Kind| self.matches.iter().any(|one| one.kind == kind);
        let own = is(Kind::OwnKey) || is(Kind::KeyFile);
        let issued = self.matches.iter().any(|one| !matches!(one.kind, Kind::OwnKey | Kind::KeyFile | Kind::OwnSession | Kind::LinesKey));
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
        if is(Kind::LinesKey) {
            acts.push("keep the key of your lines to yourself: nothing makes it useless, and whoever reads it can try guesses against every line made under it, for good".to_string());
        }
        if !self.matches.is_empty() {
            acts.extend_from_slice(take_out);
        }
        if let Some(act) = self.allowing(to_allow, each) {
            acts.push(act);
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

    /// Returns how the owner lets a match pass, as the act of whoever can take
    /// it: the line to type, and whose it is (PUB-2848, PUB-1842). Nothing where no
    /// line finds any of them. Of several places the line for the first is given, or, for
    /// `each`, one for each value: a line made of a value lets it pass wherever it stands.
    fn allowing(&self, to_allow: &dyn Fn(&Place) -> ToAllow, each: bool) -> Option<String> {
        let whole = self.matches.iter().filter_map(|one| Some((&one.place, Some(one.whole.as_ref()?.bytes()))));
        let failed = self.unjudged.iter().filter_map(|one| if let Unjudged::Failed(place) = one { Some((place, None)) } else { None });
        let (mut lines, mut values): (Vec<ToAllow>, BTreeSet<&[u8]>) = (Vec::new(), BTreeSet::new());
        for (place, value) in whole.chain(failed) {
            let found = to_allow(place);
            if found == ToAllow::Nowhere || value.is_some_and(|value| !values.insert(value)) || lines.contains(&found) {
                continue;
            }
            lines.push(found);
        }
        // One that is named as a line stands ahead of one to be completed.
        let named = lines.iter().any(|line| matches!(line, ToAllow::Line(_)));
        lines.retain(|line| !named || !each || matches!(line, ToAllow::Line(_)));
        lines.truncate(if each { MOST_LINES } else { 1 });
        if lines.is_empty() {
            return None;
        }
        let owner = self.lines.owner.as_ref().map_or_else(|| "the account's owner".to_string(), |owner| format!("the owner of account {owner}"));
        let by = if self.only_merged {
            "`skep merge` with `--new` in the place of `--publish`, which lands the merge in a draft, and then `skep allow` and that draft's address".to_string()
        } else {
            lines.into_iter().map(|line| format!("`{}`", if let ToAllow::Line(line) = line { line } else { "skep allow <the draft, the file or the folder it stands in>".to_string() })).collect::<Vec<String>>().join(" and ")
        };
        Some(format!("or let that exact value pass, where it is no secret or is one no more: {owner} does, by {by}, and anyone else asks them to"))
    }

    fn unread_keys(&self) -> impl Iterator<Item = &UnreadKey> {
        self.unjudged.iter().filter_map(|one| if let Unjudged::Key(key) = one { Some(key) } else { None })
    }

    /// Returns the whole of what is told, a line each: that nothing was
    /// published, every match, what could not be judged, what was not looked
    /// into, the list, and what can be done.
    pub fn lines(&self, paths: Paths) -> Vec<String> {
        let published = match &self.out {
            Out::Nothing => "nothing was published".to_string(),
            Out::Made(what) => format!("none of the words were published, and {what}"),
            Out::Published(at) => format!("nothing more was published, and the same words are public already, at {}", at.join(" and at ")),
            Out::NotKnown(why) => format!("nothing was published now, and whether the same words are public already is not known ({why})"),
            Out::Sent(shows) => format!("the words were sent once and the answer was lost, so whether they are published is not known: {shows}. They were not sent again"),
        };
        let found = match self.matches.len() {
            0 => format!("{published}: there is something the check for secrets could not judge"),
            1 => format!("{published}: the check for secrets found one in it"),
            n => format!("{published}: the check for secrets found {n} in it"),
        };
        let mut lines = vec![found];
        lines.extend(self.matches.iter().map(|one| format!("  {one}")));
        lines.extend(self.unjudged.iter().map(|one| match one {
            Unjudged::Key(key) if paths == Paths::Told => format!("  not judged — {one} ({})", key.path.display()),
            _ => format!("  not judged — {one}"),
        }));
        lines.extend(self.let_pass.iter().map(|one| format!("  not stopped for — {one}")));
        lines.extend(self.unlooked.iter().map(|one| format!("  not looked into — {one}")));
        lines.push(judged_by());
        lines.extend(self.lines.told());
        lines.push(agent_first(&self.out));
        lines.extend(self.acts().iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        lines
    }

    /// Returns the drafts' positions that no line is known of yet.
    pub(crate) fn positions(&self) -> Vec<u64> {
        let places = self.matches.iter().map(|one| &one.place).chain(self.unjudged.iter().filter_map(Unjudged::place)).chain(self.let_pass.iter().map(|one| &one.place));
        let unplaced: BTreeSet<u64> = places.filter_map(|place| if let Place::Draft { line: None, position, .. } = place { *position } else { None }).collect();
        unplaced.into_iter().collect()
    }

    /// Fills in the line of each position of a draft that `line_of` knows.
    pub(crate) fn on_lines(&mut self, line_of: impl Fn(u64) -> Option<u64>) {
        let judged = self.matches.iter_mut().map(|one| &mut one.place).chain(self.unjudged.iter_mut().filter_map(Unjudged::place_mut));
        judged.chain(self.let_pass.iter_mut().map(|one| &mut one.place)).for_each(|place| place.on_line(&line_of));
    }
}

impl LinesRead {
    /// Returns what is said of the lines a match was held against, where they
    /// were asked for (PUB-2836, PUB-2849).
    pub fn told(&self) -> Option<String> {
        let document = self.document.as_ref().map_or_else(|| "the owner's lines".to_string(), |document| format!("the owner's lines in document {document}"));
        match &self.unread {
            Some(why) => Some(format!("{document} could not be read, so none of them lets anything pass: {why}")),
            None => self.document.as_ref().map(|_| match self.not_read() {
                Some(but) => format!("held against {document}; {but}"),
                None => format!("held against {document}"),
            }),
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

    /// Returns a passage of words that stand in the document that is looked
    /// through, from position `at` of it on. No version is judged by it.
    pub(crate) fn in_place(at: u64, values: &[Vec<u8>]) -> Passage {
        Passage { ispan: None, at: Some(at), words: Words::New(Values::of(values.iter().map(Vec::as_slice))) }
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

    /// Returns how many positions its words fill, where they are at hand.
    #[cfg(feature = "tree")]
    fn width(&self) -> u64 {
        match &self.words {
            Words::New(values) | Words::Beside(values) => values.width(),
            Words::Withheld | Words::Apart => 0,
        }
    }
}

/// What a passage's place is told by.
#[derive(Clone, Copy)]
pub enum Of<'a> {
    /// A draft, whose lines the board counts.
    Draft(&'a Address),
    /// A text of the caller's, by what it is in words, such as `the policy`.
    Text(&'a str),
    /// The record of a project, whose own positions say what stands there: the
    /// caller tells the place of a stretch of them.
    #[cfg(feature = "tree")]
    Record(&'a dyn Fn(Range<u64>) -> Place),
}

impl fmt::Debug for Of<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Of::Draft(draft) => f.debug_tuple("Draft").field(draft).finish(),
            Of::Text(what) => f.debug_tuple("Text").field(what).finish(),
            #[cfg(feature = "tree")]
            Of::Record(_) => f.write_str("Record"),
        }
    }
}

/// A stored file that a new cell names, with its bytes, or as the check looked it
/// through before.
pub struct File<'a> {
    cell: Cell,
    holds: Holds<'a>,
}

/// What is handed in of a stored file.
enum Holds<'a> {
    /// Its bytes, to be looked through.
    Bytes(&'a [u8]),
    /// What one reading of them gave, beside the hash and the size that make its
    /// cell, and where that cell stands in the record.
    #[cfg(feature = "tree")]
    Seen(&'a Finds, u64),
}

impl<'a> File<'a> {
    /// Returns the file whose one reading gave `cell` and `finds`, its cell at the
    /// position `at` of a project's record: such a file is looked through as it is
    /// read, and held by nobody.
    #[cfg(feature = "tree")]
    pub(crate) fn seen(cell: &Cell, finds: &'a Finds, at: u64) -> File<'a> {
        File { cell: cell.clone(), holds: Holds::Seen(finds, at) }
    }

    /// Returns the file that holds `bytes`, its hash worked out from them.
    #[cfg(feature = "tree")]
    pub fn of(bytes: &'a [u8]) -> File<'a> {
        File { cell: Cell { hash: *blake3::hash(bytes).as_bytes(), size: bytes.len() as u64 }, holds: Holds::Bytes(bytes) }
    }
}

/// One thing that stands in a project's record.
#[cfg(feature = "tree")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Thing<'t> {
    /// A text, a byte a position.
    Text(&'t [u8]),
    /// One value at one position: a statement, or a cell.
    Value(&'t [u8]),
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

    /// Returns the matter of a project's record, whose words are to go public in
    /// parts: `things`, each a text or one value of its own, by the position it
    /// stands at, in the order they stand in with nothing between, and whether it is
    /// still to go public.
    ///
    /// They are judged as the one text they will be (TREE-RECORD-1821), so a
    /// match that two neighbours make between them is met. `place` says what
    /// stands at a stretch of the positions.
    #[cfg(feature = "tree")]
    pub(crate) fn of_a_record<'t>(place: &'a dyn Fn(Range<u64>) -> Place, things: impl IntoIterator<Item = (u64, Thing<'t>, bool)>, own: &'a OwnSecrets) -> Matter<'a> {
        Matter { of: Of::Record(place), passages: passages_of(things), files: &[], own, token: None }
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

/// Returns each of `things` as a passage, where it stands and whether it is new.
#[cfg(feature = "tree")]
fn passages_of<'t>(things: impl IntoIterator<Item = (u64, Thing<'t>, bool)>) -> Vec<Passage> {
    let passage = |(at, thing, new): (u64, Thing<'t>, bool)| {
        let values = Values(vec![match thing {
            Thing::Text(text) => Stretch::Text(text.to_vec()),
            Thing::Value(value) => Stretch::Composite(value.to_vec()),
        }]);
        Passage { ispan: None, at: Some(at), words: if new { Words::New(values) } else { Words::Beside(values) } }
    };
    things.into_iter().map(passage).collect()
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

/// Looks through what an act would make public for the first time, with no line
/// of the owner's asked for: every match stops it.
///
/// # Errors
///
/// [`Stopped`], with every match that touches a new word, and with everything
/// the check could not judge: a text it failed on, a cell whose file it was
/// not handed, and a key file of this machine's that could not be read.
pub fn look(matter: Matter<'_>) -> Result<Answer, Stopped> {
    look_past(matter, Lines::none)
}

/// Looks through `matter` as [`look`] does, and lets by what a line of the
/// owner's lets pass (PUB-2834).
///
/// `lines` is asked for them once, and only where a match or a text that the
/// check failed on was found, so an act with neither costs its caller nothing.
///
/// # Errors
///
/// [`look`]'s, over what no line lets pass.
pub fn look_past(matter: Matter<'_>, lines: impl FnOnce() -> Lines) -> Result<Answer, Stopped> {
    look_by(matter, &by_the_list, lines)
}

/// Looks through `matter` as [`look_past`] does, by `judge`.
fn look_by(matter: Matter<'_>, judge: Judge<'_>, lines: impl FnOnce() -> Lines) -> Result<Answer, Stopped> {
    let (seen, passages, files) = seen(matter, judge);
    let lines = if seen.asks_for_lines() { lines() } else { Lines::none() };
    let Sorted { matches, let_pass, failed } = sorted_out(seen.met, seen.failed, &lines);
    let unjudged: Vec<Unjudged> = failed.into_iter().map(|(place, _)| Unjudged::Failed(place)).chain(seen.unjudged).collect();
    if !matches.is_empty() || !unjudged.is_empty() {
        return Err(Stopped { matches, unjudged, unlooked: seen.unlooked, let_pass, lines: lines.read(), out: Out::Nothing, only_merged: false });
    }
    Ok(Answer { passages, files, unlooked: seen.unlooked, let_pass, lines: lines.read() })
}

/// All that stands in a thing the owner points to, for them to choose from: each
/// value that no line lets pass, each that one does, and what could not be
/// judged (PUB-2999).
pub(crate) struct InThing {
    /// Each value that would stop an act.
    pub(crate) matches: Vec<Match>,
    /// Each that a line lets pass.
    pub(crate) let_pass: Vec<LetPass>,
    /// Each text that the check failed on, with the text.
    pub(crate) failed: Vec<(Place, Option<Secret>)>,
    /// What else could not be judged.
    pub(crate) unjudged: Vec<Unjudged>,
    /// What was not looked into.
    pub(crate) unlooked: Vec<Unlooked>,
}

/// Looks through `matter` for the values in it that `lines` say of.
pub(crate) fn values_in(matter: Matter<'_>, lines: &Lines) -> InThing {
    let (seen, ..) = seen(matter, &by_the_list);
    let Sorted { matches, let_pass, failed } = sorted_out(seen.met, seen.failed, lines);
    InThing { matches, let_pass, failed, unjudged: seen.unjudged, unlooked: seen.unlooked }
}

impl InThing {
    /// Returns the positions of the document, at what was found, that no line is
    /// known of yet.
    pub(crate) fn positions(&self) -> Vec<u64> {
        let places = self.matches.iter().map(|one| &one.place).chain(self.let_pass.iter().map(|one| &one.place)).chain(self.failed.iter().map(|(place, _)| place));
        let unplaced: BTreeSet<u64> = places.chain(self.unjudged.iter().filter_map(Unjudged::place)).filter_map(|place| if let Place::Draft { line: None, position, .. } = place { *position } else { None }).collect();
        unplaced.into_iter().collect()
    }

    /// Fills in the line of each position of a draft that `line_of` knows.
    pub(crate) fn on_lines(&mut self, line_of: impl Fn(u64) -> Option<u64>) {
        let found = self.matches.iter_mut().map(|one| &mut one.place).chain(self.let_pass.iter_mut().map(|one| &mut one.place));
        let unjudged = self.failed.iter_mut().map(|(place, _)| place).chain(self.unjudged.iter_mut().filter_map(Unjudged::place_mut));
        found.chain(unjudged).for_each(|place| place.on_line(&line_of));
    }
}

/// Looks through one file for the values in it that `lines` say of, as an import
/// and a publication's file are looked through. `made_for_keys` says that its
/// name tells it to be a secret as a whole; `place` gives a line of it.
pub(crate) fn in_a_file(bytes: &[u8], made_for_keys: bool, own: Own<'_>, place: impl Fn(Option<u64>) -> Place, lines: &Lines) -> InThing {
    let mut look = FileLook::new(own);
    if made_for_keys {
        look = look.keeping();
    }
    bytes.chunks(BUFFER).for_each(|part| look.part(part));
    let Finds { found, failed, whole } = look.end();
    let by_name = made_for_keys && !found.iter().any(|found| found.kind == Kind::KeyStore);
    let named = by_name.then(|| Match { kind: Kind::KeyStore, place: place(None), secret: Secret::default(), whole: whole.clone(), at: 0 });
    let matches = named.into_iter().chain(found.into_iter().map(|found| { let place = place(Some(found.line)); Match::of(found, place) })).collect();
    let failed = if failed { vec![(place(None), whole)] } else { Vec::new() };
    let (matches, failed, let_pass) = sort_by_lines(matches, failed, lines);
    let unjudged = own.unread().iter().cloned().map(Unjudged::Key).collect();
    InThing { matches, let_pass, failed, unjudged, unlooked: Vec::new() }
}

/// How much of a file is looked through at a time: its first part is judged
/// together, its byte order mark among it.
const BUFFER: usize = 64 << 10;

/// Goes through `matter`, and returns what was met in it beside its passages and
/// its files' cells.
fn seen<'a>(matter: Matter<'a>, judge: Judge<'a>) -> (Seen<'a>, Vec<Passage>, Vec<Cell>) {
    let Matter { of, passages, files, own, token } = matter;
    let mut seen = Seen { of, own: own.beside(token), judge, files, run: Run::default(), breaks: 0, met: Vec::new(), failed: Vec::new(), unjudged: Vec::new(), unlooked: Vec::new() };
    for passage in &passages {
        seen.passage(passage);
    }
    seen.close(false);
    for file in files {
        seen.file(file);
    }
    // The session's token is known here alone, and may be a file's name too.
    seen.unjudged.extend(own.unread().iter().cloned().map(|mut key| {
        key.unnamed_if_secret(own.beside(token));
        Unjudged::Key(key)
    }));
    (seen, passages, files.iter().map(|file| file.cell.clone()).collect())
}

/// What was met, sorted by the owner's lines.
struct Sorted {
    matches: Vec<Match>,
    let_pass: Vec<LetPass>,
    failed: Vec<(Place, Option<Secret>)>,
}

/// Sorts what was met by `lines`: what one lets pass, and what stops the act.
///
/// Each value is held against the lines by itself first, and only then is it
/// decided which of two of one kind that lie over one another is told: so none
/// goes by behind one let pass. The same secret, met again by another form of its
/// kind from its first byte on, goes with it; one that begins inside a value let
/// pass is another, which the owner was shown by itself and did not choose.
fn sorted_out(met: Vec<Group>, failed: Vec<(Place, Option<Secret>)>, lines: &Lines) -> Sorted {
    let mut sorted = Sorted { matches: Vec::new(), let_pass: Vec::new(), failed: Vec::new() };
    for group in met {
        let passes: Vec<Option<Address>> = group.met.iter().map(|(found, _)| found.whole.as_ref().and_then(|(_, whole)| lines.by(whole.bytes()))).collect();
        let passed: Vec<(Kind, Range<u64>)> = group.met.iter().zip(&passes).filter(|(_, by)| by.is_some()).filter_map(|((found, _), _)| Some((found.kind, found.stands_whole()?))).collect();
        let is_one = |found: &Found| {
            let stands = found.stands_whole().unwrap_or(found.at..found.end());
            passed.iter().any(|(kind, whole)| *kind == found.kind && whole.start == stands.start && stands.end <= whole.end)
        };
        let (mut told, mut said): (HashMap<Kind, u64>, Vec<(Kind, Range<u64>)>) = (HashMap::new(), Vec::new());
        for ((found, place), by) in group.met.into_iter().zip(passes) {
            if let (Some(by), Some(stands)) = (by, found.stands_whole()) {
                // The list and the search over lines can both meet it.
                let one = (found.kind, stands);
                if !said.contains(&one) {
                    said.push(one);
                    sorted.let_pass.push(LetPass { kind: Some(found.kind), place, by, at: found.at, secret: found.whole.map(|(_, whole)| whole).unwrap_or_default() });
                }
                continue;
            }
            if is_one(&found) {
                continue;
            }
            if group.one_text {
                let upto = told.entry(found.kind).or_default();
                let apart = found.at >= *upto;
                *upto = found.end().max(*upto);
                if !apart {
                    continue;
                }
            }
            sorted.matches.push(Match::of(found, place));
        }
    }
    for (place, text) in failed {
        match text.as_ref().and_then(|text| lines.by(text.bytes())) {
            Some(by) => sorted.let_pass.push(LetPass { kind: None, place, by, secret: text.unwrap_or_default(), at: 0 }),
            None => sorted.failed.push((place, text)),
        }
    }
    sorted
}

/// Sorts what was found in the files and the names of a project by the owner's
/// `lines`: what none lets pass, each text that the check failed on and none lets
/// pass, and what one does.
pub(crate) fn sort_by_lines(matches: Vec<Match>, failed: Vec<(Place, Option<Secret>)>, lines: &Lines) -> (Vec<Match>, Vec<(Place, Option<Secret>)>, Vec<LetPass>) {
    let by = |whole: &Option<Secret>| whole.as_ref().and_then(|whole| lines.by(whole.bytes()));
    let (mut stop, mut unjudged, mut let_pass) = (Vec::new(), Vec::new(), Vec::new());
    for one in matches {
        match by(&one.whole) {
            Some(by) => let_pass.push(LetPass { kind: Some(one.kind), place: one.place, by, secret: one.whole.unwrap_or_default(), at: one.at }),
            None => stop.push(one),
        }
    }
    for (place, text) in failed {
        match by(&text) {
            Some(by) => let_pass.push(LetPass { kind: None, place, by, secret: text.unwrap_or_default(), at: 0 }),
            None => unjudged.push((place, text)),
        }
    }
    (stop, unjudged, let_pass)
}

/// What was met in one text, or in one thing of another form.
struct Group {
    /// Whether of two of one kind that lie over one another one is told.
    one_text: bool,
    /// Each, in the order they stand in, with its place.
    met: Vec<(Found, Place)>,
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
    met: Vec<Group>,
    /// Each text that the check failed on, with the text.
    failed: Vec<(Place, Option<Secret>)>,
    unjudged: Vec<Unjudged>,
    unlooked: Vec<Unlooked>,
}

impl Seen<'_> {
    /// Returns whether something was met that a line could let pass.
    fn asks_for_lines(&self) -> bool {
        self.met.iter().any(|group| !group.met.is_empty()) || !self.failed.is_empty()
    }

    fn passage(&mut self, passage: &Passage) {
        let (values, new) = match &passage.words {
            Words::New(values) => (values, true),
            Words::Beside(values) => (values, false),
            Words::Withheld => {
                self.close(true);
                let document = passage.ispan.iter().map(|ispan| Unlooked::Withheld(ispan.origin.clone()));
                self.unlooked.extend(document);
                self.unlooked.sort();
                self.unlooked.dedup();
                return;
            }
            Words::Apart => return self.close(true),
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
                    self.close(false);
                    if new {
                        self.composite(value, at);
                    }
                }
            }
            at = at.map(|at| at + stretch.width());
        }
    }

    /// Ends the text under way, and judges it where a word of it is new.
    /// `goes_on` says that words follow it which nobody read.
    ///
    /// The lines that new words stand on are judged by the whole list, each
    /// stretch of them as a text by itself; and the text whole for the secrets
    /// that run over more lines than those ([`over_lines`]). Of either a match
    /// counts where a new word is a part of it, and of those of one kind that
    /// lie over one another the first is told.
    fn close(&mut self, goes_on: bool) {
        let run = std::mem::take(&mut self.run);
        let (before, mut met) = (self.breaks, Vec::new());
        self.breaks += line_breaks(&run.text);
        let lines = run.new_lines();
        if lines.is_empty() {
            return;
        }
        let (mut line, mut counted) = (0, 0);
        for lines in lines {
            line += line_breaks(&run.text[counted..lines.start]);
            counted = lines.start;
            match (self.judge)(self.own, &[&run.text[lines.clone()]]) {
                Ok(all) => {
                    let from = lines.start as u64;
                    let on_new_words = all.into_iter().map(|found| Found { at: found.at + from, line: found.line + line, whole: found.whole.map(|(at, whole)| (at + from, whole)), ..found }).filter(|found| run.is_new(&found.stands()));
                    met.extend(on_new_words.map(|found| whole_in(&run.text, goes_on, found)));
                }
                Err(Failed) => self.failed(&run, &lines, lines.clone(), before + line + 1),
            }
        }
        match over_lines::search(self.own, &run.text, goes_on, |stretch| run.is_new(stretch)) {
            Ok(all) => met.extend(all),
            Err(Failed) => {
                let first = run.new_lines().swap_remove(0);
                self.failed(&run, &first, 0..run.text.len(), before + 1);
            }
        }
        met.sort_by_key(|found| found.at);
        let placed = met.into_iter().map(|found| {
            let stands = found.stands();
            let at = run.under(&stands).find_map(|part| part.at.map(|at| at + stands.start.saturating_sub(part.stands.start) as u64));
            let place = self.place_of(at, found.stands_whole().map_or(stands.len() as u64, |whole| whole.end.saturating_sub(stands.start as u64)), before + found.line);
            (found, place)
        });
        let met = placed.collect();
        self.met.push(Group { one_text: true, met });
    }

    /// Notes that the check failed on `text` of `run`, told by the first new word
    /// of `lines`.
    fn failed(&mut self, run: &Run, lines: &Range<usize>, text: Range<usize>, line: u64) {
        let at = run.under(lines).find(|part| part.new).and_then(|part| part.at);
        let place = self.place(at, line);
        self.failed.push((place, Some(Secret::of(&run.text[text]))));
    }

    /// Judges a new composite value that stands at `at`: a cell by its file,
    /// and any other by its own bytes, as they stand.
    fn composite(&mut self, value: &[u8], at: Option<u64>) {
        let place = self.place(at, self.breaks + 1);
        match classify(value) {
            Class::Picture(Ok(cell)) if self.files.iter().any(|file| file.cell == cell) => {}
            Class::Picture(Ok(cell)) => self.unjudged.push(Unjudged::File { place, cell }),
            Class::Picture(Err(_)) | Class::Blind(Err(_)) => self.unjudged.push(Unjudged::Cell(place)),
            // Its file is on its owner's own machine, and the act gives none
            // of it out (PUB-2929).
            Class::Blind(Ok(_)) => {}
            Class::None(_) => match (self.judge)(self.own, &[value]) {
                Err(Failed) => self.failed.push((place, Some(Secret::of(value)))),
                Ok(all) => self.met.push(Group { one_text: false, met: all.into_iter().map(|found| (found, place.clone())).collect() }),
            },
        }
    }

    /// Judges a stored file by its bytes.
    fn file(&mut self, file: &File<'_>) {
        let what = format!("the stored file {}:{}", skep_cell::DESIGNATION, crate::hex::encode(&file.cell.hash));
        let finds = match file.holds {
            Holds::Bytes(bytes) => {
                let mut through = FileLook::new(self.own);
                through.part(bytes);
                through.end()
            }
            #[cfg(feature = "tree")]
            Holds::Seen(finds, at) => {
                let place = self.place_of(Some(at), 1, 1);
                if finds.failed {
                    self.failed.push((place.clone(), finds.whole.clone()));
                }
                self.met.push(Group { one_text: false, met: finds.found.iter().map(|found| (found.clone(), place.clone())).collect() });
                return;
            }
        };
        match finds {
            Finds { failed: true, whole, .. } => self.failed.push((Place::Thing(what), whole)),
            Finds { found, .. } => {
                let placed = found.into_iter().map(|found| {
                    let place = Place::Text { what: what.clone(), line: found.line };
                    (found, place)
                });
                self.met.push(Group { one_text: false, met: placed.collect() });
            }
        }
    }

    /// Returns the place at `at`, on `line` of a text whose lines are counted
    /// here.
    fn place(&self, at: Option<u64>, line: u64) -> Place {
        self.place_of(at, 1, line)
    }

    /// Returns the place of what stands at `width` positions from `at` on.
    fn place_of(&self, at: Option<u64>, width: u64, line: u64) -> Place {
        #[cfg(not(feature = "tree"))]
        let _ = width;
        match self.of {
            #[cfg(feature = "tree")]
            Of::Record(place) => at.map_or_else(|| Place::Thing("the project's record".to_string()), |at| place(at..at + width.max(1))),
            Of::Draft(draft) => Place::Draft { draft: draft.clone(), line: None, position: at },
            Of::Text(what) => Place::Text { what: what.to_string(), line },
        }
    }
}

/// Returns `found` with the whole of it as it stands in `text`, of which it was
/// met in a part: a private key goes on past the lines that new words stand on.
fn whole_in(text: &[u8], goes_on: bool, found: Found) -> Found {
    if found.kind == Kind::PrivateKey {
        let met = found.stands();
        let whole = over_lines::whole_key(text, &met).or_else(|| (!goes_on).then(|| over_lines::key_with_no_end(text, &met)).flatten());
        return Found { whole: whole.map(|whole| (whole.start as u64, Secret::of(&text[whole]))), ..found };
    }
    // What stands at the very end of what was read may be a part of a longer one.
    let cut = goes_on && found.stands_whole().is_some_and(|whole| match found.kind {
        Kind::Address => !kinds::address_end(text, &(whole.start as usize..found.end() as usize + 1)).1,
        _ => text[whole.end as usize..].iter().all(|byte| *byte == b'.'),
    });
    if cut { Found { whole: None, ..found } } else { found }
}

/// What a look through one file gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Finds {
    /// The values found, in order.
    pub(crate) found: Vec<Found>,
    /// Whether the check failed on the file, and so did not judge it.
    pub(crate) failed: bool,
    /// All that the file holds, where the check failed on it or its reader asked
    /// for it, and it is no longer than is kept.
    pub(crate) whole: Option<Secret>,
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
    /// The file as it stands, where its reader asked for it; nothing in it once
    /// it is longer than is kept.
    kept: Option<Option<Secret>>,
}

impl<'o> FileLook<'o> {
    pub(crate) fn new(own: Own<'o>) -> FileLook<'o> {
        FileLook { scan: Scan::of_file(own), text: None, failed: false, kept: None }
    }

    /// Keeps all that the file holds too: it is known by its name to be a secret
    /// as a whole.
    pub(crate) fn keeping(self) -> FileLook<'o> {
        FileLook { kept: Some(Some(Secret::default())), ..self }
    }

    /// Looks through the next buffer of the file; the first holds its byte
    /// order mark whole, where it has one.
    pub(crate) fn part(&mut self, bytes: &[u8]) {
        if let Some(kept) = &mut self.kept {
            *kept = kept.take().and_then(|kept| kept.with(bytes));
        }
        let marked = self.text.get_or_insert_with(|| Utf16::marked(bytes));
        self.failed |= match marked {
            None => self.scan.part(bytes),
            Some(utf16) => self.scan.part(&utf16.read(bytes)),
        }
        .is_err();
    }

    /// Ends the file, and returns what was found.
    pub(crate) fn end(self) -> Finds {
        let unsearched = self.scan.all_unsearched().filter(|all| all.len() <= kinds::WHOLE_FILE).map(Secret::of);
        match self.scan.end() {
            Ok(found) => Finds { found, failed: self.failed, whole: self.kept.flatten() },
            Err(Failed) => Finds { found: Vec::new(), failed: true, whole: self.kept.flatten().or(unsearched) },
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
/// use skep_client::leak_gate::LinesRead;
///
/// let answer = Answer { passages: Vec::new(), files: Vec::new(), unlooked: Vec::new(), let_pass: Vec::new(), lines: LinesRead::default() };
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
    let_pass: Vec<LetPass>,
    lines: LinesRead,
}

/// What the check for secrets says of an act that went out: the caller tells it
/// in the act's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// What the owner let pass, each with its line (PUB-2951).
    pub let_pass: Vec<LetPass>,
    /// What was not looked into (PUB-2843, PUB-2850).
    pub unlooked: Vec<Unlooked>,
    /// Whose lines it was held against, where something was found.
    pub lines: LinesRead,
}

impl Said {
    /// Returns all of it, a line each: what was let pass, what was not looked
    /// into, and, where nothing was found, that none of the kinds it knows was
    /// (PUB-2838).
    pub fn told(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.let_pass.is_empty() {
            lines.push(none_found());
        } else {
            lines.push(format!("{LET_PASS}:"));
            lines.extend(self.let_pass.iter().map(|one| format!("  {one}")));
        }
        lines.extend(self.unlooked.iter().map(|one| format!("  not looked into — {one}")));
        lines
    }

    /// Returns the sentence that nothing was found, where that is so.
    pub fn none_found(&self) -> Option<String> {
        self.let_pass.is_empty().then(none_found)
    }
}

/// Returns what the check says of an act that went out, as every surface's
/// document gives it: `let_pass`, each with its kind, its place and `by`, the
/// line; `not_looked_into`; `none_found`, the sentence where nothing was; and the
/// lines it was held against.
pub fn checked_json(said: &Said) -> Value {
    serde_json::json!({
        "let_pass": said.let_pass.iter().map(let_pass_json).collect::<Vec<Value>>(),
        "not_looked_into": said.unlooked.iter().map(ToString::to_string).collect::<Vec<String>>(),
        "none_found": said.none_found(),
        "lines": lines_read(&said.lines),
    })
}

/// Returns one match let pass, as every surface's document gives it.
pub fn let_pass_json(one: &LetPass) -> Value {
    serde_json::json!({"kind": one.told(), "place": one.place.to_string(), "by": one.by.to_string()})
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

/// Holds what was let pass against `lines` as they are read again: what one lets
/// pass still, by the line that does now, and what none does any more.
pub(crate) fn still_let_pass(held: Vec<LetPass>, lines: &Lines) -> (Vec<LetPass>, Vec<Match>, Vec<Unjudged>) {
    let (mut let_pass, mut matches, mut unjudged) = (Vec::new(), Vec::new(), Vec::new());
    for one in held {
        match (lines.by(one.secret.bytes()), one.kind) {
            (Some(by), _) => let_pass.push(LetPass { by, ..one }),
            (None, Some(kind)) => matches.push(Match { kind, place: one.place, secret: one.secret.clone(), whole: Some(one.secret), at: one.at }),
            (None, None) => unjudged.push(Unjudged::Failed(one.place)),
        }
    }
    (let_pass, matches, unjudged)
}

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

    /// Returns what the owner lets pass, each told with its line (PUB-2951).
    pub fn let_pass(&self) -> &[LetPass] {
        &self.let_pass
    }

    /// Returns what is said of the act in its answer.
    pub fn said(&self) -> Said {
        Said { let_pass: self.let_pass.clone(), unlooked: self.unlooked.clone(), lines: self.lines.clone() }
    }

    /// Holds what the owner let pass against `lines` as they are read again, just
    /// before a write that gives it out (PUB-2917): each value has to stand let
    /// pass still. One that another line lets pass by now is told by that one.
    ///
    /// # Errors
    ///
    /// [`Stopped`], with each value that no line lets pass any more. The answer is
    /// then what it was: a send before this one may have given the words out, and
    /// what it gave out is told by it.
    pub fn still(&mut self, lines: &Lines) -> Result<(), Stopped> {
        let (let_pass, matches, unjudged) = still_let_pass(self.let_pass.clone(), lines);
        if matches.is_empty() && unjudged.is_empty() {
            (self.let_pass, self.lines) = (let_pass, lines.read());
            return Ok(());
        }
        Err(Stopped { matches, unjudged, unlooked: self.unlooked.clone(), let_pass, lines: lines.read(), out: Out::Nothing, only_merged: false })
    }

    /// Fills in the line of each position of a draft that `line_of` knows, at
    /// what was let pass.
    pub(crate) fn on_lines(&mut self, line_of: impl Fn(u64) -> Option<u64>) {
        self.let_pass.iter_mut().for_each(|one| one.place.on_line(&line_of));
    }

    /// Returns the drafts' positions, at what was let pass, that no line is known
    /// of yet.
    pub(crate) fn positions(&self) -> Vec<u64> {
        let unplaced: BTreeSet<u64> = self.let_pass.iter().filter_map(|one| if let Place::Draft { line: None, position, .. } = one.place { position } else { None }).collect();
        unplaced.into_iter().collect()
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

    /// Returns `ispans` as a part of what this answer judged: `things`, the new
    /// words that they place, which stand in a record from position `from` on.
    ///
    /// A record goes out in parts, and was judged as the one text it will be.
    ///
    /// # Errors
    ///
    /// [`Unanswered`] where other words were judged at those positions, or a
    /// cell's file was not.
    #[cfg(feature = "tree")]
    pub(crate) fn over_part<'t>(&self, from: u64, things: impl IntoIterator<Item = Thing<'t>>, ispans: Vec<Value>) -> Result<Judged, Unanswered> {
        let mut at = from;
        // The passage that a position stands in, by where it begins.
        let mut k = self.passages.partition_point(|passage| passage.at.is_some_and(|start| start + passage.width() <= from));
        for thing in things {
            let mut left = match thing {
                Thing::Text(text) => text,
                Thing::Value(value) => {
                    let Some(Passage { at: Some(start), words: Words::New(Values(judged)), .. }) = self.passages.get(k) else { return Err(Unanswered) };
                    let same = *start == at && matches!(&judged[..], [Stretch::Composite(own)] if own == value);
                    if !same || !self.has_files(&Values(vec![Stretch::Composite(value.to_vec())])) {
                        return Err(Unanswered);
                    }
                    (at, k) = (at + 1, k + 1);
                    continue;
                }
            };
            while !left.is_empty() {
                let Some(passage @ Passage { at: Some(start), words: Words::New(Values(judged)), .. }) = self.passages.get(k) else { return Err(Unanswered) };
                let [Stretch::Text(own)] = &judged[..] else { return Err(Unanswered) };
                let into = at.checked_sub(*start).and_then(|into| usize::try_from(into).ok()).filter(|into| *into < own.len()).ok_or(Unanswered)?;
                let taken = left.len().min(own.len() - into);
                if own[into..into + taken] != left[..taken] {
                    return Err(Unanswered);
                }
                (at, left) = (at + taken as u64, &left[taken..]);
                k += usize::from(at == start + passage.width());
            }
        }
        Ok(Judged { ispans })
    }

    /// Returns `ispans` as what this answer judged, where that is `things`, all of them,
    /// each where it stood and new or not as it was: those that were handed to
    /// [`Matter::of_a_record`], of which some may be public already.
    ///
    /// # Errors
    ///
    /// [`Unanswered`] where they are any others.
    #[cfg(all(feature = "tree", feature = "merge"))]
    pub(crate) fn over_all<'t>(&self, things: impl IntoIterator<Item = (u64, Thing<'t>, bool)>, ispans: Vec<Value>) -> Result<Judged, Unanswered> {
        let asked = passages_of(things);
        let has_files = asked.iter().all(|passage| if let Words::New(values) = &passage.words { self.has_files(values) } else { true });
        (self.passages == asked && has_files).then_some(Judged { ispans }).ok_or(Unanswered)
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
