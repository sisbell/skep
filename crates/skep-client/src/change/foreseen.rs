//! What the seal of a change would make public, told before anything is written.
//!
//! A seal publishes a change, whole and for good (CODE-ORGANIZATION-1146). [`foresee`]
//! reads all that it would put out: whose it is, its title, its summary, the state
//! beneath, and each file with how many lines come, go and move ([`lines`],
//! CHANGE-SETS-1019). It looks through every new word for secrets, and gives the digest
//! by which a yes names this very statement. It writes nothing, and nothing here
//! publishes: in this build no command does.
//!
//! **What is refused** ([`NotForeseen`]) is what a seal is to refuse: a change on a
//! project that follows a git branch, one that changes nothing, one that holds what this
//! build does not read or words of a draft that is nobody's to publish here
//! (CHANGE-SETS-1025), and one that goes into more than one publication
//! (CHANGE-SETS-1026). Whether the change is whole and whose it is, its caller has asked;
//! that it is as it was read is asked once more at the end (TREE-RECORD-1885).
//!
//! **A file that reads as the state has it is left out.** Words that were edited and put
//! back change no file, though they were typed again. So they are no part of what goes
//! out, are named ([`Foreseen::as_beneath`]), and a change of nothing else changes
//! nothing.
//!
//! **What is new** is told by where a word stands, and never by how it reads. A file's
//! draft quotes its new words from the maker's staging draft (CODE-ORGANIZATION-1129), or
//! holds them itself, where somebody edited it by its own address. Any other word is
//! public already, or was in the file before.
//!
//! **The check for secrets reads all of it at once** (PUB-2831): the title, the summary,
//! and each file as it will stand, its new words among the old ones around them, so that
//! a secret typed over a part of a line is met. Each stands apart from the others. The
//! place of a match is told by the file's path and its line. Where the title or the
//! summary holds one it is not spelled ([`Foreseen::title_shown`]).
//!
//! **One publication** holds so many values, stretches and bytes as the board and the
//! wire say. The new words are counted, and what the seal is to say of each file is put
//! at [`SAYS_OF_A_FILE`] and [`SAYS_OF_A_STRETCH`] bytes, since nothing composes it yet.
//!
//! **The digest moves with what would go public and with nothing else**
//! (CHANGE-SETS-1364): the board, the account, the change, the project, the state, the
//! title, the summary, and each file by its path, by each public word that it holds and by
//! the bytes of the new ones. So words that were typed twice give one digest, and what a
//! folder holds, or a later state of the project, gives no other.

use std::collections::BTreeSet;
use std::ops::Range;

use crate::allow::Lines as OwnersLines;
use crate::board::answers::metadata_answers;
use crate::board::{sole_entry, Board, Image, ImageIspan, Rejection, Token};
use crate::halt::Halt;
use crate::hex;
use crate::leak_gate::{agent_first, judged_by, look_past, Matter, OwnSecrets, Out, Place, Said, Stopped, Thing, ToAllow, Unjudged};
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::price::REQUEST_BODY_BYTES;
use crate::publication::StoredIspan;
use crate::text::compare::image;
use crate::text::draft::{self, Answer};
use crate::tree::names::File as Named;
use crate::tree::plan::digest::{Digest, SEALS};
use crate::tree::plan::editions::EditionBound;
use crate::tree::read::{too_large, Found, Reader, Refusal};
use crate::tree::record::Hash;
use crate::tree::source::shown;
use crate::tree::typed::Settings;

use super::edit::Asks;
use super::{Kept, NoTitle};

pub mod beside;
pub mod lines;

#[cfg(test)]
mod tests;

use beside::Made;
use lines::Lines;

/// The most bytes that a summary may have.
pub const MAX_SUMMARY_BYTES: usize = 16 * 1024;

/// How many bytes a seal is taken to need for what it says of itself.
const SAYS_OF_ITSELF: u64 = 4096;

/// How many bytes it is taken to need for what it says of a file.
pub const SAYS_OF_A_FILE: u64 = 512;

/// How many bytes it is taken to need for each stretch of words that a file is made of.
pub const SAYS_OF_A_STRETCH: u64 = 96;

/// The bytes that a signed publication holds for each single byte of its words.
const VALUE_BYTES: u64 = 5;

/// What the title and the summary are called where a match stands in one.
const THE_TITLE: &str = "the title";
const THE_SUMMARY: &str = "the summary";

// ── a summary ─────────────────────────────────────────────────────────────

/// What is wrong with a summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryFault {
    /// It holds no word.
    Empty,
    /// It holds a control that is neither a line's end nor a tab.
    Control,
    /// It is longer than [`MAX_SUMMARY_BYTES`].
    TooLong,
}

/// Returns the summary that `text` gives: one line or several, with no space at either
/// end.
///
/// # Errors
///
/// In this order: [`SummaryFault::Empty`], [`SummaryFault::Control`],
/// [`SummaryFault::TooLong`].
pub fn summary(text: &str) -> Result<&str, SummaryFault> {
    let summary = text.trim();
    if summary.is_empty() {
        Err(SummaryFault::Empty)
    } else if summary.contains(|c: char| (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{2028}' | '\u{2029}')) {
        Err(SummaryFault::Control)
    } else if summary.len() > MAX_SUMMARY_BYTES {
        Err(SummaryFault::TooLong)
    } else {
        Ok(summary)
    }
}

// ── what is foreseen ──────────────────────────────────────────────────────

/// A change that is about to be handed in, as its reads found it.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// The board.
    pub board: &'a Board,
    /// The session of the change's maker.
    pub token: &'a Token,
    /// The maker's account.
    pub account: &'a str,
    /// The change.
    pub kept: &'a Kept,
    /// The state that it is over.
    pub found: &'a Found,
    /// The project's current state, by its snapshot's address.
    pub current: &'a str,
    /// The summary, in the form that [`summary`] gives.
    pub summary: &'a str,
    /// The secrets that this machine holds.
    pub own: &'a OwnSecrets,
}

/// What the seal of a change would make public.
#[derive(Debug, Clone, PartialEq)]
pub struct Foreseen {
    /// The account that it would stand under.
    pub account: String,
    /// The change, by its document.
    pub change: String,
    /// Its title. It may hold a secret: [`Foreseen::title_shown`] is what is said.
    title: Vec<u8>,
    /// Its summary, which may hold one too.
    summary: String,
    /// The project.
    pub tree: String,
    /// What it is called, where it has a label.
    pub label: Option<Vec<u8>>,
    /// The state that the change is over.
    pub state: String,
    /// Each file that it changes, by path.
    pub files: Vec<Touched>,
    /// The paths of the files that were edited in the change and read as the state has
    /// them: nothing of those goes out.
    pub as_beneath: Vec<String>,
    /// What the check for secrets says of all of it: what stops the seal, where anything
    /// does.
    pub checked: Result<Said, Box<Stopped>>,
    /// The digest that a yes to this names; `None` where the check stops the seal, to
    /// which there is no yes.
    pub digest: Option<String>,
    /// The draft that the title stands in.
    staging: String,
}

/// A file that a change changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Touched {
    /// Its path, from the project's root.
    pub path: String,
    /// Its document.
    pub document: String,
    /// The version that the state holds.
    pub version: String,
    /// The draft that holds it as the change has it.
    pub draft: String,
    /// How many lines come, go and move.
    pub lines: Lines,
    /// The hash of its bytes as the change has it.
    pub hash: Hash,
    /// Whether it may be run.
    pub executable: bool,
}

/// Why a seal would refuse the change, or why that is not known.
#[derive(Debug, Clone, PartialEq)]
pub enum NotForeseen {
    /// The project follows this branch of a git repository.
    Follows {
        /// The branch, by its full name.
        branch: Vec<u8>,
    },
    /// The change changes nothing: it edits no file, or these alone, which read as the
    /// state has them.
    Nothing {
        /// Their paths.
        as_beneath: Vec<String>,
    },
    /// It holds what this build does not read: each file, by its path or its document, and
    /// what was met.
    NotRead(Vec<(String, String)>),
    /// Files of it hold words of a document that is not public, and is no draft for the
    /// new words of a change: each file's path with that document.
    Quotes(Vec<(String, String)>),
    /// It goes into more than one publication.
    TooMuch {
        /// What it has too much of.
        what: &'static str,
        /// How much it has.
        holds: u64,
        /// How much one publication takes.
        takes: u64,
    },
    /// Its title was not read.
    Title(NoTitle),
    /// It was edited while it was read.
    Moved,
    /// A read failed, or the board refused it.
    Refused(Refusal),
}

impl From<Refusal> for NotForeseen {
    fn from(refusal: Refusal) -> NotForeseen {
        NotForeseen::Refused(refusal)
    }
}

impl From<Halt> for NotForeseen {
    fn from(halt: Halt) -> NotForeseen {
        NotForeseen::Refused(Refusal::Halt(halt))
    }
}

/// A file as it was read.
struct Read {
    touched: Touched,
    words: Vec<u8>,
    /// Each stretch of it, in order.
    stretches: Vec<Stretch>,
}

/// A stretch of a file's words that stand side by side in one document.
struct Stretch {
    /// Where it stands in the file's bytes.
    at: Range<usize>,
    /// Its first address, by the components before the last and that one, where its words
    /// are public or were in the file before; `None` where they are new.
    stands: Option<(String, u64)>,
}

impl Stretch {
    /// Returns whether `next`, which stands right behind it in the file, goes on from it:
    /// both are new, or the one's addresses run on into the other's.
    fn runs_on(&self, next: &Stretch) -> bool {
        match (&self.stands, &next.stands) {
            (None, None) => true,
            (Some((prefix, first)), Some((other, then))) => prefix == other && first + self.at.len() as u64 == *then,
            _ => false,
        }
    }
}

/// Reads what the seal of the change `asked` would make public. Nothing is written.
///
/// **Cost.** The reads of the record of the project's current state and of its label;
/// two images and two texts for each file; one `doc_metadata` for the documents that its
/// words stand in; one price of an empty publication; the change's own reads again; and
/// the owner's lines, where the check for secrets found anything.
///
/// # Errors
///
/// In this order: [`NotForeseen::Follows`]; [`NotForeseen::Title`];
/// [`NotForeseen::NotRead`]; [`NotForeseen::Nothing`]; [`NotForeseen::Quotes`];
/// [`NotForeseen::TooMuch`]; [`NotForeseen::Moved`]; and what fails of a read, where it
/// does. A secret is no error: it is told with all the rest ([`Foreseen::checked`]).
///
/// **Precondition.** `reader` reads under the session of `asked`, which is the maker's,
/// and the change was found whole.
pub fn foresee(asked: &Asked<'_>, reader: &mut Reader<'_>) -> Result<Foreseen, NotForeseen> {
    let Asked { board, token, account, kept, found, current, summary, own } = *asked;
    if let Some(branch) = reader.made(current)?.statement.and_then(|statement| statement.reference) {
        return Err(NotForeseen::Follows { branch });
    }
    let tree = found.acted.tree.address.clone();
    let label = reader.label(&tree)?.map(|label| label.text);
    let title = kept.title(reader)?.map_err(NotForeseen::Title)?;
    let staging = kept.document().title.document().unwrap_or_default();
    let (all, as_beneath) = files_of(asked, reader, &staging)?;
    if all.is_empty() {
        return Err(NotForeseen::Nothing { as_beneath });
    }
    fits(board, account, title.len() + summary.len(), &all)?;
    if !kept.since(reader)?.is_nothing() {
        return Err(NotForeseen::Moved);
    }
    let sections = Sections::of(&title, summary, &all);
    let place = |at: Range<u64>| sections.place(at.start);
    let matter = Matter::of_a_record(&place, sections.things(), own).under(token);
    let checked = look_past(matter, || OwnersLines::read_for(board, token, account)).map(|answer| answer.said()).map_err(Box::new);
    let term = board.board_term()?.map(|term| hex::encode(&term.chain));
    let digest = checked.is_ok().then(|| {
        let mut digest = Digest::of(SEALS);
        digest.maybe(term.as_ref());
        for field in [&board.dialed().to_string(), account, kept.address(), &tree, &found.acted.snapshot] {
            digest.field(field);
        }
        digest.field(&title);
        digest.field(summary);
        digest.list(all.iter(), |digest, file| {
            digest.field(&file.touched.path);
            digest.field(&file.touched.document);
            digest.field(&file.touched.version);
            digest.list(file.stretches.iter(), |digest, Stretch { at, stands }| {
                digest.maybe(stands.as_ref().map(|(prefix, first)| format!("{prefix}.{first}")));
                digest.field(&file.words[at.clone()]);
            });
        });
        digest.end()
    });
    let files = all.into_iter().map(|file| file.touched).collect();
    Ok(Foreseen { account: account.to_string(), change: kept.address().to_string(), title, summary: summary.to_string(), tree, label, state: found.acted.snapshot.clone(), files, as_beneath, checked, digest, staging })
}

/// Reads the files that the change edits, by path: those that it changes, and the paths
/// of those that read as the state has them.
fn files_of(asked: &Asked<'_>, reader: &Reader<'_>, staging: &str) -> Result<(Vec<Read>, Vec<String>), NotForeseen> {
    let names = asked.found.state.names();
    let (mut edited, mut strange) = (Vec::new(), Vec::new());
    for own in &asked.kept.document().files {
        match names.of(&own.file).and_then(|named| Some((named, named.version.as_deref()?))) {
            Some((named, version)) => edited.push((named, version, own.draft.as_str())),
            None => strange.push((own.file.clone(), "the state that the change is over has no such file".to_string())),
        }
    }
    edited.sort_by(|(one, ..), (other, ..)| one.path.cmp(&other.path));
    let (mut all, mut as_beneath, mut quotes) = (Vec::new(), Vec::new(), Vec::new());
    for (named, version, draft) in edited {
        match file_of(asked, reader, staging, named, version, draft)? {
            Ok(Came::Changed(read)) => all.push(*read),
            Ok(Came::AsBeneath) => as_beneath.push(named.path.clone()),
            Err(NotOne::Strange(met)) => strange.push((named.path.clone(), met)),
            Err(NotOne::Quotes(documents)) => quotes.extend(documents.into_iter().map(|document| (named.path.clone(), document))),
        }
    }
    if !strange.is_empty() {
        return Err(NotForeseen::NotRead(strange));
    }
    if !quotes.is_empty() {
        return Err(NotForeseen::Quotes(quotes));
    }
    Ok((all, as_beneath))
}

/// What a file came to.
enum Came {
    Changed(Box<Read>),
    AsBeneath,
}

/// Why a file is not sealed as it stands.
enum NotOne {
    /// It holds something that this build does not read.
    Strange(String),
    /// It holds words of these documents, which are not public.
    Quotes(BTreeSet<String>),
}

fn file_of(asked: &Asked<'_>, reader: &Reader<'_>, staging: &str, named: &Named, version: &str, draft: &str) -> Result<Result<Came, NotOne>, NotForeseen> {
    let asks = Asks { board: asked.board, token: asked.token, at: None };
    let mut sides = Vec::with_capacity(2);
    for address in [version, draft] {
        let text = match draft::read(&asks, address)? {
            Ok(read) => read.text,
            Err(answer) => return Ok(Err(NotOne::Strange(cause_of(&answer)))),
        };
        if let Some(gap) = text.gaps.first() {
            let met = if gap.kind == "withheld" { "it holds words that the board does not let you read, so it could not be shown to be whole".to_string() } else { format!("it holds something that is no text, at position {}", gap.ordinal) };
            return Ok(Err(NotOne::Strange(met)));
        }
        let image = match image(&asks, address, address)? {
            Ok((image, _)) if image.extent() == text.bytes.len() as u64 => image,
            Ok(_) => return Err(NotForeseen::Moved),
            Err(answer) => return Ok(Err(NotOne::Strange(cause_of(&answer)))),
        };
        sides.push((text.bytes, image));
    }
    let [(before, was), (words, now)] = <[_; 2]>::try_from(sides).unwrap_or_else(|_| unreachable!("a version and a draft were read"));
    if before == words {
        return Ok(Ok(Came::AsBeneath));
    }
    let stretches = match stretches_of(reader, &was, &now, [staging, draft])? {
        Ok(stretches) => stretches,
        Err(documents) => return Ok(Err(NotOne::Quotes(documents))),
    };
    let lines = lines::counted(&before, &words);
    let touched = Touched { path: named.path.clone(), document: named.document.clone(), version: version.to_string(), draft: draft.to_string(), lines, hash: Hash::of(&words), executable: named.executable.is_some() };
    Ok(Ok(Came::Changed(Box::new(Read { touched, words, stretches }))))
}

/// Cuts a file into its stretches, `was` the image of the version beneath and `now` that
/// of the draft. New words stand in one of `of_the_change`.
///
/// The inner error is the documents of words that are neither public, nor new, nor in the
/// version beneath.
fn stretches_of(reader: &Reader<'_>, was: &Image, now: &Image, of_the_change: [&str; 2]) -> Result<Result<Vec<Stretch>, BTreeSet<String>>, Refusal> {
    let document = |ispan: &ImageIspan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document().unwrap_or_default();
    let is_beneath = |ispan: &ImageIspan| was.ispans().iter().any(|old| old.prefix == ispan.prefix && old.first <= ispan.first && ispan.first + ispan.width <= old.first + old.width);
    let (mut stretches, mut asked) = (Vec::<Stretch>::new(), BTreeSet::<String>::new());
    for ispan in now.ispans() {
        let home = document(ispan);
        let is_new = of_the_change.contains(&home.as_str());
        let from = ispan.ordinal as usize - 1;
        let stretch = Stretch { at: from..from + ispan.width as usize, stands: (!is_new).then(|| (ispan.prefix.clone(), ispan.first)) };
        match stretches.last_mut() {
            Some(last) if last.runs_on(&stretch) => last.at.end = stretch.at.end,
            _ => stretches.push(stretch),
        }
        if !is_new && !is_beneath(ispan) {
            asked.insert(home);
        }
    }
    let documents: Vec<String> = asked.into_iter().collect();
    let answers = metadata_answers(&documents, |frame| reader.op(frame), too_large)?;
    let is_public = |answer: &serde_json::Value| Rejection::of_one(answer).is_none() && sole_entry(answer).is_some_and(|entry| entry["published"] == true);
    let private: BTreeSet<String> = documents.into_iter().zip(&answers).filter(|(_, answer)| !is_public(answer)).map(|(document, _)| document).collect();
    Ok(if private.is_empty() { Ok(stretches) } else { Err(private) })
}

/// Returns why a text was not read, as a clause.
fn cause_of(answer: &Answer) -> String {
    let of = |member: &str| answer.value[member].as_str().unwrap_or("?").to_string();
    match answer.value["cause"].as_str().unwrap_or_default() {
        "too_large" => format!("it is {} bytes, and one of more than {} is not read here", of("positions"), of("cap")),
        "unknown_item" => format!("it holds something that this build does not know, {}", shown(of("kind").as_bytes())),
        "arrangement_moved" => "it changed while it was read".to_string(),
        cause => format!("the board's answer is none that this build reads ({})", shown(cause.as_bytes())),
    }
}

/// Asks that the change goes into one publication, `says` the bytes of its title and its
/// summary.
fn fits(board: &Board, account: &str, says: usize, all: &[Read]) -> Result<(), NotForeseen> {
    let stretches: u64 = all.iter().map(|file| file.stretches.len() as u64).sum();
    let new = || all.iter().flat_map(|file| &file.stretches).filter(|stretch| stretch.stands.is_none());
    let words = says as u64 + new().map(|stretch| stretch.at.len() as u64).sum::<u64>();
    let bound = EditionBound::read(board, account)?;
    // Its own statement is one value, and the title and the summary a stretch each.
    let runs = new().count() as u64 + 3;
    let body = words * VALUE_BYTES + SAYS_OF_ITSELF + all.len() as u64 * SAYS_OF_A_FILE + stretches * SAYS_OF_A_STRETCH;
    for (what, holds, takes) in [
        ("bytes of new words, its title and its summary among them", words + 1, bound.positions),
        ("stretches of new words", runs, bound.units.min(MAX_WIRE_ISPANS as u64)),
        ("bytes in all, with what the seal says of each file", body, REQUEST_BODY_BYTES as u64),
    ] {
        if holds > takes {
            return Err(NotForeseen::TooMuch { what, holds, takes });
        }
    }
    Ok(())
}

// ── the check for secrets ─────────────────────────────────────────────────

/// All that would go public, one behind the other with one empty value between two of
/// them, by which no text runs on into the next.
struct Sections<'s>(Vec<Section<'s>>);

struct Section<'s> {
    /// The first position of it.
    from: u64,
    of: Of<'s>,
    words: &'s [u8],
}

#[derive(Clone, Copy)]
enum Of<'s> {
    Title,
    Summary,
    File(&'s Read),
}

impl<'s> Sections<'s> {
    fn of(title: &'s [u8], summary: &'s str, all: &'s [Read]) -> Sections<'s> {
        let mut from = 1;
        let each = [(Of::Title, title), (Of::Summary, summary.as_bytes())].into_iter().chain(all.iter().map(|file| (Of::File(file), file.words.as_slice())));
        Sections(
            each.map(|(of, words)| {
                let section = Section { from, of, words };
                from += words.len() as u64 + 1;
                section
            })
            .collect(),
        )
    }

    /// Returns each thing as the check takes it: where it stands, what it is, and
    /// whether it goes public for the first time.
    fn things(&self) -> Vec<(u64, Thing<'s>, bool)> {
        let mut things = Vec::new();
        for Section { from, of, words } in &self.0 {
            match of {
                Of::Title | Of::Summary => things.push((*from, Thing::Text(words), true)),
                Of::File(file) => things.extend(file.stretches.iter().map(|Stretch { at, stands }| (from + at.start as u64, Thing::Text(&file.words[at.clone()]), stands.is_none()))),
            }
            things.push((from + words.len() as u64, Thing::Value(&[]), false));
        }
        things
    }

    /// Returns the place of what begins at the position `at`.
    fn place(&self, at: u64) -> Place {
        let Some(Section { from, of, words }) = self.0.iter().rfind(|section| section.from <= at) else { return Place::Thing(THE_TITLE.to_string()) };
        let into = ((at - from) as usize).min(words.len());
        let line = 1 + words[..into].iter().filter(|byte| **byte == b'\n').count() as u64;
        match of {
            Of::Title => Place::Thing(THE_TITLE.to_string()),
            Of::Summary => Place::Text { what: THE_SUMMARY.to_string(), line },
            Of::File(file) => Place::File { path: shown(file.touched.path.as_bytes()), line: Some(line), commit: None },
        }
    }
}

impl Foreseen {
    /// Returns the title; `None` where a secret stands in it, or it could not be judged.
    pub fn title_shown(&self) -> Option<&[u8]> {
        (!self.is_met(|place| matches!(place, Place::Thing(what) if what == THE_TITLE))).then_some(&self.title)
    }

    /// Returns the summary; `None` where a secret stands in it, or it could not be judged.
    pub fn summary_shown(&self) -> Option<&str> {
        (!self.is_met(|place| matches!(place, Place::Text { what, .. } if what == THE_SUMMARY))).then_some(&self.summary)
    }

    /// Returns whether the check met anything at a place that `is` tells, what the owner
    /// lets pass among it: that is a secret still.
    fn is_met(&self, is: impl Fn(&Place) -> bool) -> bool {
        let (let_pass, stopped) = match &self.checked {
            Ok(said) => (&said.let_pass, None),
            Err(stopped) => (&stopped.let_pass, Some(stopped)),
        };
        let met = stopped.into_iter().flat_map(|stopped| stopped.matches.iter().map(|one| &one.place).chain(stopped.unjudged.iter().filter_map(Unjudged::place)));
        let_pass.iter().map(|one| &one.place).chain(met).any(is)
    }

    /// Returns what the change makes of each of its files, for a look at a folder
    /// ([`beside::beside`]).
    pub fn made(&self) -> Vec<Made> {
        self.files.iter().map(|file| Made { path: file.path.clone(), hash: file.hash.clone(), executable: file.executable }).collect()
    }

    /// Returns what the check for secrets says where it stops the seal, a line each:
    /// every match by its kind and its place, what it could not judge, the list that it
    /// judged by, and what can be done, `settings` standing behind each line to type.
    /// Nothing where it does not.
    pub fn stops(&self, settings: &Settings) -> Vec<String> {
        let Err(stopped) = &self.checked else { return Vec::new() };
        let mut said: Vec<String> = stopped.matches.iter().map(|one| format!("  {one}")).collect();
        said.extend(stopped.unjudged.iter().map(|one| format!("  not judged — {one}")));
        said.extend(stopped.let_pass.iter().map(|one| format!("  not stopped for — {one}")));
        said.extend(stopped.unlooked.iter().map(|one| format!("  not looked into — {one}")));
        said.push(judged_by());
        said.extend(stopped.lines.told());
        said.push(agent_first(&Out::Nothing));
        said.extend(self.acts(stopped, settings).iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        said
    }

    /// Returns what can be done where the check stops the seal, in the order to do it.
    pub fn acts(&self, stopped: &Stopped, settings: &Settings) -> Vec<String> {
        let words = settings.words();
        let stands = |is: fn(&Place) -> bool| stopped.matches.iter().any(|one| is(&one.place));
        let mut take_out = Vec::new();
        if stands(|place| matches!(place, Place::File { .. })) {
            take_out.push(format!("take it out of the file in the change, by `skep edit-text <path> --change {} --old <words> --new <words>{words}`. What is taken out still stands in the past of your private draft, so do this after it is useless", self.change));
        }
        if stands(|place| matches!(place, Place::Text { .. })) {
            take_out.push("give another summary by `-m`: this one was written nowhere".to_string());
        }
        if stands(|place| matches!(place, Place::Thing(_))) {
            take_out.push("no command of this build gives a change another title: begin another change by `skep change new`, under a title with no secret in it, and make the edits there".to_string());
        }
        let to_allow = |place: &Place| {
            let draft = match place {
                Place::File { path, .. } => self.files.iter().find(|file| shown(file.path.as_bytes()) == *path).map(|file| file.draft.as_str()),
                Place::Thing(_) => Some(self.staging.as_str()),
                _ => None,
            };
            draft.map_or(ToAllow::Nowhere, |draft| ToAllow::Line(format!("skep allow {draft}{words}")))
        };
        stopped.acts_on_files(&take_out, &to_allow)
    }
}
