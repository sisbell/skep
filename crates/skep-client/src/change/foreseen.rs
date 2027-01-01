//! What the seal of a change would make public, told before anything is written.
//!
//! A seal publishes a change, whole and for good (CODE-ORGANIZATION-1146). [`foresee`]
//! reads all that it would put out: whose it is, its title, its summary, the state
//! beneath, and each file with how many lines come, go and move ([`lines`],
//! CHANGE-SETS-1019). It composes the seal itself ([`composed`]), looks through every new
//! word for secrets, and gives the digest by which a yes names this very statement. It
//! writes nothing. What it composed is what the module `sealing` sends, and nothing
//! else is sent.
//!
//! **What is refused** ([`NotForeseen`]) is what a seal is to refuse: a change on a
//! project that follows a git branch, one that brings a file in or takes one out, which no
//! seal of this build says (SOURCE-CLIENT-1845), one that changes nothing, one that holds what this
//! build does not read or words of a draft that is nobody's to publish here
//! (CHANGE-SETS-1025), one with a merge in it, whose open places no look here would
//! meet, one that would put in place a record of the judges which nobody could read whole
//! (CHANGE-SETS-1242), and one that goes into more than one publication
//! (CHANGE-SETS-1026). Whether the
//! change is whole and whose it is, its caller has asked; that it is as it was read is
//! asked once more at the end (TREE-RECORD-1885).
//!
//! **A file that reads as the state has it is left out.** Words that were edited and put
//! back change no file, though they were typed again. So they are no part of what goes
//! out, are named ([`Foreseen::as_beneath`]), and a change of nothing else changes
//! nothing. An earlier seal that had such a file says nothing of the newer one.
//!
//! **What is new** is told by where a word stands, and never by how it reads. A file's
//! draft quotes its new words from the maker's staging draft (CODE-ORGANIZATION-1129), or
//! holds them itself, where somebody edited it by its own address; and where that was done
//! before the change was moved, an older draft does, from which the board says that this
//! one was made (`older`). Any other word is
//! public already, or was in the file before. A new word that an earlier seal of this
//! change published is public too, and the board's own record of that publication says
//! under which address (CODE-ORGANIZATION-1137).
//!
//! **An earlier seal** ([`Foreseen::prior`]) is found by the change's document, or by the
//! record that its title left when it was published (CHANGE-SETS-1423): so also where a run
//! was stopped before it could write the edition down.
//!
//! **The check for secrets reads all of it twice** (PUB-2831). First the title, the summary
//! and each file as it will stand, its new words among the old ones around them, so that
//! a secret typed over a part of a line is met; each stands apart from the others. And
//! then the page as it will be published, the statement with its names and paths among it
//! (PUB-2843), each word beside the ones that it stands beside there: so a secret that two
//! edits make side by side is met too. The place of a match is told by the file's path and
//! its line. Where the title or the summary holds one it is not spelled
//! ([`Foreseen::title_shown`]).
//!
//! **One publication** holds so many values, stretches and bytes as the board and the
//! wire say. The seal is composed, so each of them is counted. What the board alone can
//! weigh it is asked for the very publication, but for the words that are still to be
//! typed, which it could not find; those are added at their size ([`fits`]).
//!
//! **The digest moves with what would go public, and with no state of other things**
//! (CHANGE-SETS-1364): the board, the account, the change, the seal that this one takes the
//! place of, the state, the title, the summary, and each file by its path, by the words of
//! others that it holds and by the bytes of the new ones. So words that were typed twice
//! give one digest, and what a folder holds, or a later state of the project, gives no
//! other.
//!
//! **What others say of the last seal is no part of it** (CHANGE-SETS-1364). The statement
//! tells its maker of each word there, and a word that comes or goes moves no digest: whoever
//! could write one could else hold up every further seal. A no that counts stops a seal by
//! itself, and is looked for once more just before the publication (`sealing`).
//!
//! **It can be worked out again from a seal that stands** ([`made_by`]): so the line whose
//! answer was lost finds its own seal, and asks for no second yes.
//!
//! **What is another in a later statement** is told by [`Foreseen::altered_since`], for whoever
//! gave a yes to the one before (SOURCE-CLIENT-1293).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::address::own_document;
use crate::allow::Lines as OwnersLines;
use crate::board::answers::{metadata_answers, publish_cost};
use crate::board::frames::{self, addrs_end, link_entry, Content, PriceFrame, PublishMembers, T_CORRESPONDENCE, T_FOR_TREE};
use crate::board::{sole_entry, Board, Image, ImageIspan, Rejection, Token};
use crate::halt::Halt;
use crate::hex;
use crate::leak_gate::{agent_first, judged_by, look_past, Answer as Checked, Matter, OwnSecrets, Out, Place, Said, Stopped, Thing, ToAllow, Unjudged};
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::price::REQUEST_BODY_BYTES;
use crate::publication::StoredIspan;
use crate::text::compare::image;
use crate::text::draft::{self, Answer};
use crate::tree::names::File as Named;
use crate::tree::plan::digest::{Digest, SEALS};
use crate::tree::plan::statement::by;
use crate::tree::read::{too_large, Asked as Links, Found, Reader, Refusal};
use crate::tree::record::Hash;
use crate::tree::source::shown;
use crate::tree::typed::Settings;

use super::edit::Asks;
use super::sealed::says::{Moved, Part, Says};
use super::judges::PATH;
use super::sealed::{self, NoSeal, Sealed};
use super::standing::new_record;
use super::standing::landed::{is_in, InProject};
use super::{Kept, NoTitle};

pub mod beside;
pub(in crate::change) mod composed;
pub mod lines;

#[cfg(test)]
mod tests;

use beside::Made;
use composed::{composed, spelled, Comes, Composed, Is, Published};
use lines::Lines;

/// The most bytes that a summary may have.
pub const MAX_SUMMARY_BYTES: usize = 16 * 1024;

/// The bytes that a signed publication holds for each single byte of its words, and for
/// one value beside its own.
const VALUE_BYTES: u64 = 5;
const ATOM_BYTES: u64 = 4;

/// The bytes that a request is taken to have beside what was counted of it: its signature
/// and its id.
const SIGNATURE_BYTES: u64 = 32 * 1024;

/// The bytes that the board is taken to store for a stretch of words beside the words.
const RECORD_BYTES: u64 = 1024;

/// What the title and the summary are called where a match stands in one.
const THE_TITLE: &str = "the title";
const THE_SUMMARY: &str = "the summary";

/// What the seal's own statement is called where one stands in that: it holds names and
/// numbers alone.
const THE_NAMES: &str = "the names that the seal gives";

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
    /// The commit that this build is of; `None` where no commit holds what was built.
    pub commit: Option<&'a str>,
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
    /// The seal that this one would take the place of.
    pub prior: Option<Prior>,
    /// The public document in which the account keeps its links for the project, where it has
    /// one; a first seal makes it where it has none.
    pub links: Option<String>,
    /// When the project's current state was made, in milliseconds since the Unix epoch:
    /// when its lander last put anything in. `None` where the board does not say.
    pub last_landed: Option<u64>,
    /// What the check for secrets says of all of it: what stops the seal, where anything
    /// does.
    pub checked: Result<Said, Box<Stopped>>,
    /// The digest that a yes to this names; `None` where the check stops the seal, to
    /// which there is no yes.
    pub digest: Option<String>,
    /// The draft that the title stands in.
    pub(super) staging: String,
    /// What each of the files that read as the state has them is.
    beneath: Vec<Made>,
    /// The seal itself; `None` where the check stops it.
    pub(super) ready: Option<Box<Ready>>,
}

/// The seal of a change that a further one takes the place of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prior {
    /// The version that is the seal.
    pub version: String,
    /// The change's edition.
    pub edition: String,
    /// How many positions its own publication put there.
    pub(super) extent: u64,
    /// Whether it says all that this one would: then nothing is to be handed in.
    pub says_the_same: bool,
    /// Whether the files are as it has them, all of them and no other.
    pub same_files: bool,
    /// Whether it is over the same state.
    pub same_state: bool,
    /// The paths of the files that it has and that this one would not.
    pub no_longer: Vec<String>,
    /// Whether it is in the project already: a landing voids the yes that was given to end it
    /// (CHANGE-SETS-1364).
    pub is_in: InProject,
}

/// What the landing of the last seal adds to what the digest of the next one is of: nothing
/// where none of it is known.
fn landed_word(is_in: &InProject) -> Option<&'static str> {
    match is_in {
        InProject::No => None,
        InProject::Since(_) => Some(LANDED[0]),
        InProject::NotKnown { .. } => Some(LANDED[1]),
    }
}

/// The two words that it can add.
const LANDED: [&str; 2] = ["landed", "landed_not_known"];

/// A seal that is ready to be sent: what was shown, and nothing else.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Ready {
    pub(super) composed: Composed,
    /// Each file as the change was read to have it, in the order of the seal's.
    pub(super) files: Vec<AsRead>,
    /// The answer of the check for secrets over the files, and that over the page.
    pub(super) of_the_files: Checked,
    pub(super) of_the_page: Checked,
    /// The digest of what it says, which is the one that a yes names.
    pub(super) digest: String,
}

/// A file as it was read, for the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AsRead {
    pub(super) path: String,
    pub(super) beneath: Vec<u8>,
    pub(super) words: Vec<u8>,
    pub(super) executable: bool,
    /// The words of each part that another document published.
    pub(super) public: Vec<Vec<u8>>,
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
    /// It brings files in or takes files out, and a seal of this build says neither: it would
    /// go out without them, for good.
    Paths {
        /// The paths that it brings files in at.
        added: Vec<String>,
        /// The paths of the files that it takes out.
        removed: Vec<String>,
    },
    /// The change changes nothing: it edits no file, or these alone, which read as the
    /// state has them.
    Nothing {
        /// Their paths.
        as_beneath: Vec<String>,
        /// The change's last seal, where it has one: that stands all the same.
        sealed: Option<String>,
    },
    /// What was published of the change before is not read by this build: the document or
    /// the version, and what was met.
    Edition {
        /// Its address.
        address: String,
        /// What was met.
        met: String,
    },
    /// Its title is public already, on this page, which is no seal's: an earlier build let
    /// the draft of the new words be published by hand.
    PublicElsewhere(String),
    /// It holds what this build does not read: each file, by its path or its document, and
    /// what was met.
    NotRead(Vec<(String, String)>),
    /// Files of it hold words of a document that is not public, and is no draft for the
    /// new words of a change: each file's path with that document.
    Quotes(Vec<(String, String)>),
    /// It would put in place a record of the judges that this build does not read whole: what
    /// was met (CHANGE-SETS-1242).
    Record(String),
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
    /// A move left something out of it, so a part would go out as all of it.
    LeftOut,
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
#[derive(Debug, Clone)]
pub(in crate::change) struct Read {
    pub(in crate::change) touched: Touched,
    /// The bytes of the version beneath.
    pub(in crate::change) before: Vec<u8>,
    pub(in crate::change) words: Vec<u8>,
    /// Each stretch of it, in order.
    pub(in crate::change) stretches: Vec<Stretch>,
    /// Which lines moved.
    pub(in crate::change) moves: Vec<Moved>,
}

/// A stretch of a file's words that stand side by side in one document.
#[derive(Debug, Clone)]
pub(in crate::change) struct Stretch {
    /// Where it stands in the file's bytes.
    pub(in crate::change) at: Range<usize>,
    /// Where its words come from.
    pub(in crate::change) stands: Stands,
}

/// Where words of a file come from. An address is given by its components before the last
/// and that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) enum Stands {
    /// The version beneath holds them, from this position on.
    Kept(u64),
    /// They are new: a private draft of the change holds them.
    New(String, u64),
    /// Another document published them.
    Public(String, u64),
}

impl Stretch {
    /// Returns whether `next`, which stands right behind it in the file, goes on from it.
    fn runs_on(&self, next: &Stretch) -> bool {
        let width = self.at.len() as u64;
        match (&self.stands, &next.stands) {
            (Stands::Kept(at), Stands::Kept(then)) => at + width == *then,
            (Stands::New(prefix, first), Stands::New(other, then)) | (Stands::Public(prefix, first), Stands::Public(other, then)) => prefix == other && first + width == *then,
            _ => false,
        }
    }

    fn is_new(&self) -> bool {
        matches!(self.stands, Stands::New(..))
    }
}

/// Reads what the seal of the change `asked` would make public. Nothing is written.
///
/// **Cost.** The reads of the record of the project's current state and of its label;
/// one query for an earlier seal, and that seal's own reads where there is one; two images
/// and two texts for each file; one `doc_metadata` for the drafts, and one for the
/// documents that other words stand in; the price of the publication; the change's own
/// reads again; and the owner's lines, where the check for secrets found anything.
///
/// # Errors
///
/// In this order: [`NotForeseen::LeftOut`]; [`NotForeseen::Paths`]; [`NotForeseen::Follows`];
/// [`NotForeseen::Title`]; [`NotForeseen::Edition`], [`NotForeseen::PublicElsewhere`]; [`NotForeseen::NotRead`]; [`NotForeseen::Quotes`];
/// [`NotForeseen::Nothing`]; [`NotForeseen::Record`]; [`NotForeseen::TooMuch`]; [`NotForeseen::Moved`]; and what
/// fails of a read, where it does. A secret is no error: it is told with all the rest
/// ([`Foreseen::checked`]).
///
/// **Precondition.** `reader` reads under the session of `asked`, which is the maker's,
/// and the change was found whole.
pub fn foresee(asked: &Asked<'_>, reader: &mut Reader<'_>) -> Result<Foreseen, NotForeseen> {
    let Asked { board, token, account, kept, found, current, summary, own, commit } = *asked;
    if kept.has_left_out() {
        return Err(NotForeseen::LeftOut);
    }
    // Ahead of every other look: what is sealed is public for good.
    let document = kept.document();
    if document.has_paths() {
        return Err(NotForeseen::Paths { added: document.added.iter().map(|added| added.path.clone()).collect(), removed: document.removed.iter().map(|removed| removed.path.clone()).collect() });
    }
    let current = reader.made(current)?;
    if let Some(branch) = current.statement.and_then(|statement| statement.reference) {
        return Err(NotForeseen::Follows { branch });
    }
    let tree = found.acted.tree.address.clone();
    let label = reader.label(&tree)?.map(|label| label.text);
    let title = kept.title(reader)?.map_err(NotForeseen::Title)?;
    let stands = &kept.document().title;
    let staging = stands.document().unwrap_or_default();
    let earlier = earlier(reader, kept)?;
    let Came { changed: all, as_beneath } = files_of(asked, reader, &staging)?;
    if all.is_empty() {
        return Err(NotForeseen::Nothing { as_beneath: as_beneath.into_iter().map(|made| made.path).collect(), sealed: earlier.map(|sealed| sealed.version) });
    }
    if let Some(met) = all.iter().find(|file| file.touched.path == PATH).and_then(|file| new_record(&file.words).err()) {
        return Err(NotForeseen::Record(met));
    }
    let mut published = Published::default();
    let mut summary_stands = None;
    if let Some(sealed) = &earlier {
        let new = all.iter().flat_map(|file| &file.stretches).filter_map(|stretch| if let Stands::New(chain, first) = &stretch.stands { StoredIspan { chain: chain.clone(), first: *first, width: 1 }.document() } else { None });
        for draft in new.chain([staging.clone()]).collect::<BTreeSet<String>>() {
            for (from, to) in records(reader, &draft, Links { to: Some(&sealed.edition), ..Links::default() })? {
                published.add(from, to);
            }
        }
        if sealed.summary == summary.as_bytes() {
            let asks = Asks { board, token, at: None };
            summary_stands = image(&asks, &sealed.version, &sealed.version)?.ok().and_then(|(image, _)| composed::summary_in(sealed, summary, &image));
        }
    }
    let by = by(commit);
    let composed = composed(&composed::Of { maker: account, state: &found.acted.snapshot, read_at: kept.as_of, by: &by, title: (stands, &title), summary, summary_stands, files: &all, published: &published });
    let page = composed.page();
    let content = SaysToAll::of(&composed.says, &page);
    let landed = earlier.as_ref().map(|sealed| is_in(reader, sealed)).transpose()?.unwrap_or(InProject::No);
    let landed_word = landed_word(&landed);
    let prior = earlier.map(|sealed| {
        let own = SaysToAll::of(&sealed.says, sealed.page());
        let has = |path: &String| composed.says.files.iter().any(|file| file.path == *path);
        Prior {
            extent: sealed.page().len() as u64 + 1,
            says_the_same: own == content,
            same_files: own.files == content.files,
            same_state: own.state == content.state,
            no_longer: sealed.says.files.iter().map(|file| &file.path).filter(|path| !has(path)).cloned().collect(),
            version: sealed.version,
            edition: sealed.edition,
            is_in: landed,
        }
    });
    let links = super::sealing::document_of_links(reader, account, &tree)?;
    let statement = composed.says.value();
    fits(asked, reader, &staging, prior.as_ref(), &composed, &statement)?;
    if !kept.since(reader)?.is_nothing() {
        return Err(NotForeseen::Moved);
    }
    let lines = || OwnersLines::read_for(board, token, account);
    let sections = Sections::of(&title, summary, &all);
    let place = |at: Range<u64>| sections.place(at.start);
    let of_the_files = look_past(Matter::of_a_record(&place, sections.things(), own).under(token), lines);
    // As it will stand, each word beside those that it stands beside there.
    let on_the_page = |at: Range<u64>| place_on(&composed, &all, at.start);
    let of_the_page = look_past(Matter::of_a_record(&on_the_page, composed.things(&statement), own).under(token), lines);
    let term = board.board_term()?.map(|term| hex::encode(&term.chain));
    let named = NamedBy { term: term.as_deref(), board, account, change: kept.address() };
    let (checked, ready) = match (of_the_files, of_the_page) {
        (Ok(of_the_files), Ok(of_the_page)) => {
            let said = of_the_files.said();
            let digest = named.digest(prior.as_ref().map(|prior| prior.version.as_str()), landed_word, &content);
            let publics = publics(reader, &composed.says)?;
            let files = all.iter().zip(publics).map(|(file, public)| AsRead { path: file.touched.path.clone(), beneath: file.before.clone(), words: file.words.clone(), executable: file.touched.executable, public }).collect();
            (Ok(said), Some(Box::new(Ready { composed: composed.clone(), files, of_the_files, of_the_page, digest })))
        }
        (Err(stopped), _) | (Ok(_), Err(stopped)) => (Err(Box::new(stopped)), None),
    };
    let files = all.into_iter().map(|file| file.touched).collect();
    Ok(Foreseen {
        account: account.to_string(),
        change: kept.address().to_string(),
        title,
        summary: summary.to_string(),
        tree,
        label,
        state: found.acted.snapshot.clone(),
        files,
        as_beneath: as_beneath.iter().map(|made| made.path.clone()).collect(),
        prior,
        links,
        last_landed: current.time.map(|testimony| testimony.time),
        checked,
        digest: ready.as_ref().map(|ready| ready.digest.clone()),
        staging,
        beneath: as_beneath,
        ready,
    })
}

/// Reads the words of each part of each file that another document published.
fn publics(reader: &Reader<'_>, says: &Says) -> Result<Vec<Vec<Vec<u8>>>, Refusal> {
    let mut out = Vec::with_capacity(says.files.len());
    for file in &says.files {
        let public: Vec<StoredIspan> = file.parts.iter().filter_map(sealed::published).collect();
        let slots: Vec<&[StoredIspan]> = public.iter().map(std::slice::from_ref).collect();
        out.push(if slots.is_empty() { Vec::new() } else { reader.words(&file.path, 0, &slots)? });
    }
    Ok(out)
}

// ── an earlier seal ───────────────────────────────────────────────────────

/// Reads the records that publications left in the private draft `draft` and that `asked`
/// matches: where the draft's words stand, and where they were published
/// (CODE-ORGANIZATION-1137).
pub(super) fn records(reader: &Reader<'_>, draft: &str, asked: Links<'_>) -> Result<Vec<(StoredIspan, StoredIspan)>, Refusal> {
    let own = |link: &str| crate::tree::read::home_of(link) == Some(draft);
    let found = reader.every(Links { home: Some(draft), ty: &[T_CORRESPONDENCE], ..asked }, |link, value| own(link) && value.typed_exactly(T_CORRESPONDENCE))?;
    let span = |slot: &[crate::board::LinkSpan]| match slot {
        [span] => StoredIspan::of(span),
        _ => None,
    };
    Ok(found.iter().filter_map(|(_, value)| span(&value.from).zip(span(&value.to))).filter(|(from, to)| from.width == to.width).collect())
}

/// Finds the edition of the change `kept`: the one that its document names, and else the
/// one that its title was published in (CHANGE-SETS-1423). `None` where it was never
/// handed in.
///
/// **Cost.** Nothing where the document names it, and else one query.
///
/// # Errors
///
/// What fails of a read.
pub fn edition_of(reader: &Reader<'_>, kept: &Kept) -> Result<Option<String>, Refusal> {
    if let Some(edition) = &kept.document().edition {
        return Ok(Some(edition.clone()));
    }
    let title = &kept.document().title;
    let (staging, first) = (title.document().unwrap_or_default(), format!("{}.{}", title.chain, title.first));
    let holds = |from: &StoredIspan| from.chain == title.chain && from.first <= title.first && title.first < from.reach();
    Ok(records(reader, &staging, Links { from: Some(&first), ..Links::default() })?.into_iter().find(|(from, _)| holds(from)).and_then(|(_, to)| to.document()))
}

/// Reads the newest seal of the change `kept`; `None` where it was never handed in.
fn earlier(reader: &Reader<'_>, kept: &Kept) -> Result<Option<Sealed>, NotForeseen> {
    let Some(edition) = edition_of(reader, kept)? else { return Ok(None) };
    let not_read = |address: &str, met: String| NotForeseen::Edition { address: address.to_string(), met };
    let version = sealed::newest(reader, &edition)?.ok_or_else(|| not_read(&edition, "it has no version".to_string()))?;
    match sealed::read(reader, &version)? {
        Ok(sealed) => Ok(Some(sealed)),
        Err(NoSeal::Unknown(fault)) => Err(not_read(&version, fault.to_string())),
        Err(_) => Err(NotForeseen::PublicElsewhere(edition)),
    }
}

/// Finds the seal of the change `kept` that the yes `yes` was given to, and whether it
/// is the newest: the one whose answer was lost, where the same line is typed again, or where
/// the run that sent it had none.
///
/// **Cost.** [`edition_of`]'s; and one `doc_metadata`, with the reads of each seal from
/// the newest on back to that one, or to the first.
///
/// # Errors
///
/// What fails of a read. A seal that this build does not read is passed over.
pub fn made_by(board: &Board, account: &str, reader: &Reader<'_>, kept: &Kept, yes: &str) -> Result<Option<(Sealed, bool)>, NotForeseen> {
    let Some(made) = AllMade::of(board, account, reader, kept)? else { return Ok(None) };
    for n in (1..=made.last).rev() {
        if let Some((sealed, _)) = made.read(reader, n)?.filter(|(_, digests)| digests.iter().any(|digest| digest == yes)) {
            return Ok(Some((sealed, n == made.last)));
        }
    }
    Ok(None)
}

/// All the seals of a change, to be read one by one.
struct AllMade<'m> {
    board: &'m Board,
    account: &'m str,
    change: &'m str,
    term: Option<String>,
    edition: String,
    last: u64,
}

impl<'m> AllMade<'m> {
    /// Finds them; `None` where the change was never handed in.
    fn of(board: &'m Board, account: &'m str, reader: &Reader<'_>, kept: &'m Kept) -> Result<Option<AllMade<'m>>, NotForeseen> {
        let Some(edition) = edition_of(reader, kept)? else { return Ok(None) };
        let last = sealed::newest(reader, &edition)?.and_then(|newest| sealed::number_of(&edition, &newest)).unwrap_or_default();
        let term = board.board_term()?.map(|term| hex::encode(&term.chain));
        Ok(Some(AllMade { board, account, change: kept.address(), term, edition, last }))
    }

    /// Reads the one of the number `n`, with each digest that a yes to what it says can have
    /// named: by whether the seal before it had landed then. `None` where this build does not
    /// read it.
    fn read(&self, reader: &Reader<'_>, n: u64) -> Result<Option<(Sealed, Vec<String>)>, NotForeseen> {
        let Ok(sealed) = sealed::read(reader, &sealed::version(&self.edition, n))? else { return Ok(None) };
        let prior = (n > 1).then(|| sealed::version(&self.edition, n - 1));
        let named = NamedBy { term: self.term.as_deref(), board: self.board, account: self.account, change: self.change };
        let content = SaysToAll::of(&sealed.says, sealed.page());
        let landed = if prior.is_some() { &LANDED[..] } else { &[] };
        let digests = std::iter::once(None).chain(landed.iter().copied().map(Some)).map(|landed| named.digest(prior.as_deref(), landed, &content)).collect();
        Ok(Some((sealed, digests)))
    }
}

/// What a seal says to everybody, for two of them to be compared: each part laid out one
/// way, however its words stand on the page.
#[derive(PartialEq, Eq)]
struct SaysToAll {
    state: String,
    title: Vec<u8>,
    summary: Vec<u8>,
    files: Vec<(String, String, String, bool, Vec<Laid>)>,
}

/// A stretch of a file, by what it says and not by where that stands on a page.
#[derive(PartialEq, Eq)]
enum Laid {
    Kept(u64, u64),
    New(Vec<u8>),
    Public(String, u64),
}

impl SaysToAll {
    fn of(says: &Says, page: &[u8]) -> SaysToAll {
        let on = |place| sealed::on(page, place).to_vec();
        let laid = |parts: &[Part]| {
            let mut out: Vec<Laid> = Vec::new();
            for part in parts {
                match (part, out.last_mut()) {
                    (Part::New(place), Some(Laid::New(words))) => words.extend(on(*place)),
                    (Part::New(place), _) => out.push(Laid::New(on(*place))),
                    (Part::Kept(place), _) => out.push(Laid::Kept(place.at, place.width)),
                    (Part::Public { address, width }, _) => out.push(Laid::Public(address.clone(), *width)),
                }
            }
            out
        };
        SaysToAll { state: says.state.clone(), title: on(says.title), summary: on(says.summary), files: says.files.iter().map(|file| (file.path.clone(), file.file.clone(), file.version.clone(), file.executable, laid(&file.parts))).collect() }
    }
}

/// What a digest is of beside what the seal says.
struct NamedBy<'n> {
    term: Option<&'n str>,
    board: &'n Board,
    account: &'n str,
    change: &'n str,
}

impl NamedBy<'_> {
    /// Returns the digest: `landed` is what the landing of `prior` adds, where there is any.
    fn digest(&self, prior: Option<&str>, landed: Option<&str>, content: &SaysToAll) -> String {
        let mut digest = Digest::of(SEALS);
        digest.maybe(self.term);
        for field in [&self.board.dialed().to_string(), self.account, self.change] {
            digest.field(field);
        }
        digest.maybe(prior);
        // Where nothing has landed nothing is added. No state's address is such a word.
        if let Some(landed) = landed {
            digest.field(landed);
        }
        digest.field(&content.state);
        digest.field(&content.title);
        digest.field(&content.summary);
        digest.list(content.files.iter(), |digest, (path, file, version, executable, parts)| {
            for field in [path, file, version] {
                digest.field(field);
            }
            digest.number(u64::from(*executable));
            digest.list(parts.iter(), |digest, part| match part {
                Laid::New(words) => {
                    digest.number(0);
                    digest.field(words);
                }
                Laid::Kept(at, width) => {
                    digest.number(1);
                    digest.number(*at);
                    digest.number(*width);
                }
                Laid::Public(address, width) => {
                    digest.number(2);
                    digest.field(address);
                    digest.number(*width);
                }
            });
        });
        digest.end()
    }
}

// ── the files ─────────────────────────────────────────────────────────────

/// What the files that a change edits came to, by path.
struct Came {
    /// Those that it changes.
    changed: Vec<Read>,
    /// Those that read as the state has them.
    as_beneath: Vec<Made>,
}

/// Reads the files that the change edits.
fn files_of(asked: &Asked<'_>, reader: &Reader<'_>, staging: &str) -> Result<Came, NotForeseen> {
    let names = asked.found.state.names();
    let (mut edited, mut strange) = (Vec::new(), Vec::new());
    for own in &asked.kept.document().files {
        match names.of(&own.file).and_then(|named| Some((named, named.version.as_deref()?))) {
            Some((named, version)) => edited.push((named, version, own.draft.as_str())),
            None => strange.push((own.file.clone(), "the state that the change is over has no such file".to_string())),
        }
    }
    edited.sort_by(|(one, ..), (other, ..)| one.path.cmp(&other.path));
    let drafts: Vec<&str> = edited.iter().map(|(.., draft)| *draft).collect();
    let answers = metadata_answers(&drafts, |frame| reader.op(frame), too_large).map_err(Refusal::from)?;
    let merged = answers.iter().map(|answer| sole_entry(answer).is_some_and(|entry| entry["merge"].is_object()));
    let older = answers.iter().map(|answer| older(reader, sole_entry(answer))).collect::<Result<Vec<_>, _>>()?;
    let (mut came, mut quotes) = (Came { changed: Vec::new(), as_beneath: Vec::new() }, Vec::new());
    for (((named, version, draft), merged), older) in edited.into_iter().zip(merged).zip(&older) {
        if merged {
            strange.push((named.path.clone(), format!("a merge was put into it, and a merge can leave places that nobody settled, for which this build does not look here. `skep merge --undo {draft} --kind <kind>` takes the merge out again, by the kind that it was made with. Where the draft was written in since, `skep restore` puts it back as it stood before the merge, and `skep merge --withdraw {draft} --kind <kind>` then takes the mark of the merge off it. The change does not count either before `skep change mend` has given the line for it")));
            continue;
        }
        let own: Vec<&str> = [staging, draft].into_iter().chain(older.iter().map(String::as_str)).collect();
        match file_of(asked, reader, &own, named, version, draft)? {
            Ok(Ok(read)) => came.changed.push(*read),
            Ok(Err(made)) => came.as_beneath.push(made),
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
    Ok(came)
}

/// Returns the drafts that the change had of a file before it was moved, the newest first:
/// those that the draft which the board describes by `entry` was made from.
fn older(reader: &Reader<'_>, entry: Option<&serde_json::Value>) -> Result<Vec<String>, Refusal> {
    // A version is no draft's own address.
    let made_from = |entry: &serde_json::Value| entry["source"].as_str().filter(|source| own_document(source).as_deref() == Some(*source)).map(str::to_string);
    let (mut drafts, mut source) = (Vec::new(), entry.and_then(made_from));
    while let Some(draft) = source.take().filter(|draft| !drafts.contains(draft)) {
        let Some(entry) = reader.metadata(&draft)?.filter(|entry| entry["published"] == false) else { break };
        drafts.push(draft);
        source = made_from(&entry);
    }
    Ok(drafts)
}

/// Why a file is not sealed as it stands.
enum NotOne {
    /// It holds something that this build does not read.
    Strange(String),
    /// It holds words of these documents, which are not public.
    Quotes(BTreeSet<String>),
}

/// Reads one file: as the change has it or, where that is what the state has, what that is.
/// Its new words stand in one of `of_the_change`.
#[allow(clippy::type_complexity)]
fn file_of(asked: &Asked<'_>, reader: &Reader<'_>, of_the_change: &[&str], named: &Named, version: &str, draft: &str) -> Result<Result<Result<Box<Read>, Made>, NotOne>, NotForeseen> {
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
    let (hash, executable) = (Hash::of(&words), named.executable.is_some());
    if before == words {
        return Ok(Ok(Err(Made { path: named.path.clone(), hash, executable })));
    }
    let stretches = match stretches_of(reader, &was, &now, of_the_change)? {
        Ok(stretches) => stretches,
        Err(documents) => return Ok(Err(NotOne::Quotes(documents))),
    };
    let (lines, moves) = lines::counted(&before, &words);
    let touched = Touched { path: named.path.clone(), document: named.document.clone(), version: version.to_string(), draft: draft.to_string(), lines, hash, executable };
    Ok(Ok(Ok(Box::new(Read { touched, before, words, stretches, moves }))))
}

/// Cuts a file into its stretches, `was` the image of the version beneath and `now` that
/// of the draft. New words stand in one of `of_the_change`.
///
/// The inner error is the documents of words that are neither public, nor new, nor in the
/// version beneath.
fn stretches_of(reader: &Reader<'_>, was: &Image, now: &Image, of_the_change: &[&str]) -> Result<Result<Vec<Stretch>, BTreeSet<String>>, Refusal> {
    let document = |ispan: &ImageIspan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document().unwrap_or_default();
    let mut beneath: BTreeMap<&str, Vec<&ImageIspan>> = BTreeMap::new();
    for old in was.ispans() {
        beneath.entry(&old.prefix).or_default().push(old);
    }
    beneath.values_mut().for_each(|olds| olds.sort_by_key(|old| old.first));
    let (mut stretches, mut asked) = (Vec::<Stretch>::new(), BTreeSet::<String>::new());
    let mut push = |stretch: Stretch| match stretches.last_mut() {
        Some(last) if last.runs_on(&stretch) => last.at.end = stretch.at.end,
        _ => stretches.push(stretch),
    };
    for ispan in now.ispans() {
        let (home, from) = (document(ispan), ispan.ordinal as usize - 1);
        if of_the_change.contains(&home.as_str()) {
            push(Stretch { at: from..from + ispan.width as usize, stands: Stands::New(ispan.prefix.clone(), ispan.first) });
            continue;
        }
        let none = Vec::new();
        let olds = beneath.get(ispan.prefix.as_str()).unwrap_or(&none);
        let (mut at, end) = (ispan.first, ispan.first + ispan.width);
        while at < end {
            let behind = olds.partition_point(|old| old.first <= at);
            let holding = olds[..behind].iter().rev().find(|old| old.first + old.width > at);
            let (until, stands) = match holding {
                Some(old) => (old.first + old.width, Stands::Kept(old.ordinal + (at - old.first))),
                None => {
                    asked.insert(home.clone());
                    (olds.get(behind).map_or(end, |old| old.first), Stands::Public(ispan.prefix.clone(), at))
                }
            };
            let until = until.min(end);
            let start = from + (at - ispan.first) as usize;
            push(Stretch { at: start..start + (until - at) as usize, stands });
            at = until;
        }
    }
    let documents: Vec<String> = asked.into_iter().collect();
    let answers = metadata_answers(&documents, |frame| reader.op(frame), too_large)?;
    let is_public = |answer: &serde_json::Value| Rejection::of_one(answer).is_none() && sole_entry(answer).is_some_and(|entry| entry["published"] == true);
    let private: BTreeSet<String> = documents.into_iter().zip(&answers).filter(|(_, answer)| !is_public(answer)).map(|(document, _)| document).collect();
    Ok(if private.is_empty() { Ok(stretches) } else { Err(private) })
}

/// Returns why a text was not read, as a clause.
pub(super) fn cause_of(answer: &Answer) -> String {
    let of = |member: &str| answer.value[member].as_str().unwrap_or("?").to_string();
    match answer.value["cause"].as_str().unwrap_or_default() {
        "too_large" => format!("it is {} bytes, and one of more than {} is not read here", of("positions"), of("cap")),
        "unknown_item" => format!("it holds something that this build does not know, {}", shown(of("kind").as_bytes())),
        "arrangement_moved" => "it changed while it was read".to_string(),
        cause => format!("the board's answer is none that this build reads ({})", shown(cause.as_bytes())),
    }
}

/// Asks that the seal goes into one publication, and into one write ahead of it.
///
/// The board is asked the price of the very publication, its words that are not typed yet
/// at the end, where it finds nothing: it weighs all ahead of those, and their own weight
/// is added here.
fn fits(asked: &Asked<'_>, reader: &Reader<'_>, staging: &str, prior: Option<&Prior>, composed: &Composed, statement: &str) -> Result<(), NotForeseen> {
    // Behind all that any draft can hold by now.
    let last = StoredIspan { chain: kept_chain(asked.kept), first: 1 << 40, width: 0 };
    let spans = composed.ispans(&last);
    let is_typed = |span: &&StoredIspan| span.chain == last.chain && span.first >= last.first;
    let (typed, stands): (Vec<&StoredIspan>, Vec<&StoredIspan>) = spans.iter().partition(is_typed);
    let order: Vec<StoredIspan> = stands.into_iter().chain(typed.iter().copied()).cloned().collect();
    let ispans = spelled(&order);
    let others = composed.other_drafts(staging);
    let also: Vec<&str> = others.iter().map(String::as_str).collect();
    let links = [link_entry("member", addrs_end(&["edition"]), addrs_end(&[&asked.found.acted.tree.address]), addrs_end(&[T_FOR_TREE]), None)];
    let common = PublishMembers { draft: Some(staging), also: &also, keep_base: true, ..PublishMembers::default() };
    let members = match prior {
        None => PublishMembers { account: Some(asked.account), mint: true, links: &links, ..common },
        Some(prior) => PublishMembers { doc: Some(&prior.edition), base: Some((&prior.version, prior.extent)), require_head: true, ..common },
    };
    let page: u64 = composed.pieces.iter().map(|piece| piece.words.len() as u64).sum();
    let new: u64 = composed.pieces.iter().filter(|piece| !matches!(piece.comes, Comes::Edition(..))).map(|piece| piece.words.len() as u64).sum::<u64>() + 1;
    let holds = |what: &'static str, holds: u64, takes: u64| if holds > takes { Err(NotForeseen::TooMuch { what, holds, takes }) } else { Ok(()) };
    let request = REQUEST_BODY_BYTES as u64;
    holds("stretches of words", ispans.len() as u64, MAX_WIRE_ISPANS as u64)?;
    holds("bytes in all, with what the seal says of each file", page * VALUE_BYTES + statement.len() as u64 + ATOM_BYTES, request)?;
    let types = frames::insert_values(staging, 1, &[Content::Text(&composed.typed), Content::Atom(statement)], 1, None);
    holds("bytes of what the seal says of each file, with its summary", types.to_string().len() as u64 + SIGNATURE_BYTES, request)?;
    let frame = frames::price(&PriceFrame { ispans: &ispans, members });
    holds("bytes of the addresses of its words", frame.to_string().len() as u64 + SIGNATURE_BYTES, request)?;
    let answer = reader.op(&frame)?;
    if let Some(rejection) = Rejection::of(&answer) {
        return Err(Refusal::of(&rejection, staging, &answer).into());
    }
    let cost = publish_cost(&answer).ok_or_else(|| Refusal::shape("publish_cost"))?;
    let to_type = composed.typed.len() as u64 + statement.len() as u64;
    holds("bytes of new words, its title and its summary among them", new, cost.position_budget)?;
    holds("stretches of new words", cost.units + typed.len() as u64, cost.unit_budget)?;
    holds("documents of yours that hold links", cost.entry_reads(), cost.entry_budget)?;
    holds("lookups for the board to make", cost.reads(), cost.read_budget)?;
    holds("bytes for the board to store", cost.staged_bytes + to_type + RECORD_BYTES * (typed.len() as u64 + 1), cost.byte_budget)
}

/// Returns the chain of addresses that the words of the change's staging draft stand in.
fn kept_chain(kept: &Kept) -> String {
    kept.document().title.chain.clone()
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
                Of::File(file) => things.extend(file.stretches.iter().map(|stretch| (from + stretch.at.start as u64, Thing::Text(&file.words[stretch.at.clone()]), stretch.is_new()))),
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

/// Returns what stands at the position `at` of the version that would be published.
fn place_on(composed: &Composed, all: &[Read], at: u64) -> Place {
    let mut from = 2;
    for piece in &composed.pieces {
        let until = from + piece.words.len() as u64;
        if at < from {
            break;
        }
        if at < until {
            let into = (at - from) as usize;
            let line = |words: &[u8]| 1 + words.iter().filter(|byte| **byte == b'\n').count() as u64;
            match piece.is {
                Is::Title => return Place::Thing(THE_TITLE.to_string()),
                Is::Summary(within) => return Place::Text { what: THE_SUMMARY.to_string(), line: line(&composed_summary(composed)[..within + into]) },
                // It begins in the words behind it.
                Is::Between => return place_on(composed, all, until),
                Is::File(k, within) => return Place::File { path: shown(all[k].touched.path.as_bytes()), line: Some(line(&all[k].words[..within + into])), commit: None },
            }
        }
        from = until;
    }
    Place::Thing(THE_NAMES.to_string())
}

fn composed_summary(composed: &Composed) -> Vec<u8> {
    composed.pieces.iter().filter(|piece| matches!(piece.is, Is::Summary(_))).flat_map(|piece| piece.words.iter().copied()).collect()
}

/// What of a statement is another than in the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Altered {
    /// The seal that this one would take the place of: that one then, and this one now.
    Prior(Option<String>, Option<String>),
    /// The last seal has landed since, or is not known to be out of the project any more.
    Landed(InProject),
    /// The state that the change is over, now.
    State(String),
    /// The title.
    Title,
    /// This file, by its path, is changed now, and was not.
    Comes(String),
    /// This file is changed no more.
    Goes(String),
    /// This file is changed otherwise.
    File(String),
}

impl Foreseen {
    /// Returns what would go public otherwise than by `before`, the statement of the same line
    /// that was read earlier. Where the two have another digest and nothing is returned, a file
    /// reads as it did, and which of its words are new is another.
    pub fn altered_since(&self, before: &Foreseen) -> Vec<Altered> {
        let prior = |of: &Foreseen| of.prior.as_ref().map(|prior| prior.version.clone());
        let mut altered = Vec::new();
        if prior(before) != prior(self) {
            altered.push(Altered::Prior(prior(before), prior(self)));
        }
        let is_in = |of: &Foreseen| of.prior.as_ref().map(|prior| prior.is_in.clone());
        if let Some(now) = is_in(self).filter(|now| prior(before) == prior(self) && is_in(before).as_ref().map(landed_word) != Some(landed_word(now))) {
            altered.push(Altered::Landed(now));
        }
        if before.state != self.state {
            altered.push(Altered::State(self.state.clone()));
        }
        if before.title != self.title {
            altered.push(Altered::Title);
        }
        let of = |all: &[Touched], path: &str| all.iter().find(|file| file.path == path).map(|file| (file.hash.clone(), file.executable, file.version.clone()));
        for file in &self.files {
            match of(&before.files, &file.path) {
                None => altered.push(Altered::Comes(file.path.clone())),
                was if was != of(&self.files, &file.path) => altered.push(Altered::File(file.path.clone())),
                _ => {}
            }
        }
        altered.extend(before.files.iter().filter(|file| of(&self.files, &file.path).is_none()).map(|file| Altered::Goes(file.path.clone())));
        altered
    }

    /// Returns the title; `None` where a secret stands in it, or it could not be judged.
    pub fn title_shown(&self) -> Option<&[u8]> {
        (!self.is_met(|place| matches!(place, Place::Thing(what) if what == THE_TITLE))).then_some(&self.title)
    }

    /// Returns the summary; `None` where a secret stands in it, or it could not be judged.
    pub fn summary_shown(&self) -> Option<&str> {
        (!self.is_met(|place| matches!(place, Place::Text { what, .. } if what == THE_SUMMARY))).then_some(&self.summary)
    }

    /// Returns which lines of the file number `k` moved; `None` where the check stops the
    /// seal, or there is no such file.
    pub fn moves(&self, k: usize) -> Option<&[Moved]> {
        Some(&self.ready.as_ref()?.composed.says.files.get(k)?.lines.moves)
    }

    /// Returns which build the seal would name as the one that wrote it.
    pub fn written_by(&self) -> Option<&str> {
        Some(&self.ready.as_ref()?.composed.says.by)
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
    /// ([`beside::beside`]): one that reads as the state has it among them, since an
    /// export from before it was put back left it there as it was edited.
    pub fn made(&self) -> Vec<Made> {
        self.files.iter().map(|file| Made { path: file.path.clone(), hash: file.hash.clone(), executable: file.executable }).chain(self.beneath.iter().cloned()).collect()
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
        if stands(|place| matches!(place, Place::Thing(what) if what == THE_NAMES)) {
            take_out.push("no command of this build gives a file of a project another name: leave that file out of the change, by putting its words back as they were".to_string());
        }
        if stands(|place| matches!(place, Place::Thing(what) if what == THE_TITLE)) {
            take_out.push("no command of this build gives a change another title: begin another change by `skep change new`, under a title with no secret in it, and make the edits there".to_string());
        }
        let to_allow = |place: &Place| {
            let draft = match place {
                Place::File { path, .. } => self.files.iter().find(|file| shown(file.path.as_bytes()) == *path).map(|file| file.draft.as_str()),
                Place::Thing(what) if what == THE_TITLE => Some(self.staging.as_str()),
                _ => None,
            };
            draft.map_or(ToAllow::Nowhere, |draft| ToAllow::Line(format!("skep allow {draft}{words}")))
        };
        stopped.acts_on_files(&take_out, &to_allow)
    }
}
