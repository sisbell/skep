//! A word on a sealed change: a yes, a no or «hand it in again with this altered», with its
//! reason, weighed first and then published (SOURCE-CLIENT-1145).
//!
//! [`weigh`] reads all that whoever judges is told before they say yes, and writes nothing.
//! [`give`] sends what was weighed, and nothing else.
//!
//! **Of what was looked at** (CHANGE-SETS-1485). The caller hands over the digest of each
//! look at the seal. [`weigh`] reads the seal itself, whole, and goes on only where its own
//! digest is each of those, digit for digit. Where it is not, the answer names no digest that
//! was made here (CHANGE-SETS-1486): a program that had looked at nothing would send it back.
//!
//! **What is refused** ([`NotJudged`]): what is no seal; one of which any part is not read or
//! not known; a project whose record of the judges counts and lists files or folders that wait
//! for the person's own yes, since this build lands no change there but one of that record
//! alone (CHANGE-SETS-1204), on which a word is taken; one whose record does not read, since it
//! could list some, but for such a change too; a yes to a new record that does
//! not read whole; an earlier word of the same account that this build does not know
//! (CHANGE-SETS-1246); a secret in the reason; and a board that does not say itself that it
//! keeps such a judgment for good (CHANGE-SETS-1417).
//!
//! **What it corrects** ([`Weighed::corrects`], CHANGE-SETS-1090) is looked up: each judgment
//! of the account that stands on this seal, and, of the person whose project it is, each no
//! of theirs of an earlier one.
//!
//! **The digest of the statement** ([`Weighed::digest`]) is what a yes names. It is over the
//! board, the account, the seal, the digest of what was read there, the word, its reason,
//! what it corrects, whether it counts, and what it is held to of all that keeps the change
//! out ([`Held`]). So another word of the same account voids the yes, and a comment of a
//! stranger's does not (CHANGE-SETS-1092).
//!
//! **What a yes is held to, and a no is not** (CHANGE-SETS-1247, CHANGE-SETS-1530). The yes to
//! an accept is void where any cause has come or gone, and where a word that counts has on an
//! earlier seal. A no and an asking keep a change out, so they wait on nobody who wants it in:
//! no word of another account's voids the yes to one, nor a cause that such a word makes or
//! ends. Nor does a newer version of the change, at a no of the person's whose project it is,
//! since that no holds over each (CHANGE-SETS-1207). All of that is told once the word stands
//! ([`met`], CHANGE-SETS-1248); and where a yes is void, [`Weighed::altered_since`] tells by
//! what.
//!
//! **One publication holds the whole word**: the statement of what was read ([`Says`]), the
//! reason behind it, and the link from the reason to the seal, which stands in the account's
//! one document of links for the project (CHANGE-SETS-1085). So a stop leaves the word whole
//! or not at all. Ahead of it stand private writes, the words typed into the draft where
//! the account stages all its new ones, and, at the account's first link for this project,
//! the document of links.
//!
//! **The same word again** ([`Weighed::stands`]). Where the account says this already, with
//! this reason, of this reading of the seal, nothing is to be written. So a line whose
//! answer was lost finds its own word.

use super::foreseen::composed::spelled;
use super::judged::says::{word_of, Says};
use super::judged::{history, statement, History, Holding, Judgment, NotTold, Of, Verdict};
use super::judges::{Judges, PATH};
use super::sealed::{self, Another, At, Look, NoSeal, Sealed};
use super::sealing::{document_of_links, links_made, By, Links, Step, Why};
use super::standing::{self, new_record, Cause, Earlier, InProject, NotKnown, Reason, Standing, MAX_REASON_BYTES};
use super::whose::{Change, Is, Word};
use super::{acked_addr, acked_at, id, staging_draft, staging_made, types_all, write, Unwritten};
use crate::address::document_of;
use crate::allow::Lines as OwnersLines;
use crate::board::frames::{Content, T_ACCEPTED, T_ASKED, T_DECLINED};
use crate::hex;
use crate::leak_gate::{look_past, Answer as Checked, Matter, OwnSecrets, Place, Said, Stopped as Secret, Thing};
use crate::publication::StoredIspan;
use crate::tree::plan::digest::{Digest, JUDGES};
use crate::tree::plan::statement::by;
use crate::tree::read::{Reader, Refusal};
use crate::tree::signed::{LeadsFrom, Onto, Publication, Rides};

/// What the reason, and the statement ahead of it, are called where a match stands there.
const THE_REASON: &str = "the reason";
const THE_NAMES: &str = "what the word says for programs";

/// What is wrong with a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonFault {
    /// It holds no word.
    Empty,
    /// It holds a control that is neither a line's end nor a tab.
    Control,
    /// It is longer than [`MAX_REASON_BYTES`]: whoever reads the change would not be shown
    /// all of it.
    TooLong,
}

/// Returns the reason that `text` gives: one line or several, with no space at either end.
///
/// # Errors
///
/// In this order: [`ReasonFault::Empty`], [`ReasonFault::Control`],
/// [`ReasonFault::TooLong`].
pub fn reason(text: &str) -> Result<&str, ReasonFault> {
    let reason = text.trim();
    if reason.is_empty() {
        Err(ReasonFault::Empty)
    } else if reason.contains(|c: char| (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{2028}' | '\u{2029}')) {
        Err(ReasonFault::Control)
    } else if reason.len() as u64 > MAX_REASON_BYTES {
        Err(ReasonFault::TooLong)
    } else {
        Ok(reason)
    }
}

/// A word that is to be given.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// Under whom.
    pub by: By<'a>,
    /// The seal, by its version's address.
    pub seal: &'a str,
    /// What is said of it.
    pub verdict: Verdict,
    /// Why, in the form that [`reason`] gives.
    pub reason: &'a str,
    /// The digest that each look at the seal gave; at least one.
    pub reads: &'a [String],
    /// The secrets that this machine holds.
    pub own: &'a OwnSecrets,
    /// The commit that this build is of; `None` where no commit holds what was built.
    pub commit: Option<&'a str>,
}

/// An earlier judgment that a word corrects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corrects {
    /// The judgment.
    pub judgment: Judgment,
    /// The seal that it was given to.
    pub seal: String,
}

/// What a change does to the record of who judges the project (CHANGE-SETS-1243).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hands {
    /// What stands there now; or why that is not read.
    pub before: Result<Judges, String>,
    /// What the change puts there; or why that is not read whole.
    pub after: Result<Judges, String>,
}

/// A word, with all that whoever gives it is told before.
#[derive(Debug, Clone)]
pub struct Weighed {
    /// The seal.
    pub sealed: Sealed,
    /// The files that it changes, and the digest of what was read.
    pub look: Look,
    /// Where the change stands.
    pub standing: Standing,
    /// Whose word it is, and whether it counts.
    pub word: Word,
    /// Each earlier judgment that it corrects, in the order that they were given.
    pub corrects: Vec<Corrects>,
    /// The judgment that says this very thing already, where one does: nothing is to be
    /// written.
    pub stands: Option<Judgment>,
    /// What the change does to the record of the judges, where it alters that.
    pub hands: Option<Hands>,
    /// The account's document of links for the project; `None` where the first word makes one.
    pub links: Option<String>,
    /// What the check for secrets says of the words.
    pub checked: Said,
    /// What the words open with.
    pub says: Says,
    /// The digest that a yes to this names.
    pub digest: String,
    answer: Checked,
}

/// What the yes to a word is held to of where the change stands: where any of it has come or
/// gone since the statement the yes is void.
#[derive(Debug, Clone, PartialEq)]
pub struct Held<'s> {
    /// The state by whose landing the change is in the project, where it is.
    pub landed: Option<&'s str>,
    /// The causes that keep the change out.
    pub causes: Vec<&'s Cause>,
    /// The words on an earlier seal.
    pub earlier: Vec<&'s Earlier>,
    /// Those of them that this build does not know.
    pub not_known: Vec<&'s NotKnown>,
}

impl<'s> Held<'s> {
    /// Returns what the yes to `verdict` is held to, `is_the_person` saying whether it is
    /// given by the person whose project it is.
    fn of(verdict: Verdict, is_the_person: bool, standing: &'s Standing) -> Held<'s> {
        let is_a_yes = verdict == Verdict::Accepted;
        let holds = |cause: &&Cause| match cause {
            // Each is made, or ended, by what another account says.
            Cause::Declined { .. } | Cause::Asked { .. } | Cause::NotKnown { .. } | Cause::NoYes(_) | Cause::NoYesOfThePerson { .. } | Cause::YesLacks { .. } | Cause::CountsOn(_) | Cause::GoesFirst(_) => is_a_yes,
            // Each goes by what the maker signed, or by how the board answers.
            Cause::NotSigned { .. } | Cause::NotTold(_) | Cause::NoDigest(_) | Cause::ReadTwoWays => is_a_yes,
            Cause::Newer(_) | Cause::NewerUnread(..) => !(is_the_person && verdict == Verdict::Declined),
            Cause::Recorded(_) | Cause::Moved { .. } | Cause::Follows(_) | Cause::Versions(_) | Cause::NoJudge(_) | Cause::NoneCounts(_) | Cause::RecordUnread(_) | Cause::NotTakenIn(_) | Cause::ListsFiles(_) | Cause::LandedNotKnown { .. } => true,
        };
        Held {
            landed: if let InProject::Since(since) = &standing.is_in { Some(&since.state) } else { None },
            causes: standing.causes.iter().filter(holds).collect(),
            earlier: standing.earlier.iter().filter(|one| is_a_yes && one.word.no_counts).collect(),
            not_known: standing.earlier_not_known.iter().filter(|one| is_a_yes && one.no_counts).collect(),
        }
    }
}

/// What of a statement is another than in the one before it.
#[derive(Debug, Clone, PartialEq)]
pub enum Altered {
    /// This earlier word of the same account is corrected now, and was not.
    Corrects(Corrects),
    /// This one is corrected no more.
    CorrectsNoMore(Corrects),
    /// Whether the word counts.
    Counts,
    /// The change is in the project by now, since the landing that made this state, and was not
    /// told as that.
    Landed(String),
    /// This cause keeps the change out now, and did not.
    Comes(Cause),
    /// This one keeps it out no more.
    Goes(Cause),
    /// This word on an earlier seal stands now, and did not.
    Says(Earlier),
    /// This one stands no more.
    SaysNoMore(Earlier),
    /// This word on an earlier seal, which this build does not know, was not met before.
    NotKnown(NotKnown),
}

impl Weighed {
    /// Returns what the yes to this is held to.
    pub fn held(&self) -> Held<'_> {
        Held::of(self.says.verdict, self.word.is == Is::ThePersons, &self.standing)
    }

    /// Returns what the yes to this is held to and was another by `before`, the statement of
    /// the same line that was read earlier (SOURCE-CLIENT-1293).
    pub fn altered_since(&self, before: &Weighed) -> Vec<Altered> {
        let (now, then) = (self.held(), before.held());
        let link = |one: &Earlier| one.judged.judgment.link.clone();
        let mut altered: Vec<Altered> = self.corrects.iter().filter(|one| !before.corrects.contains(one)).cloned().map(Altered::Corrects).collect();
        altered.extend(before.corrects.iter().filter(|one| !self.corrects.contains(one)).cloned().map(Altered::CorrectsNoMore));
        altered.extend(((before.word.is, &before.word.yes, before.word.no_counts) != (self.word.is, &self.word.yes, self.word.no_counts)).then_some(Altered::Counts));
        altered.extend(now.landed.filter(|state| then.landed != Some(state)).map(|state| Altered::Landed(state.to_string())));
        altered.extend(now.causes.iter().filter(|cause| !then.causes.contains(cause)).map(|cause| Altered::Comes((*cause).clone())));
        altered.extend(then.causes.iter().filter(|cause| !now.causes.contains(cause)).map(|cause| Altered::Goes((*cause).clone())));
        altered.extend(now.earlier.iter().filter(|one| !then.earlier.iter().any(|known| link(known) == link(one))).map(|one| Altered::Says((*one).clone())));
        altered.extend(then.earlier.iter().filter(|one| !now.earlier.iter().any(|known| link(known) == link(one))).map(|one| Altered::SaysNoMore((*one).clone())));
        altered.extend(now.not_known.iter().filter(|one| !then.not_known.contains(one)).map(|one| Altered::NotKnown((*one).clone())));
        altered
    }
}

/// Why no word is given.
#[derive(Debug, Clone, PartialEq)]
pub enum NotJudged {
    /// What stands there is no seal that this build knows whole.
    NoSeal(Box<At>),
    /// Files of it have another text than the one whose SHA-256 it gives.
    AnotherText(Another),
    /// Its own read of the seal gives another digest than one that was handed over.
    AnotherRead,
    /// The project's record of its judges counts, and lists these files and folders for the
    /// person's own yes; and the change alters something else than that record.
    Lists(Vec<String>),
    /// That record does not read, so whether it lists any is not known: what was met.
    ListsNotKnown(String),
    /// The change would put in place a record of the judges that does not read whole, and the
    /// word is a yes.
    NewRecord(String),
    /// An earlier judgment of the account's holds something that this build does not know.
    Earlier(String),
    /// Something that looks like a secret stands in the reason.
    Secret(Box<Secret>),
    /// The board does not say that it keeps such a judgment for good: why.
    NotKept(String),
    /// A read failed, or the board refused it.
    Refused(Refusal),
}

impl From<Refusal> for NotJudged {
    fn from(refusal: Refusal) -> NotJudged {
        NotJudged::Refused(refusal)
    }
}

impl From<NotTold> for NotJudged {
    fn from(not: NotTold) -> NotJudged {
        match not {
            NotTold::Refused(refusal) => NotJudged::Refused(refusal),
            unknown => NotJudged::Earlier(unknown.to_string()),
        }
    }
}

/// Returns the type of a judgment that says `verdict`.
fn type_of(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accepted => T_ACCEPTED,
        Verdict::Declined => T_DECLINED,
        Verdict::Asked => T_ASKED,
    }
}

/// Reads all that whoever gives the word `asked` is told before it stands. Nothing is
/// written.
///
/// **Cost.** The reads of the seal and of its files; [`standing::read`]'s; one query for the
/// account's own judgments of the seal, and, of the person whose project it is, one for each
/// earlier seal; one for the document of links; the owner's lines, where the check for
/// secrets found anything; and one `GET /kept`.
///
/// # Errors
///
/// [`NotJudged`], in the order of its members but for what fails of a read. A cause that
/// keeps the change out is no error: it is told ([`Standing::causes`]).
///
/// **Precondition.** `reader` reads under the session of `asked`.
pub fn weigh(asked: &Asked<'_>, reader: &mut Reader<'_>) -> Result<Weighed, NotJudged> {
    reader.in_one_go(|reader| weighed(asked, reader))
}

fn weighed(asked: &Asked<'_>, reader: &mut Reader<'_>) -> Result<Weighed, NotJudged> {
    let Asked { by: By { board, token, account, .. }, seal, verdict, reason, reads, own, commit } = *asked;
    let sealed = match sealed::at(reader, seal)? {
        At::Seal(sealed) => *sealed,
        other => return Err(NotJudged::NoSeal(Box::new(other))),
    };
    let (_, look) = sealed::look(reader, &sealed)?.map_err(|no| match no {
        NoSeal::Unknown(met) => NotJudged::NoSeal(Box::new(At::NotKnown { version: sealed.version.clone(), met })),
        // It read as one a moment ago, and the board gave it otherwise by now.
        NoSeal::NoVersion | NoSeal::NoSeal => NotJudged::AnotherRead,
        NoSeal::Another(another) => NotJudged::AnotherText(another),
    })?;
    if reads.is_empty() || reads.iter().any(|read| *read != look.digest) {
        return Err(NotJudged::AnotherRead);
    }
    let standing = standing::read(board, reader, &sealed, &look)?;
    let is_of_the_record_alone = standing::is_of_the_record_alone(&sealed);
    if !is_of_the_record_alone {
        let listed = standing::listed(&standing.whose);
        if !listed.is_empty() {
            return Err(NotJudged::Lists(listed));
        }
        if let Some(Err(unread)) = standing.whose.record.as_ref().map(|record| &record.says) {
            return Err(NotJudged::ListsNotKnown(unread.to_string()));
        }
    }
    // One that came in or went was stopped at above.
    let hands = look.edits(&sealed).find(|file| file.says.path == PATH).map(|file| Hands { before: new_record(&file.before.bytes), after: new_record(&file.after.bytes) });
    if let (Verdict::Accepted, Some(Hands { after: Err(met), .. })) = (verdict, &hands) {
        return Err(NotJudged::NewRecord(met.clone()));
    }
    let change = Change { maker: sealed.says.maker.clone(), is_of_the_record_alone, ..Change::default() };
    let word = standing.whose.word_of(board, account, &change).map_err(Refusal::Halt)?;

    let says = Says { verdict, of: sealed.version.clone(), read: look.digest.clone(), by: by(commit) };
    let (corrects, stands) = earlier(reader, asked, &standing, &sealed, &says)?;
    let statement = says.value();
    let place = |at: std::ops::Range<u64>| match at.start {
        0..=1 => Place::Thing(THE_NAMES.to_string()),
        at => Place::Text { what: THE_REASON.to_string(), line: 1 + reason.bytes().take(at as usize - 2).filter(|byte| *byte == b'\n').count() as u64 },
    };
    let answer = look_past(Matter::of_a_record(&place, things(&statement, reason), own).under(token), || OwnersLines::read_for(board, token, account)).map_err(|stopped| NotJudged::Secret(Box::new(stopped)))?;
    if stands.is_none() {
        board.keeps_in_public(type_of(verdict)).map_err(Refusal::Halt)?.map_err(NotJudged::NotKept)?;
    }
    let tree = sealed.project().unwrap_or_default();
    let links = document_of_links(reader, account, tree)?;
    let term = board.board_term().map_err(Refusal::Halt)?.map(|term| hex::encode(&term.chain));
    let mut digest = Digest::of(JUDGES);
    digest.maybe(term.as_deref());
    for field in [&board.dialed().to_string(), account, &sealed.version, &look.digest, word_of(verdict), reason] {
        digest.field(field);
    }
    digest.list(corrects.iter(), |digest, one| digest.field(&one.judgment.link));
    digest.field(format!("{:?} {:?} {}", word.is, word.yes, word.no_counts));
    let held = Held::of(verdict, word.is == Is::ThePersons, &standing);
    digest.list(held.causes.iter(), |digest, cause| digest.field(format!("{cause:?}")));
    digest.list(held.earlier.iter(), |digest, one| digest.field(&one.judged.judgment.link));
    digest.list(held.not_known.iter(), |digest, one| digest.field(format!("{one:?}")));
    // A landing makes another state, which voids each word as any other state does.
    if let Some(state) = held.landed {
        digest.field(state);
    }
    Ok(Weighed { digest: digest.end(), checked: answer.said(), sealed, look, standing, word, corrects, stands, hands, links, says, answer })
}

/// Returns what goes public as the check for secrets takes it: the statement at the first
/// position, and the reason behind it.
fn things<'t>(statement: &'t str, reason: &'t str) -> [(u64, Thing<'t>, bool); 2] {
    [(1, Thing::Value(statement.as_bytes()), true), (2, Thing::Text(reason.as_bytes()), true)]
}

/// Finds the judgments of the account that a word has to name, and the one that says the
/// very same already.
fn earlier(reader: &Reader<'_>, asked: &Asked<'_>, standing: &Standing, sealed: &Sealed, says: &Says) -> Result<(Vec<Corrects>, Option<Judgment>), NotJudged> {
    let account = asked.by.account;
    let is_the_person = account == standing.whose.person;
    let of = |seal: &str| history(reader, &Of { seal, account, is_the_person, before: None });
    let mut corrects = Vec::new();
    let own = sealed::number_of(&sealed.edition, &sealed.version).unwrap_or(1);
    for n in if is_the_person { 1..own } else { 0..0 } {
        let seal = sealed::version(&sealed.edition, n);
        if let Some(Holding { judgment, beside, .. }) = of(&seal)?.holds {
            corrects.extend(std::iter::once(judgment).chain(beside).filter(|one| one.verdict == Verdict::Declined).map(|judgment| Corrects { judgment, seal: seal.clone() }));
        }
    }
    let is_free = corrects.is_empty();
    let mut stands = None;
    if let Some(Holding { judgment, beside, .. }) = of(&sealed.version)?.holds {
        let all: Vec<Judgment> = std::iter::once(judgment).chain(beside).collect();
        let mut same = is_free;
        for one in &all {
            same = same && is_this(reader, one, asked, says)?;
        }
        if same {
            stands = all.into_iter().next();
        } else {
            corrects.extend(all.into_iter().map(|judgment| Corrects { judgment, seal: sealed.version.clone() }));
        }
    }
    corrects.sort_by(|a, b| a.judgment.at.cmp(&b.judgment.at).then_with(|| crate::tree::state::order(&a.judgment.link, &b.judgment.link)));
    Ok((corrects, stands))
}

/// Returns whether `judgment` is the word `asked`: the same verdict and reason, ahead of
/// which it says that the same was read.
fn is_this(reader: &Reader<'_>, judgment: &Judgment, asked: &Asked<'_>, says: &Says) -> Result<bool, Refusal> {
    if judgment.verdict != asked.verdict || standing::reason(reader, judgment)? != Reason::Words(asked.reason.as_bytes().to_vec(), 0) {
        return Ok(false);
    }
    // Which build wrote it is no part of what is said.
    Ok(statement(reader, judgment)?.is_some_and(|stated| stated.is_ok_and(|stated| (stated.verdict, &stated.of, &stated.read) == (says.verdict, &says.of, &says.read))))
}

// ── the word is given ─────────────────────────────────────────────────────

/// A word that stands in public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// Its link, which names it; `None` where the board did not show it afterwards.
    pub link: Option<String>,
    /// The version that holds its words.
    pub page: Option<String>,
    /// The position of the board at which it was published, where that is known.
    pub at: Option<u64>,
    /// The document of links that holds it.
    pub links: String,
    /// The one that this run made, where it made one: another run can have made the one
    /// above at the same moment.
    pub links_made: Option<String>,
    /// Whether no answer to the publication came, and the word was found by a look.
    pub was_found: bool,
}

/// Where a run was stopped that is not known to have given the word.
#[derive(Debug, Clone, PartialEq)]
pub struct Stopped {
    /// Why.
    pub why: Why,
    /// Where.
    pub step: Step,
    /// The document of links that this run made, which is public.
    pub links: Option<String>,
    /// Whether anything of this run stands on the board, private words among it.
    pub wrote: bool,
}

struct Run<'r, 'b> {
    asked: &'r Asked<'r>,
    reader: &'r Reader<'b>,
    weighed: &'r Weighed,
    step: Step,
    links: Option<String>,
    wrote: bool,
}

/// Gives the word `asked`: publishes what `weighed` holds, and nothing else.
///
/// **Cost.** The query for the account's staging draft, and where there is none three writes;
/// one read of it and one write into it; the query for the document of links, and where
/// there is none two writes; the owner's lines, up to three times, where they let anything
/// pass; the publication; and one query for the link.
///
/// # Errors
///
/// [`Stopped`]. No word is public then, but where its cause at [`Step::Word`] is
/// [`Unwritten::Unknown`]: whether it is, is then not known.
///
/// **Precondition.** The yes to `weighed` was given, and it holds no word that stands
/// already; `reader` reads under the session of `asked`.
pub fn give(asked: &Asked<'_>, reader: &Reader<'_>, weighed: &Weighed) -> Result<Given, Stopped> {
    let mut run = Run { asked, reader, weighed, step: Step::Before, links: None, wrote: false };
    run.gives().map_err(|why| Stopped { why, step: run.step, links: run.links, wrote: run.wrote })
}

impl Run<'_, '_> {
    fn gives(&mut self) -> Result<Given, Why> {
        let (asked, weighed, reader) = (self.asked, self.weighed, self.reader);
        let By { board, token, account, signer } = asked.by;
        let tree = weighed.sealed.project().unwrap_or_default();
        self.still()?;

        self.step = Step::Staging;
        let staging = match staging_draft(reader, account, tree)? {
            Some(draft) => draft,
            None => staging_made(board, token, account, tree, &mut self.wrote).map_err(Why::Unwritten)?,
        };
        self.step = Step::Typing;
        let statement = weighed.says.value();
        let width = asked.reason.len() as u64;
        let typed = types_all(board, token, reader, &staging, &[Content::Atom(&statement), Content::Text(asked.reason)], width + 1, &mut self.wrote).map_err(Why::Unwritten)?;

        self.step = Step::Links;
        let made = links_made(&asked.by, reader, tree, &|| self.still());
        let Links { document: links, made } = made.map_err(|stopped| {
            (self.step, self.links) = (stopped.step, stopped.links);
            stopped.why
        })?;
        self.links = made;

        self.step = Step::Word;
        self.still()?;
        let things = things(&statement, asked.reason);
        let words = things.map(|(_, thing, _)| thing);
        let judged = weighed.answer.over_all(things, spelled(std::slice::from_ref(&typed))).map_err(|unanswered| Why::NotSigned(unanswered.to_string()))?;
        let to: Vec<&str> = std::iter::once(weighed.sealed.version.as_str()).chain(weighed.corrects.iter().map(|one| one.judgment.link.as_str())).collect();
        let onto = Onto::New(Rides { home: &links, from: LeadsFrom::Words(2, width), to: &to, ty: type_of(asked.verdict) });
        let publication = Publication { account, onto, judged: &judged, words: &words, draft: &staging, also: &[], places: &[], keep_base: true, id: &id() };
        let frame = publication.signed(board, Some(signer))?;
        let (page, at, lost) = match write(board, token, &frame).map_err(Why::Unwritten) {
            Ok(answer) => (acked_addr(&answer).map(str::to_string), acked_at(&answer), None),
            // Its own first asking, whose answer was lost, has the words already: they were
            // typed by this run, so where the look finds nothing that is no refusal.
            Err(Why::Unwritten(Unwritten::Refused(rejection, _))) if rejection.code() == "already_published" => (None, None, Some(Why::Unwritten(Unwritten::Unknown("asked again, the board says that these words are published already".to_string())))),
            Err(unknown @ Why::Unwritten(Unwritten::Unknown(_))) => (None, None, Some(unknown)),
            Err(why) => return Err(why),
        };
        let found = self.found(page.as_deref());
        match (lost, found) {
            (Some(why), None) => Err(why),
            (lost, found) => {
                let page = page.or_else(|| found.as_ref().and_then(|own| own.why.first().and_then(StoredIspan::document)).map(|document| format!("{document}.1")));
                Ok(Given { at: at.or(found.as_ref().and_then(|own| own.at)), link: found.map(|own| own.link), page, links, links_made: self.links.clone(), was_found: lost.is_some() })
            }
        }
    }

    /// Asks that what the owner let pass stands so still (PUB-3014).
    fn still(&self) -> Result<(), Why> {
        if self.weighed.answer.let_pass().is_empty() {
            return Ok(());
        }
        let By { board, token, account, .. } = self.asked.by;
        self.weighed.answer.clone().still(&OwnersLines::read_for(board, token, account)).map_err(|stopped| Why::Secret(Box::new(stopped)))
    }

    /// Looks for the link of this very word: the one that leads from words of `page`, or,
    /// where no answer named that, one that says the same and corrects the same.
    fn found(&self, page: Option<&str>) -> Option<Judgment> {
        let (asked, weighed) = (self.asked, self.weighed);
        let of = Of { seal: &weighed.sealed.version, account: asked.by.account, is_the_person: false, before: None };
        let History { holds, corrected } = history(self.reader, &of).ok()?;
        let standing = holds.into_iter().flat_map(|Holding { judgment, beside, .. }| std::iter::once(judgment).chain(beside));
        let all = standing.chain(corrected.into_iter().map(|(own, _)| own));
        let corrects = |own: &Judgment| own.corrects.len() == weighed.corrects.len() && weighed.corrects.iter().all(|one| own.corrects.contains(&one.judgment.link));
        let page = page.map(|page| document_of(page).unwrap_or_default());
        let is_it = |own: &Judgment| match &page {
            Some(page) => own.why.first().and_then(StoredIspan::document).as_ref() == Some(page),
            None => corrects(own) && is_this(self.reader, own, asked, &weighed.says).unwrap_or(false),
        };
        all.into_iter().find(is_it)
    }
}

/// How a change stands once a word on it was given, for what came ahead of the word and was
/// not in its statement (CHANGE-SETS-1248).
#[derive(Debug, Clone, PartialEq)]
pub struct Met {
    /// Where the change stands now.
    pub standing: Standing,
    /// The judgments of the same account that stand beside the word: neither names the other.
    pub beside: Vec<Judgment>,
    /// Those that name the word, given since.
    pub corrected_by: Vec<String>,
}

/// Reads the change again once the word `given` stands.
///
/// **Cost.** [`standing::read`]'s, and one query for the account's own judgments.
///
/// # Errors
///
/// What fails of a read, or an own judgment that is not known. The word stands all the same.
pub fn met(asked: &Asked<'_>, reader: &mut Reader<'_>, weighed: &Weighed, given: Option<&str>) -> Result<Met, NotJudged> {
    let standing = standing::read(asked.by.board, reader, &weighed.sealed, &weighed.look)?;
    let is_the_person = asked.by.account == standing.whose.person;
    let History { holds, corrected } = history(reader, &Of { seal: &weighed.sealed.version, account: asked.by.account, is_the_person, before: None })?;
    let corrected_by = corrected.into_iter().find(|(own, _)| Some(own.link.as_str()) == given).map(|(_, by)| by).unwrap_or_default();
    let beside = holds.into_iter().flat_map(|Holding { judgment, beside, .. }| std::iter::once(judgment).chain(beside)).filter(|own| Some(own.link.as_str()) != given).collect();
    Ok(Met { standing, beside: if corrected_by.is_empty() { beside } else { Vec::new() }, corrected_by })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reason is refused where whoever reads the change could not be shown all of it.
    #[test]
    fn a_reason_that_cannot_be_shown_whole_is_none() {
        assert_eq!(reason("  It works.\nAll of it.\t\n"), Ok("It works.\nAll of it."));
        for (text, fault) in [("", ReasonFault::Empty), (" \n\t ", ReasonFault::Empty), ("a\u{1b}[2J", ReasonFault::Control), ("a\rb", ReasonFault::Control), ("a\u{2028}b", ReasonFault::Control)] {
            assert_eq!(reason(text), Err(fault), "{text:?}");
        }
        let most = "é".repeat(MAX_REASON_BYTES as usize / 2);
        assert_eq!(reason(&most), Ok(most.as_str()));
        assert_eq!(reason(&format!("{most}x")), Err(ReasonFault::TooLong));
    }

    /// Each cause that another's word makes or ends voids a yes, and neither a no nor an asking;
    /// a newer version voids every word but the person's no; and what is so of the project
    /// voids each.
    #[test]
    fn a_no_and_an_asking_are_held_to_no_word_of_anothers() {
        use crate::change::whose::{Nobody, Whose};
        let by = || "1.0.1.1.3".to_string();
        let of_words = [Cause::Declined { by: by(), of: String::new() }, Cause::Asked { by: by() }, Cause::NotKnown { by: by(), why: String::new() }, Cause::NoYes(vec![by()]), Cause::NoYesOfThePerson { by: by(), files: vec![] }, Cause::YesLacks { by: by(), link: String::new(), why: String::new() }, Cause::GoesFirst(String::new()), Cause::CountsOn(vec![]), Cause::NoDigest(String::new()), Cause::ReadTwoWays];
        let of_versions = [Cause::Newer("1.0.1.0.70.2".to_string()), Cause::NewerUnread("1.0.1.0.70.2".to_string(), NoSeal::NoSeal)];
        let recorded = standing::Recorded { link: String::new(), act: Ok(String::new()) };
        let of_the_project = [Cause::Recorded(recorded), Cause::LandedNotKnown { why: String::new(), link: None, state: None }, Cause::Moved { state: String::new(), is_later: true }, Cause::Follows(vec![]), Cause::Versions(vec![]), Cause::NoJudge(Nobody::NoRecord), Cause::NoneCounts(vec![]), Cause::RecordUnread(String::new()), Cause::NotTakenIn(vec![]), Cause::ListsFiles(vec![])];
        let whose = Whose { tree: String::new(), state: String::new(), owner: String::new(), person: "1.0.1".to_string(), record: None, none: crate::change::whose::NoRecord::AsServed };
        let unknown = |no_counts| NotKnown { seal: String::new(), by: by(), no_counts, why: String::new() };
        let standing = Standing {
            current: String::new(),
            whose,
            label: None,
            is_in: InProject::No,
            causes: of_words.iter().chain(&of_versions).chain(&of_the_project).cloned().collect(),
            turn: standing::Turn::NotKnown,
            said: vec![],
            earlier: vec![],
            earlier_yes: vec![],
            earlier_not_known: vec![unknown(true), unknown(false)],
            others: Ok(standing::Others::default()),
            rests: crate::change::rests::Rests::of_nothing(),
        };
        for (verdict, is_the_person, held) in [
            (Verdict::Accepted, false, [true, true, true]),
            (Verdict::Accepted, true, [true, true, true]),
            (Verdict::Asked, false, [false, true, true]),
            (Verdict::Asked, true, [false, true, true]),
            (Verdict::Declined, false, [false, true, true]),
            (Verdict::Declined, true, [false, false, true]),
        ] {
            let expected: Vec<&Cause> = [(&of_words[..], held[0]), (&of_versions, held[1]), (&of_the_project, held[2])].into_iter().filter(|(_, held)| *held).flat_map(|(causes, _)| causes).collect();
            let own = Held::of(verdict, is_the_person, &standing);
            assert_eq!(own.causes, expected, "{verdict:?}, {is_the_person}");
            assert_eq!(own.not_known.len(), usize::from(verdict == Verdict::Accepted), "{verdict:?}");
        }
    }
}
