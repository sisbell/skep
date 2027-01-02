//! Where a sealed change stands: what was said of it, all that keeps it out now, and
//! whose act comes next.
//!
//! Nothing stores a change's state (CHANGE-SETS-1030). [`read`] works it out each time it
//! is asked, from public records alone, so everybody is told the same.
//!
//! **Every cause that holds, and not the first alone** ([`Cause`], CHANGE-SETS-1404).
//! Whoever mends one learns at once of the next. Whoever shows a change, judges it or would
//! land it goes by this one read, so each gives the same causes.
//!
//! **Held to signatures** ([`Standing::rests`]). Whether the seal, the words that the change
//! brings in or moves and the state beneath it read signed is one reading's
//! ([`rests`](super::rests)), and so is which yes counts and which no: a yes that does not
//! read signed, or that was given to something else than is read here, lets nothing in
//! ([`Cause::YesLacks`], CHANGE-SETS-1250), and a no holds until something that reads signed
//! corrects it. Whether the text beneath each changed file reads signed nobody looks at
//! (CHANGE-SETS-1490), and whoever tells of a change says so.
//!
//! **What else keeps one out:** a stored link that counts on what it alters (the module `links`);
//! a change of the list of judges that goes first (the module `ahead`); what no landing takes in yet
//! ([`Cause::NotTakenIn`], CHANGE-SETS-1388); and a list of judges that counts and that lists
//! files for the person's own yes, since this build lands no change there but one of that
//! list ([`Cause::ListsFiles`]).
//!
//! **A change that is in the project already** is told as that ([`Standing::is_in`], the module
//! [`landed`]), by the landing's own signature (CHANGE-SETS-1168, CHANGE-SETS-1395). Nothing
//! keeps it out then, it is nobody's turn, and no other state of the project is a reason to
//! move it. Where it cannot be told whether it is in, that is the one cause
//! ([`Cause::LandedNotKnown`]): what else would keep it out would send somebody to hand in
//! again what may be in.
//!
//! **Whose act comes next** ([`Turn`], CHANGE-SETS-1048). A no that counts ends the
//! maker's work until its own writer takes it back. Else, where an act of the maker's
//! mends a cause, that comes first, since every yes given meanwhile would be left behind
//! with the seal (CHANGE-SETS-1510); then the project's owner; then whoever's yes is
//! missing. Where a list that counts lists files for the person, that is never a judge, of
//! whom no word is taken then, but the person, who can let the list be changed. What does
//! not read signed and can come right by itself is nobody's. Where nobody's
//! yes counts on the change, an asking that does not count makes it the maker's turn too
//! ([`Turn::MakerIsAsked`]): it keeps nothing out, and nobody else has a next word.
//!
//! **What was said of it** ([`Judged`], CHANGE-SETS-1187). Each judgment of an account that
//! is no stranger is given with its reason, whether or not its word counts, those that
//! were corrected among them (CHANGE-SETS-1091). Of a stranger's only the number is given
//! ([`Others`], CHANGE-SETS-1252): anybody can write one, and an agent can be led by the
//! words of others. No stranger is the maker, each account above them, the person whose
//! project it is, each account beneath that person, and whom the project's record names.
//!
//! **How a stranger could be in the way.** They could write very many links, or very heavy
//! ones. So theirs are counted by their addresses alone, and no more than [`PAGES`] pages
//! of them; past that the number is told as the least that there are. The judgments of an
//! account that is no stranger are asked for by that account, and are never lost among
//! theirs (CHANGE-SETS-1093).
//!
//! **What was said of an earlier seal** ([`Earlier`], CHANGE-SETS-1238). A new seal starts
//! afresh, so nothing else tells whoever reads it that another was asked for, or that one
//! was not wanted. Each asking and each no of an account that is no stranger is given, with
//! whose it is and whether that word counts: where the project names no judge nobody's asking
//! does, and it is told all the same. One that its writer has taken back is not, nor one
//! whose writer has accepted a later seal. Of an earlier word that this build does not know
//! that is said ([`Standing::earlier_not_known`]).
//!
//! A yes to an earlier seal is given apart from those ([`Standing::earlier_yes`]): it lets
//! nothing in and keeps nothing out by now (CHANGE-SETS-1032), so nothing here goes by it. It
//! is told so that whoever reads the newer seal does not take it for one that nobody has
//! looked at. Of each account it is the last, and only where that account has said nothing of
//! a later seal: what it said there is its word, and is told in its place.
//!
//! **In the folder of the change** ([`on_it`]) its maker is told of the words on its newest
//! seal, by one request where there are none.
//!
//! **A no that counts is looked for by itself** ([`declined`], CHANGE-SETS-1225), since it
//! stops a further seal and has to be looked for just before one is published. No other word
//! stops one (CHANGE-SETS-1364), so what was said of the last seal meanwhile is told once the
//! new one stands ([`spoken`], CHANGE-SETS-1529): what two such looks have differs is what has
//! come between them ([`Spoken::since`]).
//!
//! **What is not known is said** (CHANGE-SETS-1370). Where the newest version of the page
//! is none that this build reads, or an act that it does not know has recorded something of
//! this seal, no state is named by guess: [`Cause::NewerUnread`], [`Cause::Recorded`].
//! A link that the owner wrote by hand says nothing of that (CHANGE-SETS-1395).

use std::collections::BTreeSet;
use std::rc::Rc;

use super::judged::{history, holding, History, Holding, Judgment, NotTold, Of, Verdict};
use super::judges::{Judges, PATH};
use super::rests::thing::{Side, Thing};
use super::rests::{Against, Asks, Landed, Rests, Voice};
use super::sealed::{self, Look, NoSeal, Sealed};
use super::whose::{Change, Nobody, Whose, Word, Yes, MAX_BYTES};
use crate::address::{account_of, parent_account};
use crate::board::answers::testimony;
use crate::board::frames::{T_COMMENT, T_JUDGMENT};
use crate::board::Board;
use crate::publication::StoredIspan;
use crate::tree::read::{Asked, Found, Reader, Refusal};
use crate::tree::state::order;
use crate::verify::word::Again;

pub(crate) mod ahead;
pub mod landed;
pub(crate) mod links;

pub use landed::{InProject, Recorded, Since};
pub use links::{CountsOn, Says as SaysOfCode};

/// The most requests by which the words of others are counted, 4,096 links each.
pub const PAGES: usize = 16;

/// The most bytes of a judgment's reason that are read.
pub const MAX_REASON_BYTES: u64 = 16 * 1024;

/// Why a change cannot land as it is sealed.
#[derive(Debug, Clone, PartialEq)]
pub enum Cause {
    /// This newer seal has taken its place.
    Newer(String),
    /// The page of the change has a newer version, which this build does not read: that
    /// version, and what was met.
    NewerUnread(String, NoSeal),
    /// The account that owns the project has recorded something of this very seal by an act that
    /// this build does not know.
    Recorded(Recorded),
    /// It is not known whether the change is in the project already. No other cause stands beside
    /// this one.
    LandedNotKnown {
        /// Why, as a clause.
        why: String,
        /// The link to the seal that is in question, where one is served.
        link: Option<String>,
        /// The state that it was made with, where that is known.
        state: Option<String>,
    },
    /// An account whose word counts said no: of this seal, or, the person whose project it
    /// is, of an earlier one.
    Declined {
        /// The account.
        by: String,
        /// The seal that it said it of.
        of: String,
    },
    /// The project has another state by now, this one, than the change is over.
    Moved {
        /// The state.
        state: String,
        /// Whether it is a later one.
        is_later: bool,
    },
    /// An account whose word counts asks for another seal in the place of this one.
    Asked {
        /// The account.
        by: String,
    },
    /// What an account whose word counts says is not known to this build.
    NotKnown {
        /// The account.
        by: String,
        /// What was met.
        why: String,
    },
    /// The project follows this branch of a git repository.
    Follows(Vec<u8>),
    /// These files each have a newer version that no state of the project names.
    Versions(Vec<Stray>),
    /// Nobody could let it in: the project names no judge who counts.
    NoJudge(Nobody),
    /// Nobody could let it in: of the judges whom the project names none counts on this
    /// change.
    NoneCounts(Vec<Word>),
    /// The yes of a judge is missing: of any one of these.
    NoYes(Vec<String>),
    /// The yes of the person whose project it is is missing, for these files.
    NoYesOfThePerson {
        /// The account.
        by: String,
        /// The paths of the files that wait for it.
        files: Vec<String>,
    },
    /// It would put in place a record of the judges that this build does not read whole: what
    /// was met.
    RecordUnread(String),
    /// It does to these files, each by its path, what no landing takes in yet: this, as a
    /// clause. With none of them it changes no file at all.
    NotTakenIn(Vec<(String, &'static str)>),
    /// Something of the change, or of the state beneath it, does not read signed.
    NotSigned {
        /// Whose it is: the change's, or the state's.
        side: Side,
        /// Each such thing.
        things: Vec<NotSigned>,
    },
    /// Whether the project has a file at these paths, which the change touches and the board
    /// does not show, is not known: something of the state does not read signed.
    NotTold(Vec<String>),
    /// No digest can be made of it, so no yes to it counts: why, as a clause.
    NoDigest(String),
    /// Two reads of it gave two digests: the board gave it in two ways.
    ReadTwoWays,
    /// This yes does not count, of an account whose yes would.
    YesLacks {
        /// The account.
        by: String,
        /// The judgment.
        link: String,
        /// What it lacks, as a clause.
        why: String,
    },
    /// These stored links count on what it alters, and nobody has said whether they hold.
    CountsOn(Vec<CountsOn>),
    /// This seal, a change of the list of judges that has the person's yes, lands first.
    GoesFirst(String),
    /// The list of the judges counts, and lists these files and folders for the person's own
    /// yes: this build lands no change there, but of that list alone.
    ListsFiles(Vec<String>),
}

/// A version of a file that no state of the project names, as an act leaves behind that was
/// stopped, or is still at work (CHANGE-SETS-1335).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stray {
    /// The file, by its path.
    pub path: String,
    /// The version.
    pub version: String,
    /// When it was made, in milliseconds since the Unix epoch, where the board says it.
    pub time: Option<u64>,
}

/// Something that a landing would rest on and that does not read signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotSigned {
    /// Its address.
    pub address: String,
    /// What it is and by which word it reads, as a clause.
    pub said: String,
    /// Whose act mends it, as a clause.
    pub mends: String,
    /// Whether that can change while nobody does anything.
    pub again: Again,
}

impl NotSigned {
    fn of(thing: &Thing) -> NotSigned {
        NotSigned { address: thing.address.clone(), said: thing.to_string(), mends: thing.mended_by(), again: thing.again() }
    }
}

/// Whose act comes next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Turn {
    /// Nobody's: the change is in the project, since the landing that made this state.
    Landed(String),
    /// This seal is over: the newer one goes on.
    Newer(String),
    /// It is not known.
    NotKnown,
    /// Nobody's, until this account takes its no back.
    WhoDeclined(String),
    /// The maker's.
    Maker(String),
    /// The maker's, since these accounts ask for another seal. Their word does not count, and
    /// nobody's yes does, so where the maker leaves the seal as it is the person is next.
    MakerIsAsked {
        /// The maker.
        maker: String,
        /// Who asks.
        by: Vec<String>,
        /// The person whose project it is.
        person: String,
    },
    /// That of the account that owns the project.
    Owner(String),
    /// That of the person whose project it is.
    Person(String),
    /// That of any one of these judges.
    Judges(Vec<String>),
}

/// Whose act mends what keeps a change out and is none of its causes, as only whoever lands
/// looks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mends {
    /// The maker's.
    Maker,
    /// That of the account that owns the project.
    Owner,
}

/// The words that say why, of a judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The words, and how many bytes more there are than were read.
    Words(Vec<u8>, u64),
    /// They were not read: why.
    Unread(String),
}

/// How a judgment stands among those of its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// It is what the account says.
    Holds,
    /// It was given beside that one, says the same or is less strict, and gives way to it.
    Beside,
    /// The account has corrected it since.
    Corrected,
}

/// A judgment, as it is told.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// The judgment.
    pub judgment: Judgment,
    /// How it stands.
    pub stands: Stands,
    /// Why, in the account's words.
    pub reason: Reason,
    /// The links of the later ones that correct it.
    pub corrected_by: Vec<String>,
}

/// What one account that is no stranger says of the seal.
#[derive(Debug, Clone, PartialEq)]
pub struct Said {
    /// Whose word it is, and whether it counts.
    pub word: Word,
    /// Its judgments, the one that holds first, where one does: a word on a later seal can
    /// have lifted the last of them. Or what of them this build does not know.
    pub judged: Result<Vec<Judged>, String>,
}

impl Said {
    /// Returns what the account says now, where that is known and it says anything.
    pub fn holds(&self) -> Option<&Judgment> {
        self.judged.as_deref().ok()?.first().filter(|first| first.stands == Stands::Holds).map(|first| &first.judgment)
    }
}

/// What an account that is no stranger says of a seal of the change, mostly an earlier one,
/// and has not taken back.
#[derive(Debug, Clone, PartialEq)]
pub struct Earlier {
    /// The seal.
    pub seal: String,
    /// The account.
    pub by: String,
    /// Whether its word counts.
    pub word: Word,
    /// What it says.
    pub judged: Judged,
}

impl Earlier {
    /// Returns whether the word counts on the seal that it was said of.
    pub fn counts(&self) -> bool {
        if self.judged.judgment.verdict == Verdict::Accepted { matches!(self.word.yes, Yes::Counts { .. }) } else { self.word.no_counts }
    }
}

/// A word on an earlier seal of the change that this build does not know: it may be a no, or
/// an asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotKnown {
    /// The seal.
    pub seal: String,
    /// The account.
    pub by: String,
    /// Whether a no of it counts ([`Word::no_counts`]).
    pub no_counts: bool,
    /// What was met.
    pub why: String,
}

/// How many links others have written on the change, each public.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Others {
    /// The judgments of strangers, of any of its seals.
    pub judgments: u64,
    /// Their comments, on the change and on its words.
    pub comments: u64,
    /// The comments of accounts that are no strangers.
    pub own_comments: u64,
    /// Whether those are all.
    pub is_all: bool,
}

/// Where a sealed change stands.
#[derive(Debug, Clone, PartialEq)]
pub struct Standing {
    /// The project's current state.
    pub current: String,
    /// Whose word counts in that state.
    pub whose: Whose,
    /// What the project is called, where it has a label.
    pub label: Option<Vec<u8>>,
    /// Whether the change is in the project already.
    pub is_in: InProject,
    /// Every cause that keeps it out now: none where it is in.
    pub causes: Vec<Cause>,
    /// Whose act comes next.
    pub turn: Turn,
    /// What each account that is no stranger says of this seal.
    pub said: Vec<Said>,
    /// Each asking and each no of an earlier seal that its writer has not taken back, whether
    /// or not it counts; the newest seal's first.
    pub earlier: Vec<Earlier>,
    /// The last yes of each account that is no stranger, where that was to an earlier seal and
    /// the account has said nothing of a later one; the newest seal's first. None of them counts
    /// for this seal.
    pub earlier_yes: Vec<Earlier>,
    /// The words on an earlier seal that this build does not know.
    pub earlier_not_known: Vec<NotKnown>,
    /// How many links there are of others; or why they were not counted.
    pub others: Result<Others, Refusal>,
    /// What a landing of it would rest on, held to its signatures.
    pub rests: Rests,
}

impl Standing {
    /// Works out anew whose act comes next, the change being kept out by more than the
    /// causes: `beside` says whose act mends each such thing.
    pub(crate) fn turns_with(&mut self, maker: &str, beside: &[Mends]) {
        if let InProject::Since(since) = &self.is_in {
            self.turn = Turn::Landed(since.state.clone());
            return;
        }
        self.turn = turn(&self.causes, &self.whose, maker, asking(&self.said), beside);
    }

    /// Returns whether the file at `path`, whose document is `document`, waits for the yes
    /// of the person whose project it is.
    pub fn waits_for_the_person(&self, path: &str, document: &str) -> bool {
        waits_for_the_person(&self.whose, path, document)
    }

    /// Returns whether `account` is no stranger to the change that `maker` made, so that
    /// whoever reads the change is shown what it says.
    pub fn is_no_stranger(&self, account: &str, maker: &str) -> bool {
        is_beneath(account, &self.whose.person) || named(&self.whose, maker).iter().any(|known| known == account)
    }

    /// Returns each word that holds of the version `seal`, the one that this is of, and each
    /// that stands still of an earlier one, those that count first.
    pub fn words(&self, seal: &str) -> Vec<Earlier> {
        let mut all = holding_words(&self.said, seal);
        all.extend(self.earlier.iter().cloned());
        all.sort_by_key(|one| !one.counts());
        all
    }

    /// Returns each word of `seal` and of an earlier one that this build does not know.
    pub fn words_not_known(&self, seal: &str) -> Vec<NotKnown> {
        let mut all = unknown_words(&self.said, seal);
        all.extend(self.earlier_not_known.iter().cloned());
        all
    }
}

/// Returns what holds of `said`, the words on the version `seal`.
fn holding_words(said: &[Said], seal: &str) -> Vec<Earlier> {
    let one = |said: &Said| said.judged.as_deref().ok()?.first().filter(|first| first.stands == Stands::Holds).map(|judged| Earlier { seal: seal.to_string(), by: said.word.account.clone(), word: said.word.clone(), judged: judged.clone() });
    said.iter().filter_map(one).collect()
}

/// Returns those of `said`, the words on the version `seal`, that this build does not know.
fn unknown_words(said: &[Said], seal: &str) -> Vec<NotKnown> {
    let one = |said: &Said| said.judged.as_ref().err().map(|why| NotKnown { seal: seal.to_string(), by: said.word.account.clone(), no_counts: said.word.no_counts, why: why.clone() });
    said.iter().filter_map(one).collect()
}

/// Returns whether `account` is `person` or stands beneath it.
fn is_beneath(account: &str, person: &str) -> bool {
    account.strip_prefix(person).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Reads the bytes of a file at the record's path as a record of the judges.
///
/// # Errors
///
/// What was met, as a clause (CHANGE-SETS-1242).
pub fn new_record(bytes: &[u8]) -> Result<Judges, String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("it is longer than {MAX_BYTES} bytes, the most that is read of one"));
    }
    Judges::of(bytes).map_err(|met| met.to_string())
}

/// The record of the judges waits for the person whatever it says; and so does what a
/// record that counts lists (CHANGE-SETS-1204, CHANGE-SETS-1230).
pub(crate) fn waits_for_the_person(whose: &Whose, path: &str, document: &str) -> bool {
    let beneath = |folder: &String| path.strip_prefix(folder.as_str()).is_some_and(|rest| rest.starts_with('/'));
    path == PATH || whose.judges().is_ok_and(|says| says.person_files.iter().any(|file| file.path == path || file.document == document) || says.person_folders.iter().any(beneath))
}

/// Returns whether `sealed` changes the record of the judges and nothing else: also where it
/// brings that in or takes it out (CHANGE-SETS-1204).
pub fn is_of_the_record_alone(sealed: &Sealed) -> bool {
    !sealed.says.files.is_empty() && sealed.says.files.iter().all(|file| file.path() == PATH)
}

/// Returns the files and folders, by their paths, that a record of the judges which counts
/// lists for the person's own yes: a folder with `/` behind it.
pub(crate) fn listed(whose: &Whose) -> Vec<String> {
    let Ok(says) = whose.judges() else { return Vec::new() };
    says.person_files.iter().map(|file| file.path.clone()).chain(says.person_folders.iter().map(|folder| format!("{folder}/"))).collect()
}

/// Reads where the change of the seal `sealed` stands, `look` what its reader was shown of it.
///
/// **Cost.** What a landing of it would rest on ([`Asks::about`]); and what `over` reads
/// beside that, no request of the two twice; nor of what came ahead, where `reader` is at one
/// go ([`Reader::in_one_go`]).
///
/// # Errors
///
/// What fails of a read, but for the count of the others' links.
pub fn read(board: &Board, reader: &mut Reader<'_>, sealed: &Sealed, look: &Look) -> Result<Standing, Refusal> {
    let (token, answered) = (reader.under().1, reader.answers().unwrap_or_default());
    let current = reader.current(sealed.project().unwrap_or_default())?.acted.snapshot;
    let (rests, _) = Asks::new(board, token).over(&sealed.version, &current, Rc::clone(&answered))?;
    let mut standing = over(board, &mut Reader::new(board, token).in_one_reading(answered), sealed, rests)?;
    let is_told = matches!(standing.is_in, InProject::No);
    if is_told && standing.rests.digest.as_ref().is_ok_and(|digest| *digest != look.digest) {
        standing.causes.push(Cause::ReadTwoWays);
        standing.turns_with(&sealed.says.maker, &[]);
    }
    Ok(standing)
}

/// Tells where the change of the seal `sealed` stands, `rests` what a landing of it would rest
/// on.
///
/// **Cost.** One `doc_metadata` for the page, and the reads of a newer seal where there is
/// one; what [`landed::looked`] costs; the project's current state, its record and its label; [`Whose::read`]'s, where the
/// project has moved; one query for each account that is no stranger and has said something,
/// and each that is asked for by name, with one more for its words; for each earlier seal one
/// query for the person, one for each judge who counts, and one for each other account that is
/// no stranger and has judged any seal of the change; the count of the others' links; the links
/// on what it alters; and the look for a list of judges that goes first.
///
/// # Errors
///
/// What fails of a read, but for that count.
pub(crate) fn over(board: &Board, reader: &mut Reader<'_>, sealed: &Sealed, rests: Rests) -> Result<Standing, Refusal> {
    let (seal, maker, named_files) = (&sealed.version, &sealed.says.maker, &sealed.says.files);
    let tree = sealed.project().unwrap_or_default().to_string();
    let found = reader.current(&tree)?;
    // Whom the record names is told by one reading where that was of this very state.
    let whose = match rests.whose.clone().filter(|whose| whose.state == found.acted.snapshot) {
        Some(whose) => whose,
        None => Whose::read(reader, &found)?.as_far_as_shown(),
    };
    let label = reader.label(&tree)?.map(|label| label.text);
    let is_of_the_record_alone = is_of_the_record_alone(sealed);
    let takes_words_of = rests.takes_from.iter().filter(|other| !matches!(other.landed, Landed::Stands(_))).map(|other| other.maker.clone()).collect();
    let change = Change { maker: maker.clone(), is_of_the_record_alone, takes_words_of, ..Change::default() };

    let mut causes = Vec::new();
    causes.extend(newer(reader, sealed)?);
    let over = rests.digest.as_ref().ok().map(|digest| (rests.state.as_str(), digest.as_str()));
    let landed = landed::looked(reader, &landed::Seal { seal, tree: &tree, owner: &whose.owner, over })?;
    causes.extend(landed.recorded.into_iter().next().map(Cause::Recorded));

    let (others, writers) = match counted(board, sealed, &whose) {
        Ok((others, writers)) => (Ok(others), writers),
        Err(refusal) => (Err(refusal), Writers::default()),
    };
    let said = said_of(board, reader, seal, &whose, &change, named(&whose, maker).into_iter().chain(writers.accounts.iter().cloned()))?;
    let judges = whose.words_of_the_judges(board, &change).map_err(Refusal::Halt)?;
    let Ahead { stands: earlier, yes: earlier_yes, not_known: earlier_not_known } = earlier(board, reader, sealed, &whose, &change, &writers)?;

    let voice = |account: &str| rests.voices.iter().find(|voice| voice.account == account);
    for own in said.iter().filter(|said| said.word.no_counts) {
        causes.extend(match voice(&own.word.account) {
            Some(voice) => against(voice),
            None => as_served(own, seal),
        });
    }
    let person = whose.person.clone();
    causes.extend(match voice(&person) {
        // Of an earlier seal only a no of theirs holds, and what is not known is told.
        Some(voice) => voice.earlier.iter().filter(|said| said.against().is_some()).map(|said| Cause::Declined { by: person.clone(), of: said.seal.clone() }).collect::<Vec<_>>(),
        None => earlier.iter().filter(|earlier| earlier.by == person && earlier.judged.judgment.verdict == Verdict::Declined).map(|earlier| Cause::Declined { by: person.clone(), of: earlier.seal.clone() }).collect(),
    });
    if found.acted.snapshot != sealed.says.state {
        let at = reader.at_address(&sealed.says.state)?.state.at();
        causes.push(Cause::Moved { state: found.acted.snapshot.clone(), is_later: found.state.at().zip(at).is_none_or(|(now, own)| now > own) });
    }
    if let Some(branch) = reader.made(&found.acted.snapshot)?.statement.and_then(|statement| statement.reference) {
        causes.push(Cause::Follows(branch));
    }
    causes.extend(versions(reader, &found, sealed)?);
    let record = rests.files.iter().find(|file| file.path == PATH);
    causes.extend(record.and_then(|file| new_record(&file.after.bytes).err()).map(Cause::RecordUnread));
    causes.extend(not_taken_in(&rests));
    causes.extend(not_signed(&rests));
    causes.extend(Some(rests.not_told.clone()).filter(|paths| !paths.is_empty()).map(Cause::NotTold));

    let accepts = |account: &str| {
        let counts = said.iter().any(|said| said.word.account == account && matches!(said.word.yes, Yes::Counts { .. }) && said.holds().is_some_and(|holds| holds.verdict == Verdict::Accepted));
        // Whether it reads signed was looked at of each whose word counts over that state.
        voice(account).map_or(counts, |voice| voice.yes().is_some())
    };
    let mut lacks: Vec<String> = Vec::new();
    if !is_of_the_record_alone {
        let missing = of_the_judges(judges, &accepts);
        if let Some(Cause::NoYes(who)) = &missing {
            lacks.extend(who.iter().cloned());
        }
        causes.extend(missing);
    }
    let waiting: Vec<String> = named_files.iter().filter(|file| waits_for_the_person(&whose, file.path(), file.beneath().map_or("", |(document, _)| document))).map(|file| file.path().to_string()).collect();
    if !waiting.is_empty() && !accepts(&person) {
        lacks.push(person.clone());
        causes.push(Cause::NoYesOfThePerson { by: person.clone(), files: waiting });
    }
    causes.extend(rests.voices.iter().filter(|voice| lacks.contains(&voice.account) || voice.against().is_some()).flat_map(yes_lacks));
    causes.extend(Some(links::counting(board, &rests.files, &person)?).filter(|links| !links.is_empty()).map(Cause::CountsOn));
    if !is_of_the_record_alone {
        causes.extend(ahead::goes_first(reader, &tree, &found.acted.snapshot, &person, &sealed.edition)?.map(|(seal, _)| Cause::GoesFirst(seal)));
        causes.extend(Some(listed(&whose)).filter(|listed| !listed.is_empty()).map(Cause::ListsFiles));
    }
    match &landed.is_in {
        InProject::No => {}
        InProject::Since(_) => causes.clear(),
        InProject::NotKnown { why, link, state } => causes = vec![Cause::LandedNotKnown { why: why.clone(), link: link.clone(), state: state.clone() }],
    }
    let turn = match &landed.is_in {
        InProject::Since(since) => Turn::Landed(since.state.clone()),
        _ => turn(&causes, &whose, maker, asking(&said), &[]),
    };
    Ok(Standing { current: found.acted.snapshot, whose, label, is_in: landed.is_in, causes, turn, said, earlier, earlier_yes, earlier_not_known, others, rests })
}

/// Tells what of the account of `voice` keeps the seal out, by what it said of that one.
fn against(voice: &Voice) -> Option<Cause> {
    let by = voice.account.clone();
    let of_this = Voice { earlier: Vec::new(), ..voice.clone() };
    Some(match of_this.against()? {
        Against::NotKnown(why) => Cause::NotKnown { by, why: why.to_string() },
        Against::Said(_, judged) if judged.judgment.verdict == Verdict::Asked => Cause::Asked { by },
        Against::Said(of, _) => Cause::Declined { by, of: of.to_string() },
    })
}

/// Tells the same by what the board serves, of an account that counts over the project's
/// current state and did not over the one that the change was made over.
fn as_served(own: &Said, seal: &str) -> Option<Cause> {
    let by = own.word.account.clone();
    match (own.holds().map(|holds| holds.verdict), &own.judged) {
        (_, Err(why)) => Some(Cause::NotKnown { by, why: why.clone() }),
        (Some(Verdict::Declined), _) => Some(Cause::Declined { by, of: seal.to_string() }),
        (Some(Verdict::Asked), _) => Some(Cause::Asked { by }),
        _ => None,
    }
}

/// Tells of each yes of `voice` that would count by whose it is, and lacks something.
fn yes_lacks(voice: &Voice) -> Vec<Cause> {
    if !voice.why_not.is_empty() {
        return Vec::new();
    }
    let lacks = |judged: &super::rests::said::Judged| match &judged.accepts {
        Some(Err(lacks)) => Some(Cause::YesLacks { by: voice.account.clone(), link: judged.judgment.link.clone(), why: lacks.to_string() }),
        _ => None,
    };
    voice.said.judged.iter().flatten().filter_map(lacks).collect()
}

/// Tells what the change does that no landing takes in yet (CHANGE-SETS-1388): a file that it
/// brings in or takes out; one that may
/// be run afterwards and could not before, or the other way about; and a change by which every
/// file stays as it was, or that names none.
fn not_taken_in(rests: &Rests) -> Option<Cause> {
    if let Some(paths) = rests.sealed.as_ref().map(|sealed| sealed.says.paths()).filter(|paths| !paths.is_empty()) {
        let each = |paths: &[&str], what: &'static str| paths.iter().map(|path| (path.to_string(), what)).collect::<Vec<_>>();
        return Some(Cause::NotTakenIn([each(&paths.new, "it brings in a new file"), each(&paths.gone, "it takes the file out")].concat()));
    }
    if rests.digest.is_ok() && rests.files.is_empty() {
        return Some(Cause::NotTakenIn(Vec::new()));
    }
    let modes = rests.files.iter().filter(|file| file.before.executable != file.after.executable);
    let mut all: Vec<(String, &'static str)> = modes.map(|file| (file.path.clone(), if file.after.executable { "it may be run afterwards, and could not before" } else { "it may be run no longer" })).collect();
    if all.is_empty() && !rests.files.is_empty() && rests.files.iter().all(crate::landing::stays_as_it_is) {
        all = rests.files.iter().map(|file| (file.path.clone(), "it stays as it was, word for word")).collect();
    }
    (!all.is_empty()).then_some(Cause::NotTakenIn(all))
}

/// Tells what of the change and of the state beneath it does not read signed.
fn not_signed(rests: &Rests) -> Vec<Cause> {
    let of = |side: Side| {
        let things: Vec<NotSigned> = rests.amiss().filter(|thing| thing.side == side).map(NotSigned::of).collect();
        (!things.is_empty()).then_some(Cause::NotSigned { side, things })
    };
    let mut causes: Vec<Cause> = [Side::Change, Side::State].into_iter().filter_map(of).collect();
    if let (Err(why), true) = (&rests.digest, causes.is_empty()) {
        causes.push(Cause::NoDigest(why.to_string()));
    }
    causes
}

/// Reads what each of `accounts` has said of the version `seal`, those left out that have
/// said nothing.
fn said_of(board: &Board, reader: &Reader<'_>, seal: &str, whose: &Whose, change: &Change, accounts: impl Iterator<Item = String>) -> Result<Vec<Said>, Refusal> {
    let (mut said, mut asked) = (Vec::new(), BTreeSet::new());
    for account in accounts {
        if !asked.insert(account.clone()) {
            continue;
        }
        let judged = match history(reader, &Of { seal, account: &account, is_the_person: account == whose.person, before: None }) {
            Ok(History { holds: None, corrected }) if corrected.is_empty() => continue,
            Ok(history) => Ok(told(reader, history)?),
            Err(NotTold::Refused(refusal)) => return Err(refusal),
            Err(unknown) => Err(unknown.to_string()),
        };
        said.push(Said { word: whose.word_of(board, &account, change).map_err(Refusal::Halt)?, judged });
    }
    Ok(said)
}

/// Tells whether the yes of a judge is missing: `judges` the word of each whom the project
/// names, or why nobody is, and `accepts` whether an account said a yes that counts.
fn of_the_judges(judges: Result<Vec<Word>, Nobody>, accepts: &dyn Fn(&str) -> bool) -> Option<Cause> {
    let words = match judges {
        Err(nobody) => return Some(Cause::NoJudge(nobody)),
        Ok(words) => words,
    };
    let who: Vec<String> = words.iter().filter(|word| matches!(word.yes, Yes::Counts { .. })).map(|word| word.account.clone()).collect();
    if who.is_empty() {
        return Some(Cause::NoneCounts(words));
    }
    (!who.iter().any(|judge| accepts(judge))).then_some(Cause::NoYes(who))
}

/// Returns the accounts that ask for another seal by a word that does not count.
fn asking(said: &[Said]) -> Vec<String> {
    said.iter().filter(|said| !said.word.no_counts && said.holds().is_some_and(|holds| holds.verdict == Verdict::Asked)).map(|said| said.word.account.clone()).collect()
}

/// Tells whose act comes next (CHANGE-SETS-1048, CHANGE-SETS-1510): `asks` the accounts that
/// ask for another seal by a word that does not count, and `beside` whose act mends each
/// thing that keeps the change out beside the causes.
fn turn(causes: &[Cause], whose: &Whose, maker: &str, asks: Vec<String>, beside: &[Mends]) -> Turn {
    let first = |of: &dyn Fn(&Cause) -> Option<Turn>| causes.iter().find_map(of);
    let person = || Turn::Person(whose.person.clone());
    // Nobody has to act on such a one: asked again, the board can answer otherwise.
    let may_pass = |things: &[NotSigned]| things.iter().all(|thing| thing.again == Again::MayHelp);
    let is_the_makers = |cause: &Cause| match cause {
        Cause::Moved { .. } | Cause::Asked { .. } | Cause::RecordUnread(_) | Cause::NotTakenIn(_) | Cause::NoDigest(_) => true,
        Cause::NotSigned { side: Side::Change, things } => !may_pass(things),
        _ => false,
    };
    let is_the_owners = |cause: &Cause| match cause {
        Cause::Follows(_) | Cause::Versions(_) | Cause::CountsOn(_) | Cause::GoesFirst(_) => true,
        Cause::NotSigned { side: Side::State, things } => !may_pass(things),
        _ => false,
    };
    first(&|cause| match cause {
        Cause::Newer(newer) => Some(Turn::Newer(newer.clone())),
        Cause::NewerUnread(..) | Cause::Recorded(_) | Cause::LandedNotKnown { .. } | Cause::NotKnown { .. } | Cause::ReadTwoWays => Some(Turn::NotKnown),
        _ => None,
    })
    .or_else(|| first(&|cause| if let Cause::Declined { by, .. } = cause { Some(Turn::WhoDeclined(by.clone())) } else { None }))
    .or_else(|| (causes.iter().any(is_the_makers) || beside.contains(&Mends::Maker)).then(|| Turn::Maker(maker.to_string())))
    .or_else(|| (causes.iter().any(is_the_owners) || beside.contains(&Mends::Owner)).then(|| Turn::Owner(whose.owner.clone())))
    // No word is taken on the change while that list stands, so no judge is next.
    .or_else(|| first(&|cause| matches!(cause, Cause::ListsFiles(_)).then(person)))
    .or_else(|| first(&|cause| matches!(cause, Cause::NotSigned { .. } | Cause::NotTold(_)).then_some(Turn::NotKnown)))
    .or_else(|| {
        first(&|cause| match cause {
            Cause::NoJudge(_) | Cause::NoneCounts(_) if !asks.is_empty() => Some(Turn::MakerIsAsked { maker: maker.to_string(), by: asks.clone(), person: whose.person.clone() }),
            Cause::NoJudge(_) | Cause::NoneCounts(_) => Some(person()),
            Cause::NoYes(who) => Some(Turn::Judges(who.clone())),
            _ => None,
        })
    })
    .or_else(|| first(&|cause| matches!(cause, Cause::NoYesOfThePerson { .. }).then(person)))
    .unwrap_or_else(|| Turn::Owner(whose.owner.clone()))
}

/// Reads whether a newer version of the change's page has taken the seal's place.
fn newer(reader: &Reader<'_>, sealed: &Sealed) -> Result<Option<Cause>, Refusal> {
    let Some(newest) = sealed::newest(reader, &sealed.edition)?.filter(|newest| *newest != sealed.version) else { return Ok(None) };
    Ok(Some(match sealed::read(reader, &newest)? {
        Ok(newer) => Cause::Newer(newer.version),
        Err(no) => Cause::NewerUnread(newest, no),
    }))
}

/// Finds the files that have a version which no state names (CHANGE-SETS-1335).
fn versions(reader: &Reader<'_>, found: &Found, sealed: &Sealed) -> Result<Option<Cause>, Refusal> {
    let files = &sealed.says.files;
    // A new one has no document yet.
    let (paths, documents): (Vec<&str>, Vec<String>) = files.iter().filter_map(|file| Some((file.path(), file.beneath()?.0.to_string()))).unzip();
    let heads = reader.heads(&documents)?;
    let others = paths.into_iter().zip(&documents).zip(heads).filter_map(|((path, document), head)| {
        let named = found.state.names().of(document)?.version.as_ref()?;
        head.filter(|head| head != named).map(|head| (path.to_string(), head))
    });
    let mut strays = Vec::new();
    for (path, version) in others.collect::<Vec<_>>() {
        let time = reader.metadata(&version)?.as_ref().and_then(testimony).map(|testimony| testimony.time);
        strays.push(Stray { path, version, time });
    }
    Ok((!strays.is_empty()).then_some(Cause::Versions(strays)))
}

/// Returns the accounts that are no strangers and can be named without a search: the maker,
/// each account above them, the person, the owner, and whom the project's record names.
fn named(whose: &Whose, maker: &str) -> Vec<String> {
    let record = whose.judges().ok();
    let above = std::iter::successors(Some(maker.to_string()), |at| parent_account(at));
    let mut all: Vec<String> = [whose.person.clone(), whose.owner.clone()].into_iter().chain(above).collect();
    all.extend(record.into_iter().flat_map(|says| says.judges.iter().chain(&says.auditor)).cloned());
    all
}

/// The accounts that are no strangers and have judged a seal of the change.
#[derive(Debug, Default)]
struct Writers {
    accounts: BTreeSet<String>,
    /// Whether no other has: past the bound of the count one that can be named may have.
    is_all: bool,
    /// The comments of accounts that are no strangers, by their links, as far as they were
    /// counted.
    comments: Vec<String>,
}

/// Counts what others have written on the change, as anybody reads it, and finds which
/// accounts that are no strangers have judged one of its seals.
fn counted(board: &Board, sealed: &Sealed, whose: &Whose) -> Result<(Others, Writers), Refusal> {
    // As a guest: what stands in a private document is nobody's word yet.
    let guest = Reader::new(board, None);
    let known = named(whose, &sealed.says.maker);
    let beneath = |account: &str| is_beneath(account, &whose.person);
    let own = |account: &str| beneath(account) || known.iter().any(|known| known == account);
    let on = |ty| Asked { to: Some(&sealed.edition), ty, ..Asked::default() };
    let (judgments, all_judgments) = guest.addresses(on(&[T_JUDGMENT]), None, PAGES)?;
    let (comments, all_comments) = guest.addresses(on(&[T_COMMENT]), None, PAGES)?;
    let accounts = |links: &[String]| links.iter().filter_map(|link| account_of(link)).collect::<Vec<_>>();
    let mut writers: BTreeSet<String> = accounts(&judgments).into_iter().filter(|account| own(account)).collect();
    if !all_judgments {
        // Those beneath the person stand side by side, wherever the strangers' stand.
        let (theirs, _) = guest.addresses(on(&[T_JUDGMENT]), Some(&whose.person), PAGES)?;
        writers.extend(accounts(&theirs).into_iter().take_while(|account| beneath(account)));
    }
    let strangers = |links: &[String]| accounts(links).iter().filter(|account| !own(account)).count() as u64;
    let of_comments = strangers(&comments);
    let others = Others { judgments: strangers(&judgments), comments: of_comments, own_comments: comments.len() as u64 - of_comments, is_all: all_judgments && all_comments };
    let own_comments = comments.into_iter().filter(|link| account_of(link).is_some_and(|account| own(&account))).collect();
    Ok((others, Writers { accounts: writers, is_all: all_judgments, comments: own_comments }))
}

/// Tells the judgments of `history`, the one that holds first, then those beside it, and
/// then the corrected ones, the last first.
fn told(reader: &Reader<'_>, history: History) -> Result<Vec<Judged>, Refusal> {
    let History { holds, corrected } = history;
    let stand = holds.into_iter().flat_map(|Holding { judgment, beside, .. }| std::iter::once((judgment, Stands::Holds)).chain(beside.into_iter().map(|one| (one, Stands::Beside))));
    let all = stand.map(|(judgment, stands)| (judgment, stands, Vec::new())).chain(corrected.into_iter().rev().map(|(own, by)| (own, Stands::Corrected, by)));
    all.map(|(judgment, stands, corrected_by)| Ok(Judged { reason: reason(reader, &judgment)?, judgment, stands, corrected_by })).collect()
}

/// Reads the words that say why, the first [`MAX_REASON_BYTES`] of them.
pub(super) fn reason(reader: &Reader<'_>, judgment: &Judgment) -> Result<Reason, Refusal> {
    words_of(reader, &judgment.link, &judgment.why)
}

/// Reads the words `why` of the link `link`, the first [`MAX_REASON_BYTES`] of them.
fn words_of(reader: &Reader<'_>, link: &str, why: &[StoredIspan]) -> Result<Reason, Refusal> {
    let (mut left, mut past, mut spans) = (MAX_REASON_BYTES, 0, Vec::new());
    for StoredIspan { chain, first, width } in why {
        let takes = left.min(*width);
        (left, past) = (left - takes, past + (width - takes));
        if takes > 0 {
            spans.push(StoredIspan { chain: chain.clone(), first: *first, width: takes });
        }
    }
    match reader.words(link, 0, &[&spans]) {
        Ok(words) => Ok(Reason::Words(words.into_iter().next().unwrap_or_default(), past)),
        Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => Err(refusal),
        Err(refusal) => Ok(Reason::Unread(refusal.to_string())),
    }
}

/// What was said of the seals of a change that stand ahead of one.
#[derive(Default)]
struct Ahead {
    /// Each no and each asking that stands still.
    stands: Vec<Earlier>,
    /// The last yes of each account that has said nothing since.
    yes: Vec<Earlier>,
    /// What of it this build does not know.
    not_known: Vec<NotKnown>,
}

/// Reads what stands still of what was said of the change's earlier seals: a no of the
/// person's, which holds over the later ones (CHANGE-SETS-1207); and of each other account
/// that is no stranger a no or an asking, unless it has accepted a later seal
/// (CHANGE-SETS-1238). Beside them stand the last yes of each account that has said nothing of a
/// later seal, and the words that this build does not know.
///
/// Those whose word counts are each asked for by name. Of the others those are who judged any
/// seal of the change, by `writers`; and where that list may lack one, each that can be named.
fn earlier(board: &Board, reader: &Reader<'_>, sealed: &Sealed, whose: &Whose, change: &Change, writers: &Writers) -> Result<Ahead, Refusal> {
    let own = sealed::number_of(&sealed.edition, &sealed.version).unwrap_or(1);
    let (mut found, mut agreed, mut not_known) = (Vec::new(), Vec::new(), Vec::new());
    if own == 1 {
        return Ok(Ahead::default());
    }
    let counting = std::iter::once(whose.person.clone()).chain(whose.judges().ok().into_iter().flat_map(|says| says.judges.clone()));
    let others = if writers.is_all { Vec::new() } else { named(whose, &change.maker) };
    let mut asked = BTreeSet::new();
    for by in counting.chain(writers.accounts.iter().cloned()).chain(others) {
        if !asked.insert(by.clone()) {
            continue;
        }
        let word = whose.word_of(board, &by, change).map_err(Refusal::Halt)?;
        let is_the_person = by == whose.person;
        let (mut has_accepted, mut has_spoken) = (false, false);
        for n in (1..=own).rev() {
            let seal = sealed::version(&sealed.edition, n);
            let holds = match holding(reader, &Of { seal: &seal, account: &by, is_the_person, before: None }) {
                Ok(Some(holding)) => holding,
                Ok(None) => continue,
                Err(NotTold::Refused(refusal)) => return Err(refusal),
                Err(unknown) => {
                    // What is not known of this very seal stands beside what was said of it.
                    not_known.extend((n < own).then(|| NotKnown { seal, by: by.clone(), no_counts: word.no_counts, why: unknown.to_string() }));
                    continue;
                }
            };
            let verdict = holds.judgment.verdict;
            // Their no is lifted by a judgment that names it, and by nothing else.
            let stands = n < own && match verdict {
                Verdict::Declined => is_the_person || !has_accepted,
                Verdict::Asked => !has_accepted,
                Verdict::Accepted => false,
            };
            let is_the_last_yes = n < own && verdict == Verdict::Accepted && !has_spoken;
            has_accepted |= verdict == Verdict::Accepted;
            has_spoken = true;
            if stands || is_the_last_yes {
                let reason = reason(reader, &holds.judgment)?;
                let into = if stands { &mut found } else { &mut agreed };
                into.push(Earlier { seal, by: by.clone(), word: word.clone(), judged: Judged { judgment: holds.judgment, stands: Stands::Holds, reason, corrected_by: Vec::new() } });
            }
        }
    }
    for words in [&mut found, &mut agreed] {
        words.sort_by(|a, b| order(&b.seal, &a.seal).then_with(|| order(&a.by, &b.by)));
    }
    not_known.sort_by(|a, b| order(&b.seal, &a.seal).then_with(|| order(&a.by, &b.by)));
    Ok(Ahead { stands: found, yes: agreed, not_known })
}

/// Finds the last seal ahead of `sealed` that `account` has judged, by whatever word
/// (CHANGE-SETS-1111); `None` where it has judged none of them.
///
/// **Cost.** Nothing for a first seal. Else one query, and one `doc_metadata` for each
/// document that holds its judgments of this change, mostly one.
///
/// # Errors
///
/// What fails of a read.
pub fn last_judged(reader: &Reader<'_>, account: &str, sealed: &Sealed) -> Result<Option<String>, Refusal> {
    let own = sealed::number_of(&sealed.edition, &sealed.version).unwrap_or(1);
    if own == 1 {
        return Ok(None);
    }
    let of = |span: &crate::board::LinkSpan| sealed::number_of(&sealed.edition, &span.start).filter(|n| *n < own && span.is_unit());
    let (mut last, mut public) = (None, std::collections::BTreeMap::<String, bool>::new());
    for (link, value) in reader.every_of(account, Asked { to: Some(&sealed.edition), ty: &[T_JUDGMENT], ..Asked::default() }, |_, value| value.to.iter().any(|span| of(span).is_some()))? {
        let (Some(home), Some(n)) = (crate::tree::read::home_of(&link), value.to.iter().filter_map(of).max()) else { continue };
        if !public.contains_key(home) {
            let is_public = reader.metadata(home)?.is_some_and(|entry| entry["published"] == true);
            public.insert(home.to_string(), is_public);
        }
        if public[home] {
            last = last.max(Some(n));
        }
    }
    Ok(last.map(|n| sealed::version(&sealed.edition, n)))
}

// ── what the folder of the change is told ─────────────────────────────────

/// The words that stand on the newest seal of a change.
#[derive(Debug, Clone, PartialEq)]
pub struct OnIt {
    /// That seal.
    pub seal: String,
    /// What each account that is no stranger says of it now, those left out of which no word
    /// holds.
    pub said: Vec<Said>,
    /// Each no of the person's whose project it is, of an earlier seal, that holds still.
    pub declined: Vec<Earlier>,
}

/// Finds the words that stand on the newest seal of the change whose page is `edition`;
/// `None` where no account that is no stranger has said anything of it that holds.
///
/// It tells its maker, wherever they work in the change, that there is something to be read;
/// what, and whose act comes next, [`read`] says.
///
/// **Cost.** One query where nobody has judged any seal of the change. Else two
/// `doc_metadata` and the newest seal's own read; the project's current state and
/// [`Whose::read`]'s; and the queries for what was said, as [`read`] makes them.
///
/// # Errors
///
/// What fails of a read.
pub fn on_it(board: &Board, reader: &mut Reader<'_>, edition: &str) -> Result<Option<OnIt>, Refusal> {
    // As a guest: what stands in a private document is nobody's word yet.
    let judgments = Asked { to: Some(edition), ty: &[T_JUDGMENT], ..Asked::default() };
    if Reader::new(board, None).addresses(judgments, None, 1)?.0.is_empty() {
        return Ok(None);
    }
    let Some(seal) = sealed::newest(reader, edition)? else { return Ok(None) };
    // One that this build does not know is named by whoever seals, or shows it.
    let Some((On { said, declined, .. }, _)) = on(board, reader, &seal)? else { return Ok(None) };
    Ok((!said.is_empty() || !declined.is_empty()).then_some(OnIt { seal, said, declined }))
}

/// What holds of the words on a seal.
struct On {
    said: Vec<Said>,
    /// Each no of the person's of an earlier seal.
    declined: Vec<Earlier>,
    others: Others,
}

/// Reads the words on `seal`, which need not be the newest, and which comments stand on its
/// change; `None` where this build does not read it.
fn on(board: &Board, reader: &mut Reader<'_>, seal: &str) -> Result<Option<(On, Vec<String>)>, Refusal> {
    let Ok(sealed) = sealed::read(reader, seal)? else { return Ok(None) };
    let found = reader.current(sealed.project().unwrap_or_default())?;
    let whose = Whose::read(reader, &found)?;
    let change = of_a_seal(&sealed);
    let (others, writers) = counted(board, &sealed, &whose)?;
    let accounts = if writers.is_all { Vec::new() } else { named(&whose, &change.maker) };
    let mut said = said_of(board, reader, seal, &whose, &change, writers.accounts.iter().cloned().chain(accounts))?;
    said.retain(|said| said.judged.is_err() || said.holds().is_some());
    let mut declined = earlier(board, reader, &sealed, &whose, &change, &writers)?.stands;
    declined.retain(|earlier| earlier.by == whose.person && earlier.judged.judgment.verdict == Verdict::Declined);
    Ok(Some((On { said, declined, others }, writers.comments)))
}

/// Returns what whose word counts goes by, of a change as `sealed` has it.
fn of_a_seal(sealed: &Sealed) -> Change {
    Change { maker: sealed.says.maker.clone(), is_of_the_record_alone: is_of_the_record_alone(sealed), ..Change::default() }
}

// ── what was said meanwhile ───────────────────────────────────────────────

/// What was said of a seal, for a later look to be held to (CHANGE-SETS-1529).
#[derive(Debug, Clone, PartialEq)]
pub struct Spoken {
    /// The seal.
    pub seal: String,
    /// Each word that holds of it, and each no of the person's of an earlier seal, which holds
    /// over every later one: those that count first.
    pub words: Vec<Earlier>,
    /// The words on it that this build does not know.
    pub not_known: Vec<NotKnown>,
    /// The comments of accounts that are no strangers, on the change, by their links.
    pub comments: Vec<String>,
    /// How many words strangers have written on the change.
    pub others: Others,
}

impl Spoken {
    /// Returns what of this was not there by `before`, an earlier look at the same seal.
    pub fn since(mut self, before: &Spoken) -> Spoken {
        self.words.retain(|one| !before.words.iter().any(|known| known.judged.judgment.link == one.judged.judgment.link));
        self.not_known.retain(|one| !before.not_known.contains(one));
        self.comments.retain(|one| !before.comments.contains(one));
        self.others.judgments = self.others.judgments.saturating_sub(before.others.judgments);
        self.others.comments = self.others.comments.saturating_sub(before.others.comments);
        self.others.own_comments = self.others.own_comments.saturating_sub(before.others.own_comments);
        self.others.is_all &= before.others.is_all;
        self
    }

    /// Returns this with the words of `shown` among it, which a statement tells though they
    /// came behind this look.
    pub fn and_shown(mut self, shown: &OnIt) -> Spoken {
        if shown.seal == self.seal {
            let more = [holding_words(&shown.said, &shown.seal), shown.declined.clone()].concat();
            self.words.extend(more);
            self.not_known.extend(unknown_words(&shown.said, &shown.seal));
        }
        self
    }

    /// Returns whether nobody has said anything.
    pub fn is_nothing(&self) -> bool {
        self.words.is_empty() && self.not_known.is_empty() && self.comments.is_empty() && self.others.judgments + self.others.comments == 0
    }
}

/// Reads what was said of `seal`, a version of a change's page, and holds.
///
/// **Cost.** As [`on_it`]'s where somebody has judged the change. What a comment says is read
/// by [`comment`] alone.
///
/// # Errors
///
/// What fails of a read; and a seal that this build does not read.
pub fn spoken(board: &Board, reader: &mut Reader<'_>, seal: &str) -> Result<Spoken, Refusal> {
    let (On { said, declined, others }, comments) = on(board, reader, seal)?.ok_or_else(|| Refusal::shape("retrieve_v"))?;
    let mut words = holding_words(&said, seal);
    words.extend(declined);
    words.sort_by_key(|one| !one.counts());
    Ok(Spoken { seal: seal.to_string(), words, not_known: unknown_words(&said, seal), comments, others })
}

/// A comment, as it is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// Its link.
    pub link: String,
    /// Whose it is.
    pub by: String,
    /// The position of the board at which it was written, where that is known.
    pub at: Option<u64>,
    /// When that was, in milliseconds since the Unix epoch, where the board says it.
    pub time: Option<u64>,
    /// What it says.
    pub words: Reason,
}

/// Reads the comment at `link`; `None` where the board has none there.
///
/// **Cost.** One `read_link`, the read of its words and one `doc_metadata`.
///
/// # Errors
///
/// What fails of a read.
pub fn comment(reader: &Reader<'_>, link: &str) -> Result<Option<Comment>, Refusal> {
    let Some(value) = reader.link_at(link)? else { return Ok(None) };
    let why = crate::meta::content(&value.from).unwrap_or_default();
    Ok(Some(Comment { link: link.to_string(), by: account_of(link).unwrap_or_default(), at: value.at, time: time_of(reader, &why, value.at)?, words: words_of(reader, link, &why)? }))
}

/// Tells when `judgment` was given, in milliseconds since the Unix epoch: `None` where the
/// board does not say, or where its words went out at another moment than the link.
///
/// **Cost.** One `doc_metadata`.
///
/// # Errors
///
/// What fails of a read.
pub fn given_at(reader: &Reader<'_>, judgment: &Judgment) -> Result<Option<u64>, Refusal> {
    time_of(reader, &judgment.why, judgment.at)
}

/// Tells when the words `words` went out, where that was at the position `at`.
fn time_of(reader: &Reader<'_>, words: &[StoredIspan], at: Option<u64>) -> Result<Option<u64>, Refusal> {
    let Some(document) = words.first().and_then(StoredIspan::document) else { return Ok(None) };
    let entry = reader.metadata(&format!("{document}.1"))?;
    Ok(entry.filter(|entry| at.is_some() && entry["at"].as_u64() == at).and_then(|entry| testimony(&entry)).map(|testimony| testimony.time))
}

// ── what came within a span of the board ──────────────────────────────────

/// What was said of a change within a span of the board's positions.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Given {
    /// Each judgment of the seal by an account that is no stranger, one that it corrected
    /// since among them; and of an earlier seal each that stands. Those that count first.
    pub(crate) words: Vec<Earlier>,
    /// What of them this build does not know.
    pub(crate) not_known: Vec<NotKnown>,
    /// The comments of accounts that are no strangers, by their links.
    pub(crate) comments: Vec<String>,
}

/// Reads what was said of the change of `sealed` at a position that `is_within` takes, `whose`
/// saying whose word counts.
///
/// **Cost.** The count of the links on the change; one query for each account that is no
/// stranger; those for the earlier seals, as [`read`] makes them; and one for each comment.
///
/// # Errors
///
/// What fails of a read.
#[cfg_attr(not(feature = "merge"), allow(dead_code))]
pub(crate) fn given_between(board: &Board, reader: &Reader<'_>, sealed: &Sealed, whose: &Whose, is_within: &dyn Fn(Option<u64>) -> bool) -> Result<Given, Refusal> {
    let (seal, change) = (&sealed.version, of_a_seal(sealed));
    let (_, writers) = counted(board, sealed, whose)?;
    let (mut words, mut not_known) = (Vec::new(), Vec::new());
    for Said { word, judged } in said_of(board, reader, seal, whose, &change, named(whose, &change.maker).into_iter().chain(writers.accounts.iter().cloned()))? {
        match judged {
            Ok(all) => words.extend(all.into_iter().filter(|one| is_within(one.judgment.at)).map(|judged| Earlier { seal: seal.clone(), by: word.account.clone(), word: word.clone(), judged })),
            Err(why) => not_known.push(NotKnown { seal: seal.clone(), by: word.account.clone(), no_counts: word.no_counts, why }),
        }
    }
    words.extend(earlier(board, reader, sealed, whose, &change, &writers)?.stands.into_iter().filter(|one| is_within(one.judged.judgment.at)));
    words.sort_by_key(|one| !one.counts());
    let mut comments = Vec::new();
    for link in writers.comments {
        if is_within(reader.link_at(&link)?.and_then(|value| value.at)) {
            comments.push(link);
        }
    }
    Ok(Given { words, not_known, comments })
}

// ── what a further seal goes by ───────────────────────────────────────────

/// What a further seal of a change meets of what was said of it (CHANGE-SETS-1225,
/// CHANGE-SETS-1195), and whose yes that seal would then wait for.
#[derive(Debug, Clone, PartialEq)]
pub struct Before {
    /// Whose word counts now.
    pub whose: Whose,
    /// The word of each judge whom the project names, on this change; or why nobody's counts.
    pub judges: Result<Vec<Word>, Nobody>,
    /// When a judge whom the project names last gave a word on any change, whichever of
    /// them it was; `None` where none has, or none counts.
    pub last_acted: Option<Acted>,
    /// The no that counts and holds: of the newest seal or, the person's, of any.
    pub declined: Vec<Earlier>,
    /// The askings of the newest seal that count.
    pub asked: Vec<Earlier>,
}

/// When a judge last gave a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acted {
    /// The judge.
    pub by: String,
    /// The position of the board.
    pub at: u64,
    /// When that was, in milliseconds since the Unix epoch, where the board says it.
    pub time: Option<u64>,
}

/// Why it is not known what a further seal meets.
#[derive(Debug, Clone, PartialEq)]
pub enum NotRead {
    /// What the word of this account says, which counts, this build does not know: what was
    /// met.
    Unknown {
        /// The account.
        by: String,
        /// The seal that it was said of.
        seal: String,
        /// What was met.
        why: String,
    },
    /// A read failed.
    Refused(Refusal),
}

impl From<Refusal> for NotRead {
    fn from(refusal: Refusal) -> NotRead {
        NotRead::Refused(refusal)
    }
}

/// Reads what a further seal of the change `change` meets: `found` is the project's current
/// state, and `newest` the last seal, where the change was handed in before.
///
/// A word that does not count is passed over, and so is that of whoever does not count,
/// however many there are: none of those is asked for.
///
/// **Cost.** [`Whose::read`]'s; one query for each earlier seal for the person, and one for
/// each judge who counts; and one for each judge for when they last gave a word.
///
/// # Errors
///
/// [`NotRead`].
pub fn before(board: &Board, reader: &mut Reader<'_>, found: &Found, change: &Change, newest: Option<&Sealed>) -> Result<Before, NotRead> {
    let whose = Whose::read(reader, found)?;
    let judges = whose.words_of_the_judges(board, change).map_err(Refusal::Halt)?;
    let last_acted = match &judges {
        Ok(words) => last_acted(reader, words)?,
        Err(_) => None,
    };
    let (declined, asked) = match newest {
        Some(sealed) => heeded(board, reader, &whose, sealed)?,
        None => (Vec::new(), Vec::new()),
    };
    Ok(Before { whose, judges, last_acted, declined, asked })
}

/// Reads each no that counts and holds against a further seal of the change of which `sealed`
/// is the newest, and each asking on that one that counts.
fn heeded(board: &Board, reader: &Reader<'_>, whose: &Whose, sealed: &Sealed) -> Result<(Vec<Earlier>, Vec<Earlier>), NotRead> {
    let (mut declined, mut asked) = (Vec::new(), Vec::new());
    let last = sealed::number_of(&sealed.edition, &sealed.version).unwrap_or(1);
    // On the seal that stands, by what that one changes.
    let on_it = of_a_seal(sealed);
    let person = whose.word_of(board, &whose.person, &on_it).map_err(Refusal::Halt)?;
    let mut of = vec![(person, 1)];
    for judge in whose.judges().ok().into_iter().flat_map(|says| &says.judges).filter(|judge| **judge != whose.person) {
        let word = whose.word_of(board, judge, &on_it).map_err(Refusal::Halt)?;
        if word.no_counts {
            of.push((word, last));
        }
    }
    for (word, from) in of {
        let by = word.account.clone();
        for n in (from..=last).rev() {
            let seal = sealed::version(&sealed.edition, n);
            let holds = match holding(reader, &Of { seal: &seal, account: &by, is_the_person: by == whose.person, before: None }) {
                Ok(Some(holding)) => holding.judgment,
                Ok(None) => continue,
                Err(NotTold::Refused(refusal)) => return Err(refusal.into()),
                Err(unknown) => return Err(NotRead::Unknown { by, seal, why: unknown.to_string() }),
            };
            let into = match holds.verdict {
                Verdict::Declined => &mut declined,
                Verdict::Asked if n == last => &mut asked,
                _ => continue,
            };
            let reason = reason(reader, &holds)?;
            into.push(Earlier { seal, by: by.clone(), word: word.clone(), judged: Judged { judgment: holds, stands: Stands::Holds, reason, corrected_by: Vec::new() } });
        }
    }
    Ok((declined, asked))
}

/// The no that counts and keeps a change from being handed in again.
#[derive(Debug, Clone, PartialEq)]
pub struct Declined {
    /// The person whose project it is.
    pub person: String,
    /// Each such no: of the newest seal or, the person's, of any.
    pub each: Vec<Earlier>,
}

/// Looks for a no that counts and holds against a further seal of the change whose newest seal
/// is `newest` (CHANGE-SETS-1225): the look that [`before`] makes, and no more than that, for
/// the last moment ahead of a publication.
///
/// **Cost.** The seal's own read, the project's current state and [`Whose::read`]'s; one query
/// for each seal for the person, and one for each judge who counts.
///
/// # Errors
///
/// [`NotRead`]. It is then not known that there is none.
///
/// **Precondition.** `reader` has read nothing yet, so that it answers by what is so now.
pub fn declined(board: &Board, reader: &mut Reader<'_>, newest: &str) -> Result<Option<Declined>, NotRead> {
    let sealed = sealed::read(reader, newest)?.map_err(|_| Refusal::shape("retrieve_v"))?;
    let found = reader.current(sealed.project().unwrap_or_default())?;
    let whose = Whose::read(reader, &found)?;
    let (each, _) = heeded(board, reader, &whose, &sealed)?;
    Ok((!each.is_empty()).then_some(Declined { person: whose.person, each }))
}

/// Finds the newest word that any of `judges` has given in public, on whatever change.
fn last_acted(reader: &Reader<'_>, judges: &[Word]) -> Result<Option<Acted>, Refusal> {
    let mut last: Option<(Acted, Vec<StoredIspan>)> = None;
    for Word { account, .. } in judges {
        let mut public = std::collections::BTreeMap::new();
        for (link, value) in reader.every_of(account, Asked { ty: &[T_JUDGMENT], ..Asked::default() }, |_, _| true)? {
            let (Some(at), Some(home)) = (value.at, crate::tree::read::home_of(&link)) else { continue };
            if last.as_ref().is_some_and(|(last, _)| last.at >= at) {
                continue;
            }
            if !public.contains_key(home) {
                let is_public = reader.metadata(home)?.is_some_and(|entry| entry["published"] == true);
                public.insert(home.to_string(), is_public);
            }
            if public[home] {
                let words = crate::meta::content(&value.from).unwrap_or_default();
                last = Some((Acted { by: account.clone(), at, time: None }, words));
            }
        }
    }
    let Some((acted, words)) = last else { return Ok(None) };
    // The words went out with the link, at one moment.
    let time = time_of(reader, &words, Some(acted.at))?;
    Ok(Some(Acted { time, ..acted }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::whose::person_of;

    fn whose() -> Whose {
        let owner = "1.0.1.1.2".to_string();
        Whose { tree: format!("{owner}.0.9"), state: format!("{owner}.0.9.0.2.5"), person: person_of(&owner).unwrap(), owner, record: None, none: crate::change::whose::NoRecord::AsServed }
    }

    /// Of several causes the one whose mend comes first says whose turn it is, in whatever
    /// order they stand.
    #[test]
    fn whose_turn_it_is_goes_by_the_cause_that_is_mended_first() {
        let maker = "1.0.1.1.4";
        let broken = Cause::RecordUnread(String::new());
        let (moved, asked) = (Cause::Moved { state: String::new(), is_later: true }, Cause::Asked { by: "1.0.1".to_string() });
        let declined = Cause::Declined { by: "1.0.1".to_string(), of: String::new() };
        let nobody = Cause::NoJudge(Nobody::NoRecord);
        let waits = Cause::NoYesOfThePerson { by: "1.0.1".to_string(), files: vec![] };
        let judge = Cause::NoYes(vec!["1.0.1.1.3".to_string()]);
        let newer = Cause::Newer("1.0.1.0.70.2".to_string());
        let the_maker = || Turn::Maker(maker.to_string());
        let the_person = || Turn::Person("1.0.1".to_string());
        let cases = [
            (vec![], Turn::Owner("1.0.1.1.2".to_string())),
            (vec![nobody.clone()], the_person()),
            (vec![judge.clone(), waits.clone()], Turn::Judges(vec!["1.0.1.1.3".to_string()])),
            (vec![waits], the_person()),
            (vec![nobody.clone(), Cause::Follows(b"refs/heads/main".to_vec())], Turn::Owner("1.0.1.1.2".to_string())),
            (vec![nobody.clone(), Cause::Versions(vec![]), moved.clone()], the_maker()),
            (vec![judge, asked], the_maker()),
            (vec![nobody.clone(), broken], the_maker()),
            (vec![moved.clone(), declined.clone(), nobody.clone()], Turn::WhoDeclined("1.0.1".to_string())),
            (vec![nobody, Cause::NotKnown { by: String::new(), why: String::new() }, declined.clone()], Turn::NotKnown),
            (vec![moved, declined, newer], Turn::Newer("1.0.1.0.70.2".to_string())),
        ];
        for (mut causes, expected) in cases {
            assert_eq!(turn(&causes, &whose(), maker, Vec::new(), &[]), expected, "{causes:?}");
            causes.reverse();
            assert_eq!(turn(&causes, &whose(), maker, Vec::new(), &[]), expected, "{causes:?}");
        }
    }

    /// An asking that does not count makes it the maker's turn where nobody's yes counts, and
    /// nowhere else: ahead of it stands whatever somebody has to do whose word or act counts.
    #[test]
    fn an_asking_that_does_not_count_is_the_makers_to_heed_where_no_judge_counts() {
        let maker = "1.0.1.1.4";
        let by = || vec!["1.0.1.1.5".to_string()];
        let asked = Turn::MakerIsAsked { maker: maker.to_string(), by: by(), person: "1.0.1".to_string() };
        let owner = Turn::Owner("1.0.1.1.2".to_string());
        for (causes, expected) in [
            (vec![Cause::NoJudge(Nobody::NoRecord)], asked.clone()),
            (vec![Cause::NoneCounts(vec![])], asked),
            (vec![Cause::NoYes(vec!["1.0.1.1.3".to_string()])], Turn::Judges(vec!["1.0.1.1.3".to_string()])),
            (vec![Cause::NoJudge(Nobody::NoRecord), Cause::Follows(b"refs/heads/main".to_vec())], owner.clone()),
            (vec![Cause::NoJudge(Nobody::NoRecord), Cause::Declined { by: "1.0.1".to_string(), of: String::new() }], Turn::WhoDeclined("1.0.1".to_string())),
            (vec![], owner),
        ] {
            assert_eq!(turn(&causes, &whose(), maker, by(), &[]), expected, "{causes:?}");
        }
    }

    /// A list that lists files for the person makes it the person's turn in the place of any
    /// judge's, of whom no word is taken, and behind what the maker or the owner mends.
    #[test]
    fn no_judge_is_next_where_a_list_lists_files_for_the_person() {
        let (maker, lists) = ("1.0.1.1.4", || Cause::ListsFiles(vec!["docs/".to_string()]));
        let (person, owner) = (Turn::Person("1.0.1".to_string()), Turn::Owner("1.0.1.1.2".to_string()));
        let judge = || Cause::NoYes(vec!["1.0.1.1.3".to_string()]);
        for (mut causes, expected) in [
            (vec![lists()], person.clone()),
            (vec![judge(), lists()], person.clone()),
            (vec![Cause::NoneCounts(vec![]), lists()], person),
            (vec![judge(), Cause::GoesFirst(String::new()), lists()], owner),
            (vec![Cause::Moved { state: String::new(), is_later: true }, judge(), lists()], Turn::Maker(maker.to_string())),
            (vec![Cause::Declined { by: "1.0.1.1.3".to_string(), of: String::new() }, judge(), lists()], Turn::WhoDeclined("1.0.1.1.3".to_string())),
        ] {
            for _ in 0..2 {
                assert_eq!(turn(&causes, &whose(), maker, vec!["1.0.1.1.5".to_string()], &[]), expected, "{causes:?}");
                causes.reverse();
            }
        }
    }

    /// What only whoever lands finds moves the turn as a cause does that the same act mends.
    #[test]
    fn what_stands_beside_the_causes_moves_the_turn_too() {
        let maker = "1.0.1.1.4";
        let (the_maker, the_owner) = (Turn::Maker(maker.to_string()), Turn::Owner("1.0.1.1.2".to_string()));
        let judge = || Cause::NoYes(vec!["1.0.1.1.3".to_string()]);
        let follows = || Cause::Follows(b"refs/heads/main".to_vec());
        let moved = || Cause::Moved { state: String::new(), is_later: true };
        let (declined, newer) = (Cause::Declined { by: "1.0.1".to_string(), of: String::new() }, Cause::Newer("1.0.1.0.70.2".to_string()));
        for (causes, beside, expected) in [
            (vec![], vec![Mends::Maker], the_maker.clone()),
            (vec![judge()], vec![Mends::Maker], the_maker.clone()),
            (vec![follows(), Cause::ListsFiles(vec![])], vec![Mends::Owner, Mends::Maker], the_maker.clone()),
            (vec![Cause::NoJudge(Nobody::NoRecord)], vec![Mends::Maker], the_maker.clone()),
            (vec![judge()], vec![Mends::Owner], the_owner.clone()),
            (vec![Cause::NoJudge(Nobody::NoRecord)], vec![Mends::Owner], the_owner),
            (vec![moved()], vec![Mends::Owner], the_maker),
            (vec![declined], vec![Mends::Maker], Turn::WhoDeclined("1.0.1".to_string())),
            (vec![newer], vec![Mends::Maker], Turn::Newer("1.0.1.0.70.2".to_string())),
        ] {
            assert_eq!(turn(&causes, &whose(), maker, vec!["1.0.1.1.5".to_string()], &beside), expected, "{causes:?} {beside:?}");
        }
    }

    /// What does not read signed for now alone is nobody's to mend, and hides no act that
    /// somebody has to do all the same.
    #[test]
    fn what_can_come_right_by_itself_hides_nobodys_turn() {
        let maker = "1.0.1.1.4";
        let not_signed = |side, again| Cause::NotSigned { side, things: vec![NotSigned { address: String::new(), said: String::new(), mends: String::new(), again }] };
        let (the_maker, the_owner) = (Turn::Maker(maker.to_string()), Turn::Owner("1.0.1.1.2".to_string()));
        let judge = || Cause::NoYes(vec!["1.0.1.1.3".to_string()]);
        for (mut causes, expected) in [
            (vec![not_signed(Side::Change, Again::MayHelp), judge()], Turn::NotKnown),
            (vec![not_signed(Side::State, Again::MayHelp)], Turn::NotKnown),
            (vec![not_signed(Side::Change, Again::Lasts), not_signed(Side::State, Again::MayHelp)], the_maker.clone()),
            (vec![not_signed(Side::Change, Again::MayHelp), not_signed(Side::State, Again::Lasts)], the_owner),
            (vec![not_signed(Side::State, Again::MayHelp), Cause::Moved { state: String::new(), is_later: true }], the_maker),
            (vec![not_signed(Side::State, Again::MayHelp), Cause::ListsFiles(vec![])], Turn::Person("1.0.1".to_string())),
            (vec![not_signed(Side::State, Again::MayHelp), Cause::Declined { by: "1.0.1".to_string(), of: String::new() }], Turn::WhoDeclined("1.0.1".to_string())),
        ] {
            for _ in 0..2 {
                assert_eq!(turn(&causes, &whose(), maker, Vec::new(), &[]), expected, "{causes:?}");
                causes.reverse();
            }
        }
    }

    /// One yes of a judge who counts is enough, and one of a judge who does not is none.
    #[test]
    fn a_change_waits_for_the_yes_of_a_judge_who_counts_on_it() {
        use crate::change::judged::Signed;
        use crate::change::whose::{Is, WhyNot};
        let word = |account: &str, counts: bool| Word { account: account.to_string(), is: Is::AJudges, yes: if counts { Yes::Counts { signed: Signed::NotLookedAt } } else { Yes::DoesNot(vec![WhyNot::Maker]) }, no_counts: true };
        let two = || vec![word("1.0.1.1.3", true), word("1.0.1.1.4", false), word("1.0.1.1.5", true)];
        assert_eq!(of_the_judges(Ok(two()), &|_| false), Some(Cause::NoYes(vec!["1.0.1.1.3".to_string(), "1.0.1.1.5".to_string()])));
        assert_eq!(of_the_judges(Ok(two()), &|account| account == "1.0.1.1.4"), Some(Cause::NoYes(vec!["1.0.1.1.3".to_string(), "1.0.1.1.5".to_string()])));
        assert_eq!(of_the_judges(Ok(two()), &|account| account == "1.0.1.1.5"), None);
        assert_eq!(of_the_judges(Ok(vec![word("1.0.1.1.4", false)]), &|_| true), Some(Cause::NoneCounts(vec![word("1.0.1.1.4", false)])));
        assert_eq!(of_the_judges(Err(Nobody::NoRecord), &|_| true), Some(Cause::NoJudge(Nobody::NoRecord)));
    }

    /// What was there at an earlier look is no part of what was said since, strangers' words
    /// by their number among it.
    #[test]
    fn what_was_said_since_is_what_was_not_there_before() {
        let look = |comments: &[&str], judgments, strangers, is_all| Spoken {
            seal: "1.0.1.0.70.1".to_string(),
            words: vec![],
            not_known: vec![],
            comments: comments.iter().map(|link| link.to_string()).collect(),
            others: Others { judgments, comments: strangers, own_comments: comments.len() as u64, is_all },
        };
        let then = look(&["1.0.1.1.3.0.1.0.2.1"], 3, 5, true);
        assert!(then.clone().since(&then).is_nothing());
        let now = look(&["1.0.1.1.3.0.1.0.2.1", "1.0.1.1.3.0.1.0.2.2"], 4, 5, true).since(&then);
        assert!(!now.is_nothing());
        assert_eq!((&now.comments[..], now.others.judgments, now.others.comments, now.others.own_comments), (&["1.0.1.1.3.0.1.0.2.2".to_string()][..], 1, 0, 1));
        assert!(!look(&[], 3, 5, false).since(&then).others.is_all, "a count that ends at its bound is the least that there are");
    }

    /// The record of the judges waits for the person, whatever stands in it; nothing else
    /// does where no record counts.
    #[test]
    fn the_record_of_the_judges_waits_for_the_person() {
        assert!(waits_for_the_person(&whose(), PATH, "1.0.1.0.66"));
        assert!(!waits_for_the_person(&whose(), "a.txt", "1.0.1.0.66"));
    }
}
