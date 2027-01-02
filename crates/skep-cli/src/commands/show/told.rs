//! What is said of a sealed change, in words and as a document.
//!
//! All that skep itself says stands ahead of the first line of a file: where the change
//! stands (CHANGE-SETS-1042), whose act comes next (CHANGE-SETS-1048), each cause that keeps
//! it out (CHANGE-SETS-1404), whether the seal reads signed, each judgment with its reason,
//! and of strangers' words the number alone (CHANGE-SETS-1252); what skep has not looked at
//! (CHANGE-SETS-1108, CHANGE-SETS-1490); and the
//! list of its files, which says at its head how it is ordered (CHANGE-SETS-1104,
//! CHANGE-SETS-1106, CHANGE-SETS-1107).
//!
//! **To whoever asks.** Behind the number of their own account stands `(you)`, at a word of
//! theirs and where the turn is theirs ([`Place::you`]): an agent that judges remembers no
//! earlier run, and would take its own word for somebody else's.
//!
//! **What goes into git** ([`IN_GIT`]) is said ahead of every yes, by `judge` and `seal` too: a
//! judge can have a summary altered only before the change has landed.

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::judged::says::word_of;
use skep_client::change::judged::{Judgment, Verdict};
use skep_client::change::judges::PATH;
use skep_client::change::rests::thing::{Reads, Side};
use skep_client::change::rests::{Rests, RetiredSince, Voice};
use skep_client::change::sealed::says::Moved;
use skep_client::change::sealed::{Another, Look, Sealed};
use skep_client::change::shown::{File, Rank};
use skep_client::change::standing::{Cause, CountsOn, InProject, Judged, NotSigned, OnIt, Others, Reason, Recorded, Said, SaysOfCode, Since, Standing, Stands, Stray, Turn};
use skep_client::change::whose::{Brought, Is, Nobody, Otherwise, WhyNot, Word, Yes};
use skep_client::tree::typed::Settings;
use skep_client::verify::word::Again;

use super::super::diff::noted;
use super::super::reading::{as_of, as_typed, joined, named, text_or_hex, Reading, Unread};
use super::super::review::utc_time;
use super::super::seal::statement::{counted, of_lines, of_moves};
use super::super::texting::{rows_of, said_otherwise};
use super::before::Before;
use super::{broken, theirs};

/// What a seal by any build so far says nothing of (CODE-ORGANIZATION-1400).
const SILENT: [&str; 4] = [
    "whether anything in it was flagged for a second look",
    "whether a link that somebody made on the project's code loses the words that it stands on",
    "whether the project names tests that a change has to pass",
    "whether it finishes an issue",
];

/// What a seal of the first form has no room for beside these.
const SILENT_AT_FIRST: [&str; 2] = ["the SHA-256 of each file as it was and as it would be", "what an import into the change left out"];

/// What this build does not look at, or does not tell of, whatever stands there.
pub(in crate::commands) const NOT_LOOKED: [&str; 2] = [
    "Whether the change is too large to land was not worked out.",
    "This build does not tell of issues, of what the change waits for or what waits for it, of what a checker found, of an auditor, nor of what strangers say. That is no word that there is none.",
];

/// That nobody looks whether the text beneath a changed file reads signed, and when a false
/// one shows (CHANGE-SETS-1490).
pub(in crate::commands) const TEXT_BENEATH: &str = "Nobody looked whether the text beneath each changed file reads signed, and `skep land` does not look at that either. Each holds the text to the SHA-256 that the seal gives of it, where it gives one: so a false text is found that the change's maker was not shown. `skep land` holds it too to the SHA-256 that the record of an earlier act of the project gives, or that the owner's own machine has of it, where there is one. Where there is none a false text is not found that was shown alike to the maker, to whoever judges and to whoever lands; nor, where the seal gives no SHA-256, one that was shown to the last two. It shows once the true one is served, since the file then differs from what the landing's record gives.";

/// How many things of one kind a cause names.
const NAMED: usize = 3;

/// What stands ahead of that.
pub(in crate::commands) const NOT_SKEPS: &str = "What skep itself has not looked at:";

/// What no signature shows.
const SHOWS_NO_ADDRESS: &str = "That something reads signed does not show at which address it stood: another thing that the same account signed can be served in its place.";

/// That skep ran nothing, said as its own not having looked: a summary can say what its
/// maker ran, and the two are no contradiction.
pub(in crate::commands) const NOT_RUN: &str = "skep itself ran nothing over the change, no build and no test, and does not know what its maker or anybody else ran: of that the summary can tell, in the maker's own words. The seal says for programs that skep ran nothing.";

/// What becomes of a change's own words in git, and of a judge's: whoever says yes, or hands a
/// change in, says yes to a message that no later word alters. It is said as what can come,
/// since no board knows whether `skep to-git` has run.
pub(in crate::commands) const IN_GIT: &str = "Where the project came from a git repository, `skep to-git` can put the change there once it is in the project. The title and the summary then become the message of git's commit, for good: no later word in skep alters that. The reason that a judge gives does not go into it. Whether any landing of this project was put into git so far the board does not tell; where none was, it can still come.";

/// Returns the same as the member of a document that says it.
pub(in crate::commands) fn in_git() -> Value {
    json!({"message_in_git": {"is_made_of": ["title", "summary"], "holds_the_reason_of_a_judge": false, "is_for_good": true, "is_in_git_by_now": "not_known"}})
}

/// All that was read of a seal.
pub(super) struct Told<'t> {
    pub(super) reading: &'t Reading,
    pub(super) sealed: &'t Sealed,
    pub(super) look: &'t Look,
    pub(super) standing: &'t Standing,
    /// The account that asks; `None` for a guest.
    pub(super) you: Option<&'t str>,
    /// What is told of its earlier seals.
    pub(super) before: &'t Before,
    /// Its files, in the order in which they are listed.
    pub(super) files: &'t [File],
    /// The position of the board that the answer is of.
    pub(super) at: Option<u64>,
}

/// Returns the refusal of a seal that brings files in or takes some out, which this build takes
/// in nowhere yet: each such file by its name, and nothing else of the change. `first` is how it
/// opens, `cannot` what this build cannot do, and `undone` what did not happen.
pub(in crate::commands) fn with_paths(sealed: &Sealed, first: &str, cannot: &str, undone: &str) -> Unread {
    let paths = sealed.says.paths();
    Unread::refused(format!("{first}{} This build of skep cannot {cannot} yet, so {undone}: a part would pass for the whole. A later build can.", sealed.of_its_paths())).knowing(json!({"is": "files_come_or_go", "version": sealed.version, "brings_in": paths.new, "takes_out": paths.gone, "by": sealed.says.by}))
}

/// Returns the refusal of the seal `version`, whose files are others than it gives by their
/// SHA-256 (CHANGE-SETS-1576).
pub(in crate::commands) fn another_text(version: &str, another: &Another, first: &str, undone: &str) -> Unread {
    Unread::refused(format!("{first}of the seal {version}: {another}. So {undone}.")).knowing(json!({"is": "another_text", "version": version, "files": another.files.iter().map(|(path, which)| json!({"path": path, "which": which.word()})).collect::<Vec<_>>()}))
}

/// Returns what an import into the change was told to leave out or to store otherwise, where
/// it was told any such thing.
pub(in crate::commands) fn of_its_imports(sealed: &Sealed) -> Option<String> {
    let all = |paths: &[String]| paths.iter().map(|one| named(one.as_bytes())).collect::<Vec<_>>().join(", ");
    let of = [("left out by `--exclude`", &sealed.says.exclude), ("read by the byte, by `--per-byte`", &sealed.says.per_byte)];
    let said: Vec<String> = of.into_iter().filter(|(_, list)| !list.is_empty()).map(|(what, list)| format!("{what}: {}", all(list))).collect();
    (!said.is_empty()).then(|| format!("What imports into the change were told, by the seal: {}.", said.join("; ")))
}

pub(in crate::commands) fn path_of(path: &str) -> String {
    named(as_typed(path.to_string()).as_bytes())
}

/// A sealed change with where it stands: what `change show` and `judge` both say of it.
pub(in crate::commands) struct Place<'p> {
    pub(in crate::commands) settings: &'p Settings,
    pub(in crate::commands) sealed: &'p Sealed,
    pub(in crate::commands) standing: &'p Standing,
    /// The account of whoever is told, where each number that is theirs is to say so.
    pub(in crate::commands) you: Option<&'p str>,
}

impl Place<'_> {
    fn is_you(&self, account: &str) -> bool {
        self.you == Some(account)
    }

    /// Returns `account`, with `(you)` behind it where it is that of whoever is told.
    fn number(&self, account: &str) -> String {
        if self.is_you(account) { format!("{account} (you)") } else { account.to_string() }
    }

    fn numbers(&self, accounts: &[String], between: &str) -> String {
        accounts.iter().map(|account| self.number(account)).collect::<Vec<_>>().join(between)
    }

    /// Returns what of the answer is about whoever is told, as the member `you` of a document:
    /// whether the turn is theirs, and each word of theirs on this seal and on those before it.
    pub(in crate::commands) fn of_you(&self) -> Value {
        let Some(you) = self.you else { return json!({"you": null}) };
        let Standing { turn, said, earlier, earlier_yes, .. } = self.standing;
        let is_your_turn = match turn {
            Turn::Landed(_) | Turn::Newer(_) | Turn::NotKnown | Turn::WhoDeclined(_) => false,
            Turn::Maker(whose) | Turn::MakerIsAsked { maker: whose, .. } | Turn::Owner(whose) | Turn::Person(whose) => whose == you,
            Turn::Judges(judges) => judges.iter().any(|judge| judge == you),
        };
        let on_it = said.iter().filter(|said| said.word.account == you).flat_map(|said| said.judged.iter().flatten());
        let before = earlier.iter().chain(earlier_yes).filter(|one| one.by == you).map(|one| &one.judged);
        let words: Vec<&String> = on_it.chain(before).map(|one| &one.judgment.link).collect();
        json!({"you": {"account": you, "is_your_turn": is_your_turn, "your_words": words}})
    }

    /// Returns `account` with who it is to this change.
    pub(in crate::commands) fn who(&self, account: &str) -> String {
        let whose = &self.standing.whose;
        let is_a_judge = whose.judges().is_ok_and(|says| says.judges.iter().any(|judge| judge == account));
        let is = [
            (account == self.sealed.says.maker, "the maker"),
            (account == whose.person, "the person whose project it is"),
            (account == whose.owner && account != whose.person, "the account that owns the project"),
            (is_a_judge, "a judge whom the project names"),
        ];
        let is: Vec<&str> = is.into_iter().filter_map(|(is, words)| is.then_some(words)).collect();
        match (self.is_you(account), is.is_empty()) {
            (_, true) => self.number(account),
            (true, false) => format!("{account} (you, {})", is.join(", and ")),
            (false, false) => format!("{account} ({})", is.join(", and ")),
        }
    }

    /// Returns what a cause that keeps the change out is, with whose act would mend it
    /// where that is not plain.
    pub(in crate::commands) fn cause(&self, cause: &Cause) -> String {
        let (settings, state) = (self.settings.words(), &self.sealed.says.state);
        match cause {
            Cause::Newer(newer) => format!("A newer seal has taken its place, {newer}, so this one can never land any more. That one is shown by `skep change show {newer}{settings}`"),
            Cause::NewerUnread(version, _) => format!("The page of the change has a newer version, {version}, which this build of skep does not read as a seal. So this one can never land any more, and whether the change was handed in anew, or given up, is not known here."),
            Cause::Recorded(Recorded { link, act }) => format!("The account that owns the project, {}, has recorded something of this very seal, by the link {link}. {} So what it says of the change is not known here, and nothing lands past it.", self.standing.whose.owner, match act {
                Ok(act) => format!("It leads from the record of an act that this build of skep does not know, {}.", named(act.as_bytes())),
                Err(why) => format!("Of which act it is could not be read: {why}."),
            }),
            Cause::LandedNotKnown { why, link, .. } => format!("Whether the change is in the project already is not known: {why}.{} So nobody has to move it or to hand it in again for that.", link.as_ref().map(|link| format!(" The link to this seal is {link}.")).unwrap_or_default()),
            Cause::Declined { by, of } if *of == self.sealed.version => format!("{} said no to it, and that word counts. It holds until the same account takes it back.", self.who(by)),
            Cause::Declined { by, of } => format!("{} said no to an earlier seal of this change, {of}. That holds over each later seal too, until the same account takes it back.", self.who(by)),
            Cause::Asked { by } => format!("{} asks for another seal in its place, with something altered, and that word counts.", self.who(by)),
            Cause::NotKnown { by, why } => format!("The word of {} counts, and this build does not know what it says: {why}.", self.who(by)),
            Cause::Moved { state: now, is_later } => format!("The project has {} state by now, {now}. A change lands only over the state that it was made over, {state}, so its maker has to move it to the newer one, by `skep change update`, and hand it in again.", if *is_later { "a later" } else { "another" }),
            Cause::Follows(branch) => format!("The project follows the branch {} of a git repository, so its files are git's to write, and no change made in skep goes into it while that is so.", named(branch)),
            Cause::Versions(files) => format!("Files of it have a newer version that no state of the project names, as an act leaves behind that was stopped, or is still at work: {}. The account that owns the project has to settle that first.", files.iter().map(|Stray { path, version, time }| format!("{} ({version}, {})", path_of(path), time.map_or_else(|| "made at a time that the board does not say".to_string(), |time| format!("made {}", utc_time(time))))).collect::<Vec<_>>().join(", ")),
            Cause::NoJudge(nobody @ Nobody::NoneShown) => format!("As far as is shown, nobody could let it in: {nobody}. So it is not known that the project names no judge."),
            Cause::NoJudge(nobody) if nobody.is_not_known() => format!("Nobody can let it in for now, for {nobody}. Until that is known no yes counts as a judge's."),
            Cause::NoJudge(nobody) => {
                let more = if *nobody == Nobody::NoRecord { " This build lands no change that brings a file in, so a project has to have it from its import on." } else { "" };
                format!("Nobody could let it in, for {nobody}. A judge counts only once a change of that file has landed, on the yes of {}.{more}", self.who(&self.standing.whose.person))
            }
            Cause::NoneCounts(words) => format!("Nobody could let it in: of the judges whom the project names none counts on this change. {}", words.iter().map(|word| format!("{}: {}.", word.account, why_not(word))).collect::<Vec<_>>().join(" ")),
            Cause::NoYes(who) => format!("It lacks the yes of a judge. One of these is needed: {}.", self.numbers(who, ", ")),
            Cause::NoYesOfThePerson { by, files } => format!("It lacks the yes of {}, for whom these files wait: {}.", self.who(by), files.iter().map(|path| path_of(path)).collect::<Vec<_>>().join(", ")),
            Cause::RecordUnread(met) => format!("It would put a file `{PATH}` in place that names who judges the project, and no build that reads it as this one does could go by that: {met}. Its maker has to mend that file and hand the change in again."),
            Cause::NotTakenIn(files) if files.is_empty() => "It changes no file, and no landing is made of that.".to_string(),
            Cause::NotTakenIn(files) => format!("It does what this build cannot land yet: {}. So its maker hands it in again without that, or it waits for a build that can.", files.iter().map(|(path, what)| format!("at {} {what}", path_of(path))).collect::<Vec<_>>().join("; ")),
            Cause::NotSigned { side, things } => {
                let whose = if *side == Side::Change { "Something of the change does not read signed, so it can be another thing than its maker handed in" } else { "Something of the project's state beneath it does not read signed, so it can be another thing than its owner made" };
                format!("{whose}: {}.", some(things, |NotSigned { said, .. }| said.clone()))
            }
            Cause::NotTold(paths) => format!("Whether the project has a file at {} is not known: the board shows none there, and something by which that would be told does not read signed. Nothing lands over what may stand there.", paths.iter().map(|path| path_of(path)).collect::<Vec<_>>().join(", ")),
            Cause::NoDigest(why) => format!("No digest can be made of it, so no yes to it counts: {why}."),
            Cause::ReadTwoWays => "The board gave this seal in two ways, one after the other, so it is not known what was handed in.".to_string(),
            Cause::YesLacks { by, link, why } => format!("{} says yes by the link {link}, and that yes does not count: {why}.", self.who(by)),
            Cause::CountsOn(links) => format!("It alters code that stored links count on, and nobody has said whether they still hold: {}. No build goes on with such a link yet.", some(links, |CountsOn { link, says, path }| format!("{link}, by which {} {}", match says {
                SaysOfCode::Tests => "a test checks",
                SaysOfCode::Explains => "a text explains",
                SaysOfCode::Guides => "guidance governs",
                SaysOfCode::NotKnown => "something that this build does not know is said of",
            }, path_of(path)))),
            Cause::GoesFirst(seal) => format!("A change of the list of who judges goes first: {seal}, to which {} has said yes. Once it has landed, the project has another state, and this change has to be moved and handed in again.", self.who(&self.standing.whose.person)),
            Cause::ListsFiles(files) => format!("The project's list of its judges names files and folders that wait for the yes of {}: {}. This build lands no change there yet, whatever it alters, but one of that list alone.", self.who(&self.standing.whose.person), files.iter().map(|path| path_of(path)).collect::<Vec<_>>().join(", ")),
        }
    }

    /// Returns whose act mends a cause that keeps the change out, as a sentence.
    pub(in crate::commands) fn mends(&self, cause: &Cause) -> String {
        let whose = &self.standing.whose;
        let (owner, person, maker) = (&whose.owner, &whose.person, &self.sealed.says.maker);
        let no_word = if self.lists_files() { " But no word is taken on this change while the list of the judges names files that wait for the person." } else { "" };
        match cause {
            Cause::Newer(_) => "Nobody mends that: the change goes on with the newer seal.".to_string(),
            Cause::NewerUnread(..) | Cause::Recorded(_) | Cause::NotKnown { .. } => "A build of skep that knows it can tell what is so.".to_string(),
            Cause::LandedNotKnown { .. } => "Nobody here mends that. Read it once more, and where that comes again ask whoever runs the board.".to_string(),
            Cause::Declined { by, .. } => format!("{by} mends that, by another word of their own.{no_word}"),
            Cause::Asked { by } => format!("The maker mends that, by handing the change in again; or {by}, by another word of their own.{no_word}"),
            Cause::Moved { .. } | Cause::RecordUnread(_) | Cause::NotTakenIn(_) | Cause::NoDigest(_) => format!("The maker, {maker}, mends that."),
            Cause::Follows(_) => format!("{owner}, the account that owns the project, mends that, by ending that it follows the branch. This build has no command for it."),
            Cause::Versions(_) => format!("{owner}, the account that owns the project, mends that, by writing its state anew past those versions. This build has no command for it. The change has to be moved and handed in again afterwards."),
            Cause::NoJudge(Nobody::NoneShown) => format!("It is looked at by signatures once the change was made over that state: its maker, {maker}, moves it there and hands it in again."),
            Cause::NoJudge(Nobody::NotTold(thing)) => hidden(Some(&thing.mended_by()), thing.again() == Again::MayHelp),
            Cause::NoJudge(Nobody::NotBrought(brought)) if brought.is_not_known() => format!("{} Or {person}, the person whose project it is, says yes to a new change of that file, which {owner} then lands.", hidden(None, false)),
            Cause::NoJudge(nobody) if nobody.is_not_known() => hidden(None, false),
            Cause::NoJudge(_) => format!("{person}, the person whose project it is, mends that, by saying yes to a change of that file, which {owner} then lands."),
            Cause::NoneCounts(_) => "Another maker mends that, or the person whose project it is, by naming another judge.".to_string(),
            Cause::NoYes(_) => format!("One of those judges mends that.{no_word}"),
            Cause::NoYesOfThePerson { by, .. } => format!("{by} mends that.{no_word}"),
            Cause::YesLacks { by, .. } => format!("{by} mends that, by saying it again.{no_word}"),
            Cause::NotSigned { things, side } => {
                let mut each: Vec<&str> = Vec::new();
                things.iter().for_each(|thing| if !each.contains(&thing.mends.as_str()) { each.push(&thing.mends) });
                let more = if *side == Side::State { " This build has no command for an undo." } else { "" };
                format!("What mends it: {}.{more}", each.join("; and "))
            }
            Cause::NotTold(_) => hidden(None, false),
            Cause::ReadTwoWays => "Nobody here mends that. Read it once more, and where that comes again ask whoever runs the board.".to_string(),
            Cause::CountsOn(_) => format!("Whoever wrote such a link mends that, by taking it back where it holds no more; else it waits for a build by which {owner}, the account that owns the project, can say what becomes of it."),
            Cause::GoesFirst(_) => format!("{owner}, the account that owns the project, mends that, by landing that one; or {person}, by taking their yes back."),
            Cause::ListsFiles(_) => format!("A later build mends that; or {person}, by saying yes to a change of that list which names no file."),
        }
    }

    /// Returns whether the list of the judges counts and lists files for the person, so that no
    /// word is taken on this change.
    fn lists_files(&self) -> bool {
        self.standing.causes.iter().any(|cause| matches!(cause, Cause::ListsFiles(_)))
    }

    /// Returns what was found of the account's yeses on this seal, where its word counts.
    fn voice(&self, account: &str) -> Option<&Voice> {
        self.standing.rests.voices.iter().find(|voice| voice.account == account)
    }

    /// Returns whether the judgment that holds counts, as a sentence, with whether it reads
    /// signed where that was looked at.
    pub(in crate::commands) fn counted(&self, word: &Word, judgment: &Judgment) -> String {
        if judgment.verdict != Verdict::Accepted && word.no_counts && matches!(self.standing.is_in, InProject::Since(_)) {
            return "That word counts, and takes the change out no more: it is in the project.".to_string();
        }
        let Some(voice) = self.voice(&word.account).filter(|_| matches!(word.yes, Yes::Counts { .. }) && judgment.verdict == Verdict::Accepted) else { return counts(word, judgment) };
        let of = voice.said.judged.iter().flatten().find(|one| one.judgment.link == judgment.link).and_then(|one| one.accepts.as_ref());
        match (of, word.is) {
            (Some(Err(lacks)), _) => format!("That word does NOT count: {lacks}."),
            (Some(Ok(())), Is::ThePersons) => format!("It reads signed. {}{}", counts(word, judgment), self.retired_key_of(&word.account)),
            (Some(Ok(())), _) => format!("That word counts, and reads signed.{}", self.retired_key_of(&word.account)),
            (None, _) => counts(word, judgment),
        }
    }

    fn retired_key_of(&self, account: &str) -> String {
        self.standing.rests.retired_since().iter().find(|one| one.yes_of.as_deref() == Some(account)).map_or_else(String::new, |one| format!(" {}", retired(one)))
    }

    /// Returns whose act comes next.
    pub(in crate::commands) fn turn(&self) -> String {
        match &self.standing.turn {
            Turn::Landed(state) => format!("nobody's. The change is in the project, by the landing that made the state {state}."),
            Turn::Newer(newer) => format!("nobody's here. The change goes on with its newer seal, {newer}."),
            Turn::NotKnown => "not known, since this build does not read all that it goes by. The causes say what it met.".to_string(),
            Turn::WhoDeclined(by) => format!("nobody's, while the no of {} holds. Its maker stops at that; only {by} can take it back.", self.number(by)),
            Turn::Maker(maker) => format!("that of its maker, {}: to alter it or to move it, and to hand it in again. A yes that is given now would be left behind with this seal.", self.number(maker)),
            Turn::MakerIsAsked { maker, by, person } => format!("that of its maker, {}: {} for another seal, with something altered. {} since no judge counts on this change, and nothing is kept out by that. Where the maker leaves the seal as it is, the turn is that of the person whose project it is, {}.", self.number(maker), if let [one] = &by[..] { format!("{} asks", self.who(one)) } else { format!("{} ask", self.numbers(by, " and ")) }, if by.len() == 1 { "That word does not count," } else { "Those words do not count," }, self.number(person)),
            Turn::Owner(owner) => format!("that of the account that owns the project, {}.", self.number(owner)),
            Turn::Person(person) if self.lists_files() => format!("that of the person whose project it is, {}: to say yes to a change of the list of its judges that names no file. Until that has landed no word is taken on this change, theirs or a judge's.", self.number(person)),
            Turn::Person(person) => format!("that of the person whose project it is, {}.", self.number(person)),
            Turn::Judges(judges) => format!("that of a judge: {}.", self.numbers(judges, ", ")),
        }
    }

    /// Returns a judgment, a line for what it is and then its reason.
    pub(in crate::commands) fn judged(&self, account: &str, judged: &Judged, more: &str) -> Vec<String> {
        let Judged { judgment, stands, reason, corrected_by } = judged;
        let by = if corrected_by.is_empty() { String::new() } else { format!(" What corrects it is {}.", corrected_by.join(" and ")) };
        let is = match stands {
            Stands::Holds => "",
            Stands::Beside => "Given beside that one, which is the stricter of the two or says the same: ",
            Stands::Corrected => "CORRECTED since by a later one of the same account, and no longer its word: ",
        };
        let at = judgment.at.map(|at| format!(", at position {at}")).unwrap_or_default();
        let mut said = vec![format!("  - {is}{} {}{at}, by the link {}.{more}{by} Its reason:", self.who(account), verdict(judgment.verdict), judgment.link)];
        match reason {
            Reason::Words(words, past) => {
                said.extend(theirs(words));
                said.extend((*past > 0).then(|| format!("    ({past} bytes more of it are not shown.)")));
            }
            Reason::Unread(why) => said.push(format!("    (not read: {why})")),
        }
        said
    }
}

/// Returns that a change is in its project, since when and by which state.
pub(in crate::commands) fn in_since(Since { state, at, time, link, .. }: &Since) -> String {
    let when = time.map_or_else(|| "at a time that the board does not say".to_string(), utc_time);
    format!("it is in the project, since {when}, by the landing that made the state {state} at position {at} of the board. The signature of that landing covers its link to this seal, {link}. What has landed since alters nothing of that.")
}

/// Returns whether a change is in its project as a member of a document: `null` where nothing
/// says that it is.
pub(in crate::commands) fn landed_of(is_in: &InProject) -> Value {
    match is_in {
        InProject::No => Value::Null,
        InProject::Since(since) => json!({"is": "in_the_project", "state": since.state, "at": since.at, "time": since.time, "link": since.link}),
        InProject::NotKnown { why, link, state } => json!({"is": "not_known", "why": why, "state": state, "link": link}),
    }
}

/// Returns whose act mends it that the board does not show something by which an answer is told,
/// as a sentence: `else_by` is whose does where the board is not at fault, and `may_pass` says
/// that it can come right while nobody does anything.
fn hidden(else_by: Option<&str>, may_pass: bool) -> String {
    match else_by {
        Some(by) if may_pass => format!("What mends it: {by}."),
        Some(by) => format!("Whoever runs the board mends that, where it keeps something back or serves another thing in its place. Else {by}."),
        None => "Whoever runs the board mends that, where it keeps something back or serves another thing in its place. Asked again, it can answer otherwise.".to_string(),
    }
}

/// Returns the first of `all`, each as `one` says it, and how many more there are.
fn some<T>(all: &[T], one: impl Fn(&T) -> String) -> String {
    let first: Vec<String> = all.iter().take(NAMED).map(one).collect();
    let more = if all.len() > NAMED { format!("; and {} more", all.len() - NAMED) } else { String::new() };
    format!("{}{more}", first.join("; "))
}

/// Returns by which word the seal reads, as sentences; and the change's words beside it.
pub(in crate::commands) fn seal_reads(rests: &Rests) -> String {
    let Some(seal) = rests.things.iter().find(|thing| thing.address == rests.seal) else { return "Whether the seal reads signed could not be told: no act was found there.".to_string() };
    if !seal.holds() {
        return format!("THE SEAL DOES NOT READ SIGNED, so it can be another thing than its maker handed in: {seal}.");
    }
    let of_the_change = rests.amiss().any(|thing| thing.side == Side::Change);
    let others = if of_the_change { "Something else of the change does not, as is said above." } else { "So do each earlier version of its page, and the words that it takes in of others or moves." };
    let retired = rests.retired_since().iter().find(|one| one.yes_of.is_none()).map_or_else(String::new, |one| format!(" {}", retired(one)));
    format!("The seal reads signed, for {}. {others}{retired}", rests.maker)
}

/// Returns that a key was retired after it signed what counts still, as sentences
/// (CHANGE-SETS-1514).
pub(in crate::commands) fn retired(RetiredSince { yes_of, at }: &RetiredSince) -> String {
    let (what, it) = yes_of.as_ref().map_or_else(|| ("the seal".to_string(), "the seal"), |by| (format!("the yes of {by}"), "that yes"));
    match at {
        Some(at) => format!("THE KEY that signed {what} was retired since, at position {at} of the board. What it signed before then counts as it did, so {it} does too. Where the key was taken from whoever held it, the person whose project it is keeps the change out by a no, as long as it has not landed."),
        None => format!("Whether the key that signed {what} was retired since is not known: not every record of that account's keys was read."),
    }
}

/// Returns the same for a program.
pub(in crate::commands) fn seal_signed(rests: &Rests) -> &'static str {
    match rests.things.iter().find(|thing| thing.address == rests.seal) {
        Some(seal) if seal.holds() => "signed",
        Some(seal) => match &seal.reads {
            Reads::NotDeterminable(_) => "not_determinable_here",
            Reads::BeforeAttestation => "before_attestation",
            _ => "unsigned",
        },
        None => "not_determinable_here",
    }
}

/// Returns what whoever works in a change is told of the words on its newest seal, `account`
/// being theirs and `settings` what stands behind a line.
pub(in crate::commands) fn heard(OnIt { seal, said, declined }: &OnIt, account: &str, settings: &str) -> String {
    let who = |by: &str| if by == account { format!("{by}, your own account,") } else { by.to_string() };
    let counts = |counts: bool| if counts { "that word counts" } else { "that word does not count" };
    let mut each: Vec<String> = said.iter().map(|one| match one.holds() {
        Some(holds) => format!("{} {} ({})", who(&one.word.account), verdict(holds.verdict), counts(if holds.verdict == Verdict::Accepted { matches!(one.word.yes, Yes::Counts { .. }) } else { one.word.no_counts })),
        None => format!("{} says what this build does not know", who(&one.word.account)),
    }).collect();
    each.extend(declined.iter().map(|earlier| format!("{} {} to the earlier seal {}, and that holds over this one", who(&earlier.by), verdict(earlier.judged.judgment.verdict), earlier.seal)));
    format!("The last seal of this change, {seal}, was judged: {}. The reason, and whose turn it is, are shown by `skep change show {seal}{settings}`", each.join("; "))
}

/// Returns the same as members of a document.
pub(in crate::commands) fn heard_as_facts(OnIt { seal, said, declined }: &OnIt, settings: &str) -> Value {
    let mut words: Vec<Value> = said.iter().map(|one| json!({"account": one.word.account, "seal": seal, "says": one.holds().map(|holds| word_of(holds.verdict)), "link": one.holds().map(|holds| &holds.link), "yes_counts": matches!(one.word.yes, Yes::Counts { .. }), "no_counts": one.word.no_counts})).collect();
    words.extend(declined.iter().map(|one| json!({"account": one.by, "seal": one.seal, "says": word_of(one.judged.judgment.verdict), "link": one.judged.judgment.link, "yes_counts": matches!(one.word.yes, Yes::Counts { .. }), "no_counts": one.word.no_counts})));
    json!({"seal": seal, "words": words, "command": format!("skep change show {seal}{settings}")})
}

impl Told<'_> {
    /// Returns the answer as it is printed, `at_a_terminal` or into a pipe.
    pub(super) fn text(&self, at_a_terminal: bool) -> String {
        let mut text = self.said().join("\n") + "\n";
        for file in self.files {
            let rows = &file.compared["rows"];
            let (rows, otherwise) = rows_of(rows);
            text += &format!("\n{}: {}\n", path_of(&file.path), drawn(&file.compared));
            for more in self.beside(file).into_iter().chain(said_otherwise(otherwise)) {
                text += &format!("  {more}\n");
            }
            text += &if at_a_terminal { broken(&rows) } else { rows };
        }
        text
    }

    /// Returns what is said ahead of the lines of the files, a line each.
    pub(super) fn said(&self) -> Vec<String> {
        let mut said = self.what_it_is();
        for part in [self.where_it_stands(), self.what_was_said(), self.what_is_not_known(), self.digest(), self.list()] {
            said.push(String::new());
            said.extend(part);
        }
        said
    }

    fn what_it_is(&self) -> Vec<String> {
        let Sealed { version, edition, says, title, summary, at, time, .. } = self.sealed;
        let project = self.sealed.project().unwrap_or_default();
        let label = self.standing.label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)));
        let when = match (time, at) {
            (Some(time), Some(at)) => format!("{}, by the board's clock, at its position {at}", utc_time(*time)),
            (None, Some(at)) => format!("at position {at} of the board, which does not say when that was"),
            _ => "the board does not say when".to_string(),
        };
        let mut said = vec![
            format!("The seal {version}, a change that was handed in to be judged, {}.", as_of(self.at)),
            "What somebody else wrote stands behind `|`, and what goes on from a long line of theirs behind `:`: the title and the summary are the maker's, and a reason is that of the account that is named above it. None of that is a word of skep's.".to_string(),
            "title:".to_string(),
        ];
        said.extend(theirs(title));
        said.push("summary:".to_string());
        said.extend(theirs(summary));
        said.push(format!("maker:    {}", says.maker));
        said.push(format!("sealed:   {when}"));
        said.push(format!("project:  {label}{project}"));
        said.push(format!("over:     the state {}", says.state));
        said.push(format!("page:     {edition}, whose versions are the seals of this change"));
        said.push(format!("in git:   {IN_GIT}"));
        said.extend(self.before.lines(&self.at()));
        said
    }

    fn at(&self) -> Place<'_> {
        Place { settings: &self.reading.settings, sealed: self.sealed, standing: self.standing, you: self.you }
    }

    fn where_it_stands(&self) -> Vec<String> {
        let Standing { is_in, causes, whose, .. } = self.standing;
        let mut said = vec![match is_in {
            InProject::Since(since) => format!("Where it stands: {}", in_since(since)),
            InProject::NotKnown { .. } => "Where it stands: it is handed in, and whether it is in the project is not known here. What is to be said to that:".to_string(),
            InProject::No if causes.is_empty() => format!("Where it stands: it is handed in, and nothing that is looked for here keeps it out. The account that owns the project, {}, lands it by `skep land {}`, with the board and their own key. That looks at all of it again, and at what this does not: secrets in its words, its size, and what the machine of that account last knew of the project.", whose.owner, self.sealed.version),
            InProject::No => "Where it stands: it is handed in, and cannot land now. All that keeps it out, each by itself:".to_string(),
        }];
        said.extend(self.standing.causes.iter().map(|cause| format!("  - {}", self.at().cause(cause))));
        said.push(format!("Whose turn it is: {}", self.at().turn()));
        said
    }

    fn what_was_said(&self) -> Vec<String> {
        let Standing { said: accounts, earlier, earlier_yes, earlier_not_known, others, .. } = self.standing;
        let mut said = vec!["What was said of it:".to_string()];
        for Said { word, judged } in accounts {
            match judged {
                Ok(judged) => judged.iter().for_each(|one| said.extend(self.at().judged(&word.account, one, &if one.stands == Stands::Holds { format!(" {}", self.at().counted(word, &one.judgment)) } else { String::new() }))),
                Err(why) => said.push(format!("  - {}: this build does not know what it says: {why}.", self.at().who(&word.account))),
            }
        }
        if said.len() == 1 && !(earlier.is_empty() && earlier_yes.is_empty() && earlier_not_known.is_empty()) {
            said.push("  - Of this very seal nobody who has to do with the project or the change has given a yes or a no.".to_string());
        }
        said.extend(self.before.said(&self.at()));
        if said.len() == 1 {
            said.push("  - Nobody who has to do with the project or the change has given a yes or a no.".to_string());
        }
        said.push(match others {
            Ok(Others { judgments, comments, own_comments, is_all }) => {
                let least = if *is_all { "" } else { "at least " };
                let own = if *own_comments > 0 { format!(" Of others than strangers {least}{} on it too, which this build does not show.", stand(*own_comments, "comment", "comments")) } else { String::new() };
                if judgments + comments == 0 {
                    format!("  - Of strangers nothing stands on it.{own}")
                } else {
                    format!("  - Of strangers {least}{} and {} on it, on any of its seals. What they say is not given here, and decides nothing: anybody can write one.{own}", counted(*judgments, "judgment", "judgments"), stand(*comments, "comment", "comments"))
                }
            }
            Err(refusal) => format!("  - How much strangers have written on it could not be counted: {refusal}. What they say would not be given here, and decides nothing. So a word can stand on it too of an agent of the person whose project it is, and not be shown here."),
        });
        said
    }

    fn what_is_not_known(&self) -> Vec<String> {
        let mut said = vec![
            NOT_SKEPS.to_string(),
            format!("  - {NOT_RUN}"),
            format!("  - The seal does not say {}. That is no word that there is none.", SILENT.join("; nor ")),
            format!("  - {TEXT_BENEATH}"),
            format!("  - {SHOWS_NO_ADDRESS}"),
        ];
        said.extend(self.sealed.says.form.silence().map(|one| format!("  - {one}")));
        said.extend(of_its_imports(self.sealed).map(|one| format!("  - {one}")));
        said.extend(self.said_by_others().map(|one| format!("  - {one}")));
        said.extend(NOT_LOOKED.iter().map(|one| format!("  - {one}")));
        if matches!(self.standing.is_in, InProject::Since(_)) {
            said.push("What is left to you: nothing. The change is in the project, and no word on it takes it out again.".to_string());
            return said;
        }
        said.push(format!("What is left to you: read each line below; build it and run its tests yourself, in a new folder that `skep export --seal {} <a new folder>{}` writes, and only where that can read no key of yours, for what runs there is what its maker wrote; and make up your own mind. Your word on it, public for good, is given by `skep judge {} --accept -m <why> --read=<digest>`, with the board and the key as on this line, or with --decline or --ask in the place of --accept: <digest> is the one that stands beneath, and nothing is said before you have been shown it and said yes.", self.sealed.version, self.reading.settings.words(), self.sealed.version));
        said
    }

    /// Returns that of some words on it nobody looked whether they read signed, where there are
    /// such: those of an account whose word does not count.
    fn said_by_others(&self) -> Option<String> {
        let place = self.at();
        let others: Vec<&str> = self.standing.said.iter().map(|said| said.word.account.as_str()).filter(|account| place.voice(account).is_none()).collect();
        (!others.is_empty()).then(|| format!("Whether what these accounts said of it reads signed, and was given to what you are shown here, was not looked at, since it lets nothing in: {}.", others.join(", ")))
    }

    fn digest(&self) -> Vec<String> {
        vec![
            seal_reads(&self.standing.rests),
            format!("The digest of what was read here: {}", self.look.digest),
            "It is made of this seal and of each file as it was and as it would be, as you are shown them. Whoever reads the same gets the same. Where two looks at one seal give two digests, the board has shown two things.".to_string(),
        ]
    }

    fn list(&self) -> Vec<String> {
        let files = self.files;
        if files.is_empty() {
            return vec!["It names no file.".to_string()];
        }
        // Only what there is stands in the order that is told.
        let has = |rank: Rank| files.iter().any(|file| file.rank == rank);
        let first = [
            (has(Rank::ThePersons), "those that wait for the yes of the person whose project it is"),
            (has(Rank::NoNewLine), "those that have no new line, or that may now be run or no longer"),
        ];
        let mut ordered: Vec<&str> = first.into_iter().filter_map(|(is, words)| is.then_some(words)).collect();
        ordered.push("the largest change first, by the lines that come and go; a line that only moved does not count in that");
        let mut said = vec![format!("It changes {}. They are listed so: {}.", counted(files.len() as u64, "file", "files"), ordered.join("; then "))];
        for file in files {
            let mut marks = Vec::new();
            marks.extend((file.rank == Rank::ThePersons).then(|| if file.path == PATH { "waits for the person's yes: it says who judges" } else { "waits for the person's yes" }));
            marks.extend(match file.executable {
                (false, true) => Some("MAY NOW BE RUN, and could not before"),
                (true, false) => Some("may no longer be run"),
                _ => None,
            });
            let marks = if marks.is_empty() { String::new() } else { format!(". It {}", marks.join(", and ")) };
            said.push(format!("  {}: {}{marks}", path_of(&file.path), of_lines(&file.lines)));
            said.extend((!file.moves.is_empty()).then(|| of_moves(&file.moves)));
            said.extend((!file.is_told_so).then(|| "      The seal gives other figures for this file. These were counted here.".to_string()));
        }
        said.push("These are git's figures: a line that comes in is one that git shows by a +, and one that goes out by a -, and a line that moves is one of each. In the heads beneath, a line that moved counts once, as moved; and one that was typed again at its new place counts there as gone and as new, since its words are new ones.".to_string());
        said.push("Beneath this stand the lines of each file, and nothing more of skep's but a head for each. `+` is a line that is new, `-` one that is gone, `>` one that moved here with its words the same, `<` says where lines moved from and to, a space is one that stands as it did, and `@@` opens a part. What stands behind the number is the file's.".to_string());
        said
    }

    /// Returns what is said of a file ahead of its lines.
    fn beside(&self, file: &File) -> Vec<String> {
        let mut said = Vec::new();
        said.extend(file.is_apart.then(|| "It holds the same passages so many times over that the two texts were not set side by side: every line of the one is shown as gone, and of the other as new.".to_string()));
        said.extend(file.compared["notes"].as_array().into_iter().flatten().filter_map(|note| noted(note, "the file as it was")));
        for brought in &file.brought {
            let (first, last) = brought.lines;
            let lines = if first == last { format!("line {first}") } else { format!("lines {first} to {last}") };
            let whose = account_of(&brought.from).unwrap_or_default();
            said.push(format!("Not written by this change, but brought in from another document: {} in {lines}, first published in {}, of {whose}.", counted(brought.bytes, "byte", "bytes"), brought.from));
        }
        said
    }

    /// Returns the answer as members of a document.
    pub(super) fn document(&self) -> Value {
        let (sealed, standing) = (self.sealed, self.standing);
        let member = as_a_member;
        let said: Vec<Value> = standing.said.iter().map(|Said { word, judged: all }| {
            let is = match word.is {
                Is::ThePersons => "person",
                Is::AJudges => "judge",
                Is::Another => "another",
            };
            let own = json!({"account": word.account, "is": is, "yes_counts": matches!(word.yes, Yes::Counts { .. }), "no_counts": word.no_counts, "signed": self.at().voice(&word.account).map_or("not_looked_at", said_signed)});
            joined(own, match all {
                Ok(all) => json!({"judgments": all.iter().map(as_a_fact).collect::<Vec<_>>()}),
                Err(why) => json!({"judgments": null, "not_known": why}),
            })
        }).collect();
        let files: Vec<Value> = self.files.iter().map(|file| {
            let lines = file.lines;
            joined(file.compared.clone(), json!({
                "path": file.path,
                "document": file.document,
                "waits_for_the_person": file.rank == Rank::ThePersons,
                "executable_before": file.executable.0,
                "executable": file.executable.1,
                "counted": {"in": lines.come, "out": lines.go, "moved": lines.moved, "is_exact": lines.is_exact, "moves": file.moves.iter().map(|Moved { from, to, count }| json!([from, to, count])).collect::<Vec<_>>()},
                "seal_gives_these_figures": file.is_told_so,
                "set_side_by_side": !file.is_apart,
                "brought_in": file.brought.iter().map(|brought| json!({"from": brought.from, "lines": [brought.lines.0, brought.lines.1], "bytes": brought.bytes})).collect::<Vec<_>>(),
            }))
        }).collect();
        let others = match &standing.others {
            Ok(others) => json!({"judgments": others.judgments, "comments": others.comments, "is_all": others.is_all}),
            Err(_) => Value::Null,
        };
        let facts = json!({
            "seal": sealed.version,
            "edition": sealed.edition,
            "maker": sealed.says.maker,
            "sealed_at": sealed.at,
            "sealed_time": sealed.time,
            "written_by": sealed.says.by,
            "tree": sealed.project(),
            "state": sealed.says.state,
            "current_state": standing.current,
            "as_of": self.at,
            "digest": self.look.digest,
            "landed": landed_of(&standing.is_in),
            "causes": standing.causes.iter().map(|cause| joined(cause_of(cause), json!({"said": self.at().cause(cause)}))).collect::<Vec<_>>(),
            "turn": turn_of(&standing.turn),
            "judged": said,
            "strangers": others,
            "comments_of_others": standing.others.as_ref().ok().map(|others| others.own_comments),
            "was_run": false,
            "seal_does_not_say": SILENT.into_iter().chain((!sealed.says.form.says_all()).then_some(SILENT_AT_FIRST).into_iter().flatten()).collect::<Vec<_>>(),
            "not_looked_at": NOT_LOOKED,
            "signed": seal_signed(&standing.rests),
            "files": files,
        });
        let label = standing.label.as_ref().map_or_else(|| json!({"label": null}), |label| member("label", label));
        let facts = joined(joined(facts, self.before.facts(&self.at())), joined(self.at().of_you(), in_git()));
        joined(joined(joined(facts, label), member("title", &sealed.title)), member("summary", &sealed.summary))
    }
}

/// Returns words as the member `name` of a document.
fn as_a_member(name: &str, bytes: &[u8]) -> Value {
    Value::Object([text_or_hex(name, bytes)].into_iter().collect())
}

/// Returns a judgment as members of a document.
pub(super) fn as_a_fact(judged: &Judged) -> Value {
    let Judged { judgment, stands, reason, corrected_by } = judged;
    let own = json!({"link": judgment.link, "says": word_of(judgment.verdict), "at": judgment.at, "stands": match stands { Stands::Holds => "holds", Stands::Beside => "beside", Stands::Corrected => "corrected" }, "corrects": judgment.corrects, "corrected_by": corrected_by});
    joined(own, match reason {
        Reason::Words(words, past) => joined(as_a_member("reason", words), json!({"reason_left_out": past})),
        Reason::Unread(why) => json!({"reason": null, "reason_not_read": why}),
    })
}

/// Returns `1 comment stands` or `3 comments stand`.
pub(in crate::commands) fn stand(count: u64, one: &str, many: &str) -> String {
    format!("{} {}", counted(count, one, many), if count == 1 { "stands" } else { "stand" })
}

/// Returns what the first line of the rows of a comparison counts.
pub(in crate::commands) fn drawn(compared: &Value) -> String {
    let count = |of: &str| compared["lines"][of].as_str().unwrap_or("0").to_string();
    if compared["outcome"] == "unchanged" {
        return "no line of it reads otherwise".to_string();
    }
    let new = count("added");
    format!("{new} {} new, {} gone, {} moved", if new == "1" { "line" } else { "lines" }, count("removed"), count("moved"))
}

pub(in crate::commands) fn verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accepted => "says yes",
        Verdict::Declined => "says no",
        Verdict::Asked => "asks for another seal, with something altered",
    }
}

/// Returns what a program is told of whether what an account says of a seal reads signed: of
/// each word that holds.
fn said_signed(voice: &Voice) -> &'static str {
    let holds = || voice.said.judged.iter().flatten().filter(|one| one.now == skep_client::change::rests::said::Now::Holds);
    match &voice.said.judged {
        Err(_) => "not_known",
        Ok(_) if holds().next().is_some() && holds().all(|one| one.is_signed()) => "signed",
        Ok(_) => "not_signed",
    }
}

/// Returns why a yes of `word` does not count, as a clause.
pub(in crate::commands) fn why_not(word: &Word) -> String {
    let Yes::DoesNot(why) = &word.yes else { return String::new() };
    why.iter().map(|why| if let WhyNot::Nobody(nobody) = why { no_judge(nobody).to_string() } else { why.to_string() }).collect::<Vec<_>>().join(", and ")
}

/// Returns why no account counts as a judge, as a clause: no more than what is known.
pub(in crate::commands) fn no_judge(nobody: &Nobody) -> &'static str {
    match nobody {
        Nobody::NoneShown => "the board shows no file by which the project names its judges, and no signature was looked at for that",
        nobody if nobody.is_not_known() => "whom the project names as its judges is not known here",
        _ => "the project names no judge who counts",
    }
}

/// Returns whether the judgment that holds counts, as a sentence.
pub(in crate::commands) fn counts(word: &Word, judgment: &Judgment) -> String {
    match (&word.yes, word.is, judgment.verdict) {
        (Yes::Counts { .. }, Is::ThePersons, Verdict::Accepted) => format!("That is the person's own yes. By itself it lets in nothing but a change of the file that names the judges, `{PATH}`."),
        (Yes::Counts { .. }, _, Verdict::Accepted) => "That word counts where it reads signed, which was not looked at here.".to_string(),
        (_, _, Verdict::Declined | Verdict::Asked) if word.no_counts => "That word counts, and keeps the change out.".to_string(),
        (_, _, Verdict::Accepted) => format!("That word does NOT count: {}.", why_not(word)),
        _ => format!("That word does NOT count, and keeps nothing out: {}.", why_not(word)),
    }
}

/// Returns a cause as members of a document.
pub(in crate::commands) fn cause_of(cause: &Cause) -> Value {
    match cause {
        Cause::Newer(seal) => json!({"is": "newer_seal", "seal": seal}),
        Cause::NewerUnread(version, _) => json!({"is": "newer_version_not_known", "version": version}),
        Cause::Recorded(Recorded { link, act }) => json!({"is": "recorded_by_the_owner", "link": link, "act": act.as_ref().ok()}),
        Cause::LandedNotKnown { link, state, .. } => json!({"is": "landed_not_known", "link": link, "state": state}),
        Cause::Declined { by, of } => json!({"is": "declined", "account": by, "seal": of}),
        Cause::Asked { by } => json!({"is": "asked", "account": by}),
        Cause::NotKnown { by, .. } => json!({"is": "judgment_not_known", "account": by}),
        Cause::Moved { state, is_later } => json!({"is": "another_state", "state": state, "is_later": is_later}),
        Cause::Follows(branch) => joined(json!({"is": "follows_a_branch"}), Value::Object([text_or_hex("branch", branch)].into_iter().collect())),
        Cause::Versions(files) => json!({"is": "version_of_no_state", "files": files.iter().map(|Stray { path, version, time }| json!({"path": path, "version": version, "time": time})).collect::<Vec<_>>()}),
        Cause::NoJudge(Nobody::NoneShown) => json!({"is": "list_of_judges_not_shown", "path": PATH, "signatures_looked_at": false}),
        Cause::NoJudge(Nobody::NotTold(thing)) => json!({"is": "list_of_judges_not_known", "path": PATH, "not_shown": thing.address}),
        Cause::NoJudge(Nobody::NotBrought(Brought::Unknown { snapshot, .. } | Brought::Otherwise { snapshot, what: Otherwise::NotSigned(_) })) => json!({"is": "list_of_judges_not_known", "path": PATH, "state": snapshot}),
        Cause::NoJudge(nobody) if nobody.is_not_known() => json!({"is": "list_of_judges_not_known", "path": PATH}),
        Cause::NoJudge(_) => json!({"is": "no_judge"}),
        Cause::NoneCounts(words) => json!({"is": "no_judge_counts_on_it", "judges": words.iter().map(|word| &word.account).collect::<Vec<_>>()}),
        Cause::NoYes(judges) => json!({"is": "no_yes_of_a_judge", "judges": judges}),
        Cause::NoYesOfThePerson { by, files } => json!({"is": "no_yes_of_the_person", "account": by, "files": files}),
        Cause::RecordUnread(_) => json!({"is": "record_of_the_judges_not_read"}),
        Cause::NotTakenIn(files) => json!({"is": "not_taken_in_yet", "files": files.iter().map(|(path, what)| json!({"path": path, "what": what})).collect::<Vec<_>>()}),
        Cause::NotSigned { side, things } => json!({"is": if *side == Side::Change { "change_not_signed" } else { "state_not_signed" }, "things": things.iter().map(|NotSigned { address, said, mends, .. }| json!({"address": address, "said": said, "mends": mends})).collect::<Vec<_>>()}),
        Cause::NotTold(paths) => json!({"is": "files_not_known", "files": paths}),
        Cause::NoDigest(_) => json!({"is": "no_digest"}),
        Cause::ReadTwoWays => json!({"is": "read_two_ways"}),
        Cause::YesLacks { by, link, .. } => json!({"is": "yes_does_not_count", "account": by, "link": link}),
        Cause::CountsOn(links) => json!({"is": "links_count_on_it", "links": links.iter().map(|CountsOn { link, path, .. }| json!({"link": link, "path": path})).collect::<Vec<_>>()}),
        Cause::GoesFirst(seal) => json!({"is": "list_of_judges_goes_first", "seal": seal}),
        Cause::ListsFiles(files) => json!({"is": "files_wait_for_the_person", "files": files}),
    }
}

/// Returns whose turn it is as a member of a document.
pub(in crate::commands) fn turn_of(turn: &Turn) -> Value {
    if let Turn::MakerIsAsked { maker, by, .. } = turn {
        return json!({"is": "maker", "accounts": [maker], "asked_by": by});
    }
    let (whose, accounts) = match turn {
        Turn::Landed(_) => ("landed", vec![]),
        Turn::Newer(_) => ("newer_seal", vec![]),
        Turn::NotKnown => ("not_known", vec![]),
        Turn::WhoDeclined(by) => ("declined", vec![by]),
        Turn::Maker(maker) | Turn::MakerIsAsked { maker, .. } => ("maker", vec![maker]),
        Turn::Owner(owner) => ("owner", vec![owner]),
        Turn::Person(person) => ("person", vec![person]),
        Turn::Judges(judges) => ("judge", judges.iter().collect()),
    };
    json!({"is": whose, "accounts": accounts})
}
