//! What is said before a word on a sealed change stands: the statement that a yes names, in
//! words and as a document.
//!
//! It stands in this order: which change it is, and that a newer seal has taken its place,
//! where one has; all that keeps it out now, each with whose act mends it (CHANGE-SETS-1247,
//! CHANGE-SETS-1404); where it was handed in before, what was said of that and not taken back,
//! a yes that counts for this one no more among it, and the line that shows what is altered
//! since (CHANGE-SETS-1238, CHANGE-SETS-1032, CHANGE-SETS-1111); the word as it will stand,
//! for good, with what it corrects (CHANGE-SETS-1124, CHANGE-SETS-1126), and which words of
//! the change, and none of the judge's, become the message of git's commit; what it does and
//! what it leaves (CHANGE-SETS-1125); of a change of the record of the judges, whom that hands
//! what (CHANGE-SETS-1243, CHANGE-SETS-1287); what skep has not looked at; and what the check
//! for secrets says, with the digest.
//!
//! A title, a reason and a label are somebody's own words, and stand as `change show` puts
//! them (`show::theirs`).

use serde_json::{json, Value};
use skep_client::address::parent_account;
use skep_client::change::judged::says::word_of;
use skep_client::change::judged::Verdict;
use skep_client::change::judges::{Judges, PATH};
use skep_client::change::judging::{Corrects, Hands, Weighed};
use skep_client::change::sealed::Sealed;
use skep_client::change::standing::{Cause, InProject, Others, Standing};
use skep_client::change::whose::{Is, WhyNot, Yes};
use skep_client::leak_gate::checked_json;

use super::super::reading::{document_text, joined, named, prints, text_or_hex, Unread};
use super::super::review::utc_time;
use super::super::seal::statement::counted;
use super::super::show::before::Before;
use super::super::show::theirs;
use super::super::show::told::{cause_of, in_git, in_since, landed_of, no_judge, of_its_imports, seal_reads, seal_signed, stand, turn_of, verdict, why_not, Place, IN_GIT, NOT_LOOKED, NOT_RUN, NOT_SKEPS, TEXT_BENEATH};
use super::{Run, NOTHING};

/// What is owed for what was shown.
#[derive(Clone, Copy)]
pub(super) enum Owed<'o> {
    /// A yes to it.
    Yes,
    /// A yes to it, in the place of one to another.
    Restated,
    /// The word of a person, who types this line.
    APerson(&'o str),
}

pub(super) fn place<'p>(run: &'p Run<'_>, weighed: &'p Weighed) -> Place<'p> {
    Place { settings: &run.reading.settings, sealed: &weighed.sealed, standing: &weighed.standing, you: Some(run.account) }
}

/// The line by which anybody is shown the change, whole.
pub(super) fn shows(run: &Run<'_>, seal: &str) -> String {
    format!("skep change show {seal}{}", run.reading.settings.words())
}

/// Returns whose act mends a cause that keeps the change out, as a sentence: as whoever shows
/// the change is told, but for what the word that is about to be given does to it.
fn mends(run: &Run<'_>, weighed: &Weighed, cause: &Cause) -> String {
    let takes_back = |by: &String| {
        let is_corrected = weighed.corrects.iter().any(|one| weighed.standing.said.iter().filter(|said| said.word.account == *by).any(|said| said.holds().is_some_and(|holds| holds.link == one.judgment.link)) || weighed.standing.earlier.iter().any(|earlier| earlier.by == *by && earlier.judged.judgment.link == one.judgment.link));
        by == run.account && is_corrected
    };
    match cause {
        Cause::Declined { by, .. } if takes_back(by) => "The word that you are about to give takes that back.".to_string(),
        Cause::Asked { by } if takes_back(by) => "The maker mends that, by handing the change in again; or: The word that you are about to give takes that back.".to_string(),
        Cause::NoYesOfThePerson { by, .. } | Cause::YesLacks { by, .. } if by == run.account && run.line.verdict == Verdict::Accepted => "The word that you are about to give is that yes.".to_string(),
        cause => place(run, weighed).mends(cause),
    }
}

/// Returns whether a newer seal has taken the place of the one that is judged.
fn newer(weighed: &Weighed) -> Option<&String> {
    weighed.standing.causes.iter().find_map(|cause| if let Cause::Newer(newer) | Cause::NewerUnread(newer, _) = cause { Some(newer) } else { None })
}

fn of_the_change(run: &Run<'_>, weighed: &Weighed, is_an_answer: bool) -> Vec<String> {
    let (sealed, standing) = (&weighed.sealed, &weighed.standing);
    let mut said = vec![format!("What `skep judge` would say in public of a change that was handed in. {}", if is_an_answer { NOTHING } else { "It is not said yet." })];
    if let Some(newer) = newer(weighed) {
        let reaches = if run.line.verdict == Verdict::Declined && run.account == standing.whose.person { "Your no, since the project is yours, holds over that one too." } else { "What you are about to say does not reach that one: of all words on an older seal only a no of the person whose project it is does." };
        said.push(format!("A NEWER SEAL has taken the place of this one: {newer}. This one can never land any more. {reaches} The newer one is shown by `{}`", shows(run, newer)));
    }
    said.push("The change, whose title is its maker's own words, behind `|`:".to_string());
    said.extend(theirs(&sealed.title));
    said.push(format!("  maker:    {}", sealed.says.maker));
    said.push(format!("  sealed:   {}", match (sealed.time, sealed.at) {
        (Some(time), _) => format!("{}, by the board's clock", utc_time(time)),
        (None, Some(at)) => format!("at position {at} of the board, which does not say when that was"),
        _ => "the board does not say when".to_string(),
    }));
    said.push(format!("  seal:     {}", sealed.version));
    said.push(format!("  project:  {}{}", standing.label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label))), sealed.project().unwrap_or_default()));
    said.push(format!("  it changes {}, and all of it is shown by `{}`", counted(weighed.look.files.len() as u64, "file", "files"), shows(run, &sealed.version)));
    said.push(format!("  looked at: the digest of what stands there is {}, which is what you gave by --read", weighed.look.digest));
    said.push(format!("  signed:   {}", seal_reads(&standing.rests)));
    said.push(match &standing.others {
        Ok(Others { comments, is_all, .. }) => format!("  strangers: {}{} on it. What they say is not given here.", if *is_all { "" } else { "at least " }, stand(*comments, "comment", "comments")),
        Err(refusal) => format!("  strangers: how many comments of theirs stand on it could not be counted: {refusal}."),
    });
    said
}

fn of_its_causes(run: &Run<'_>, weighed: &Weighed) -> Vec<String> {
    let place = place(run, weighed);
    let Standing { is_in, causes, whose, .. } = &weighed.standing;
    let mut said = vec![match is_in {
        InProject::Since(since) => format!("THE CHANGE HAS LANDED: {} No word on it takes it out again, yours neither.", in_since(since)),
        InProject::NotKnown { .. } => "Whether the change is in the project is not known here. What is to be said to that:".to_string(),
        InProject::No if causes.is_empty() => format!("The change is not in the project, and nothing that is looked for here keeps it out now: the account that owns the project, {}, can land it at any time.", whose.owner),
        InProject::No => "The change is not in the project, and cannot land now. All that keeps it out, each by itself, and who can mend it:".to_string(),
    }];
    said.extend(weighed.standing.causes.iter().map(|cause| format!("  - {} {}", place.cause(cause), mends(run, weighed, cause))));
    said.push(format!("Whose turn it is, as long as nothing more is said: {}", place.turn()));
    said
}

/// Returns what was said of an earlier seal, and the line that shows what is altered since;
/// nothing where there is none.
fn of_an_earlier_seal(run: &Run<'_>, weighed: &Weighed, before: &Before) -> Option<Vec<String>> {
    let place = place(run, weighed);
    let lines = before.lines(&place);
    if lines.is_empty() {
        return None;
    }
    let mut said = vec!["The change was handed in before. Each word on an earlier seal that nobody has taken back:".to_string()];
    let words = before.said(&place);
    if words.is_empty() {
        said.push("  - There is none of anybody who has to do with the project or the change.".to_string());
    }
    said.extend(words);
    said.extend(lines.into_iter().map(|line| format!("  {line}")));
    Some(said)
}

fn of_the_word(run: &Run<'_>, weighed: &Weighed) -> Vec<String> {
    let mut said = vec!["Your word, as it will stand:".to_string()];
    said.push(format!("  account:  {}, principal {}, {}; the word bears its name", run.account, run.principal, run.reading.named_by.told()));
    said.push(format!("  board:    {}", run.reading.board().dialed()));
    said.push(format!("  it {}", verdict(run.line.verdict)));
    said.push("  reason:".to_string());
    said.extend(theirs(run.line.reason.as_bytes()));
    said.push(format!("  in git:   {IN_GIT}"));
    said.push(format!("Ahead of the reason it says, for programs: the seal, the verdict, the digest of what was read there, and which build of skep wrote it, {}.", weighed.says.by));
    for Corrects { judgment, seal } in &weighed.corrects {
        let at = judgment.at.map(|at| format!(", given at position {at}")).unwrap_or_default();
        let of = if *seal == weighed.sealed.version { "of this seal".to_string() } else { format!("of the earlier seal {seal}") };
        said.push(format!("It corrects an earlier word of yours {of}, the link {}, which {}{at}. That one no longer counts then, and stays to be read, marked as corrected.", judgment.link, verdict(judgment.verdict)));
    }
    said.push(match &weighed.links {
        Some(links) => format!("One link leads from the reason to the seal. It stands in {links}, your public document of links for this project."),
        None => "One link leads from the reason to the seal. It stands in a public document of yours that keeps your links for this project. You have none yet, so one is made first: a page with no words, and a link that leads to it from the project.".to_string(),
    });
    said.push("All of this is public for good: everybody who can reach this board can read it, with an account or with none, and nothing takes it back. A later word of yours can correct it, and takes nothing away: both stay to be read.".to_string());
    said
}

/// Returns why the word does not count, as a clause; `None` where it does.
fn does_not_count(weighed: &Weighed, verdict: Verdict) -> Option<String> {
    let counts = if verdict == Verdict::Accepted { matches!(weighed.word.yes, Yes::Counts { .. }) } else { weighed.word.no_counts };
    if counts {
        return None;
    }
    if verdict != Verdict::Accepted {
        // What keeps an account from saying yes to its own is no matter of a no.
        return Some(match &weighed.word.yes {
            Yes::DoesNot(why) => why.iter().filter_map(|why| match why {
                WhyNot::Nobody(nobody) => Some(no_judge(nobody).to_string()),
                WhyNot::NotNamed | WhyNot::OfTheRecordAlone => Some(why.to_string()),
                _ => None,
            }).collect::<Vec<_>>().join(", and "),
            Yes::Counts { .. } => "the project does not name it as a judge".to_string(),
        });
    }
    Some(why_not(&weighed.word))
}

/// Returns what the word does and what it leaves as it is, `stands` saying that it stands.
pub(super) fn what_it_does(run: &Run<'_>, weighed: &Weighed) -> Vec<String> {
    let whose = &weighed.standing.whose;
    let is_the_person = weighed.word.is == Is::ThePersons;
    let not = does_not_count(weighed, run.line.verdict);
    let is_not_known = whose.judges().is_err_and(|nobody| nobody.is_not_known());
    // On a change of that file alone no judge has a word, whoever the project names.
    let may_count = is_not_known && !weighed.sealed.says.files.iter().all(|file| file.path() == PATH);
    let mut said = Vec::new();
    if let InProject::Since(since) = &weighed.standing.is_in {
        said.push(format!("The change is in the project already, by the landing that made the state {}. So a yes lets nothing in any more, and neither a no nor an asking takes anything out: your word is there to be read beside the change. What should be otherwise in the project is brought in by another change.", since.state));
        if let Some(why) = &not {
            // A yes can lack more than that: on their own change a maker's never counts.
            let may_have = may_count && (run.line.verdict != Verdict::Accepted || matches!(&weighed.word.yes, Yes::DoesNot(why) if why.iter().all(|why| matches!(why, WhyNot::Nobody(_)))));
            said.push(if may_have { format!("Whether this word would have counted is not known: {why}.") } else { format!("This word would not have counted either: {why}.") });
        }
        said.push(format!("No word is sent to the maker: they see it where they look, by `{}`", shows(run, &weighed.sealed.version)));
        return said;
    }
    match run.line.verdict {
        Verdict::Accepted => {
            let of_the_record = weighed.hands.is_some();
            said.push(match (&not, is_the_person) {
                (Some(why), _) => format!("This yes does NOT count: {why}. It is public all the same."),
                (None, true) if of_the_record && weighed.look.files.len() == 1 => format!("This yes counts, also where the change is your own: a change of the file that says who judges, `{PATH}`, waits for the yes of the person whose project it is, and for nobody else's."),
                (None, true) if of_the_record => format!("This yes counts for the file that says who judges, `{PATH}`, also where the change is your own. For the other files of the change it stands for no judge's yes, and they wait for one."),
                (None, true) => "This is your own yes, as the person whose project it is. It stands for no judge's yes, and by itself it lets nothing in.".to_string(),
                (None, false) => "This yes counts as a judge's, for as long as it reads signed and is of what was read here. Whoever would land the change looks at both.".to_string(),
            });
            if weighed.sealed.says.maker == run.account && !is_the_person {
                said.push("A maker's yes on their own change is never a judge's yes, whoever the project names.".to_string());
            }
            said.push(format!("No yes lands the change by itself. Once nothing keeps it out any more, the account that owns the project, {}, lands it by `skep land {}`.", whose.owner, weighed.sealed.version));
            if is_not_known {
                said.push("Whether anybody counts as a judge in this project is not known here: what keeps the change out says why, and who mends it.".to_string());
            } else if whose.judges().is_err() {
                said.push(format!("Nobody counts as a judge in this project yet. That begins once a change of the file that names the judges has landed, and that one change waits for the yes of the person whose project it is, {}, alone.", whose.person));
            }
        }
        Verdict::Declined => {
            said.push("A no says that the change is not wanted. It asks for nothing to be altered: whoever wants it back with something altered says `--ask` in its place.".to_string());
            said.push(match (&not, is_the_person) {
                (Some(why), _) if may_count => format!("Whether this no counts is not known: {why}. Where the project names you as a judge it keeps this seal out; where it does not, it stops nobody."),
                (Some(why), _) => format!("This no does NOT count: {why}. So it stops nobody: the maker can hand the change in again, and it keeps nothing out."),
                (None, true) => "This no counts, since you are the person whose project it is. From now on it keeps the change out, this seal and each later one, and stops its maker from handing it in again, until you correct it by another word.".to_string(),
                (None, false) => "This no counts, since the project names you as a judge. From now on it keeps this seal out, and stops its maker from handing the change in again, until you correct it by another word.".to_string(),
            });
        }
        Verdict::Asked => {
            said.push("This asks the maker to hand the change in again with what you say altered. It holds for this seal alone: once a newer one stands it is left behind, and the newer one waits for no word of yours in particular.".to_string());
            said.push("It holds nothing back: the maker's next seal can go out, for good, before they have read what you say here. Only a no that counts stops that, by `--decline`.".to_string());
            said.push(match &not {
                Some(why) if may_count => format!("Whether this word counts is not known: {why}. Where the project names you as a judge it keeps this seal out; where it does not, nobody has to heed it."),
                Some(why) => format!("This word does NOT count: {why}. So nobody has to heed it, and it keeps nothing out."),
                None => "This word counts. From now on it keeps this seal out, until a newer one takes its place or you correct it by another word. The maker can hand the change in again, also with nothing edited.".to_string(),
            });
        }
    }
    said.push(if run.line.verdict == Verdict::Declined && is_the_person {
        "Any other change of the project that lands first leaves this seal behind, with each word on it. Your no goes on holding all the same.".to_string()
    } else {
        "Any other change of the project that lands first leaves this seal behind, and with it each word on it, this one too.".to_string()
    });
    said.push(format!("No word is sent to the maker: they see it where they look, by `{}`", shows(run, &weighed.sealed.version)));
    if !weighed.standing.is_no_stranger(run.account, &weighed.sealed.says.maker) {
        said.push("You are a stranger to this project and to this change. So `skep change show` gives others your word as a number alone, with no verdict and no reason. By its own address everybody can read it all the same.".to_string());
    }
    said
}

/// Returns the account with where it stands, for the person or whoever reads in their place.
fn whom(run: &Run<'_>, person: &str, account: &str) -> String {
    let your = |own: &str| if run.account == person { own.to_string() } else { format!("{own} of the person whose project it is") };
    if account == person {
        return format!("{account} ({})", if run.account == person { "you yourself" } else { "the person whose project it is" });
    }
    let is_agents_of = |space: &str| parent_account(space).filter(|above| *space == format!("{above}.1"));
    match parent_account(account).map(|above| (is_agents_of(&above), above)) {
        None => format!("{account} (an account that stands beneath no other)"),
        Some((Some(above), _)) if above == person => format!("{account} ({}, beneath {above})", if run.account == person { "an agent of yours".to_string() } else { your("an agent") }),
        Some((Some(above), _)) => format!("{account} (an agent beneath {above}{})", if above.starts_with(&format!("{person}.")) { "" } else { ", so not one of this project's own person's" }),
        Some((None, above)) => format!("{account} (beneath {above})"),
    }
}

/// Returns what a change of the record of the judges hands to whom (CHANGE-SETS-1243).
fn of_the_judges(run: &Run<'_>, weighed: &Weighed, hands: &Hands) -> Vec<String> {
    let whose = &weighed.standing.whose;
    let is_you = run.account == whose.person;
    let (you, your) = if is_you { ("you", "your") } else { ("the person whose project it is", "that person's") };
    let mut said = vec![format!("WHO MAY JUDGE FROM THEN ON. This change alters the file `{PATH}`, by which the project says whose yes lets a change in. What follows holds once the change has landed, and not before.")];
    let after = match &hands.after {
        Ok(after) => after,
        Err(met) => {
            said.push(format!("  What it would put there cannot be read whole: {met}. So the change cannot land as it is, and no yes to it is taken."));
            return said;
        }
    };
    let none = Judges::default();
    let before = match &hands.before {
        Ok(before) => before,
        Err(met) => {
            said.push(format!("  What stood there when the change was made does not read ({met}), so whom it takes out is not known. It names, from then on, all that is given here:"));
            &none
        }
    };
    let path = |path: &String| named(run.reading.typed(path).as_bytes());
    let mut each = |now: Vec<String>, was: Vec<String>, comes: &str, goes: &str, stays: &str| {
        said.extend(now.iter().filter(|one| !was.contains(one)).map(|one| format!("  - {comes}: {one}")));
        said.extend(was.iter().filter(|one| !now.contains(one)).map(|one| format!("  - {goes}: {one}")));
        said.extend(now.iter().filter(|one| was.contains(one)).map(|one| format!("  - {stays}: {one}")));
    };
    let judges = |of: &Judges| of.judges.iter().map(|judge| whom(run, &whose.person, judge)).collect::<Vec<_>>();
    each(judges(after), judges(before), "BECOMES a judge", "is named as a judge NO MORE", "stays named as a judge");
    let files = |of: &Judges| of.person_files.iter().map(|file| path(&file.path)).collect::<Vec<_>>();
    each(files(after), files(before), &format!("a file that comes to wait for {your} own yes"), &format!("a file that waits for {your} own yes NO MORE"), &format!("a file that waits for {your} own yes, as before"));
    let folders = |of: &Judges| of.person_folders.iter().map(|folder| format!("{}/", path(folder))).collect::<Vec<_>>();
    each(folders(after), folders(before), &format!("a folder whose every file comes to wait for {your} own yes, a new one too"), &format!("a folder that waits for {your} own yes NO MORE"), &format!("a folder that waits for {your} own yes, as before"));
    let lists_none = after.person_files.is_empty() && after.person_folders.is_empty();
    said.push(if after.judges.is_empty() {
        "  It names no judge. So nobody could then let any change in, but one of this very file.".to_string()
    } else {
        format!("  It names no other judge. From then on the yes of any ONE of those whom it names can let in, for good, any change that passes the project's own checks, whatever it changes but this file{}. {}", if lists_none { "" } else { " and what is listed here as waiting" }, if is_you { "You are not asked, and you are not told." } else { "That person is not asked, and is not told." })
    });
    said.push(if lists_none {
        format!("  It lists no file and no folder for {your} own yes. So no other file waits for {you}, not even one on keys or on who may do what.")
    } else {
        format!("  Every other file waits for no word of {}, whatever it is on.", if is_you { "yours" } else { "that person's" })
    });
    said.push(format!("  A change of this file waits for {your} yes alone, now and later: nobody else's lets one in."));
    said.push(format!("  There are ways round the judges, since the board itself asks for none. The account that owns the project, {}, can alter it by an undo, by a redo and by any program that asks for no judge; and commits of git can be brought in on {your} own word, unjudged. By these this file can be altered too: nobody counts as a judge then, until {you} {} said yes to it again.", whom(run, &whose.person, &whose.owner), if is_you { "have" } else { "has" }));
    if after.auditor.is_some() || before.auditor.is_some() {
        said.push("  The file has a line for an auditor too. This build does not tell of one: read that line in the file itself.".to_string());
    }
    said
}

fn of_what_skep_did_not_look_at(sealed: &Sealed) -> Vec<String> {
    let mut said = vec![NOT_SKEPS.to_string(), format!("  - {NOT_RUN}"), format!("  - {TEXT_BENEATH}")];
    said.extend(sealed.says.form.silence().into_iter().map(str::to_string).chain(of_its_imports(sealed)).map(|one| format!("  - {one}")));
    said.extend(NOT_LOOKED.iter().map(|one| format!("  - {one}")));
    said
}

/// Returns the statement, a line each; `owed` where it is an answer by itself.
pub(super) fn lines(run: &Run<'_>, weighed: &Weighed, before: &Before, owed: Option<Owed<'_>>) -> Vec<String> {
    let mut parts = vec![of_the_change(run, weighed, owed.is_some()), of_its_causes(run, weighed)];
    parts.extend(of_an_earlier_seal(run, weighed, before));
    parts.push(of_the_word(run, weighed));
    parts.push([vec!["What it does, and what it leaves:".to_string()], what_it_does(run, weighed).into_iter().map(|one| format!("  - {one}")).collect()].concat());
    parts.extend(weighed.hands.as_ref().map(|hands| of_the_judges(run, weighed, hands)));
    parts.push(of_what_skep_did_not_look_at(&weighed.sealed));
    let mut check = vec!["Looked through for secrets were the reason and what stands ahead of it:".to_string()];
    check.extend(weighed.checked.told().into_iter().map(|line| format!("  {line}")));
    let is_the_person = run.account == weighed.standing.whose.person;
    if !is_the_person && !matches!(owed, Some(Owed::APerson(_))) {
        check.push(format!("The digest of this statement, for `--yes`: {}. It is not the one for `--read`, which is of the change. {}", weighed.digest, if run.line.verdict == Verdict::Accepted {
            "Where the word, its reason, the seal, what keeps the change out, or what somebody whose word counts says of an earlier seal is another by then, so is this digest, and a yes to this one is refused."
        } else {
            "Where the word, its reason, the seal, or what keeps the change out is another by then, so is this digest, and a yes to this one is refused. But nothing that others say meanwhile makes it another: that is told in the answer."
        }));
    }
    parts.push(check);
    parts.join(&String::new())
}

/// Returns what a word would do as members of a document.
pub(super) fn facts(run: &Run<'_>, weighed: &Weighed) -> Value {
    let (sealed, standing) = (&weighed.sealed, &weighed.standing);
    let place = place(run, weighed);
    let member = |name: &str, bytes: &[u8]| Value::Object([text_or_hex(name, bytes)].into_iter().collect());
    let others = standing.others.as_ref().map_or(Value::Null, |others| json!({"judgments": others.judgments, "comments": others.comments, "is_all": others.is_all}));
    let named_in = |of: &Result<Judges, String>| match of {
        Ok(of) => json!({"judges": of.judges, "files": of.person_files.iter().map(|file| &file.path).collect::<Vec<_>>(), "folders": of.person_folders}),
        Err(met) => json!({"not_read": met}),
    };
    let whose = json!({
        "seal": sealed.version,
        "edition": sealed.edition,
        "maker": sealed.says.maker,
        "sealed_at": sealed.at,
        "sealed_time": sealed.time,
        "tree": sealed.project(),
        "state": sealed.says.state,
        "board": run.reading.board().dialed().to_string(),
        "account": run.account,
        "principal": run.principal,
        "account_named_by": run.reading.named_by.word(),
        "says": word_of(run.line.verdict),
        "reason": run.line.reason,
        "read": weighed.look.digest,
        "shows": shows(run, &sealed.version),
    });
    let more = json!({
        "corrects": weighed.corrects.iter().map(|one| json!({"link": one.judgment.link, "says": word_of(one.judgment.verdict), "seal": one.seal})).collect::<Vec<_>>(),
        "is": match weighed.word.is { Is::ThePersons => "person", Is::AJudges => "judge", Is::Another => "another" },
        "counts": does_not_count(weighed, run.line.verdict).is_none(),
        "does_not_count": does_not_count(weighed, run.line.verdict),
        "is_a_stranger": !standing.is_no_stranger(run.account, &sealed.says.maker),
        "causes": standing.causes.iter().map(|cause| joined(cause_of(cause), json!({"said": place.cause(cause), "mends": mends(run, weighed, cause)}))).collect::<Vec<_>>(),
        "landed": landed_of(&standing.is_in),
        "turn": turn_of(&standing.turn),
        "strangers": others,
        "judges": weighed.hands.as_ref().map(|hands| json!({"before": named_in(&hands.before), "after": named_in(&hands.after)})),
        "document_of_links": weighed.links,
        "checked": checked_json(&weighed.checked),
        "signed": seal_signed(&standing.rests),
        "was_run": false,
        "not_looked_at": NOT_LOOKED,
    });
    let label = standing.label.as_ref().map_or_else(|| json!({"label": null}), |label| member("label", label));
    let more = joined(more, joined(place.of_you(), in_git()));
    joined(joined(joined(whose, more), label), member("title", &sealed.title))
}

/// Prints the statement as the answer, all of it on stdout.
///
/// # Errors
///
/// A stdout that takes no more.
pub(super) fn prints_it(run: &Run<'_>, weighed: &Weighed, owed: Owed<'_>) -> Result<(), Unread> {
    let before = run.before(weighed)?;
    let lines = lines(run, weighed, &before, Some(owed));
    if !run.c.switch("--json") {
        return Ok(prints(&format!("{}\n", lines.join("\n")))?);
    }
    let said: Vec<&String> = run.reading.said.iter().chain(&lines).filter(|line| !line.is_empty()).collect();
    // No next command is given at a yes: a program that runs whatever comes next would say it.
    let owes = match owed {
        Owed::Yes => json!({"outcome": "refused", "ending": "waits_for_a_yes", "digest": weighed.digest, "next": null}),
        Owed::Restated => json!({"outcome": "restated", "ending": "restated", "digest": weighed.digest, "next": null}),
        Owed::APerson(line) => json!({"outcome": "refused", "ending": "waits_for_a_person", "digest": null, "for_a_person": line, "next": null}),
    };
    Ok(prints(&document_text(&joined(joined(facts(run, weighed), before.facts(&place(run, weighed))), joined(json!({"said": said}), owes))))?)
}
