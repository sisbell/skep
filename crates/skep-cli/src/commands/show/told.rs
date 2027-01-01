//! What is said of a sealed change, in words and as a document.
//!
//! All that skep itself says stands ahead of the first line of a file: where the change
//! stands (CHANGE-SETS-1042), whose act comes next (CHANGE-SETS-1048), each cause that keeps
//! it out (CHANGE-SETS-1404), each judgment with its reason, and of strangers' words the
//! number alone (CHANGE-SETS-1252); what skep has not looked at (CHANGE-SETS-1108); and the
//! list of its files, which says at its head how it is ordered (CHANGE-SETS-1104,
//! CHANGE-SETS-1106, CHANGE-SETS-1107).

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::judged::says::word_of;
use skep_client::change::judged::{Judgment, Verdict};
use skep_client::change::judges::PATH;
use skep_client::change::sealed::says::Moved;
use skep_client::change::sealed::{Look, Sealed};
use skep_client::change::shown::{File, Rank};
use skep_client::change::standing::{Cause, Judged, OnIt, Others, Reason, Said, Standing, Stands, Turn};
use skep_client::change::whose::{Is, Nobody, Whose, WhyNot, Word, Yes};
use skep_client::tree::typed::Settings;

use super::super::diff::noted;
use super::super::reading::{as_of, as_typed, joined, named, text_or_hex, Reading};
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

/// What this build does not look at, or does not tell of, whatever stands there.
pub(in crate::commands) const NOT_LOOKED: [&str; 2] = [
    "Whether the change is too large to land was not worked out.",
    "This build does not tell of issues, of what the change waits for or what waits for it, of what a checker found, of an auditor, nor of what strangers say. That is no word that there is none.",
];

/// What stands ahead of that.
pub(in crate::commands) const NOT_SKEPS: &str = "What skep itself has not looked at:";

/// That skep ran nothing, said as its own not having looked: a summary can say what its
/// maker ran, and the two are no contradiction.
pub(in crate::commands) const NOT_RUN: &str = "skep itself ran nothing over the change, no build and no test, and does not know what its maker or anybody else ran: of that the summary can tell, in the maker's own words. The seal says for programs that skep ran nothing.";

/// All that was read of a seal.
pub(super) struct Told<'t> {
    pub(super) reading: &'t Reading,
    pub(super) sealed: &'t Sealed,
    pub(super) look: &'t Look,
    pub(super) standing: &'t Standing,
    /// What is told of its earlier seals.
    pub(super) before: &'t Before,
    /// Its files, in the order in which they are listed.
    pub(super) files: &'t [File],
    /// The position of the board that the answer is of.
    pub(super) at: Option<u64>,
}

pub(in crate::commands) fn path_of(path: &str) -> String {
    named(as_typed(path.to_string()).as_bytes())
}

/// A sealed change with where it stands: what `change show` and `judge` both say of it.
pub(in crate::commands) struct Place<'p> {
    pub(in crate::commands) settings: &'p Settings,
    pub(in crate::commands) sealed: &'p Sealed,
    pub(in crate::commands) standing: &'p Standing,
}

impl Place<'_> {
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
        if is.is_empty() { account.to_string() } else { format!("{account} ({})", is.join(", and ")) }
    }

    /// Returns what a cause that keeps the change out is, with whose act would mend it
    /// where that is not plain.
    pub(in crate::commands) fn cause(&self, cause: &Cause) -> String {
        let (settings, state) = (self.settings.words(), &self.sealed.says.state);
        match cause {
            Cause::Newer(newer) => format!("A newer seal has taken its place, {newer}, so this one can never land any more. That one is shown by `skep change show {newer}{settings}`"),
            Cause::NewerUnread(version, _) => format!("The page of the change has a newer version, {version}, which this build of skep does not read as a seal. So this one can never land any more, and whether the change was handed in anew, or given up, is not known here."),
            Cause::Recorded(link) => format!("The account that owns the project, {}, has recorded something of this very seal, by the link {link}, as a landing does. This build cannot read what became of it, so whether the change is in the project already is not known here.", self.standing.whose.owner),
            Cause::Declined { by, of } if *of == self.sealed.version => format!("{} said no to it, and that word counts. It holds until the same account takes it back.", self.who(by)),
            Cause::Declined { by, of } => format!("{} said no to an earlier seal of this change, {of}. That holds over each later seal too, until the same account takes it back.", self.who(by)),
            Cause::Asked { by } => format!("{} asks for another seal in its place, with something altered, and that word counts.", self.who(by)),
            Cause::NotKnown { by, why } => format!("The word of {} counts, and this build does not know what it says: {why}.", self.who(by)),
            Cause::Moved { state: now, is_later } => format!("The project has {} state by now, {now}. A change lands only over the state that it was made over, {state}, so its maker has to move it to the newer one, by `skep change update`, and hand it in again.", if *is_later { "a later" } else { "another" }),
            Cause::Follows(branch) => format!("The project follows the branch {} of a git repository, so its files are git's to write, and no change made in skep goes into it while that is so.", named(branch)),
            Cause::Versions(files) => format!("Files of it have a newer version that no state of the project names, as an act leaves behind that was stopped, or is still at work: {}. The account that owns the project has to settle that first.", files.iter().map(|(path, version)| format!("{} ({version})", path_of(path))).collect::<Vec<_>>().join(", ")),
            Cause::NoJudge(nobody) => {
                let more = if *nobody == Nobody::NoRecord { " This build hands in no change that brings a file in, so a project has to have it from its import on." } else { "" };
                format!("Nobody could let it in, for {nobody}. A judge counts only once a change of that file has landed, on the yes of {}.{more}", self.who(&self.standing.whose.person))
            }
            Cause::NoneCounts(words) => format!("Nobody could let it in: of the judges whom the project names none counts on this change. {}", words.iter().map(|word| format!("{}: {}.", word.account, why_not(word))).collect::<Vec<_>>().join(" ")),
            Cause::NoYes(who) => format!("It lacks the yes of a judge. One of these is needed: {}.", who.join(", ")),
            Cause::NoYesOfThePerson { by, files } => format!("It lacks the yes of {}, for whom these files wait: {}.", self.who(by), files.iter().map(|path| path_of(path)).collect::<Vec<_>>().join(", ")),
            Cause::RecordUnread(met) => format!("It would put a file `{PATH}` in place that names who judges the project, and no build that reads it as this one does could go by that: {met}. Its maker has to mend that file and hand the change in again."),
            Cause::NothingLands => "This build of skep lands no change, whatever is said of it.".to_string(),
        }
    }

    /// Returns whose act comes next.
    pub(in crate::commands) fn turn(&self) -> String {
        match &self.standing.turn {
            Turn::Newer(newer) => format!("nobody's here. The change goes on with its newer seal, {newer}."),
            Turn::NotKnown => "not known, since this build does not read all that it goes by. The causes say what it met.".to_string(),
            Turn::WhoDeclined(by) => format!("nobody's, while the no of {by} holds. Its maker stops at that; only {by} can take it back."),
            Turn::Maker(maker) => format!("that of its maker, {maker}: to alter it or to move it, and to hand it in again. A yes that is given now would be left behind with this seal."),
            Turn::MakerIsAsked { maker, by, person } => format!("that of its maker, {maker}: {} for another seal, with something altered. {} since no judge counts on this change, and nothing is kept out by that. Where the maker leaves the seal as it is, the turn is that of the person whose project it is, {person}.", if let [one] = &by[..] { format!("{} asks", self.who(one)) } else { format!("{} ask", by.join(" and ")) }, if by.len() == 1 { "That word does not count," } else { "Those words do not count," }),
            Turn::Owner(owner) => format!("that of the account that owns the project, {owner}."),
            Turn::Person(person) => format!("that of the person whose project it is, {person}."),
            Turn::Judges(judges) => format!("that of a judge: {}.", judges.join(", ")),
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
            text += &format!("\n{}: {}\n", path_of(&file.path), drawn(file));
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
        said.extend(self.before.lines(&self.at()));
        said
    }

    fn at(&self) -> Place<'_> {
        Place { settings: &self.reading.settings, sealed: self.sealed, standing: self.standing }
    }

    fn where_it_stands(&self) -> Vec<String> {
        let mut said = vec!["Where it stands: it is handed in, and cannot land now. All that keeps it out, each by itself:".to_string()];
        if self.standing.causes.iter().any(|cause| matches!(cause, Cause::Recorded(_))) {
            said[0] = "Where it stands: it is handed in, and whether it has landed is not known here. What is to be said to that, each by itself:".to_string();
        }
        said.extend(self.standing.causes.iter().map(|cause| format!("  - {}", self.at().cause(cause))));
        said.push(format!("Whose turn it is: {}", self.at().turn()));
        said
    }

    fn what_was_said(&self) -> Vec<String> {
        let Standing { said: accounts, earlier, earlier_not_known, others, .. } = self.standing;
        let mut said = vec!["What was said of it:".to_string()];
        for Said { word, judged } in accounts {
            match judged {
                Ok(judged) => judged.iter().for_each(|one| said.extend(self.at().judged(&word.account, one, &if one.stands == Stands::Holds { format!(" {}", counts(word, &one.judgment)) } else { String::new() }))),
                Err(why) => said.push(format!("  - {}: this build does not know what it says: {why}.", self.at().who(&word.account))),
            }
        }
        if said.len() == 1 && !(earlier.is_empty() && earlier_not_known.is_empty()) {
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
        let maker = &self.sealed.says.maker;
        let mut said = vec![
            NOT_SKEPS.to_string(),
            format!("  - {NOT_RUN}"),
            format!("  - The seal does not say {}. That is no word that there is none.", SILENT.join("; nor ")),
            format!("  - {}", self.of_the_signatures(maker)),
        ];
        said.extend((!self.standing.said.is_empty() && !self.standing.whose.has_looked_at(&self.sealed.version)).then(|| "  - Whether a judgment was given to what you are shown here, and not to something else at this address, was not looked at either.".to_string()));
        said.extend(NOT_LOOKED.iter().map(|one| format!("  - {one}")));
        said.push(format!("What is left to you: read each line below; build it and run its tests yourself, in a new folder that `skep export --seal {} <a new folder>{}` writes, and only where that can read no key of yours, for what runs there is what its maker wrote; and make up your own mind. Your word on it, public for good, is given by `skep judge {} --accept -m <why> --read=<digest>`, with the board and the key as on this line, or with --decline or --ask in the place of --accept: <digest> is the one that stands beneath, and nothing is said before you have been shown it and said yes.", self.sealed.version, self.reading.settings.words(), self.sealed.version));
        said
    }

    /// Returns which signatures were looked at, and of what the board's word is all there is.
    fn of_the_signatures(&self, maker: &str) -> String {
        let whose = &self.standing.whose;
        if whose.has_looked_at(&self.sealed.version) {
            format!("Signatures were looked at for one thing alone: how the project's list of its judges, `{PATH}`, came there. This seal was part of that, with what the person whose project it is said of it. That anybody else signed what was said of it was not looked at: for that you have the board's word alone.")
        } else if whose.has_looked() {
            format!("Signatures were looked at for one thing alone: how the project's list of its judges, `{PATH}`, came there. Of this change none was: not that {maker} signed the seal, nor that anybody signed what was said of it. For who wrote each of them you have the board's word alone.")
        } else {
            format!("No signature was checked by this build: not that {maker} signed the seal, nor that anybody signed what was said of it. For who wrote each of them you have the board's word alone.")
        }
    }

    fn digest(&self) -> Vec<String> {
        vec![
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
            let own = json!({"account": word.account, "is": is, "yes_counts": matches!(word.yes, Yes::Counts { .. }), "no_counts": word.no_counts, "signed": if word.is == Is::ThePersons { signed_in(&standing.whose, &sealed.version) } else { "not_looked_at" }});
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
            "causes": standing.causes.iter().map(|cause| joined(cause_of(cause), json!({"said": self.at().cause(cause)}))).collect::<Vec<_>>(),
            "turn": turn_of(&standing.turn),
            "judged": said,
            "strangers": others,
            "comments_of_others": standing.others.as_ref().ok().map(|others| others.own_comments),
            "was_run": false,
            "seal_does_not_say": SILENT,
            "not_looked_at": NOT_LOOKED,
            "signed": signed_in(&standing.whose, &sealed.version),
            "files": files,
        });
        let label = standing.label.as_ref().map_or_else(|| json!({"label": null}), |label| member("label", label));
        let facts = joined(facts, self.before.facts(&self.at()));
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

/// Returns what the first line of a file's rows counts.
fn drawn(file: &File) -> String {
    let count = |of: &str| file.compared["lines"][of].as_str().unwrap_or("0").to_string();
    if file.compared["outcome"] == "unchanged" {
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

/// Returns what a program is told of whether the seal at `seal`, and what the person whose
/// project it is said of it, was looked at: it was where the project's list of its judges
/// landed from it, and then for that list alone.
pub(in crate::commands) fn signed_in(whose: &Whose, seal: &str) -> &'static str {
    if whose.has_looked_at(seal) { "looked_at_for_the_list_of_judges" } else { "not_looked_at" }
}

/// Returns why a yes of `word` does not count, as a clause.
pub(in crate::commands) fn why_not(word: &Word) -> String {
    let Yes::DoesNot(why) = &word.yes else { return String::new() };
    why.iter().map(|why| if matches!(why, WhyNot::Nobody(_)) { "the project names no judge who counts".to_string() } else { why.to_string() }).collect::<Vec<_>>().join(", and ")
}

/// Returns whether the judgment that holds counts, as a sentence.
pub(in crate::commands) fn counts(word: &Word, judgment: &Judgment) -> String {
    match (&word.yes, word.is, judgment.verdict) {
        (Yes::Counts { .. }, Is::ThePersons, Verdict::Accepted) => format!("That is the person's own yes. By itself it lets in nothing but a change of the file that names the judges, `{PATH}`."),
        (Yes::Counts { .. }, _, Verdict::Accepted) => "That word counts, once it is found to be signed, which this build does not look at.".to_string(),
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
        Cause::Recorded(link) => json!({"is": "recorded_by_the_owner", "link": link}),
        Cause::Declined { by, of } => json!({"is": "declined", "account": by, "seal": of}),
        Cause::Asked { by } => json!({"is": "asked", "account": by}),
        Cause::NotKnown { by, .. } => json!({"is": "judgment_not_known", "account": by}),
        Cause::Moved { state, is_later } => json!({"is": "another_state", "state": state, "is_later": is_later}),
        Cause::Follows(branch) => joined(json!({"is": "follows_a_branch"}), Value::Object([text_or_hex("branch", branch)].into_iter().collect())),
        Cause::Versions(files) => json!({"is": "version_of_no_state", "files": files.iter().map(|(path, version)| json!({"path": path, "version": version})).collect::<Vec<_>>()}),
        Cause::NoJudge(_) => json!({"is": "no_judge"}),
        Cause::NoneCounts(words) => json!({"is": "no_judge_counts_on_it", "judges": words.iter().map(|word| &word.account).collect::<Vec<_>>()}),
        Cause::NoYes(judges) => json!({"is": "no_yes_of_a_judge", "judges": judges}),
        Cause::NoYesOfThePerson { by, files } => json!({"is": "no_yes_of_the_person", "account": by, "files": files}),
        Cause::RecordUnread(_) => json!({"is": "record_of_the_judges_not_read"}),
        Cause::NothingLands => json!({"is": "build_lands_nothing"}),
    }
}

/// Returns whose turn it is as a member of a document.
pub(in crate::commands) fn turn_of(turn: &Turn) -> Value {
    if let Turn::MakerIsAsked { maker, by, .. } = turn {
        return json!({"is": "maker", "accounts": [maker], "asked_by": by});
    }
    let (whose, accounts) = match turn {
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
