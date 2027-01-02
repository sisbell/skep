//! `skep judge`, the thirty-sixth command, over `skep_client::change::judging`: a word on a
//! sealed change, for all to read and for good, once whoever gives it has said yes to that
//! very word (SOURCE-CLIENT-1145).
//!
//! **Which seal, and which reading of it.** The line names the seal by its version's
//! address, and gives by `--read=` the digest of each look at it (CHANGE-SETS-1485). The seal
//! is read here once more, whole. Where that gives another digest nothing is written, for
//! each of the three words and for every account; and neither that refusal nor any other
//! gives the digest that was made here (CHANGE-SETS-1486).
//!
//! **The statement comes first, on each run that writes** (`statement`, CLIENT-2978): the
//! change, all that keeps it out, what was said of an earlier seal of it, the word as it
//! will stand, what it does and what it does not, and what skep has not looked at. It is said
//! on stderr where the run goes on, and is the answer, on stdout, where it does not.
//!
//! **The yes** is given to that very statement: by the word that the question names, typed
//! at a terminal, or by `--yes=<digest>`. Behind it all of it is read again, and where
//! something that the yes is held to is another by then, nothing is written and it is stated
//! anew, with what has changed (CHANGE-SETS-1247, SOURCE-CLIENT-1293). What a yes is held to
//! the library says (`change::judging::Held`).
//!
//! **A no and an asking wait on nobody** (CHANGE-SETS-1530). Whatever other accounts say
//! between the statement and the word, those two are written at the first time of saying; and
//! the person's no also where the change was handed in again. What came so is told in the
//! answer (`answer`, CHANGE-SETS-1248).
//!
//! **The person's word is typed by a person** (CHANGE-SETS-1251). Whether this is one is told
//! by the account, however it was named, and never by the line. Under the account of the
//! person whose project it is there is no digest of a yes, `--yes=` stands for nothing, and
//! without a terminal the answer is the whole line for a person to type.
//!
//! **The same line again** finds the word where it stands, writes nothing and ends 0.
//!
//! **How it ends.** 0 where the word stands; 3 where skep refuses, where a yes is owed or was
//! given to another statement, and where anything stopped the run once a write of it stood;
//! 1 where the board refuses the first write, and 4 where no answer came ahead of every
//! write. Where it is not known whether the word stands it is 3 too. The one place that
//! decides it is `end_of`, by what the run has sent, as for every command. Under `--json` each of these is one document, whose `outcome` is one of six
//! words, but for a line that is refused as wrong, which prints none (CLIENT-2220).
//!
//! **No next line follows a word** (CHANGE-SETS-1477): whoever judged has nothing left to do.
//! That the account which owns the project lands the change, and by which line, is said in words
//! and is no `next` of theirs.

use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::board::Token;
use skep_client::change::judged::says::is_a_digest;
use skep_client::change::judged::Verdict;
use skep_client::change::judging::{give, reason, weigh, Altered, Asked, NotJudged, ReasonFault, Stopped, Weighed};
use skep_client::change::sealed::At;
use skep_client::change::sealing::{By, Step, Why};
use skep_client::change::standing::MAX_REASON_BYTES;
use skep_client::change::Unwritten;
use skep_client::leak_gate::OwnSecrets;
use skep_client::person::{Confirmation, Consent, Person};
use skep_client::sheet::shell_word;
use skep_client::sign::Signer;
use skep_client::tree::read::Reader;
use skep_client::tree::typed::{Besides, Settings};

use super::reading::{ended, is_an_address, named, On, Reading, Unread};
use super::show::before::Before;
use super::show::told::{another_text, verdict, with_paths};
use super::{clipped, has_terminal, store_of, talk, Stop};
use crate::args::{built_from, CommandLine, Usage};
use crate::terminal::Terminal;

mod answer;
mod statement;

use statement::Owed;

/// How the line is typed.
const FORM: &str = "skep judge <seal> --accept -m <why> --read=<digest>";

/// What a line that failed did not do.
const UNDONE: &str = "no word was given";

/// What is said beneath each refusal ahead of the first write.
const NOTHING: &str = "Nothing was written.";

/// How often a wrong word is asked again.
const ASKS: usize = 3;

/// Gives a word on a sealed change.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; an issue in the place of a
/// seal; what [`Reading::of`] gives, and no key; what [`weigh`] refuses; a yes that is owed;
/// and what [`give`] comes to.
pub fn judge(c: &CommandLine) -> Result<(), Stop> {
    match judges(c) {
        // No document stands beside a line that is wrong.
        Err(unread) if unread.is_usage() => Err(unread.stop()),
        came => ended(c, came.map_err(|unread| unread.in_six_words(None))),
    }
}

/// What the line says.
struct Line<'l> {
    seal: &'l str,
    verdict: Verdict,
    reason: &'l str,
    reads: Vec<String>,
    yes: Option<&'l str>,
}

/// Returns the flag of a word, and what a person types to give it.
fn spelled(verdict: Verdict) -> (&'static str, &'static str) {
    match verdict {
        Verdict::Accepted => ("--accept", "accept"),
        Verdict::Declined => ("--decline", "decline"),
        Verdict::Asked => ("--ask", "ask"),
    }
}

impl Line<'_> {
    fn of(c: &CommandLine) -> Result<Line<'_>, Usage> {
        let seal = c.operand().ok_or_else(|| Usage(format!("<seal> is required: `{FORM}` takes the address that `skep seal` gave, 1.0.1.0.70.1 say")))?;
        if !is_an_address(seal) {
            return Err(Usage(format!("'{}' is no seal's address: it has the form 1.0.1.0.70.1, as `skep seal` gave it", clipped(seal))));
        }
        let words: Vec<Verdict> = [Verdict::Accepted, Verdict::Declined, Verdict::Asked].into_iter().filter(|verdict| c.switch(spelled(*verdict).0)).collect();
        let [verdict] = words[..] else {
            return Err(Usage(format!("one of --accept, --decline and --ask is required, and {} given: a yes, a no, or that the change is asked for again with something altered", if words.is_empty() { "none was" } else { "more were" })));
        };
        let reason = reason(c.message().ok_or_else(|| Usage(format!("a reason is required, by `-m`: `{FORM}`. Everybody reads it beside the word")))?).map_err(|fault| {
            Usage(match fault {
                ReasonFault::Empty => "-m: the reason is empty: everybody reads it beside the word".to_string(),
                ReasonFault::Control => "-m: the reason holds a control that is neither a line end nor a tab".to_string(),
                ReasonFault::TooLong => format!("-m: the reason is longer than {MAX_REASON_BYTES} bytes, the most that whoever reads the change is shown of one"),
            })
        })?;
        let reads = c.values("--read").to_vec();
        if reads.is_empty() {
            return Err(Usage(format!("--read=<digest> is required, once for each look at the seal: a word is given to what was looked at. `skep change show {seal}`, with the board as on this line, shows the change, and gives the digest of what it showed")));
        }
        if reads.iter().any(|read| !is_a_digest(read)) {
            return Err(Usage(format!("--read: the digest of a look is 64 of the digits 0 to 9 and a to f, whole as `skep change show {seal}` gives it")));
        }
        let yes = c.value("--yes");
        if yes.is_some_and(|yes| !is_a_digest(yes)) {
            return Err(Usage("--yes: the digest of a statement is 64 of the digits 0 to 9 and a to f, whole as this command gives it with the statement. It is another one than that of --read".to_string()));
        }
        Ok(Line { seal, verdict, reason, reads, yes })
    }

    /// Returns the line itself, with no yes on it.
    fn typed(&self, settings: &Settings) -> String {
        let reads: String = self.reads.iter().map(|read| format!(" --read={read}")).collect();
        format!("skep judge {} {} -m {}{reads}{}", self.seal, spelled(self.verdict).0, shell_word(self.reason), settings.words())
    }
}

fn judges(c: &CommandLine) -> Result<(), Unread> {
    let line = Line::of(c)?;
    let reading = Reading::of(c, On::Address, UNDONE)?;
    let _patiently = reading.board().patiently();
    let again = line.typed(&reading.settings);
    let made = goes(c, &reading, &line);
    made.map_err(|unread| unread.knowing(json!({"seal": line.seal, "says": spelled(line.verdict).1})).in_six_words(Some(&again)).after(&reading.said))
}

fn goes(c: &CommandLine, reading: &Reading, line: &Line<'_>) -> Result<(), Unread> {
    if let Some(why) = &reading.guest {
        return Err(Unread::refused(format!("a word is given under an account, whose name it bears, and this line has none: {why}. {NOTHING} A key is named by `--dir` or `--key`.")).knowing(json!({"is": "no_account"})));
    }
    let own = store_of(c)?.own_secrets();
    let (session, signer) = reading.signed_in_with_its_key()?;
    let run = Run { c, reading, line, signer, token: session.token(), account: session.account(), principal: session.principal(), own };
    let who = json!({"account": run.account, "principal": run.principal, "account_named_by": reading.named_by.word()});
    let made = run.goes();
    // One that the board did not close lapses by itself, and the word stands.
    let _ = session.close();
    made.map_err(|unread| unread.knowing(who))
}

/// One line at work.
struct Run<'r> {
    c: &'r CommandLine,
    reading: &'r Reading,
    line: &'r Line<'r>,
    signer: Arc<dyn Signer>,
    token: &'r Token,
    account: &'r str,
    principal: u64,
    own: OwnSecrets,
}

impl Run<'_> {
    fn asked(&self) -> Asked<'_> {
        let by = By { board: self.reading.board(), token: self.token, account: self.account, signer: &*self.signer };
        Asked { by, seal: self.line.seal, verdict: self.line.verdict, reason: self.line.reason, reads: &self.line.reads, own: &self.own, commit: built_from() }
    }

    fn weighs(&self, reader: &mut Reader<'_>) -> Result<Weighed, Unread> {
        weigh(&self.asked(), reader).map_err(|not| self.not_judged(reader, not))
    }

    /// Reads what is told of the seals ahead of the one that is judged.
    fn before(&self, weighed: &Weighed) -> Result<Before, Unread> {
        let mut reader = Reader::new(self.reading.board(), Some(self.token));
        Before::of(&mut reader, &weighed.sealed, &weighed.look, &weighed.standing, Some(self.account)).map_err(|refusal| self.reading.refused(&reader, refusal))
    }

    /// Returns the line as a person types it in any shell, with all that this run went by.
    fn for_a_person(&self) -> String {
        let settings = &self.reading.settings;
        let besides = Besides { signed_in: Some(self.principal), ..settings.besides.clone() };
        self.line.typed(&Settings { besides, ..settings.clone() }.whole())
    }

    fn goes(&self) -> Result<(), Unread> {
        let reader = || Reader::new(self.reading.board(), Some(self.token));
        let mut weighed = self.weighs(&mut reader())?;
        // The statement that was said before this one.
        let mut last: Option<Weighed> = None;
        loop {
            if let Some(stands) = &weighed.stands {
                return answer::stands(self, &weighed, stands);
            }
            let is_the_person = self.account == weighed.standing.whose.person;
            if is_the_person && (self.line.yes.is_some() || !has_terminal()) {
                let typed = self.for_a_person();
                statement::prints_it(self, &weighed, Owed::APerson(&typed))?;
                let no_flag = if self.line.yes.is_some() { " No `--yes` on the line stands for that word." } else { "" };
                return Err(Unread::in_part(format!("this word is given by the person whose project it is, so a person types it, at a terminal, beneath what is said above. {NOTHING}{no_flag} They are asked for the word `{}`. The line for them to type: `{typed}`", spelled(self.line.verdict).1)));
            }
            match self.line.yes {
                Some(yes) if yes != weighed.digest => {
                    statement::prints_it(self, &weighed, Owed::Restated)?;
                    // Where this run said the one that the yes is to, what has changed is known.
                    let changed: Vec<String> = last.as_ref().filter(|last| last.digest == *yes).map(|last| self.altered(&weighed, last)).unwrap_or_default();
                    let swapped = if self.line.reads.iter().any(|read| read == yes) { " What `--yes` holds is the digest of a look, which belongs behind `--read`." } else { "" };
                    return Err(Unread::in_part(format!("the digest of `--yes` is that of another statement, so something of it has changed: it is as is said above. {NOTHING}{swapped} The yes to exactly that is `--yes={}`, on the same line, beside the same `--read`.", weighed.digest)).also(&changed));
                }
                None if !has_terminal() => {
                    statement::prints_it(self, &weighed, Owed::Yes)?;
                    return Err(Unread::in_part(format!("this word would be public for good, so it waits for a yes to what is said above. {NOTHING} At a terminal, answer the question with the word `{}`; elsewhere, give `--yes={}`, on the same line, beside the same `--read`.", spelled(self.line.verdict).1, weighed.digest)));
                }
                yes => {
                    if let Some(last) = &last {
                        talk("Since this was said something of it has changed, so nothing was written. What has changed:");
                        self.altered(&weighed, last).iter().for_each(talk);
                        talk("As it is now:");
                    }
                    statement::lines(self, &weighed, &self.before(&weighed)?, None).iter().for_each(talk);
                    if yes.is_none() {
                        self.asks()?;
                    }
                }
            }
            // As it stands just before the first write.
            let mut now = reader();
            let again = self.weighs(&mut now)?;
            if again.digest == weighed.digest && again.stands.is_none() {
                let given = give(&self.asked(), &now, &again).map_err(|stopped| self.stopped(&now, &again, stopped))?;
                return answer::given(self, &weighed, &again, &given);
            }
            last = Some(std::mem::replace(&mut weighed, again));
        }
    }

    /// Returns what of the statement `now` is another than in `then`, a line each.
    fn altered(&self, now: &Weighed, then: &Weighed) -> Vec<String> {
        let (place, before) = (statement::place(self, now), statement::place(self, then));
        let one = |altered: &Altered| match altered {
            Altered::Corrects(one) => format!("Another word of your own account stands by now, which {}, by the link {}: this one would correct it.", verdict(one.judgment.verdict), one.judgment.link),
            Altered::CorrectsNoMore(one) => format!("Your earlier word {} is no longer one that this one would correct.", one.judgment.link),
            Altered::Counts => "Whether your word counts, or why it does not, is another.".to_string(),
            Altered::Landed(state) => format!("The change has landed: it is in the project, by the landing that made the state {state}."),
            Altered::Comes(cause) => format!("This keeps the change out now, and did not: {}", place.cause(cause)),
            Altered::Goes(cause) => format!("This keeps the change out no more: {}", before.cause(cause)),
            Altered::Says(one) => format!("{} {} to the earlier seal {}, by the link {}, and that word counts.", place.who(&one.by), verdict(one.judged.judgment.verdict), one.seal, one.judged.judgment.link),
            Altered::SaysNoMore(one) => format!("This word on the earlier seal {} stands no more: {} {}, by the link {}.", one.seal, before.who(&one.by), verdict(one.judged.judgment.verdict), one.judged.judgment.link),
            Altered::NotKnown(one) => format!("{} says something of the earlier seal {} that this build does not know: {}.", place.who(&one.by), one.seal, one.why),
        };
        let mut said: Vec<String> = now.altered_since(then).iter().map(|altered| format!("  - {}", one(altered))).collect();
        if said.is_empty() {
            said.push("  - What skep compares of it is the same; the board names itself otherwise.".to_string());
        }
        said
    }

    /// Asks for the word that stands for the yes. A slip is asked again.
    fn asks(&self) -> Result<(), Unread> {
        let (_, word) = spelled(self.line.verdict);
        let declined = |said: &str, ends: &str| Unread::refused(format!("{said}: {UNDONE}. {NOTHING}")).knowing(json!({"ends": ends}));
        for n in 1..=ASKS {
            let text = format!("Type `{word}` to say this in public, for good, or `no` to say nothing.");
            let typed = Terminal.confirm_typed(Consent(Confirmation { text, expected: word.to_string() })).map_err(|_| declined("the question was not answered", "no_answer_typed"))?;
            match typed.trim() {
                typed if typed == word => return Ok(()),
                "no" | "n" | "" => return Err(declined("no yes was given", "declined")),
                _ if n < ASKS => talk(format!("That is neither `{word}` nor `no`. Nothing was written so far.")),
                _ => {}
            }
        }
        Err(declined(&format!("the word `{word}` was not typed in {ASKS} answers, so no yes was given"), "no_yes_given"))
    }

    /// Returns why no word is given.
    fn not_judged(&self, reader: &Reader<'_>, not: NotJudged) -> Unread {
        let (seal, words) = (self.line.seal, self.reading.settings.words());
        let refused = |said: String, is: Value| Unread::refused(format!("{said} {NOTHING}")).knowing(is);
        let shows = |seal: &str| format!("skep change show {seal}{words}");
        match not {
            NotJudged::NoSeal(at) => match *at {
                At::OfAChange { newest } => refused(format!("{seal} is no seal: a change was handed in on that page, and can be handed in there again, so a word names the seal that was looked at. Its newest is {newest}: `{}` shows it.", shows(&newest)), json!({"is": "no_seal", "newest_seal": newest})),
                At::NotKnown { version, met } => refused(format!("the seal {version} holds what this build of skep does not know: {met}. So it was not read whole, and no word is given on a part. A build that knows this can judge it."), json!({"is": "not_known", "version": version, "met": met.to_string()})),
                At::Public => refused(format!("what stands at {seal} is public, and is no seal: nothing there says that a change was handed in. An issue is judged by no build yet, this one among them."), json!({"is": "no_seal"})),
                At::WithPaths(sealed) => with_paths(&sealed, "", "judge that", "no word is given on it").also([&NOTHING.to_string()]),
                // A change of one's own that is hidden still is told no other way.
                _ => refused(format!("no seal stands at {seal}. A seal is named by the address that `skep seal` gave."), json!({"is": "nothing_to_read"})),
            },
            NotJudged::AnotherText(another) => another_text(seal, &another, "", "no word is given on it").also([&NOTHING.to_string()]),
            NotJudged::AnotherRead => refused(
                format!("what this read of the seal {seal} gave is not what a digest of `--read` was made of. Either that digest is another seal's, or it was copied wrong, or it is the one of `--yes`, which is of the statement here; or the board has answered two reads of one seal otherwise. Look at the seal again, and give the digest that comes with that: `{}`", shows(seal)),
                json!({"is": "another_read"}),
            ),
            NotJudged::Lists(files) => refused(
                format!("the record of who judges this project lists files that wait for the yes of the person whose project it is: {}. This build lands no change there but one of that record alone, so no word is taken on any other. A change of that record alone is judged as ever, and can take the list away.", files.iter().map(|path| named(self.reading.typed(path).as_bytes())).collect::<Vec<_>>().join(", ")),
                json!({"is": "files_wait_for_the_person", "files": files}),
            ),
            NotJudged::ListsNotKnown(met) => refused(format!("the record of who judges this project does not read ({met}), so whether it lists files that wait for the yes of the person whose project it is is not known, and this build takes no word on a change where it does. A change of that file alone, which mends it, is judged all the same."), json!({"is": "record_not_read", "met": met})),
            NotJudged::NewRecord(met) => refused(format!("the change would put a record of who judges the project in place that cannot be read whole: {met}. So nobody could be told whom a yes lets judge, and none is taken. Its maker has to mend that file and hand the change in again: `--ask` asks them to."), json!({"is": "new_record_not_read", "met": met})),
            NotJudged::Earlier(met) => refused(format!("an earlier word of yours on this change is not one that this build of skep knows, so it cannot be corrected unread: {met}. A build that knows it can go on."), json!({"is": "earlier_word_not_known", "met": met})),
            NotJudged::Secret(stopped) => {
                let mut acts = vec![format!("give another reason by -m, without it: this one was written nowhere. {NOTHING}")];
                acts.extend(stopped.acts().into_iter().filter(|act| !act.starts_with("take the secret out")));
                let each = stopped.matches.iter().map(|one| format!("{one}")).chain(stopped.unjudged.iter().map(|one| format!("not judged — {one}"))).chain(acts);
                Unread::refused("no word was given: the check for secrets stops it, since what looks like one stands in the words, which would be public for good.".to_string()).also(&each.collect::<Vec<_>>()).knowing(json!({
                    "is": "secret",
                    "matches": stopped.matches.iter().map(|one| json!({"kind": one.kind.told(), "place": one.place.to_string()})).collect::<Vec<_>>(),
                }))
            }
            NotJudged::NotKept(why) => refused(format!("this board does not say that it keeps such a word for good: {why}. Its writer could then take it back, and whoever went by it would find it gone. So none is given here, until whoever runs the board brings it to a build that keeps them."), json!({"is": "board_keeps_none"})),
            NotJudged::Refused(refusal) => self.reading.refused(reader, refusal),
        }
    }

    /// Returns how a line ends whose word is not known to stand.
    fn stopped(&self, reader: &Reader<'_>, weighed: &Weighed, stopped: Stopped) -> Unread {
        let Stopped { why, step, links, wrote } = stopped;
        let is_lost = matches!(why, Why::Unwritten(Unwritten::Unknown(_)));
        let page = match (&links, step) {
            (Some(links), Step::LeadingToLinks) if is_lost => format!(" The public page {links} of yours stands, for good, with no words in it. It was to keep your links for this project, and whether a link leads to it from the project is not known; where none does it is used for nothing."),
            (Some(links), Step::LeadingToLinks) => format!(" The public page {links} of yours stands, for good, with no words in it. It was to keep your links for this project, and nothing leads to it, so it is used for nothing."),
            (Some(links), _) => format!(" The public page {links} of yours stands, for good, with no words in it, and a link leads to it from the project: it keeps your links for this project, and the same line uses it."),
            (None, Step::Links) if is_lost => " An empty public page of yours, which was to keep your links for this project, may stand; nothing leads to it, so it is used for nothing.".to_string(),
            _ => String::new(),
        };
        // What is private is in no way out: the word's own draft holds it.
        let private = if wrote { "Of what this line wrote only words in your private draft for this project stand, and nobody is shown those." } else { NOTHING };
        let stands = if page.is_empty() { format!("No word of yours is public by this. {private}") } else { format!("No word of yours is public by this.{page}") };
        let again = "The same line can be typed again.";
        let is_after = wrote || links.is_some();
        let facts = json!({"document_of_links_made": links, "wrote": is_after});
        let end = match why {
            Why::Unwritten(Unwritten::Unknown(why)) if step == Step::Word => Unread::not_known(format!("whether your word on the seal {} stands is not known: no answer says it ({why}), and it was not found by a look for it.{page} It can stand by now, with its reason, public for good, or come to stand once the board goes on. The same line, typed again, finds it where it stands, and else gives it. `skep change show {}{}` shows it to anybody; not finding it there is no proof yet that it does not stand.", weighed.sealed.version, weighed.sealed.version, self.reading.settings.words())).knowing(json!({"ends": "not_known"})),
            Why::Unwritten(Unwritten::Unknown(why)) => {
                let what = match step {
                    Step::Links => "whether an empty public page was made is not known",
                    Step::LeadingToLinks => "whether the link to the page for your links was written is not known",
                    Step::Staging => "whether a private draft for its words was made is not known",
                    _ => "whether its words were typed into your private draft is not known",
                };
                Unread::not_known(format!("no word was given, and {what}: no answer says it ({why}). No word of yours is public by this.{page} {again}")).knowing(json!({"ends": "not_known"}))
            }
            Why::Unwritten(Unwritten::Refused(rejection, _)) => {
                let detail = rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default();
                Unread::by_the_board(format!("no word was given: the board refused a write ({}{detail}). {stands} {again}", named(rejection.code().as_bytes())))
            }
            Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("no word was given: the board ended the session meanwhile. {stands} {again}")).knowing(json!({"outcome": "stopped", "ends": "session_ended"})),
            Why::Unwritten(Unwritten::Failed(halt)) if !is_after => self.reading.no_answer(halt),
            Why::Unwritten(Unwritten::Failed(halt)) => Unread::refused(format!("no word was given: the board gave no answer that says it took the next write ({}). {stands} {again}", halt.in_a_line())).knowing(json!({"ends": "no_answer"})),
            Why::Failed(refusal) if !is_after => self.reading.refused(reader, refusal),
            Why::Failed(refusal) => Unread::refused(format!("no word was given: a read ahead of it failed ({refusal}). {stands} {again}")).knowing(json!({"ends": "read_failed"})),
            Why::Secret(stopped) => {
                let each: Vec<String> = stopped.matches.iter().map(|one| format!("  {one}")).chain(stopped.unjudged.iter().map(|one| format!("  not judged — {one}"))).collect();
                Unread::refused(format!("no word was given: what looks like a secret in the reason was let pass by a line of its owner's, and by now none lets it pass. {stands}")).also(&each).knowing(json!({"ends": "secret"}))
            }
            Why::NotSigned(why) => Unread::refused(format!("no word was given: {why}. {stands}")),
            // These five are of a seal alone.
            Why::Differs(_) | Why::Newer(_) | Why::Declined(_) | Why::NotLooked(_) | Why::Landed(_) => Unread::refused(format!("no word was given. {stands}")),
        };
        // What the run has sent decides its exit, and so its outcome (`end_of`, CLIENT-2960).
        end.knowing(facts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line that is handed to a person is the one that was typed, its reason whole and
    /// each look in it, and holds no yes.
    #[test]
    fn the_line_for_a_person_is_whole_and_holds_no_yes() {
        let line = Line { seal: "1.0.1.0.70.1", verdict: Verdict::Asked, reason: "It's red.\nMake it blue.", reads: vec!["0a".repeat(32), "1b".repeat(32)], yes: Some("x") };
        let typed = line.typed(&Settings::at_the_board("http://127.0.0.1:1"));
        assert_eq!(typed, format!("skep judge 1.0.1.0.70.1 --ask -m $'It\\'s red.\\012Make it blue.' --read={} --read={} --board http://127.0.0.1:1", "0a".repeat(32), "1b".repeat(32)));
    }
}
