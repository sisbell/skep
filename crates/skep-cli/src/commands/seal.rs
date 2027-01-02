//! `skep seal`, the thirty-fifth command, over `skep_client::change::foreseen` and
//! `skep_client::change::sealing`: a change handed in, whole and for good, once its maker
//! has said yes to what that makes public (SOURCE-CLIENT-1144).
//!
//! **Which change.** The one that `--change` names, and else the one of the folder that
//! the line is typed in, by the rules of `in_change`. It is the caller's own: its maker
//! alone hands a change in.
//!
//! **The statement comes first** (`statement`). With `--dry-run` it is all there is, on
//! stdout, and nothing is written.
//!
//! **The yes** is given to that very statement (SOURCE-CLIENT-1291): by the word
//! [`SEAL`], typed at a terminal behind it, or by `--yes=<digest>`, which names it. Off a
//! terminal with neither the statement is the answer, on stdout, and the line ends 3. A
//! digest that is another statement's ends 3 too, with the statement as it is now. One that
//! fits has the statement said once more, on stderr, ahead of the first write
//! (CLIENT-2978): whoever types the line need not have seen it. Behind a
//! typed word all of it is read again, and where it is another by then it is said anew and
//! asked anew, with what of it has changed (SOURCE-CLIENT-1293). The statement tells of each
//! word on the last seal too, and none of those makes it another (CHANGE-SETS-1364): what came
//! meanwhile is told once the seal stands (`meanwhile`, CHANGE-SETS-1529).
//!
//! **The same line again** (CHANGE-SETS-1029). A `--yes` whose seal went out finds that
//! seal, asks for nothing and says what was edited since, also where that edit was itself
//! stopped. A change of which the last seal says all, its summary among it, is handed in no
//! second time (CHANGE-SETS-1195): also where that seal is an older build's, whose form has no
//! room for all that this one's has. That is said of it.
//!
//! **What it prints** once the change is handed in is `sealed` and the address of the seal,
//! which is a version of the change's edition (SOURCE-CLIENT-1722); where a seal stood
//! already, `stands` and its address; or with `--json` one document. On stderr stands what
//! is public now, what is not in the seal, and what comes next.
//!
//! **What it would refuse is refused**, exit 3, by its cause, before anything is asked. A
//! secret is told with the statement, by its kind and its place and never by its words.
//!
//! **A word that counts is heeded, and no other** (`judges`, CHANGE-SETS-1225). While a no
//! holds, of a judge on the last seal or of the person whose project it is on any, nothing is
//! handed in: whose no it is is named, with the two ways out. Where such an account asks for
//! another seal in the place of the last one, the change goes out again though nothing was
//! edited, and the statement says why (CHANGE-SETS-1195). Where such a word cannot be read
//! nothing goes out. A no is looked for again just before the seal is published, whatever was
//! read before.
//!
//! **New and gone files** are handed in with the rest, each named as what it is. No build shows,
//! judges or lands such a change yet: that stands with what speaks against a seal now
//! (CHANGE-SETS-1194), and no answer sends anybody to a line that would stop at it.
//!
//! **What the folder holds refuses nothing** (`folder`, CHANGE-SETS-1022), and neither does a later
//! state of the project: both are said before, and again in the answer, since either can
//! have come between.
//!
//! **Where it is not known whether the change is handed in** the line says so and ends 3,
//! also where the board has halted. It never says of what may be public that it is not.
//!
//! **What this build cannot do is named by no command**: it says that it cannot give a
//! change up or land one, and gives no line for it. A change that is behind its project is
//! moved by `skep change update`, which is named.

use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::foreseen::{foresee, made_by, summary, Altered, Asked, Foreseen, Is, NotForeseen, SummaryFault, MAX_SUMMARY_BYTES};
use skep_client::change::judges::PATH;
use skep_client::change::sealed::Sealed;
use skep_client::change::sealing::{hand_in, names_the_edition, By, Step, Stopped, Why};
use skep_client::change::standing::{Before, InProject, NotRead, Spoken};
use skep_client::change::{self, NoTitle, Unwritten};
use skep_client::leak_gate::OwnSecrets;
use skep_client::sign::Signer;
use skep_client::tree::read::Reader;

use super::in_change::{asked, find, none, of_the_folder, In};
use super::reading::{a_tree, ended, named, On, Reading, Unread};
use super::share::{confirm_by, PUT_FIRST};
use super::{clipped, has_terminal, store_of, talk, Stop};
use crate::args::{built_from, CommandLine, Usage};
use crate::terminal::Terminal;

mod answer;
mod folder;
mod judges;
mod meanwhile;
pub(super) mod statement;

use folder::folder_of;
use statement::{prints_it, says_it, Owed};

/// How the line is typed.
const FORM: &str = "skep seal -m <summary>";

/// What a line that failed did not do.
const UNDONE: &str = "the change was not handed in";
const UNTOLD: &str = "what a seal would make public was not told";

/// What is said beneath each refusal ahead of the first write.
const NOTHING: &str = "Nothing was written.";

/// The word that a person types to hand a change in.
const SEAL: &str = "seal";

/// Hands a change in, or says what that would make public.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; no change named, exit 2, and no key; a change of another account; what [`find`]
/// gives; one that is not whole; what [`foresee`] refuses; a statement that the check for
/// secrets stops, which is printed all the same; a yes that is owed; and what [`hand_in`]
/// comes to.
pub fn seal(c: &CommandLine) -> Result<(), Stop> {
    ended(c, seals(c))
}

fn seals(c: &CommandLine) -> Result<(), Unread> {
    let summary = summary_of(c)?;
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let change = asked(c)?;
    let reading = Reading::of(c, On::Project(tree), if c.is_a_dry_run() { UNTOLD } else { UNDONE })?;
    let change = change.map_or_else(|| of_the_folder(&reading), |change| Ok(Some(change)))?.ok_or_else(|| none(&reading, "what is sealed is one"))?;
    let _patiently = reading.board().patiently();
    let (session, signer) = reading.signed_in_with_its_key()?;
    let own = store_of(c)?.own_secrets();
    let run = Run { c, reading: &reading, signer, token: session.token(), account: session.account(), principal: session.principal(), change: &change, summary, own };
    let made = run.goes();
    // One that the board did not close lapses by itself.
    let _ = session.close();
    made.map_err(|unread| unread.knowing(json!({"change": change})).after(&reading.said))
}

/// Returns the summary of the line.
fn summary_of(c: &CommandLine) -> Result<&str, Usage> {
    let text = c.message().ok_or_else(|| Usage(format!("a summary is required, by `-m`: `{FORM}`. It says to everybody what the change does")))?;
    summary(text).map_err(|fault| {
        Usage(match fault {
            SummaryFault::Empty => "-m: the summary is empty: it says to everybody what the change does".to_string(),
            SummaryFault::Control => "-m: the summary holds a control that is neither a line end nor a tab".to_string(),
            SummaryFault::TooLong => format!("-m: the summary is longer than {MAX_SUMMARY_BYTES} bytes, the most that one may be"),
        })
    })
}

/// One line at work.
struct Run<'r> {
    c: &'r CommandLine,
    reading: &'r Reading,
    signer: Arc<dyn Signer>,
    token: &'r skep_client::board::Token,
    account: &'r str,
    principal: u64,
    change: &'r str,
    summary: &'r str,
    own: OwnSecrets,
}

impl Run<'_> {
    fn by(&self) -> By<'_> {
        By { board: self.reading.board(), token: self.token, account: self.account, signer: &*self.signer }
    }

    fn goes(&self) -> Result<(), Unread> {
        let (reading, change, account) = (self.reading, self.change, self.account);
        let nothing = [NOTHING.to_string()];
        let whose = account_of(change).unwrap_or_default();
        if whose != account {
            return Err(Unread::refused(format!("{change} is no change of yours: it stands under the account {whose}, and this line is typed as {account}. A change is its maker's to hand in, and nobody else's. {NOTHING}")));
        }
        let mut agreed = self.c.value("--yes").map(str::to_string);
        if let Some(yes) = &agreed {
            if let Some((sealed, is_newest)) = self.gone_out(yes)? {
                return answer::stands(self, &sealed, is_newest, true);
            }
        }
        // The statement that was read at the terminal, with what was said of the last seal then.
        let mut stated: Option<(Foreseen, Option<Spoken>)> = None;
        loop {
            // Ahead of the reads of the statement: what comes as they are made is told twice, and
            // never not at all.
            let spoken = if agreed.is_none() && !self.c.is_a_dry_run() && has_terminal() { meanwhile::ahead(self) } else { None };
            let mut reader = Reader::new(reading.board(), Some(self.token));
            let (within, before, foreseen) = self.looks(&mut reader).map_err(|unread| unread.also(&nothing))?;
            // One that is asked for again goes out also where it says the same.
            if let Some(prior) = foreseen.prior.as_ref().filter(|prior| prior.says_the_same && before.asked.is_empty()) {
                let sealed = skep_client::change::sealed::read(&reader, &prior.version).map_err(|refusal| reading.refused(&reader, refusal))?;
                let sealed = sealed.map_err(|_| Unread::refused(format!("the seal {} did not read. {NOTHING}", prior.version)))?;
                return answer::stands(self, &sealed, true, false);
            }
            let folder = folder_of(self, &within, &foreseen);
            let shown = says_it(self, &within, &before, &foreseen, &folder);
            let Some(digest) = foreseen.digest.clone() else {
                prints_it(self.c, reading, &shown, Owed::Refused)?;
                return Err(Unread::in_part(format!("a seal would refuse the change {change}: the check for secrets stops it, as the statement says. {NOTHING}")));
            };
            if self.c.is_a_dry_run() {
                return prints_it(self.c, reading, &shown, Owed::Nothing);
            }
            if agreed.as_ref() != Some(&digest) {
                if agreed.is_some() && stated.is_none() {
                    prints_it(self.c, reading, &shown, Owed::Restated)?;
                    return Err(Unread::in_part(format!("the digest of `--yes` is that of another statement, so something of it has changed: it is as is said above. {NOTHING} The yes to exactly that is `--yes={digest}`, on the same line. {PUT_FIRST}")));
                }
                if !has_terminal() {
                    prints_it(self.c, reading, &shown, Owed::Yes)?;
                    return Err(Unread::in_part(format!("this makes the change public for good, so it waits for a yes to what is said above. {NOTHING} {PUT_FIRST} At a terminal, answer the question with the word `{SEAL}`; elsewhere, give `--yes={digest}`, on the same line.")));
                }
                // Said of what was read again behind the word.
                let spoken = match &stated {
                    Some((last, spoken)) => {
                        talk("Since this was said something of it has changed, so nothing was handed in. What has changed:");
                        self.altered(&foreseen, last).iter().for_each(talk);
                        talk("As it is now:");
                        spoken.clone()
                    }
                    None => spoken,
                };
                let shown_now = within.words.as_ref().ok().and_then(Option::as_ref);
                let spoken = spoken.map(|spoken| shown_now.iter().fold(spoken, |spoken, shown| spoken.and_shown(shown)));
                shown.lines().iter().for_each(talk);
                confirm_by(&mut Terminal, &mut |line| talk(line), &format!("Type `{SEAL}` to hand the change in, for good, or `no` to leave it private."), SEAL, "seal")?;
                (agreed, stated) = (Some(digest), Some((foreseen, spoken)));
                continue;
            }
            // It is said on the run that goes on to the act, whoever saw it before
            // (CLIENT-2978).
            if stated.is_none() {
                shown.on_the_act().iter().for_each(talk);
            }
            let handed_in = hand_in(&self.by(), &mut reader, &within.kept, &foreseen).map_err(|stopped| self.stopped(&reader, stopped))?;
            return answer::handed_in(self, &within, &before, &foreseen, &handed_in, stated.as_ref().and_then(|(_, spoken)| spoken.as_ref()));
        }
    }

    /// Returns what of the statement `now` is another than in `then`, a line each.
    fn altered(&self, now: &Foreseen, then: &Foreseen) -> Vec<String> {
        let typed = |path: &str| if now.is_unspelled(path) || then.is_unspelled(path) { folder::UNSPELLED.to_string() } else { named(self.reading.typed(path).as_bytes()) };
        let done = |is: Is| match is {
            Is::Edited => "changed",
            Is::New => "brought in",
            Is::Gone => "taken out",
        };
        let one = |altered: &Altered| match altered {
            Altered::Prior(_, Some(now)) => format!("the change was handed in meanwhile, by the seal {now}: a further seal would end that one"),
            Altered::Prior(Some(then), None) => format!("the last seal, {then}, is found no more"),
            Altered::Prior(None, None) => "which seal this one would end".to_string(),
            Altered::Landed(InProject::Since(since)) => format!("the last seal has landed: the change, as it was then, is in the project by the state {}", since.state),
            Altered::Landed(_) => "whether the last seal has landed is not known by now".to_string(),
            Altered::State(state) => format!("the change was moved: it is over the state {state} now"),
            Altered::Title => "the title is another".to_string(),
            Altered::Comes(path, is) => format!("{} is {} now, and was not", typed(path), done(*is)),
            Altered::Goes(path, is) => format!("{} is {} no more", typed(path), done(*is)),
            Altered::File(path) => format!("{} is changed otherwise than it was", typed(path)),
        };
        let mut said: Vec<String> = now.altered_since(then).iter().map(|altered| format!("  - {}.", one(altered))).collect();
        if said.is_empty() {
            said.push("  - Every file reads as it did, and which words of them would go out as new ones, or are told as imported, is another.".to_string());
        }
        said
    }

    /// Finds the seal that the yes `yes` was given to, where it went out; and has the
    /// change's document name its edition, where a stopped run could not.
    fn gone_out(&self, yes: &str) -> Result<Option<(Sealed, bool)>, Unread> {
        let reading = self.reading;
        let reader = Reader::new(reading.board(), Some(self.token));
        // What is wrong with the change is said behind this, by whoever looks for it.
        let Ok(kept) = change::read(&reader, self.change) else { return Ok(None) };
        match made_by(reading.board(), self.account, &reader, &kept, yes) {
            Ok(found) => Ok(found),
            Err(NotForeseen::Refused(refusal)) => Err(reading.refused(&reader, refusal)),
            Err(_) => Ok(None),
        }
    }

    /// Has the change's document name `edition`; why it does not, where that is so.
    fn names(&self, edition: &str) -> Option<String> {
        let reader = Reader::new(self.reading.board(), Some(self.token));
        names_the_edition(&self.by(), &reader, self.change, edition).err()
    }

    /// Finds the change and reads what its seal would make public.
    fn looks(&self, reader: &mut Reader<'_>) -> Result<(In, Before, Foreseen), Unread> {
        let reading = self.reading;
        let within = find(reading, reader, self.account, self.change, true)?;
        let not_whole = within.not_whole(reading);
        if !not_whole.is_empty() {
            return Err(Unread::refused(format!("a seal takes no change that is not whole, since a part of it would then go out as all of it. {}", not_whole.join(" "))));
        }
        let before = judges::before(self, reader, &within)?;
        let current = within.later.as_ref().unwrap_or(&within.found).acted.snapshot.clone();
        let asked = Asked { board: reading.board(), token: self.token, account: self.account, kept: &within.kept, found: &within.found, current: &current, summary: self.summary, own: &self.own, commit: built_from() };
        let foreseen = foresee(&asked, reader).map_err(|no| not_foreseen(reading, reader, &within, no))?;
        Ok((within, before, foreseen))
    }

    /// Returns how a line ends whose change is not known to be handed in.
    fn stopped(&self, reader: &Reader<'_>, stopped: Stopped) -> Unread {
        let may_stand = stopped.may_stand();
        let Stopped { why, step, links } = stopped;
        let change = self.change;
        // What is public though the change is not.
        let page = match (&links, step) {
            (Some(links), Step::LeadingToLinks) if may_stand => format!(" The public page {links} of yours stands, with no words in it. It was to keep your links for this project, and whether a link leads to it from the project is not known; where none does it is used for nothing."),
            (Some(links), Step::LeadingToLinks) => format!(" The public page {links} of yours stands, with no words in it. It was to keep your links for this project, and nothing leads to it, so it is used for nothing."),
            (Some(links), _) => format!(" Your public document of links for this project was made, {links}: it has no words, and the next seal uses it."),
            (None, Step::Links) if may_stand => " An empty public page of yours, which was to keep your links for this project, may stand; nothing leads to it, so it is used for nothing.".to_string(),
            _ => String::new(),
        };
        let is_private = format!("Nothing of the change {change} is public by this.{page}");
        let again = "The same line can be typed again.";
        let facts = json!({"links": links, "links_made": links.is_some()});
        let end = match why {
            Why::Differs(path) => Unread::refused(format!("the change {change} was not handed in: laid over the state beneath, what its seal would say does not give {} as the change has it. That is a fault of skep's own, and nothing that you typed. {is_private}", named(self.reading.typed(&path).as_bytes()))).knowing(json!({"is": "differs", "path": path})),
            Why::Secret(stopped) => {
                let each: Vec<String> = stopped.matches.iter().map(|one| format!("  {one}")).chain(stopped.unjudged.iter().map(|one| format!("  not judged — {one}"))).collect();
                Unread::refused(format!("the change {change} was not handed in: what looks like a secret in it was let pass by a line of its owner's, and by now none lets it pass. {is_private}")).also(&each).knowing(json!({"is": "secret", "outcome": "secret"}))
            }
            Why::Newer(Some(newer)) => Unread::refused(format!("the change {change} was not handed in by this line: another program handed it in meanwhile, by the seal {newer}, and the yes was given with no word of that one. {is_private} The same line without `--yes` shows what a further seal would do.")).knowing(json!({"is": "newer_seal", "seal": newer, "outcome": "restated"})),
            Why::Newer(None) => Unread::refused(format!("the change {change} was not handed in: the board says that some of its words were published before, or that a newer version stands, and no seal of the change was found. {is_private} {again}")).knowing(json!({"is": "published_before"})),
            // Said as where it was met ahead of the statement; what stands by this is said behind.
            Why::Declined(no) => judges::declined(self, &no).also(&[format!("It was met at the last look, just before the seal would have been published. {is_private}")]),
            Why::NotLooked(NotRead::Unknown { by, seal, why }) => judges::not_known(self, &by, &seal, &why).also(&[is_private]),
            Why::NotLooked(NotRead::Refused(refusal)) => Unread::refused(format!("the change {change} was not handed in: whether somebody whose word counts has said no to it meanwhile could not be read, just before the seal would have been published ({refusal}), and nothing goes out past a no. {is_private} {again}")).knowing(json!({"is": "no_not_looked_for"})),
            Why::Landed(is_in) => {
                let (what, state) = match &is_in {
                    InProject::Since(since) => (format!("the last seal has landed meanwhile, and made the state {} of the project", since.state), Some(since.state.clone())),
                    _ => ("whether the last seal has landed is not known by now".to_string(), None),
                };
                Unread::refused(format!("the change {change} was not handed in: {what}, and the yes was given to end that seal, with no word of it. {is_private} The same line without `--yes` shows what a further seal would do now.")).knowing(json!({"is": "last_seal_landed", "state": state, "outcome": "restated"}))
            }
            Why::NotSigned(why) => Unread::refused(format!("the change {change} was not handed in: {why}. {is_private}")),
            Why::Failed(refusal) => self.reading.refused(reader, refusal).also(&[is_private]),
            Why::Unwritten(Unwritten::Unknown(why)) if step == Step::Seal => Unread::not_known(format!("whether the change {change} is handed in is not known: no answer says it ({why}), and it was not found by a look for it.{page} It can stand by now, public for good, or come to stand once the board goes on. The same line, typed again with the same yes, finds the seal where it stands, and else hands the change in: never twice.")).knowing(json!({"outcome": "not_known"})),
            Why::Unwritten(Unwritten::Unknown(why)) => {
                let what = match step {
                    Step::Links => "whether an empty public page was made is not known",
                    Step::LeadingToLinks => "whether the link to your document of links was written is not known",
                    _ => "whether the summary was typed into your private draft is not known",
                };
                Unread::not_known(format!("the change {change} was not handed in by this, and {what}: no answer says it ({why}). No word of the change has become public by this.{page} {again}")).knowing(json!({"outcome": "not_known"}))
            }
            Why::Unwritten(Unwritten::Refused(rejection, _)) => {
                let detail = rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default();
                Unread::by_the_board(format!("the change {change} was not handed in: the board refused a write ({}{detail}). {is_private} {again}", named(rejection.code().as_bytes())))
            }
            Why::Unwritten(Unwritten::SessionEnded) => Unread::refused(format!("the change {change} was not handed in: the board ended the session meanwhile. {is_private} {again}")),
            Why::Unwritten(Unwritten::Failed(halt)) => self.reading.no_answer(halt).also(&[is_private]),
        };
        end.knowing(facts)
    }
}

/// Returns why a seal would refuse the change.
fn not_foreseen(reading: &Reading, reader: &Reader<'_>, within: &In, no: NotForeseen) -> Unread {
    let change = within.change();
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let refused = |said: String, is: Value| Unread::refused(said).knowing(is);
    match no {
        NotForeseen::Follows { branch } => refused(
            format!("a seal would refuse the change {change}: its project {} has come to follow the branch {} of a git repository, by the record of its current state, so the project's files are git's to write, and no change made in skep can go into it while that is so.", within.tree(), named(&branch)),
            json!({"is": "follows_a_branch", "branch": String::from_utf8_lossy(&branch)}),
        ),
        NotForeseen::Nothing { as_beneath, sealed } => {
            let why = match as_beneath.as_slice() {
                [] => "it edits no file, brings none in and takes none out".to_string(),
                files => format!("each file that was edited in it reads as the state beneath has it, {}", files.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", ")),
            };
            let first = within.line(reading, "edit-text", "<path>", " --old <words> --new <words>");
            // What was handed in before is ended by a newer seal alone.
            let stands = sealed.as_ref().map(|sealed| format!(" Its last seal, {sealed}, stands all the same: it is public, says what it said, and can still be judged and landed. Only whoever judges or lands the change can keep it out.")).unwrap_or_default();
            refused(format!("a seal would refuse the change {change}, since there is nothing in it: {why}.{stands} A file is edited in it by `{first}`"), json!({"is": "nothing_in_it", "as_beneath": as_beneath, "seal": sealed}))
        }
        NotForeseen::Edition { address, met } => refused(
            format!("a seal would refuse the change {change}, since what was published of it before, {address}, is not read by this build of skep: {met}. So it cannot say what a further seal would end. A build that knows this can go on with it."),
            json!({"is": "edition_not_read", "edition": address}),
        ),
        NotForeseen::PublicElsewhere(page) => refused(
            format!("a seal would refuse the change {change}: its title is public already, on the page {page}, which is none that a seal made, and no word goes out twice from the draft that it was typed in. What can be done is to begin another change by `skep change new`, and to make the edits there."),
            json!({"is": "title_is_public", "page": page}),
        ),
        NotForeseen::NotRead(files) => {
            let each: Vec<String> = files.iter().map(|(path, met)| format!("{}: {met}", typed(path))).collect();
            refused(format!("a seal would refuse the change {change}, since it holds what this build of skep does not read, so it cannot show all that would go out. {}.", each.join("; ")), json!({"is": "not_read", "files": files.iter().map(|(path, met)| json!({"path": path, "met": met})).collect::<Vec<_>>()}))
        }
        NotForeseen::Quotes(files) => {
            let each: Vec<String> = files.iter().map(|(path, document)| format!("{} holds words of {document}", typed(path))).collect();
            refused(
                format!("a seal would refuse the change {change}, since it would put out words of a document that is not public, and this build cannot ask what is to become of those: {}. Take them out of the file by `skep edit-text`, and type them anew where they are to stay.", each.join("; ")),
                json!({"is": "quotes_what_is_private", "files": files.iter().map(|(path, document)| json!({"path": path, "document": document})).collect::<Vec<_>>()}),
            )
        }
        NotForeseen::Record(met) => refused(
            format!("a seal would refuse the change {change}, since it would put a record of who judges the project in place that cannot be read whole: {met}. By such a one nobody could let a change in, and nobody could be told whom it names. What can be done is to mend the file `{PATH}` in the change, by `{}`.", within.line(reading, "edit-text", PATH, " --old <words> --new <words>")),
            json!({"is": "record_of_the_judges_not_read", "met": met}),
        ),
        NotForeseen::TooMuch { what, holds, takes } => refused(format!("a seal would refuse the change {change}, since it needs more than one publication, and a seal in several is not built yet: it has {holds} {what}, and one publication takes {takes}. What can be done is to make the change in parts, each a change of its own."), json!({"is": "needs_several_publications", "holds": holds, "takes": takes})),
        NotForeseen::Title(NoTitle::Unknown(fault)) => refused(format!("the title of the change {change} is not one that this build reads: {fault}."), json!({"is": "no_title"})),
        NotForeseen::Title(NoTitle::NotThere { address }) => refused(format!("a seal would refuse the change {change}, since its title is gone: its document says that it stands at {address}, and the board has no words there."), json!({"is": "no_title"})),
        NotForeseen::LeftOut => refused(format!("a seal takes no change that is not whole, and a move left something out of the change {change}. `{}` shows it, and how it is settled.", within.line(reading, "change mend", "", "")), json!({"is": "not_whole"})),
        NotForeseen::Moved => refused(format!("the change {change} was edited while it was read, so nothing is told of it. The same line can be typed again."), json!({"is": "moved"})),
        NotForeseen::Refused(refusal) => reading.refused(reader, refusal),
    }
}
