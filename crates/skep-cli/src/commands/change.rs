//! `skep change new`, the thirty-fourth command, over `skep_client::change`: a change
//! of a project begun, in private (SOURCE-CLIENT-1139). `skep change mend` is the
//! module `mend`'s, `skep change show` the module `show`'s, and `skep change update` the
//! module `update`'s.
//!
//! **Hidden, where that is asked for.** `--hidden` begins a change that nobody else is
//! told of. By the design a line without it begins one that everybody sees from its
//! start, which this build cannot do: it is refused, the line with `--hidden` is
//! given, and nothing is made private unsaid. So is a line with `--for`.
//!
//! **Which project.** The one that `--tree` names; else the one whose folder the line
//! is typed in; else the one that `SKEP_TREE` names (`reading`). The change is over the
//! project's current state, whichever one a folder shows. The folder is not touched,
//! nor skep's record in it: `skep export --change` is what writes the change there, and
//! the answer gives that line (`into_the_folder`).
//!
//! **What its maker is told first** (CHANGE-SETS-1007, CHANGE-SETS-1361,
//! CODE-ORGANIZATION-1143): the title, the project and its state, the account that the
//! change will stand under; the changes that are open already, by title and address;
//! who can read it all the same; and how long hidden holds, which is until its seal and not
//! until it lands (CHANGE-SETS-1379). It is said on
//! stderr before anything is written.
//!
//! **The yes.** Where an account that is neither above nor beneath the maker's holds a
//! grant of the maker's whole account, it reads the title at once, so the start waits
//! for the word [`BEGIN`], typed at a terminal, or for the digest of what was said, by
//! `--yes=<digest>`. Off a terminal with neither it writes nothing and ends 3. Behind a
//! typed word all of it is read again, and said again where it is another by then.
//!
//! **What it prints.** On stdout `begun` and the address of the change; or with
//! `--json` one document. On stderr, behind it, what a person needs next: the line for
//! a first edit among it (`in_change`). A refusal
//! says that nothing was written, and ends 1 where it is the board's and 3 where it is
//! skep's. Where the last write got no answer and the look for it does not find it,
//! whether the change stands is said not to be known: exit 3.

use serde_json::{json, Value};
use skep_client::board::Token;
use skep_client::change::{self, Begun, NoPlan, NoTitle, Open, Plan, Stopped, TitleFault, Unwritten, MAX_TITLE_BYTES};
use skep_client::share::Grantee;
use skep_client::sheet::{shell_path, shell_word};
use skep_client::tree::read::{Found, Reader};

use super::reading::{a_tree, document_text, ended, inert, joined, named, prints, text_or_hex, At, On, Reading, Unread};
use super::mend::mends;
use super::share::confirm_by;
use super::show::shows;
use super::update::updates;
use super::{clipped, has_terminal, talk, Stop};
use crate::args::{CommandLine, Usage};
use crate::terminal::Terminal;

/// How the line is typed.
const FORM: &str = "skep change new --hidden -m <title>";

/// What a line that failed did not do.
const UNDONE: &str = "no change was begun";

/// What is said beneath a refusal before the first write.
const NOTHING: &str = "Nothing was written.";

/// The word a person types to begin a change that another account reads at once.
const BEGIN: &str = "begin";

/// What later builds do with a change, and this one does not.
const LATER: [&str; 4] = ["use", "list", "wait", "give-up"];

/// What can be done with a change, each by its line.
const CAN: &str = "What can be done with one: `skep change new --hidden -m <title>` begins it, `skep edit-text <path>` edits a file in it, `skep diff` shows what it did and `skep read-lines <path>` a file as it has it, `skep export` writes it into a folder, `skep change mend` shows what keeps it from being whole and settles it, `skep change update` moves it to the project's newest state, `skep seal -m <summary>` hands it in, and `skep change show <seal>` shows one that was handed in, by the address that `skep seal` gave, to whoever is to judge it. All but the first and the last take `--change <change>`, which can be left out in a folder of the change";

/// Begins a change, shows one (`show`), makes one whole (`mend`), or moves one (`update`).
///
/// # Errors
///
/// [`shows`]', [`mends`]' and [`updates`]'; a word behind an act that takes none, exit 2;
/// and of a start, in this order: a line that does not say what it must, exit 2; one that asks for
/// what this build cannot do; what [`Reading::of`] gives; no project named, and no key;
/// a project that is not there, that may not be read, that has no state, that is a look
/// or follows a branch; a yes that is owed; and what became of the writes.
pub fn change(c: &CommandLine) -> Result<(), Stop> {
    match (c.operand(), c.operands().get(1)) {
        (Some("show"), _) => shows(c),
        (Some(act), Some(other)) => Err(Usage(format!("`skep change {}` takes nothing behind it but its flags: `{}` is one too many", clipped(act), clipped(other))).into()),
        (Some("mend"), _) => ended(c, mends(c)),
        (Some("update"), _) => ended(c, updates(c)),
        _ => ended(c, begins(c)),
    }
}

fn begins(c: &CommandLine) -> Result<(), Unread> {
    let title = asked(c)?;
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let is_named = tree.is_some();
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    if !is_named {
        reading.is_no_seals_folder()?;
    }
    let tree = reading.tree(&format!("{FORM} --tree <tree>"))?;
    let _patiently = reading.board().patiently();
    let session = reading.signed_in()?;
    let whose = Whose { account: session.account(), principal: session.principal(), by_the_folder: by_the_folder(c, &reading, session.principal()) };
    let mut said = reading.said.clone();
    let made = makes(c, &reading, session.token(), &whose, &tree, title, &mut said);
    // One that the board did not close lapses by itself, and the change stands.
    let _ = session.close();
    made.map_err(|unread| unread.after(&said))
}

/// Returns the title of a line that asks for what this build does.
fn asked(c: &CommandLine) -> Result<&str, Unread> {
    match c.operand() {
        Some("new") => {}
        Some(act) if LATER.contains(&act) => return Err(refused(format!("`skep change {act}` is not built yet. {NOTHING} {CAN}."))),
        Some(other) => return Err(Usage(format!("{} is nothing that is done with a change. {CAN}", named(clipped(other).as_bytes()))).into()),
        None => return Err(Usage(format!("what is to be done is required. {CAN}")).into()),
    }
    if let Some(flag) = ["--change", "--keep", "--anew", "--as-of"].into_iter().find(|flag| c.value(flag).is_some()) {
        let of = if flag == "--change" { "names a change that stands already" } else { "belongs to `skep change mend`" };
        return Err(Usage(format!("`{flag}` {of}, and `skep change new` begins another change")).into());
    }
    let title = c.message().ok_or_else(|| Usage(format!("a title is required, by `-m`: `{FORM}`. It says what the change is for")))?;
    let title = change::title(title).map_err(|fault| {
        Usage(match fault {
            TitleFault::Empty => "-m: the title is empty: it says what the change is for".to_string(),
            TitleFault::Control => "-m: the title is one line, with no line end and no other control in it".to_string(),
            TitleFault::TooLong => format!("-m: the title is longer than {MAX_TITLE_BYTES} bytes, the most that one may be"),
        })
    })?;
    if c.value("--for").is_some() {
        return Err(refused(format!("a change that names the issue it is for is not built yet. {NOTHING} Without `--for` it can be begun: `{}`", hidden(c, title))));
    }
    if !c.switch("--hidden") {
        return Err(refused(format!("without `--hidden` a change is one that everybody sees from its start, with its title and its maker, and that is not built yet. {NOTHING} To begin one that nobody else is told of: `{}`", hidden(c, title))));
    }
    Ok(title)
}

/// Returns the line of `c` as this build takes it.
fn hidden(c: &CommandLine, title: &str) -> String {
    let word = |flag: &str| c.value(flag).map(|value| format!(" {flag} {}", shell_word(value)));
    let path = |flag: &str| c.path(flag).map(|path| format!(" {flag} {}", shell_path(&path)));
    let json = c.switch("--json").then(|| " --json".to_string());
    let behind = [word("--tree"), word("--board"), path("--dir"), path("--key"), word("--principal"), json];
    format!("skep change new --hidden -m {}{}", shell_word(title), behind.into_iter().flatten().collect::<String>())
}

/// Returns a refusal of skep's own, `said` a sentence of its own.
fn refused(said: String) -> Unread {
    Unread::refused(said)
}

/// Under whom a change is begun.
struct Whose<'s> {
    account: &'s str,
    principal: u64,
    /// Whether the folder's record alone says that it is this one.
    by_the_folder: bool,
}

/// Returns whether the record of the folder says who acts, and the line does not.
fn by_the_folder(c: &CommandLine, reading: &Reading, principal: u64) -> bool {
    let theirs = reading.inside.as_ref().and_then(|inside| inside.config.principal);
    theirs == Some(principal) && c.value("--principal").is_none() && c.value("--key").is_none()
}

fn makes(c: &CommandLine, reading: &Reading, token: &Token, whose: &Whose<'_>, tree: &str, title: &str, told: &mut Vec<String>) -> Result<(), Unread> {
    let about = json!({"tree": tree, "title": title});
    let nothing = NOTHING.to_string();
    let mut agreed: Option<String> = c.value("--yes").map(str::to_string);
    let mut asked = false;
    loop {
        let mut reader = Reader::new(reading.board(), Some(token));
        let planned = reading.found(&mut reader, tree, &At::Current).and_then(|found| {
            let plan = change::plan(reading.board(), token, &mut reader, whose.account, &found, title).map_err(|no| no_plan(reading, &reader, &found, no))?;
            Ok((found, plan))
        });
        let (found, plan) = planned.map_err(|unread| unread.also([&nothing]).knowing(about.clone()))?;
        let waits = !plan.read_at_once_by().is_empty();
        let digest = plan.digest();
        if !(asked && agreed.as_ref() == Some(&digest)) {
            if asked {
                tells(told, ["Since this was said something of it has changed. As it is now:".to_string()]);
            }
            tells(told, before(reading, &found, &plan, whose));
        }
        if waits && agreed.as_ref() != Some(&digest) {
            let facts = joined(about.clone(), json!({"digest": digest, "account": plan.account, "state": plan.state}));
            if agreed.is_some() && !asked {
                return Err(refused(format!("the digest of `--yes` is that of another statement, so something of it has changed: it is as is said above. {NOTHING} The yes to exactly that is `--yes={digest}`, on the same line.")).knowing(joined(facts, json!({"outcome": "restated"}))));
            }
            if !has_terminal() {
                return Err(refused(format!("another account would read the title at once, so this waits for a yes. {NOTHING} At a terminal it is the word `{BEGIN}`; elsewhere it is `--yes={digest}`, on the same line.")).knowing(facts));
            }
            confirm_by(&mut Terminal, &mut |line| talk(line), &format!("Type `{BEGIN}` to begin the change all the same, or `no` to begin none."), BEGIN, "change")?;
            (agreed, asked) = (Some(digest), true);
            continue;
        }
        let begun = change::begin(reading.board(), token, &reader, &plan).map_err(|stopped| stopped_at(reading, stopped).knowing(about.clone()))?;
        return tells_it(c, reading, &found, &plan, whose, &begun, told);
    }
}

/// Says `lines`, and keeps them for the document.
fn tells(told: &mut Vec<String>, lines: impl IntoIterator<Item = String>) {
    for line in lines {
        talk(&line);
        told.push(line);
    }
}

/// Returns why no change is begun on the project of `found`.
fn no_plan(reading: &Reading, reader: &Reader<'_>, found: &Found, no: NoPlan) -> Unread {
    let tree = &found.acted.tree.address;
    match no {
        NoPlan::Look => refused(format!("{tree} is a private look at a project: it is for reading, and no change is begun in it. One is begun in a published project; `skep trees{}` lists yours.", reading.settings.words())),
        NoPlan::Follows { branch } => refused(format!(
            "the project {tree} follows the branch {} of a git repository, by the record of its current state, so its files are git's to write, and a change that was begun here could never go into it. What changes such a project is a commit on that branch. Neither the act that brings a later commit in nor the one that ends the following is built yet, so nothing in this build changes this project.",
            named(&branch)
        )),
        NoPlan::Refused(refusal) => reading.refused(reader, refusal),
    }
}

// ── what is said ──────────────────────────────────────────────────────────

/// Returns what the maker is told before anything is written.
fn before(reading: &Reading, found: &Found, plan: &Plan, whose: &Whose<'_>) -> Vec<String> {
    let Plan { account, .. } = plan;
    let named_so = plan.label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)));
    let mut said = vec![
        "A hidden change is to be begun:".to_string(),
        format!("  title:    {}", inert(plan.title.as_bytes()).0),
        format!("  project:  {named_so}{}, over its current state, {}", plan.tree, plan.state),
        format!("  board:    {}", reading.board().dialed()),
        format!("  account:  {account}, principal {}, whose name the change bears{}", whose.principal, if whose.by_the_folder { ": the record of this folder says so, and `--principal` names another" } else { "" }),
    ];
    if let Some(owner) = &plan.hired_by {
        said.push(format!("{account} is the account of an agent that {owner} hired, and not {owner} itself."));
    } else if let Some(owner) = &plan.space_of {
        said.push(format!("{account} is no account of a person's own: it is the space that {owner} keeps for its agents."));
    }
    said.extend(reading.beside_a_change(found));
    said.extend(opened(plan));
    said.extend(readers(plan));
    said.push("How long hidden holds: until you hand the change in, by `skep seal`, which shows you first what that makes public and waits for your yes. From then on everybody can read it, its title and all that it does, for good, until it lands and also where it never does: so a change that closes a hole is public while the project still has the hole. This build lands no change, so none is put into the project yet.".to_string());
    said
}

/// Says which changes the maker has open on the project.
fn opened(plan: &Plan) -> Vec<String> {
    let Plan { open, account, left_out, .. } = plan;
    if open.is_empty() {
        return Vec::new();
    }
    let (count, them) = if open.len() == 1 { ("one change".to_string(), "it") } else { (format!("{} changes", open.len()), "them") };
    let mut said = vec![format!("{account} has {count} open on this project already. The new one is another, and holds nothing of {them}:")];
    said.extend(open.iter().map(|Open { address, title }| match title {
        Ok(title) if left_out.contains(address) => format!("  {address}  {}  (NOT whole: a move left something out of it, which `skep change mend --change {address}` shows)", inert(title).0),
        Ok(title) => format!("  {address}  {}", inert(title).0),
        Err(NoTitle::Unknown(fault)) => format!("  {address}  is not read by this build, which writes nothing in it: {fault}. A build of skep that knows this can go on with it."),
        Err(NoTitle::NotThere { address: at }) => format!("  {address}  has no title that can be read: its document says that it stands at {at}"),
    }));
    said
}

/// Says who can read a hidden change all the same (CHANGE-SETS-1361).
fn readers(plan: &Plan) -> Vec<String> {
    let Plan { account, above, .. } = plan;
    let above = if above.is_empty() { "no account stands above it".to_string() } else { format!("above it {}", above.join(" and ")) };
    let runs = if plan.trusts_its_machine { "whoever runs this board; and anything that runs on the machine that the board is on, since the board trusts that machine" } else { "and whoever runs this board" };
    let mut said = vec![format!(
        "Who can read the title, and all that is put into the change later: whoever holds {account}; each account above and beneath it ({above}; beneath it every agent that it hired, and an account that it gave away too); {runs}."
    )];
    if !plan.readers.is_empty() {
        let names = plan.readers.iter().map(|reader| match reader {
            Grantee::Account(reader) => format!("the account {reader}"),
            Grantee::Privashed => "every account on this board".to_string(),
        });
        let names = names.collect::<Vec<_>>().join(", ");
        said.push(format!("And by a share of the whole account {account}: {names}. What was read is not taken back by ending the share."));
    }
    said.push("Nobody else can. A change that an agent begins under an account of its own is read by none of the other agents. Everyone can count the private documents of an account and tell about when each was made, and learns nothing of what they say.".to_string());
    said
}

/// Returns what is said once the change stands.
fn after(reading: &Reading, plan: &Plan, begun: &Begun) -> Vec<String> {
    let Plan { tree, state, .. } = plan;
    let mut said = vec![
        format!("The change {} is begun, over the state {state} of {tree}. That address names it to every command that works in it: keep it. `skep change new` names it too, before it begins another.", begun.address),
        format!("To edit a file of the project in it: `skep edit-text <path> --change {}{} --old <words> --new <words>{}`", begun.address, if reading.inside.is_some() { String::new() } else { format!(" --tree {tree}") }, reading.settings.words()),
        format!("To see what it did so far: `skep diff --change {}{}`", begun.address, reading.settings.words()),
        format!("The files that it is over: `skep list-tree {tree} --at {state}{}`", reading.settings.words()),
    ];
    if let Some(inside) = &reading.inside {
        said.push("This folder is not in the change: its files and its record are as they were.".to_string());
        said.push(match (into_the_folder(reading, begun), inside.config.in_change()) {
            (Some(line), _) => format!("What comes next is to write the change into this folder, to build and to test it: `{line}`. From then on the folder shows the change over {state}, and an edit that was made there by hand is kept."),
            (None, held) => {
                let why = held.map_or_else(|| "No export writes into this folder".to_string(), |held| format!("It is in the change {held}, and a folder is in one change"));
                format!("{why}. To build and to test the change, write the project into a new folder, `skep export {tree} <a new folder>{settings}`, and then type `{}` in that one.", writes_it(reading, begun), settings = reading.settings.words())
            }
        });
    }
    said
}

/// Returns the line that brings the folder that it is typed in into the change.
fn writes_it(reading: &Reading, begun: &Begun) -> String {
    format!("skep export --change {}{}", begun.address, reading.settings.words())
}

/// Returns that line where the folder that this one was typed in takes it: an export
/// writes there, and it is in no change yet.
fn into_the_folder(reading: &Reading, begun: &Begun) -> Option<String> {
    let config = &reading.inside.as_ref()?.config;
    let takes_it = config.in_change().is_none() && config.sealed.is_none() && (config.base.is_some() || config.going.is_some());
    takes_it.then(|| writes_it(reading, begun))
}

/// Tells a change that was begun.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it: the change stands all the same,
/// and that is said.
fn tells_it(c: &CommandLine, reading: &Reading, found: &Found, plan: &Plan, whose: &Whose<'_>, begun: &Begun, told: &[String]) -> Result<(), Unread> {
    let said = after(reading, plan, begun);
    let text = if c.switch("--json") {
        let all: Vec<&String> = told.iter().chain(&said).collect();
        let open: Vec<Value> = plan
            .open
            .iter()
            .map(|Open { address, title }| match title {
                Ok(title) => Value::Object([("change".to_string(), json!(address)), text_or_hex("title", title)].into_iter().collect()),
                Err(NoTitle::Unknown(fault)) => json!({"change": address, "title": null, "unknown": fault.to_string()}),
                Err(NoTitle::NotThere { address: at }) => json!({"change": address, "title": null, "no_words_at": at}),
            })
            .collect();
        let shows = reading.inside.as_ref().and_then(|inside| inside.config.base.as_ref());
        document_text(&json!({
            "change": begun.address,
            "title": plan.title,
            "hidden": true,
            "tree": plan.tree,
            "state": {"address": plan.state, "position": found.state.at()},
            "account": plan.account,
            "principal": whose.principal,
            "words_in": begun.staging,
            "open_before": open,
            "shared_with": plan.readers.iter().map(Grantee::text).collect::<Vec<_>>(),
            "folder_shows": shows.map(|base| &base.snapshot),
            "folder_in_the_change": false,
            "next": into_the_folder(reading, begun).map(|command| json!({"command": command, "same": false})),
            "outcome": "begun",
            "ending": "done",
            "said": all,
        }))
    } else {
        format!("begun {}\n", begun.address)
    };
    prints(&text).map_err(|_| Unread::in_part(format!("the change {} is begun, but whoever reads this output took no more of it.", begun.address)))?;
    said.iter().for_each(talk);
    Ok(())
}

/// Returns how a start ends that began no change, or of which that is not known.
fn stopped_at(reading: &Reading, stopped: Stopped) -> Unread {
    let Stopped { why, may_stand, left } = stopped;
    if let Some(address) = may_stand {
        let why = if let Unwritten::Unknown(why) = why { why } else { "no answer came".to_string() };
        return Unread::not_known(format!(
            "whether the change is begun is not known: no answer came to the last write ({why}), and it was not found by a look for it. Its address would be {address}. Where it stands, the same line names it before it begins another."
        ))
        .knowing(json!({"change": address, "outcome": "not_known"}));
    }
    let stands = if matches!(why, Unwritten::Unknown(_)) { "What that write may have left is private, is listed nowhere and leads nowhere" } else if left { "What was written before is private, is listed nowhere and leads nowhere" } else { "Nothing was written" };
    let again = format!("{UNDONE}. {stands}. The same line can be typed again.");
    match why {
        Unwritten::Refused(rejection, _) => Unread::by_the_board(format!("the board refused a write ({}{}): {again}", named(rejection.code().as_bytes()), rejection.detail().map(|detail| format!(", {}", named(clipped(detail).as_bytes()))).unwrap_or_default())),
        Unwritten::SessionEnded => refused(format!("the board ended the session meanwhile: {again}")),
        Unwritten::Unknown(why) => Unread::not_known(format!("no answer came to a write ({why}): {again}")),
        Unwritten::Failed(halt) => reading.no_answer(halt).also([&again]),
    }
}
