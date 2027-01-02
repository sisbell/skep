//! `skep land <seal>`, the thirty-ninth command, over `skep_client::landing`: a sealed and
//! accepted change made the next state of its project, by one commit that is public for good;
//! and with `--dry-run` what that would write, or why it cannot be (SOURCE-CLIENT-1146).
//!
//! **Which change.** The line names the seal by its version's address. The address of the
//! change's page is refused with the newest seal's (SOURCE-CLIENT-1722).
//!
//! **A change that is in the project already** is told as that, by the landing that brought it
//! in, whatever has landed since: nothing is written, and the line ends 0 (CHANGE-SETS-1168).
//! What came between that landing's last look and its commit is said beside it
//! (CHANGE-SETS-1303).
//!
//! **The act.** Where the first look finds nothing in the way, one line says what is about to be
//! done, and that it asks for no yes (CHANGE-SETS-1321, CHANGE-SETS-1322); behind it stand what
//! was said of an earlier seal and not taken back, each key that was retired since it signed
//! what the landing rests on (CHANGE-SETS-1514), and what was not looked for
//! (CHANGE-SETS-1498). All that is said so far stands on stderr. Then the library looks once
//! more, asks the board, signs and sends. How it ended the module `ended` says: `landed` and the
//! new state's address on stdout, and the rest on stderr.
//!
//! **With `--dry-run` nothing is written.** Where it would land the first line of the answer, on
//! stdout, says which change, by its title and its maker. Behind it stand each file and each link
//! that would be written, the record word for word, how the text beneath each file was held
//! (CHANGE-SETS-1490), and last what was not looked for, the board's own word among it
//! (CHANGE-SETS-1387, CHANGE-SETS-1498).
//!
//! **Where it does not land,** or would not, the line ends 3, and every cause is told, with whose
//! act mends it, and whose turn it is (CHANGE-SETS-1094, CHANGE-SETS-1167). The causes are in the
//! words of `show` and `judge` (CHANGE-SETS-1404), by the same read. Its first words are "not yet"
//! where the change can land as it is sealed once something else has happened
//! (CHANGE-SETS-1166), and else "refused".
//!
//! **Whoever does not own the project** is told who does, and a maker that their part ended at
//! the seal (CHANGE-SETS-1145).
//!
//! With `--json` it is one document at every ending but a wrong line's. Its `ending` is `landed`,
//! `unchanged`, `would_land`, `not_yet`, `refused`, `stopped` or `unknown`, its `outcome` one of
//! the six words (SOURCE-CLIENT-1279), and `next` is a line only where one mends it all.

use serde_json::{json, Value};
use skep_client::ceremony::handshake::Session;
use skep_client::change::rests::{RetiredSince, UNLOOKED};
use skep_client::change::sealed::{self, At};
use skep_client::change::standing::Cause;
use skep_client::landing::composed::{Landing, LinkIs, Names, Over, Version};
use skep_client::landing::act::{first_look, land as lands_it};
use skep_client::landing::{plan, Asked, HeldTo, KeepsOut, NoPlan, NotTheOwners, Planned, UNASKED};
use skep_client::leak_gate::checked_json;
use skep_client::tree::known::{sha256, Known};
use skep_client::tree::landed::{Beneath, FileLanded};
use skep_client::tree::read::Reader;

use super::reading::{document_text, ended, inert, is_an_address, joined, named, prints, text_or_hex, On, Reading, Unread};
use super::seal::statement::counted;
use super::show::before::Before;
use super::show::told::{another_text, cause_of, landed_of, of_its_imports, path_of, retired, seal_signed, turn_of, with_paths, Place};
use super::{clipped, store_of, talk, Stop};
use crate::args::{built_from, CommandLine, Usage};

mod ended;

/// How the line is typed.
const FORM: &str = "skep land <seal>";

/// What a line that failed did not do.
const UNTOLD: &str = "what the landing would do was not told";

/// What a line that was to land and failed did not do.
const UNDONE: &str = "the change was not landed by this line";

/// What is said of each ending.
const NOTHING: &str = "Nothing was written.";

/// That nothing is run over a change.
const NOT_RUN: &str = "No build and no test was run over the change, and `skep land` runs none: no project can name its tests yet. The record of the landing says so, by `\"ran\":\"nothing\"`.";

/// Lands a change, or says what its landing would do; or why it cannot be.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`] gives; what
/// is no seal; an account that does not own the project; what fails of a read; a change that does
/// not land, or would not; and a landing of which it is not known whether it stands.
pub fn land(c: &CommandLine) -> Result<(), Stop> {
    ended(c, lands(c))
}

fn lands(c: &CommandLine) -> Result<(), Unread> {
    let seal = c.operand().ok_or_else(|| Usage(format!("<seal> is required: `{FORM}` takes the address that `skep seal` gave, 1.0.1.0.70.1 say")))?;
    if !is_an_address(seal) {
        return Err(Usage(format!("'{}' is no seal's address: it has the form 1.0.1.0.70.1, as `skep seal` gave it", clipped(seal))).into());
    }
    let reading = Reading::of(c, On::Address, if c.is_a_dry_run() { UNTOLD } else { UNDONE })?;
    goes(c, &reading, seal).map_err(|unread| unread.knowing(json!({"seal": seal, "dry_run": c.is_a_dry_run()})).after(&reading.said))
}

fn goes(c: &CommandLine, reading: &Reading, seal: &str) -> Result<(), Unread> {
    let _patiently = reading.board().patiently();
    let store = store_of(c)?;
    let (own, known) = (store.own_secrets(), Known::in_store(store.root()));
    let is_dry = c.is_a_dry_run();
    let opened = match reading.guest {
        Some(_) => None,
        None => Some(if is_dry { reading.signed_in_with_its_key()? } else { reading.signed_in_to_land()? }),
    };
    let (session, signer) = opened.unzip();
    let account = session.as_ref().map(Session::account);
    let asked = Asked { board: reading.board(), token: session.as_ref().map(Session::token), account, seal, own: &own, known: &known, commit: built_from() };
    let run = || {
        let planned = if is_dry { plan(&asked) } else { first_look(&asked) }.map_err(|no| no_plan(reading, seal, account, no))?;
        if let Some(since) = planned.is_in_since() {
            return ended::unchanged(c, reading, &planned, since, false);
        }
        let Some(landing) = planned.landing.as_ref().filter(|_| planned.lands()) else { return keeps_out(c, reading, &planned, &Ends::at_the_first_look(is_dry)) };
        let before = before(reading, &asked, &planned)?;
        match &signer {
            Some(signer) if !is_dry => {
                let ahead = ahead_of_the_act(reading, &planned, landing, before.as_ref());
                ahead.iter().for_each(talk);
                let outcome = lands_it(&asked, &**signer, planned.clone());
                ended::ends(c, reading, &ahead, &outcome)
            }
            _ => would_land(c, reading, &planned, landing, before.as_ref()),
        }
    };
    let ended = run();
    // One that the board did not close lapses by itself.
    let _ = session.map(|session| session.close());
    ended
}

/// Reads what is told of the earlier seals, where the change was handed in before.
fn before(reading: &Reading, asked: &Asked<'_>, planned: &Planned) -> Result<Option<Before>, Unread> {
    if planned.sealed.before().is_none() {
        return Ok(None);
    }
    let mut reader = Reader::new(reading.board(), asked.token);
    let read = match sealed::look(&mut reader, &planned.sealed) {
        Ok(Ok((_, look))) => Before::of(&mut reader, &planned.sealed, &look, &planned.standing, asked.account),
        Ok(Err(_)) => return Err(Unread::refused(format!("not yet: the board gives the seal {} otherwise than it did a moment ago, so it is not known what was handed in. {NOTHING}", planned.sealed.version)).knowing(json!({"is": "read_two_ways"}))),
        Err(refusal) => Err(refusal),
    };
    read.map(Some).map_err(|refusal| reading.refused(&reader, refusal))
}

/// Returns what stands still of what was said of an earlier seal, and the line that shows what
/// was altered since; nothing where the change was never handed in before.
fn of_the_earlier_seals(reading: &Reading, planned: &Planned, before: Option<&Before>) -> Vec<String> {
    let Some(before) = before else { return Vec::new() };
    let place = Place { settings: &reading.settings, sealed: &planned.sealed, standing: &planned.standing, you: None };
    let words = before.said(&place);
    let mut said = vec!["The change was handed in before. Each word on an earlier seal that nobody has taken back:".to_string()];
    if words.is_empty() {
        said.push("  - There is none of anybody who has to do with the project or the change.".to_string());
    }
    said.extend(words);
    said.extend(before.lines(&place).into_iter().map(|line| format!("  {line}")));
    said
}

/// How many files the line ahead of the act names.
const NAMED: usize = 12;

/// Returns what is said ahead of the act (CHANGE-SETS-1321).
fn ahead_of_the_act(reading: &Reading, planned: &Planned, landing: &Landing, before: Option<&Before>) -> Vec<String> {
    let files: Vec<String> = landing.versions.iter().take(NAMED).map(|version| path_of(&version.path)).collect();
    let more = landing.versions.len().saturating_sub(NAMED);
    let mut said = vec![
        format!("About to land {}, into {}{}, over the state {}: what goes out is public for good, and where the project gets another state first, nothing lands, and the change has to be moved to that one and handed in again.", which(planned), label_of(planned), landing.tree, landing.base),
        format!("It changes {}: {}{}. Nothing of the landing is public yet. This line asks for no yes before it lands the change; with `--dry-run` it looks for the same, and writes nothing.", counted(landing.versions.len() as u64, "file", "files"), files.join(", "), if more > 0 { format!(", and {more} more") } else { String::new() }),
    ];
    said.extend(of_the_earlier_seals(reading, planned, before));
    said.extend(of_the_keys(planned));
    said.extend(known_here(planned));
    said.push("What was not looked for:".to_string());
    said.extend(not_looked_for(planned, Some(landing)).into_iter().map(|one| format!("  - {one}")));
    said
}

fn label_of(planned: &Planned) -> String {
    planned.standing.label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)))
}

/// That the landing of a list of judges does not hold the person's yes to it.
fn of_the_judges(planned: &Planned) -> Option<String> {
    planned.changes_the_judges().then(|| "This change alters the list of who judges the project. The record of its landing does not hold the person's yes to that yet, in this build: the yes stands by itself.".to_string())
}

/// Returns each key that was retired since it signed the seal or a yes that the landing rests on
/// (CHANGE-SETS-1514).
fn of_the_keys(planned: &Planned) -> Vec<String> {
    planned.standing.rests.retired_since().iter().map(retired).collect()
}

fn keys_of(keys: &[RetiredSince]) -> Value {
    keys.iter().map(|RetiredSince { yes_of, at }| json!({"signed": if yes_of.is_some() { "yes" } else { "seal" }, "account": yes_of, "retired_at": at})).collect()
}

fn known_here(planned: &Planned) -> Vec<String> {
    let known = planned.known.iter().flat_map(|known| known.said()).map(|line| format!("  {line}"));
    std::iter::once("What this machine last knew of the project:".to_string()).chain(known).collect()
}

/// Returns why nothing is told.
fn no_plan(reading: &Reading, seal: &str, account: Option<&str>, no: NoPlan) -> Unread {
    let words = reading.settings.words();
    let refused = |said: String, is: Value| Unread::refused(format!("{said} {NOTHING}")).knowing(is);
    match no {
        NoPlan::NoSeal(at) => match *at {
            At::OfAChange { newest } => refused(format!("{seal} is no seal: a change was handed in on that page, and can be handed in there again, so the seal itself is named. Its newest is {newest}: `skep change show {newest}{words}` shows it."), json!({"is": "no_seal", "newest_seal": newest})),
            At::NotKnown { version, met } => refused(format!("not yet: the seal {version} holds what this build of skep does not know: {met}. So it was not read whole, and nothing of it lands. A build that knows this can land it; or its maker hands the change in again without it."), json!({"is": "not_known", "version": version, "met": met.to_string()})),
            At::WithPaths(sealed) => with_paths(&sealed, "not yet: ", "land that", "nothing of it lands, and nothing is sent back to its maker").also([&NOTHING.to_string()]),
            At::Public => refused(format!("what stands at {seal} is public, and is no seal: nothing there says that a change was handed in."), json!({"is": "no_seal"})),
            _ => refused(format!("no seal stands at {seal}. A seal is named by the address that `skep seal` gave."), json!({"is": "nothing_to_read"})),
        },
        NoPlan::AnotherText(version, another) => another_text(&version, &another, "not yet: ", "nothing of it lands, and nothing is sent back to its maker").also([&NOTHING.to_string()]),
        NoPlan::NotTheOwners(whose) => not_the_owners(reading, account, &whose),
        NoPlan::Refused(refusal) => {
            let reader = Reader::new(reading.board(), None);
            reading.refused(&reader, refusal)
        }
    }
}

fn not_the_owners(reading: &Reading, account: Option<&str>, NotTheOwners { tree, owner, person, maker }: &NotTheOwners) -> Unread {
    let who = match account {
        None => format!("This line names no account: {}.", reading.guest.as_deref().unwrap_or("it is read as by a guest")),
        Some(account) => format!("This line is typed as {account}."),
    };
    let whose = if owner == person { String::new() } else { format!(" That is an agent's; the person whose project it is is {person}.") };
    let yours = if account == Some(maker.as_str()) { " You made the change, and your part ended when you handed it in. It is yours again only where it has to be altered or moved, which `skep change show` says." } else { "" };
    Unread::refused(format!("the project {tree} is owned by {owner}, and that account alone lands a change in it. {who}{whose}{yours} {NOTHING}")).knowing(json!({"is": "not_the_owners", "tree": tree, "owner": owner, "person": person, "maker": maker, "account": account}))
}

/// Returns the change as the first line names it.
fn which(planned: &Planned) -> String {
    format!("{}, made by {}, as it was sealed at {}", named(&planned.sealed.title), planned.sealed.says.maker, planned.sealed.version)
}

// ── it would land ─────────────────────────────────────────────────────────

/// Returns how the text beneath a file was held, as a clause:
/// where the seal gives its SHA-256, by `is_in_the_seal`, it was held to that whatever else there is.
fn held(beneath: Option<Beneath>, is_in_the_seal: bool) -> &'static str {
    match beneath {
        Some(Beneath::Signed) => "it was held to its signatures",
        Some(Beneath::Recorded) => "it was held to the SHA-256 in the record of an earlier act of the project",
        Some(Beneath::Kept) => "it was held to the SHA-256 that this machine has of it",
        Some(Beneath::None) => "no file stood there",
        Some(Beneath::NotLookedAt) | None if is_in_the_seal => "it was held to the SHA-256 that the seal gives, and to nothing else",
        Some(Beneath::NotLookedAt) | None => "it was held to nothing",
    }
}

fn of_a_file(version: &Version, landed: Option<&FileLanded>, is_in_the_seal: bool) -> String {
    let (gone, come) = version.words;
    format!(
        "  {}: the next version of {}, made over {}. {} {} and {} {}, at {}. The text beneath: {}.",
        path_of(&version.path),
        version.file,
        version.base,
        counted(gone, "byte", "bytes"),
        if gone == 1 { "goes" } else { "go" },
        counted(come, "byte", "bytes"),
        if come == 1 { "comes" } else { "come" },
        counted(version.stretches.len() as u64, "place", "places"),
        held(landed.and_then(|landed| landed.beneath), is_in_the_seal)
    )
}

fn of_a_link(landing: &Landing, is: &LinkIs, names: usize) -> String {
    let names = || counted(names as u64, "address", "addresses");
    match is {
        LinkIs::LeadsToLinks => format!("  from the project to a new public page of yours, with no words, which the landing makes and which keeps your links for {}", landing.tree),
        LinkIs::Piece(of) => format!("  a part of the project's state, in the place of {of}: it names {}", names()),
        LinkIs::State => format!("  the project's new state, in the place of {}: it names {}", landing.base, names()),
        LinkIs::SealedFor => format!("  from the record to the seal, {}", landing.seal),
    }
}

/// Returns what was not looked for, a sentence each.
fn not_looked_for(planned: &Planned, landing: Option<&Landing>) -> Vec<String> {
    let mut said = vec![NOT_RUN.to_string()];
    let unheld: Vec<String> = landing.iter().flat_map(|landing| &landing.record.files).filter(|file| file.beneath == Some(Beneath::NotLookedAt)).map(|file| path_of(&file.path)).collect();
    let gives_sums = planned.sealed.says.form.says_all();
    let beneath = if unheld.is_empty() {
        "Each was held to a SHA-256 that a record of the project, or this machine, has of it.".to_string()
    } else {
        format!("In these files, whose text was held to {}, a false one that was shown to {} and here alike would not have been found: {}. It shows once the true text is served, since the file then differs from the record.", if gives_sums { "the SHA-256 that the seal gives and to nothing else" } else { "nothing" }, if gives_sums { "the change's maker, to the judge" } else { "the judge" }, unheld.join(", "))
    };
    said.push(format!("Nobody looked whether the text beneath each changed file reads signed. {beneath}"));
    said.extend(planned.older_records.as_ref().map(|why| format!("The records of the project's older acts do not hold together, so none of them holds the text beneath a file, and that is why such a text was held to less. {why}")));
    said.push(UNLOOKED[1].to_string());
    said.extend(planned.rests_on.map(str::to_string));
    said.extend(planned.sealed.says.form.silence().map(str::to_string));
    said.extend(of_its_imports(&planned.sealed));
    said.push("This build does not look for what the change waits for, nor whether something in it was flagged for a second look. That is no word that there is none.".to_string());
    said
}

fn would_land(c: &CommandLine, reading: &Reading, planned: &Planned, landing: &Landing, before: Option<&Before>) -> Result<(), Unread> {
    let first = format!("would land: {}, into {}{}, over the state {}. {NOTHING}", which(planned), label_of(planned), landing.tree, landing.base);
    let mut said = vec![first, "The same line without `--dry-run` lands it, once it has looked at all of this again. It asks for no yes, and all that it writes is public for good. Until then any other change that lands first leaves this one behind, and it has to be moved and handed in again.".to_string()];
    said.extend(of_the_earlier_seals(reading, planned, before));
    said.extend(of_the_keys(planned));
    said.push(String::new());
    said.push(format!("It would write {}:", counted(landing.versions.len() as u64, "file", "files")));
    let landed = |path: &str| landing.record.files.iter().find(|file| file.path == path);
    said.extend(landing.versions.iter().map(|version| of_a_file(version, landed(&version.path), planned.sealed.says.form.says_all())));
    said.push(format!("and {}:", counted(landing.links.len() as u64, "link", "links")));
    said.extend(landing.links.iter().map(|link| of_a_link(landing, &link.is, link.to.len())));
    said.push("and one record, a new public page of yours, which holds these words and no others:".to_string());
    said.extend(words_of_the_record(&landing.statement));
    said.push("In it `read_at` is the board's own word; it and `read` are of this look, and the landing looks anew.".to_string());
    said.extend(of_the_judges(planned));
    said.push(String::new());
    said.extend(known_here(planned));
    said.push("Looked through for secrets were the words that the change brings in, and the record:".to_string());
    said.extend(planned.checked.iter().flat_map(|checked| checked.told()).map(|line| format!("  {line}")));
    said.push("What was not looked for:".to_string());
    let unlooked: Vec<String> = std::iter::once(UNASKED.to_string()).chain(not_looked_for(planned, Some(landing))).collect();
    said.extend(unlooked.iter().map(|one| format!("  - {one}")));
    if !c.switch("--json") {
        return Ok(prints(&format!("{}\n", said.join("\n")))?);
    }
    let more = json!({
        "not_looked_for": unlooked,
        "said": told(reading, &said),
        "next": null,
        "outcome": "done",
        "ending": "would_land",
    });
    Ok(prints(&document_text(&joined(joined(facts(planned, true), of_the_landing(planned, landing)), more)))?)
}

/// Returns what a landing writes as members of a document.
fn of_the_landing(planned: &Planned, landing: &Landing) -> Value {
    let landed = |path: &str| landing.record.files.iter().find(|file| file.path == path);
    let names = |name: &Names| match name {
        Names::Address(address) => json!(address),
        Names::Version(at) => json!({"version_of": landing.versions[*at].path}),
        Names::Link(at) => json!({"link": at}),
        Names::Links => json!("your_new_document_of_links"),
    };
    let files: Vec<Value> = landing.versions.iter().map(|version| {
        let record = landed(&version.path);
        json!({
            "path": version.path,
            "document": version.file,
            "over": version.base,
            "bytes_go": version.words.0,
            "bytes_come": version.words.1,
            "places": version.stretches.len(),
            "executable": record.and_then(|record| record.now).map(|now| now.executable),
            "sha256": record.and_then(|record| record.now).map(|now| hex(&now.sha256)),
            "text_beneath": match record.and_then(|record| record.beneath) { Some(Beneath::Signed) => "signed", Some(Beneath::Recorded) => "recorded", Some(Beneath::Kept) => "kept", Some(Beneath::None) => "none", _ => "not_looked_at" },
        })
    }).collect();
    let links: Vec<Value> = landing.links.iter().map(|link| {
        let (is, of) = match &link.is {
            LinkIs::LeadsToLinks => ("leads_to_your_links", None),
            LinkIs::Piece(of) => ("piece_of_the_state", Some(of)),
            LinkIs::State => ("state", Some(&landing.base)),
            LinkIs::SealedFor => ("sealed_for", None),
        };
        json!({"is": is, "home": link.home.as_ref().map_or_else(|| json!("your_new_document_of_links"), |home| json!(home)), "in_the_place_of": of, "names": link.to.iter().map(names).collect::<Vec<_>>()})
    }).collect();
    json!({
        "files": files,
        "links": links,
        "record": {"statement": String::from_utf8_lossy(&landing.statement), "sha256": hex(&sha256(&landing.statement)), "holds_the_persons_yes": planned.changes_the_judges().then_some(false)},
        "document_of_links": landing.document_of_links,
        "checked": planned.checked.as_ref().map(checked_json),
    })
}

/// Returns the words of the record: a path in it can hold a sign that a terminal acts on.
fn words_of_the_record(statement: &[u8]) -> Vec<String> {
    let (words, otherwise) = inert(statement);
    let more = otherwise.then(|| "A sign in it that a terminal acts on, or does not show, is written here by its number; the record has the sign itself, and so has the answer under `--json`.".to_string());
    std::iter::once(format!("  {words}")).chain(more).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Returns what was said, for a document: each line that says something.
fn told(reading: &Reading, said: &[String]) -> Vec<String> {
    reading.said.iter().chain(said).filter(|line| !line.is_empty()).cloned().collect()
}

/// Returns what each answer says of the change, as members of a document: `is_dry` whether it is
/// one of a dry run.
fn facts(planned: &Planned, is_dry: bool) -> Value {
    let (sealed, standing) = (&planned.sealed, &planned.standing);
    let member = |name: &str, bytes: &[u8]| Value::Object([text_or_hex(name, bytes)].into_iter().collect());
    let label = standing.label.as_ref().map_or_else(|| json!({"label": null}), |label| member("label", label));
    let own = json!({
        "seal": sealed.version,
        "maker": sealed.says.maker,
        "tree": sealed.project(),
        "state": sealed.says.state,
        "current_state": standing.current,
        "digest": standing.rests.digest.as_ref().ok(),
        "signed": seal_signed(&standing.rests),
        "keys_retired_since": keys_of(&standing.rests.retired_since()),
        "dry_run": is_dry,
        "landed": landed_of(&standing.is_in),
        "known_here": planned.known.as_ref().map(|known| known.verdict.word()),
        "was_run": false,
    });
    joined(joined(own, label), member("title", &sealed.title))
}

// ── it would not ──────────────────────────────────────────────────────────

/// Returns what keeps the change out, as a sentence, and whose act mends it, as another; and
/// what stands beneath them.
fn why(place: &Place<'_>, one: &KeepsOut) -> (String, String, Vec<String>) {
    let (owner, maker) = (&place.standing.whose.owner, &place.sealed.says.maker);
    let of = |said: String, mends: String| (said, mends, Vec::new());
    match one {
        KeepsOut::Cause(cause) => of(place.cause(cause), place.mends(cause)),
        KeepsOut::KnownOtherwise(shown) => ("The board shows the project otherwise than this machine last knew it, so nothing lands.".to_string(), format!("{owner}, the account that owns the project, looks which of the two is true."), shown.said()),
        KeepsOut::KnownNotRead(fault) => of(format!("What this machine last knew of the project could not be held to the board: {fault}."), format!("{owner}, the account that owns the project, mends that, on this machine.")),
        KeepsOut::TextBeneath { path, held_to } => of(
            format!("The text beneath {} is another than {}. So a false one may be served, and nothing lands over it.", path_of(path), match held_to {
                HeldTo::TheRecord => "the record of an earlier act of the project gives for it, by its SHA-256",
                HeldTo::ThisMachine => "this machine has of it, by its SHA-256",
            }),
            "Whoever runs the board mends that, where it serves something else; else the account that owns the project makes a state that is right, as an undo can. This build has no command for an undo.".to_string(),
        ),
        KeepsOut::RecordBeneath(met) => of(format!("The record of the project's state does not read whole, and a landing's record repeats what it says of the files that an import leaves out: {met}."), "A build of skep that knows it can land the change.".to_string()),
        KeepsOut::NotKnownBeneath { members, by } => of(
            format!("The record of the project's state holds what this build of skep does not know, {}{}. A landing's own record goes on from that one, so nothing lands over it.", members.iter().map(|name| named(name.as_bytes())).collect::<Vec<_>>().join(", "), by.as_ref().map_or_else(String::new, |by| format!("; it was written by {}", named(by.as_bytes())))),
            "A build of skep that knows it can land the change.".to_string(),
        ),
        KeepsOut::ReadOtherwise(what) => of(
            format!("The board answered the last look otherwise than the first one: {}. So it is not known what is true, and nothing lands.", what.join("; ")),
            "Nobody here mends that. Type the line once more, and where that comes again ask whoever runs the board.".to_string(),
        ),
        KeepsOut::RetiredMeanwhile(keys) => (
            "A key was retired between the two looks, and a landing that rests on what it signed says so before it writes. This run had not, so nothing lands by it.".to_string(),
            format!("{owner}, the account that owns the project, reads what follows, and types the line once more where the change is to land all the same."),
            keys.iter().map(retired).collect(),
        ),
        KeepsOut::Secret(stopped) => {
            let mut more: Vec<String> = stopped.matches.iter().map(ToString::to_string).chain(stopped.unjudged.iter().map(|one| format!("not judged — {one}"))).collect();
            more.extend(stopped.acts().into_iter().filter(|act| !act.starts_with("take the secret out")));
            let whose = if maker == owner { "You made the change, so you hand it in again without that.".to_string() } else { format!("Another account made the change, {maker}, and nothing has told them. Somebody has to, and in no public place. They hand the change in again without it.") };
            ("What looks like a secret stands in the words that the change brings in. They are public since it was handed in, and from the project every export would give them out.".to_string(), format!("The maker, {maker}, mends that. {whose}"), more)
        }
        KeepsOut::TooLarge(over) => ("Its landing is larger than one commit holds.".to_string(), format!("The maker, {maker}, mends that, by making it in parts, each a change of its own that lands after the one before."), over.iter().map(too_large).collect()),
    }
}

fn too_large(Over { figure, value, limit, path }: &Over) -> String {
    let what = match &**figure {
        "request_bytes" => "bytes of the request",
        "signed_bytes" => "bytes of what is signed",
        "answer_bytes" => "bytes of what the board would answer",
        "reads" => "lookups for the board to make",
        "journal_bytes" => "bytes for the board to store",
        "row_bytes" => "bytes of its row in the board's list of changes",
        "pieces" => "pieces of text that come from somewhere",
        "stretches" => "places that are altered in one file",
        "end_spans" => "addresses that one link names",
        other => other,
    };
    let of = path.as_ref().map_or_else(String::new, |path| format!(", in {}", path_of(path)));
    format!("{what}{of}: {value}, and one landing takes {limit}, so {} too many", value - limit)
}

/// Returns what a program is told of it.
fn as_a_fact(place: &Place<'_>, one: &KeepsOut) -> Value {
    let (said, mends, more) = why(place, one);
    let is = match one {
        KeepsOut::Cause(cause) => cause_of(cause),
        KeepsOut::KnownOtherwise(_) => json!({"is": "known_otherwise_here"}),
        KeepsOut::KnownNotRead(_) => json!({"is": "what_is_known_here_not_read"}),
        KeepsOut::TextBeneath { path, held_to } => json!({"is": "another_text_beneath", "path": path, "held_to": if *held_to == HeldTo::TheRecord { "record" } else { "this_machine" }}),
        KeepsOut::RecordBeneath(_) => json!({"is": "record_beneath_not_read"}),
        KeepsOut::NotKnownBeneath { members, by } => json!({"is": "record_beneath_not_known", "members": members, "by": by}),
        KeepsOut::ReadOtherwise(what) => json!({"is": "read_otherwise", "what": what}),
        KeepsOut::RetiredMeanwhile(keys) => json!({"is": "key_retired_meanwhile", "keys": keys_of(keys)}),
        KeepsOut::Secret(stopped) => json!({"is": "secret", "matches": stopped.matches.iter().map(|one| json!({"kind": one.kind.told(), "place": one.place.to_string()})).collect::<Vec<_>>()}),
        KeepsOut::TooLarge(over) => json!({"is": "too_large", "over": over.iter().map(|one| json!({"figure": one.figure, "value": one.value, "limit": one.limit, "path": one.path})).collect::<Vec<_>>()}),
    };
    joined(is, json!({"said": said, "mends": mends, "more": more, "is_not_yet": one.is_not_yet()}))
}

/// How a change that is kept out is told.
struct Ends<'e> {
    is_dry: bool,
    /// What the run wrote, or that it wrote nothing.
    wrote: String,
    /// What was said ahead of the act.
    ahead: &'e [String],
    /// What is said of when it was found.
    when: Option<&'static str>,
    /// What more a program is told.
    facts: Value,
}

impl Ends<'_> {
    fn at_the_first_look(is_dry: bool) -> Ends<'static> {
        Ends { is_dry, wrote: NOTHING.to_string(), ahead: &[], when: None, facts: json!({}) }
    }
}

/// Returns the line of somebody's that mends it all, with whose it is where it is another's; and
/// what is said of it.
fn next_of(reading: &Reading, planned: &Planned) -> Option<(String, Option<String>, Option<String>)> {
    let only = |is: &dyn Fn(&Cause) -> bool| planned.standing.causes.iter().any(is);
    let maker = &planned.sealed.says.maker;
    if let Some(newer) = planned.standing.causes.iter().find_map(|cause| if let Cause::Newer(newer) = cause { Some(newer) } else { None }) {
        return Some((format!("skep change show {newer}{}", reading.settings.words()), None, None));
    }
    let moved = only(&|cause| matches!(cause, Cause::Moved { .. })) && !only(&|cause| matches!(cause, Cause::Declined { .. } | Cause::NewerUnread(..) | Cause::Recorded(_)));
    moved.then(|| ("skep change update".to_string(), Some(maker.clone()), Some(to_be_moved(maker))))
}

/// Says whose line moves a change that the project has left behind.
fn to_be_moved(maker: &str) -> String {
    format!("The next line is its maker's, {maker}, to type in that change: `skep change update`. Then they hand it in again, and it is judged again. No record is left of this refusal, so nobody tells them but you.")
}

fn keeps_out(c: &CommandLine, reading: &Reading, planned: &Planned, ends: &Ends<'_>) -> Result<(), Unread> {
    let (settings, sealed) = (&reading.settings, &planned.sealed);
    let place = Place { settings, sealed, standing: &planned.standing, you: None };
    let is_not_yet = planned.is_not_yet();
    let first = format!("{}: {}, {}. {}", if is_not_yet { "not yet" } else { "refused" }, which(planned), if ends.is_dry { "would not land" } else { "did not land" }, ends.wrote);
    let mut said: Vec<String> = ends.when.iter().map(|when| (*when).to_string()).collect();
    said.push("All that keeps it out, each by itself, and who can mend it:".to_string());
    for one in &planned.keeps_out {
        let (why, mends, more) = why(&place, one);
        said.push(format!("- {why} {mends}"));
        said.extend(more.into_iter().map(|line| format!("    {line}")));
    }
    said.push(format!("Whose turn it is: {}", place.turn()));
    // Where each of them passes by itself the same line can land the change, nobody acting first.
    let (passes, again) = (planned.keeps_out.iter().all(KeepsOut::passes_by_itself), format!("{}{}{}", FORM.replace("<seal>", &sealed.version), if ends.is_dry { " --dry-run" } else { "" }, settings.words()));
    let next = if passes { Some((again.clone(), None, None)) } else { next_of(reading, planned) };
    if is_not_yet && !passes && !planned.standing.causes.iter().any(|cause| matches!(cause, Cause::LandedNotKnown { .. })) {
        said.push(format!("Once nothing keeps it out any more, `{}{}` lands it.", FORM.replace("<seal>", &sealed.version), settings.words()));
    }
    said.extend(next.as_ref().and_then(|(_, _, more)| more.clone()));
    if !c.switch("--json") {
        return Err(Unread::refused(first).also(&said));
    }
    let all: Vec<String> = ends.ahead.iter().cloned().chain([first.clone()]).chain(said).collect();
    prints(&document_text(&joined(joined(facts(planned, ends.is_dry), ends.facts.clone()), json!({
        "causes": planned.keeps_out.iter().map(|one| as_a_fact(&place, one)).collect::<Vec<_>>(),
        "turn": turn_of(&planned.standing.turn),
        "said": told(reading, &all),
        "next": next.map(|(command, whose, _)| json!({"command": command, "same": command == again, "whose": whose})),
        "outcome": if passes { "stopped" } else { "refused" },
        "ending": if is_not_yet { "not_yet" } else { "refused" },
    }))))?;
    Err(Unread::in_part(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit is told with what is counted, of which file, and by how much it is passed.
    #[test]
    fn a_limit_is_told_with_how_far_it_is_passed() {
        let over = Over { figure: "stretches".into(), value: 4_100, limit: 4_096, path: Some("a b.txt".to_string()) };
        assert_eq!(too_large(&over), "places that are altered in one file, in 'a b.txt': 4100, and one landing takes 4096, so 4 too many");
        assert_eq!(too_large(&Over { figure: "a_new_figure".into(), path: None, ..over }), "a_new_figure: 4100, and one landing takes 4096, so 4 too many");
    }

    /// No path that a maker or an owner chose acts on the terminal by way of the record.
    #[test]
    fn a_path_in_the_record_acts_on_no_terminal() {
        let plain = r#"{"files":[{"path":"a.txt"}]}"#;
        assert_eq!(words_of_the_record(plain.as_bytes()), [format!("  {plain}")]);
        for sign in ['\u{9b}', '\u{202e}', '\u{2028}'] {
            let told = words_of_the_record(format!(r#"{{"path":"a{sign}31m"}}"#).as_bytes());
            assert!(told.len() == 2 && told[0].contains(&format!("a<U+{:04X}>31m", u32::from(sign))) && !told.concat().contains(sign), "{told:?}");
        }
    }

    /// Each way in which the text beneath a file can have been held has words of its own.
    #[test]
    fn how_a_text_was_held_is_told_apart() {
        let all = [Beneath::Signed, Beneath::Recorded, Beneath::Kept, Beneath::NotLookedAt, Beneath::None].map(|one| held(Some(one), false));
        assert_eq!(all.iter().collect::<std::collections::BTreeSet<_>>().len(), all.len());
        assert_eq!(held(None, false), held(Some(Beneath::NotLookedAt), false));
        // The SHA-256 that the seal gives is told where nothing else held it.
        assert!(held(None, true).contains("that the seal gives") && held(Some(Beneath::Kept), true) == held(Some(Beneath::Kept), false));
    }
}
