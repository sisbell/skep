//! `skep land <seal> --dry-run`, the thirty-ninth command, over `skep_client::landing`: what
//! the landing of a sealed change would write, or why it cannot land (SOURCE-CLIENT-1146).
//!
//! **Which change.** The line names the seal by its version's address. The address of the
//! change's page is refused with the newest seal's (SOURCE-CLIENT-1722).
//!
//! **Nothing is written,** and no yes is asked for (CHANGE-SETS-1322): this build lands no
//! change, so a line without `--dry-run` is refused.
//!
//! **Where it would land** the first line of the answer, on stdout, says which change, by its
//! title and its maker (CHANGE-SETS-1321). Behind it stand each file and each link that would
//! be written, the record word for word, how the text beneath each file was held
//! (CHANGE-SETS-1490), and last what was not looked for, the board's own word among it
//! (CHANGE-SETS-1387, CHANGE-SETS-1498).
//!
//! **Where it would not** the line ends 3, and every cause is told, with whose act mends it, and
//! whose turn it is (CHANGE-SETS-1094, CHANGE-SETS-1167). The causes are in the words of `show`
//! and `judge` (CHANGE-SETS-1404), by the same read. Its first words are "not yet" where the
//! change can land as it is sealed once something else has happened (CHANGE-SETS-1166), and
//! else "refused".
//!
//! **Whoever does not own the project** is told who does, and a maker that their part ended at
//! the seal (CHANGE-SETS-1145).
//!
//! With `--json` it is one document at every ending but a wrong line's. Its `ending` is
//! `would_land`, `not_yet` or `refused`, and `next` is a line only where one mends it all.

use serde_json::{json, Value};
use skep_client::change::rests::UNLOOKED;
use skep_client::change::sealed::At;
use skep_client::change::standing::Cause;
use skep_client::landing::composed::{Landing, LinkIs, Names, Over, Version};
use skep_client::landing::{plan, Asked, HeldTo, KeepsOut, NoPlan, NotTheOwners, Planned, UNASKED};
use skep_client::leak_gate::checked_json;
use skep_client::tree::known::{sha256, Known};
use skep_client::tree::landed::{Beneath, FileLanded};

use super::reading::{document_text, ended, inert, is_an_address, joined, named, prints, text_or_hex, On, Reading, Unread};
use super::seal::statement::counted;
use super::show::told::{cause_of, path_of, seal_signed, turn_of, Place};
use super::{clipped, store_of, Stop};
use crate::args::{built_from, CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep land <seal> --dry-run";

/// What a line that failed did not do.
const UNDONE: &str = "what the landing would do was not told";

/// What is said of each ending.
const NOTHING: &str = "Nothing was written.";

/// That nothing is run over a change.
const NOT_RUN: &str = "No build and no test was run over the change, and `skep land` runs none: no project can name its tests yet. The record of the landing says so, by `\"ran\":\"nothing\"`.";

/// Says what a landing would do, or why it cannot be.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; one with no `--dry-run`;
/// what [`Reading::of`] gives; what is no seal; an account that does not own the project; what
/// fails of a read; and a change that would not land.
pub fn land(c: &CommandLine) -> Result<(), Stop> {
    ended(c, lands(c))
}

fn lands(c: &CommandLine) -> Result<(), Unread> {
    let seal = c.operand().ok_or_else(|| Usage(format!("<seal> is required: `{FORM}` takes the address that `skep seal` gave, 1.0.1.0.70.1 say")))?;
    if !is_an_address(seal) {
        return Err(Usage(format!("'{}' is no seal's address: it has the form 1.0.1.0.70.1, as `skep seal` gave it", clipped(seal))).into());
    }
    let reading = Reading::of(c, On::Address, UNDONE)?;
    let about = |unread: Unread| unread.knowing(json!({"seal": seal})).after(&reading.said);
    if !c.is_a_dry_run() {
        let line = format!("skep land {seal} --dry-run{}", reading.settings.words());
        return Err(about(Unread::refused(format!("this build lands no change yet. {NOTHING} What a landing of it would do, or why it cannot be, is said by `{line}`")).knowing(json!({"is": "not_built", "command": line}))));
    }
    goes(c, &reading, seal).map_err(about)
}

fn goes(c: &CommandLine, reading: &Reading, seal: &str) -> Result<(), Unread> {
    let _patiently = reading.board().patiently();
    let store = store_of(c)?;
    let (own, known) = (store.own_secrets(), Known::in_store(store.root()));
    let session = match reading.guest {
        Some(_) => None,
        None => Some(reading.signed_in()?),
    };
    let account = session.as_ref().map(|session| session.account());
    let planned = plan(&Asked { board: reading.board(), token: session.as_ref().map(|session| session.token()), account, seal, own: &own, known: &known, commit: built_from() });
    let planned = planned.map_err(|no| no_plan(reading, seal, account, no));
    // One that the board did not close lapses by itself.
    let _ = session.map(|session| session.close());
    let planned = planned?;
    match planned.landing.as_ref().filter(|_| planned.lands()) {
        Some(landing) => would_land(c, reading, &planned, landing),
        None => keeps_out(c, reading, &planned),
    }
}

/// Returns why nothing is told.
fn no_plan(reading: &Reading, seal: &str, account: Option<&str>, no: NoPlan) -> Unread {
    let words = reading.settings.words();
    let refused = |said: String, is: Value| Unread::refused(format!("{said} {NOTHING}")).knowing(is);
    match no {
        NoPlan::NoSeal(at) => match *at {
            At::OfAChange { newest } => refused(format!("{seal} is no seal: a change was handed in on that page, and can be handed in there again, so the seal itself is named. Its newest is {newest}: `skep change show {newest}{words}` shows it."), json!({"is": "no_seal", "newest_seal": newest})),
            At::NotKnown { version, met } => refused(format!("not yet: the seal {version} holds what this build of skep does not know: {met}. So it was not read whole, and nothing of it lands. A build that knows this can land it; or its maker hands the change in again without it."), json!({"is": "not_known", "version": version, "met": met.to_string()})),
            At::Public => refused(format!("what stands at {seal} is public, and is no seal: nothing there says that a change was handed in."), json!({"is": "no_seal"})),
            _ => refused(format!("no seal stands at {seal}. A seal is named by the address that `skep seal` gave."), json!({"is": "nothing_to_read"})),
        },
        NoPlan::NotTheOwners(whose) => not_the_owners(reading, account, &whose),
        NoPlan::Refused(refusal) => {
            let reader = skep_client::tree::read::Reader::new(reading.board(), None);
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

/// Returns how the text beneath a file was held, as a clause.
fn held(beneath: Option<Beneath>) -> &'static str {
    match beneath {
        Some(Beneath::Signed) => "it was held to its signatures",
        Some(Beneath::Recorded) => "it was held to the SHA-256 in the record of an earlier act of the project",
        Some(Beneath::Kept) => "it was held to the SHA-256 that this machine has of it",
        Some(Beneath::None) => "no file stood there",
        Some(Beneath::NotLookedAt) | None => "it was held to nothing",
    }
}

fn of_a_file(version: &Version, landed: Option<&FileLanded>) -> String {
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
        held(landed.and_then(|landed| landed.beneath))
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
    let mut said = vec![UNASKED.to_string(), NOT_RUN.to_string()];
    let unheld: Vec<String> = landing.iter().flat_map(|landing| &landing.record.files).filter(|file| file.beneath == Some(Beneath::NotLookedAt)).map(|file| path_of(&file.path)).collect();
    let beneath = if unheld.is_empty() {
        "Each was held to a SHA-256, as is said above.".to_string()
    } else {
        format!("In these files, whose text was held to nothing, a false one that was shown to the judge and here alike would not have been found: {}. It shows once the true text is served, since the file then differs from the record.", unheld.join(", "))
    };
    said.push(format!("Nobody looked whether the text beneath each changed file reads signed. {beneath}"));
    said.push(UNLOOKED[1].to_string());
    said.extend(planned.rests_on.map(str::to_string));
    said.push("This build does not look for what the change waits for, nor whether something in it was flagged for a second look. That is no word that there is none.".to_string());
    said
}

fn would_land(c: &CommandLine, reading: &Reading, planned: &Planned, landing: &Landing) -> Result<(), Unread> {
    let label = planned.standing.label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)));
    let first = format!("would land: {}, into {label}{}, over the state {}. {NOTHING}", which(planned), landing.tree, landing.base);
    let mut said = vec![first, "A landing asks for no yes, and all that it writes is public for good. This build cannot land it yet: a later one does, by the same line without `--dry-run`. Until then any other change that lands first leaves this one behind, and it has to be moved and handed in again.".to_string()];
    said.push(String::new());
    said.push(format!("It would write {}:", counted(landing.versions.len() as u64, "file", "files")));
    let landed = |path: &str| landing.record.files.iter().find(|file| file.path == path);
    said.extend(landing.versions.iter().map(|version| of_a_file(version, landed(&version.path))));
    said.push(format!("and {}:", counted(landing.links.len() as u64, "link", "links")));
    said.extend(landing.links.iter().map(|link| of_a_link(landing, &link.is, link.to.len())));
    said.push("and one record, a new public page of yours, which holds these words and no others:".to_string());
    said.extend(words_of_the_record(&landing.statement));
    said.push("In it `read_at` is the board's own word; it and `read` are of this look, and the landing looks anew.".to_string());
    if planned.changes_the_judges() {
        said.push("This change alters the list of who judges the project. The record of its landing does not hold your yes to that yet, in this build: the yes stands by itself.".to_string());
    }
    said.push(String::new());
    said.push("What this machine last knew of the project:".to_string());
    said.extend(planned.known.iter().flat_map(|known| known.said()).map(|line| format!("  {line}")));
    said.push("Looked through for secrets were the words that the change brings in, and the record:".to_string());
    said.extend(planned.checked.iter().flat_map(|checked| checked.told()).map(|line| format!("  {line}")));
    said.push("What was not looked for:".to_string());
    said.extend(not_looked_for(planned, Some(landing)).into_iter().map(|one| format!("  - {one}")));
    if !c.switch("--json") {
        return Ok(prints(&format!("{}\n", said.join("\n")))?);
    }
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
    let more = json!({
        "files": files,
        "links": links,
        "record": {"statement": String::from_utf8_lossy(&landing.statement), "sha256": hex(&sha256(&landing.statement)), "holds_the_persons_yes": planned.changes_the_judges().then_some(false)},
        "document_of_links": landing.document_of_links,
        "checked": planned.checked.as_ref().map(checked_json),
        "not_looked_for": not_looked_for(planned, Some(landing)),
        "said": told(reading, &said),
        "next": null,
        "outcome": "done",
        "ending": "would_land",
    });
    Ok(prints(&document_text(&joined(facts(planned), more)))?)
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

/// Returns what both answers say of the change, as members of a document.
fn facts(planned: &Planned) -> Value {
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
        "dry_run": true,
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
    let what = match *figure {
        "request_bytes" => "bytes of the request",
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
        KeepsOut::Secret(stopped) => json!({"is": "secret", "matches": stopped.matches.iter().map(|one| json!({"kind": one.kind.told(), "place": one.place.to_string()})).collect::<Vec<_>>()}),
        KeepsOut::TooLarge(over) => json!({"is": "too_large", "over": over.iter().map(|one| json!({"figure": one.figure, "value": one.value, "limit": one.limit, "path": one.path})).collect::<Vec<_>>()}),
    };
    joined(is, json!({"said": said, "mends": mends, "more": more, "is_not_yet": one.is_not_yet()}))
}

fn keeps_out(c: &CommandLine, reading: &Reading, planned: &Planned) -> Result<(), Unread> {
    let (settings, sealed) = (&reading.settings, &planned.sealed);
    let place = Place { settings, sealed, standing: &planned.standing };
    let is_not_yet = planned.is_not_yet();
    let first = format!("{}: {}, would not land. {NOTHING}", if is_not_yet { "not yet" } else { "refused" }, which(planned));
    let mut said = vec!["All that keeps it out, each by itself, and who can mend it:".to_string()];
    for one in &planned.keeps_out {
        let (why, mends, more) = why(&place, one);
        said.push(format!("- {why} {mends}"));
        said.extend(more.into_iter().map(|line| format!("    {line}")));
    }
    said.push(format!("Whose turn it is: {}", place.turn()));
    let only = |is: &dyn Fn(&Cause) -> bool| planned.standing.causes.iter().any(is);
    let maker = &sealed.says.maker;
    let next = match planned.standing.causes.iter().find_map(|cause| if let Cause::Newer(newer) = cause { Some(newer) } else { None }) {
        Some(newer) => Some((format!("skep change show {newer}{}", settings.words()), None)),
        None if only(&|cause| matches!(cause, Cause::Moved { .. })) && !only(&|cause| matches!(cause, Cause::Declined { .. } | Cause::NewerUnread(..) | Cause::Recorded(_))) => {
            said.push(format!("The next line is its maker's, {maker}, to type in that change: `skep change update`. Then they hand it in again, and it is judged again. No record is left of this refusal, so nobody tells them but you."));
            Some(("skep change update".to_string(), Some(maker)))
        }
        None => None,
    };
    if !c.switch("--json") {
        return Err(Unread::refused(first).also(&said));
    }
    let all: Vec<String> = std::iter::once(first.clone()).chain(said).collect();
    prints(&document_text(&joined(facts(planned), json!({
        "causes": planned.keeps_out.iter().map(|one| as_a_fact(&place, one)).collect::<Vec<_>>(),
        "turn": turn_of(&planned.standing.turn),
        "said": told(reading, &all),
        "next": next.map(|(command, whose)| json!({"command": command, "same": false, "whose": whose})),
        "outcome": "refused",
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
        let over = Over { figure: "stretches", value: 4_100, limit: 4_096, path: Some("a b.txt".to_string()) };
        assert_eq!(too_large(&over), "places that are altered in one file, in 'a b.txt': 4100, and one landing takes 4096, so 4 too many");
        assert_eq!(too_large(&Over { figure: "row_bytes", path: None, ..over }), "row_bytes: 4100, and one landing takes 4096, so 4 too many");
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
        let all = [Beneath::Signed, Beneath::Recorded, Beneath::Kept, Beneath::NotLookedAt, Beneath::None].map(|one| held(Some(one)));
        assert_eq!(all.iter().collect::<std::collections::BTreeSet<_>>().len(), all.len());
        assert_eq!(held(None), held(Some(Beneath::NotLookedAt)));
    }
}
