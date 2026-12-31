//! What belongs to a change that is not handed in, and is let out by no act by hand.
//!
//! A change of a project is its maker's alone until it is sealed: no word of it is
//! public before, nor which files it touches (CHANGE-SETS-1006), and nothing public
//! says that a hidden one stands (CHANGE-SETS-1011). So a publication asked for by hand
//! takes nothing from it, and the draft that its new words are typed into is shared
//! with nobody by itself (CHANGE-SETS-1363). This module says which documents those
//! are, and what whoever is stopped is told; the publication, the merge that publishes
//! and the share each ask it, ahead of whatever they say and ask.
//!
//! **What marks a document** ([`Of`]):
//!
//! - *a staging draft* (CODE-ORGANIZATION-1129): a link of the type stages-for, homed
//!   in the draft and leading from it (CODE-ORGANIZATION-1130), or the link of a change
//!   that keeps to the draft, which is homed there too (CODE-ORGANIZATION-1142). So a
//!   second one that two starts at one moment made is marked as the first is, and one
//!   whose own link was taken back stays marked while a change keeps to it;
//! - *the document of a change*: the link of the type works-on that leads from it;
//! - *the draft of a file*: such a document names it. Nothing in the draft itself tells
//!   it from one that somebody staged by hand from the same file. A copy that was staged
//!   from it is marked too, by what the board says it was made from: it shows the file as
//!   the change has it. Words that are typed into the copy are nothing of the change's.
//!
//! **Only the owner's own private documents mark one.** Each link counts only where it
//! is homed in a private document of the account that the document belongs to. One that
//! another account writes onto the draft is passed over by its home, and however many
//! there are, none keeps the owner's own from being found (`Links::of_accounts`).
//!
//! **What this build does not know** ([`document`], CODE-ORGANIZATION-1128). Of a change
//! whose document does not read whole it cannot be said which drafts are its own. So a
//! draft that was staged from a file of that change's project is stopped, as one of
//! which it is not known ([`Of::NotKnown`]), and the change is named.
//!
//! **A look that failed** is no answer (SP-14): it comes back as a fault of its own
//! ([`Fault::ChangeNotKnown`]), and nothing goes out.
//!
//! **What it costs.** One search for the links that lead from the account's own
//! documents. Where that finds none, as with whoever has begun no change, that is all.
//! Else one read of what the board says of the drafts, and, for a draft that was staged
//! from a version, two reads for each change of the account.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Value};
use skep_address::Address;

use crate::address::{account_of, own_document, parse_address};
use crate::board::answers::{self, LinkSpan, ListFault};
use crate::board::frames::{self, Slot, T_PATH, T_STAGES_FOR, T_WORKS_ON};
use crate::board::parts::{cut, positions, read_parts};
use crate::board::{Board, Token};
use crate::halt::Halt;
use crate::leak_gate::{look, Matter, OwnSecrets};
use crate::publication::{home_of_link, trunk_of, Door, Fault, StoredIspan};
use crate::sheet::{render_inert, shown};

pub mod document;

#[cfg(test)]
mod tests;

use document::Document;

/// How many files' drafts are named by their paths where a share is refused, and how
/// many of them a sentence names at all.
const NAMED: usize = 20;

/// How many bytes of a quoted passage are shown, so that its writer knows it again.
const SHOWN: usize = 60;

/// How many positions of it are looked through for secrets before any is shown.
const LOOKED_AT: u64 = 4096;

/// What a document is to a change that is not handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Of {
    /// The draft into which its account types the titles and the new words of its
    /// changes to these projects.
    Staging {
        /// Each project.
        projects: Vec<String>,
    },
    /// The document of a change of this project, which says which files it edits.
    Change {
        /// The project.
        project: String,
    },
    /// The draft that holds a file as a change has it.
    File {
        /// The file's own document.
        file: String,
        /// The change, by its document.
        change: String,
        /// The project.
        project: String,
        /// The change's own draft of the file, where this one is a copy that somebody
        /// staged from it; `None` where it is that draft.
        copied_from: Option<String>,
    },
    /// Whether it is a change's is not known: it was staged from a file of this
    /// project, and of a change of that project not everything is known.
    NotKnown {
        /// The change, by its document.
        change: String,
        /// The project.
        project: String,
    },
}

/// A change whose document holds something that this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    /// The change, by its document.
    pub change: String,
    /// What was met there.
    pub met: String,
}

/// A passage that a draft quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quoted {
    /// The draft that quotes it, or the document a merge makes a version of.
    pub draft: Address,
    /// Where it stands there: each first position, from 1, and how many there are.
    pub places: Vec<(u64, u64)>,
    /// Its first words, where they were read.
    pub words: Option<String>,
}

/// A publication that would take something of a change that is not handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptIn {
    /// The document that belongs to the change.
    pub document: Address,
    /// The account that it belongs to, where that is another's than the publisher's.
    pub owner: Option<String>,
    /// What it is.
    pub of: Of,
    /// The passage that quotes it; `None` where the document itself was to go out, or a
    /// link to it.
    pub quoted: Option<Quoted>,
    /// The link that leads to it and was to go out with the draft; `None` else.
    pub link: Option<Address>,
    /// The changes met on the way that this build does not know whole.
    pub unknown: Vec<Unknown>,
}

/// The draft of one file of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDraft {
    /// The change, by its document.
    pub change: String,
    /// The file's own document.
    pub file: String,
    /// The path that the project has the file at, where it was read.
    pub path: Option<String>,
    /// The draft.
    pub draft: String,
}

/// A share of a staging draft, which is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotShared {
    /// The draft.
    pub document: Address,
    /// The projects that it stages words for.
    pub projects: Vec<String>,
    /// The files' drafts of the changes that keep to it; `None` where they were not
    /// read.
    pub drafts: Option<Vec<FileDraft>>,
    /// The changes among them that this build does not know whole.
    pub unknown: Vec<Unknown>,
}

// ── the look ──────────────────────────────────────────────────────────────

/// A passage that would go out, by where it was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passage {
    /// The document in which it was written.
    pub(crate) origin: Address,
    /// Its first position there.
    pub(crate) first: u64,
    /// Where it stands in the draft.
    pub(crate) at: u64,
    /// How many positions it has.
    pub(crate) width: u64,
}

/// A link that would go out, and the documents that it leads from and to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leads {
    /// The link, as it stands in private.
    pub(crate) link: Address,
    /// Each document that an end of it names, or names words of.
    pub(crate) documents: Vec<Address>,
}

/// What a publication would let out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Goes<'g> {
    /// The draft that is published, or the document that a merge makes a version of.
    pub(crate) into: &'g Address,
    /// The drafts whose own words go out.
    pub(crate) drafts: &'g [Address],
    /// The passages of other documents.
    pub(crate) passages: &'g [Passage],
    /// The links.
    pub(crate) links: &'g [Leads],
}

/// Refuses a publication by `account` that takes anything of a change that is not handed
/// in: where one of the drafts of what `goes` belongs to one, where one of the passages
/// was written in a document that does, or where one of the links leads to one, which tells of it where it stands, as a quotation does (CHANGE-SETS-1363,
/// CHANGE-SETS-1006, CHANGE-SETS-1011).
///
/// A passage written in a document that `account` may not read, or in a public one, is
/// passed over: of the first nothing is said, and the second is public.
///
/// # Errors
///
/// [`Fault::OfAChange`]; [`Fault::ChangeNotKnown`] where a read failed;
/// [`Fault::SessionEnded`].
pub(crate) fn refuse(door: &Door<'_>, account: &str, own: &OwnSecrets, goes: Goes<'_>) -> Result<(), Fault> {
    door.step("of_a_change");
    let kept = kept_in(door, account, own, goes).map_err(|fault| not_known(goes.into, fault))?;
    kept.map_or(Ok(()), |kept| Err(Fault::OfAChange(Box::new(kept))))
}

/// Finds the first document of a change among the drafts, then among those that the
/// passages were written in, and then among those that the links lead to.
fn kept_in(door: &Door<'_>, account: &str, own: &OwnSecrets, goes: Goes<'_>) -> Result<Option<KeptIn>, Fault> {
    let Goes { into, drafts, passages, links } = goes;
    // Each once, in their order: a long draft can quote one document at each second place.
    let mut met = BTreeSet::new();
    let asked: Vec<String> = drafts.iter().chain(passages.iter().map(|passage| &passage.origin)).chain(links.iter().flat_map(|link| &link.documents)).filter_map(|document| trunk_of(&document.to_string())).filter(|document| met.insert(document.clone())).collect();
    let mut looked = Looked::over(door, account, &asked)?;
    for document in &asked {
        let itself = drafts.iter().any(|draft| trunk_of(&draft.to_string()).as_ref() == Some(document));
        let Some(of) = looked.of(document, itself)? else { continue };
        let Some(address) = parse_address(document) else { continue };
        let from_there = |address: &Address| trunk_of(&address.to_string()).as_ref() == Some(document);
        let link = links.iter().find(|link| link.documents.iter().any(from_there)).map(|link| link.link.clone());
        let is_quoted = !itself && passages.iter().any(|passage| from_there(&passage.origin));
        let link = link.filter(|_| !itself && !is_quoted);
        let quoted = is_quoted.then(|| {
            let from_there: Vec<&Passage> = passages.iter().filter(|passage| from_there(&passage.origin)).collect();
            Quoted { draft: into.clone(), places: from_there.iter().map(|passage| (passage.at, passage.width)).collect(), words: from_there.first().and_then(|passage| first_words(door, own, passage)) }
        });
        let unknown = looked.unknown_of(document, &of);
        let owner = account_of(document).filter(|owner| owner != account);
        return Ok(Some(KeptIn { document: address, owner, of, quoted, link, unknown }));
    }
    Ok(None)
}

/// Returns the refusal of a look that `fault` ended.
fn not_known(document: &Address, fault: Fault) -> Fault {
    let why = match fault {
        Fault::SessionEnded => return Fault::SessionEnded,
        Fault::Busy => "the board was busy, as often as it was asked".to_string(),
        Fault::Halt(halt) => halt.in_a_line(),
        Fault::Shape { op, .. } => format!("the board's answer to `{op}` does not read"),
        fault => fault.to_string(),
    };
    Fault::ChangeNotKnown { document: document.clone(), why }
}

/// Reads the first words of `passage`; `None` where they do not read, and where the
/// check for secrets stops anything in it, `own` among that: it is then told by its place
/// alone.
fn first_words(door: &Door<'_>, own: &OwnSecrets, passage: &Passage) -> Option<String> {
    let start = format!("{}.0.1.{}", passage.origin, passage.first);
    let answer = door.read(&frames::retrieve_i(&[(&start, passage.width.min(LOOKED_AT))])).ok()?;
    let values = answers::i_delivery_values(&answer)?;
    // A composite value is no words.
    let bytes: Vec<u8> = values.into_iter().flatten().take_while(|value| value.len() == 1).flatten().collect();
    look(Matter::of_text("words that a refusal quotes", &bytes, own)).ok()?;
    let (first, rest) = bytes.split_at(bytes.len().min(SHOWN));
    let text = String::from_utf8_lossy(first).trim_end_matches('\u{fffd}').split_whitespace().collect::<Vec<_>>().join(" ");
    let more = if rest.is_empty() { "" } else { " …" };
    (!text.is_empty()).then(|| format!("{}{more}", render_inert(&text)))
}

/// Refuses a share of `document`, a document of the account that would share it, where
/// that is a staging draft (CHANGE-SETS-1363). Only a link that is homed in the draft
/// marks it, and it is asked for by that home.
///
/// **Cost.** One search; where the draft is one, the reads of what its changes hold.
///
/// # Errors
///
/// [`NoShare`].
pub fn no_staging_draft(board: &Board, token: &Token, document: &Address) -> Result<(), NoShare> {
    let door = Door::new(board, token);
    let look = || -> Result<Option<NotShared>, Fault> {
        let Some(own) = trunk_of(&document.to_string()) else { return Ok(None) };
        let links = Links::homed_in(&door, &own)?;
        if !links.stages(&own) || door.metadata(&own)?.published {
            return Ok(None);
        }
        let mut projects = links.projects_of(&own);
        projects.sort();
        projects.dedup();
        let (drafts, unknown) = drafts_of(&door, &links, &own).map_or((None, Vec::new()), |(drafts, unknown)| (Some(drafts), unknown));
        Ok(Some(NotShared { document: document.clone(), projects, drafts, unknown }))
    };
    match look() {
        Ok(None) => Ok(()),
        Ok(Some(refused)) => Err(NoShare::Staging(Box::new(refused))),
        Err(Fault::SessionEnded) => Err(NoShare::SessionEnded),
        Err(fault) => match not_known(document, fault) {
            Fault::ChangeNotKnown { document, why } => Err(NoShare::NotKnown { document, why }),
            _ => Err(NoShare::SessionEnded),
        },
    }
}

/// Finds the change of `account` that has `draft` for the draft of one of its files, and
/// the path of that file; `None` where it is none of a change's.
///
/// **Cost.** One search; where the account has a change, one read of what the board says
/// of the draft, two for each change, and three for the path.
///
/// # Errors
///
/// Why it is not known, as a sentence without its stop.
pub fn file_of_a_change(board: &Board, token: &Token, account: &str, draft: &Address) -> Result<Option<(FileDraft, String)>, String> {
    let door = Door::new(board, token);
    let look = || -> Result<Option<Of>, Fault> {
        let Some(own) = trunk_of(&draft.to_string()) else { return Ok(None) };
        Looked::over(&door, account, std::slice::from_ref(&own))?.of(&own, false)
    };
    match look() {
        Ok(Some(Of::File { file, change, project, .. })) => {
            let path = path_of(&door, &project, &file);
            Ok(Some((FileDraft { change, file, path, draft: draft.to_string() }, project)))
        }
        Ok(Some(Of::NotKnown { change, .. })) => Err(format!("the change {change} holds something that this build of skep does not know")),
        Ok(_) => Ok(None),
        Err(Fault::SessionEnded) => Err("the board had ended the session".to_string()),
        Err(fault) => match not_known(draft, fault) {
            Fault::ChangeNotKnown { why, .. } => Err(why),
            fault => Err(fault.to_string()),
        },
    }
}

/// Why a document is not shared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoShare {
    /// It is a staging draft.
    Staging(Box<NotShared>),
    /// Whether it is one is not known: why.
    NotKnown {
        /// The document.
        document: Address,
        /// Why.
        why: String,
    },
    /// The board had ended the session.
    SessionEnded,
}

/// Reads the drafts of the files of each change that keeps to the staging draft
/// `staging`, and the changes among them that are not known whole.
fn drafts_of(door: &Door<'_>, links: &Links, staging: &str) -> Result<(Vec<FileDraft>, Vec<Unknown>), Fault> {
    let (mut drafts, mut unknown, mut met) = (Vec::new(), Vec::new(), BTreeSet::new());
    for work in links.works.iter().filter(|work| work.home == staging) {
        if !met.insert(&work.change) {
            continue;
        }
        match Read::of(door, &work.change)?.document {
            Ok(document) => {
                for file in document.files {
                    let path = work.project.as_deref().filter(|_| drafts.len() < NAMED).and_then(|project| path_of(door, project, &file.file));
                    drafts.push(FileDraft { change: work.change.clone(), file: file.file, path, draft: file.draft });
                }
            }
            Err(fault) => unknown.push(Unknown { change: work.change.clone(), met: fault.to_string() }),
        }
    }
    Ok((drafts, unknown))
}

/// Reads the path that the project `project` has `file` at; `None` where it does not
/// read.
fn path_of(door: &Door<'_>, project: &str, file: &str) -> Option<String> {
    let link = paths_to(door, project, file).ok()?.into_iter().next()?;
    let words: Vec<StoredIspan> = door.link(&link).ok()??.from.iter().map(StoredIspan::of).collect::<Option<_>>()?;
    let starts: Vec<(String, u64)> = words.iter().map(|words| (format!("{}.{}", words.chain, words.first), words.width)).collect();
    let answer = door.read(&frames::retrieve_i(&starts.iter().map(|(start, width)| (start.as_str(), *width)).collect::<Vec<_>>())).ok()?;
    let bytes: Vec<u8> = answers::i_delivery_values(&answer)?.into_iter().collect::<Option<Vec<_>>>()?.concat();
    (!bytes.is_empty()).then(|| shown(&bytes))
}

/// Finds the path links of the project `project` that lead to `file`: those that are
/// homed in the project itself, so that nobody else's are met.
fn paths_to(door: &Door<'_>, project: &str, file: &str) -> Result<Vec<String>, Fault> {
    door.addrs(project, &frames::find_links_four(Slot::Spans(&[one(project)]), Slot::Any, Slot::Spans(&[one(file)]), Slot::Spans(&[one(T_PATH)])))
}

/// Returns the span of the one address `address`, and of what stands beneath it.
fn one(address: &str) -> Value {
    frames::unit_span(address)[0].take()
}

/// Returns the span of every document that `account` itself has: from its first one to
/// where the accounts beneath it begin, whose documents are their own.
fn own_documents(account: &str) -> Value {
    json!({"start": format!("{account}.0.1"), "width": format!("{}1", "0.".repeat(account.split('.').count()))})
}

/// Returns the types of the two links that mark, as a search asks for them.
fn marks() -> [Value; 2] {
    [one(T_STAGES_FOR), one(T_WORKS_ON)]
}

/// Returns whether the board, or the dialer, says that an answer holds too much.
fn is_too_much(fault: &Fault) -> bool {
    match fault {
        Fault::Halt(Halt::Refused(refused)) if refused.code == "too_many_items" => true,
        Fault::Halt(halt) => answers::answer_too_large(halt),
        _ => false,
    }
}

/// A link from a change's document to its project.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Work {
    /// The staging draft that the change keeps to.
    home: String,
    /// The change's document.
    change: String,
    /// The project.
    project: Option<String>,
}

/// The links that mark what belongs to a change, as some documents hold them.
#[derive(Debug, Default)]
struct Links {
    /// Each staging draft with the project that its own link leads to.
    staging: Vec<(String, Option<String>)>,
    /// Each change.
    works: Vec<Work>,
}

impl Links {
    /// Reads the links that mark a document of one of `accounts`.
    ///
    /// They are asked for by where they lead from, which takes no permit of the board's,
    /// and of those that are found only the accounts' own are read, told by their home
    /// alone. Where others have written so many onto the same documents that the board
    /// lists none of them, they are asked for by their home, where nobody else's are.
    ///
    /// **Cost.** One search, and one read of the links where the account has any.
    fn of_accounts(door: &Door<'_>, accounts: &BTreeSet<String>) -> Result<Links, Fault> {
        let Some(about) = accounts.first() else { return Ok(Links::default()) };
        let own: Vec<Value> = accounts.iter().map(|account| own_documents(account)).collect();
        let types = marks();
        let found = match door.addrs(about, &frames::find_links_four(Slot::Any, Slot::Spans(&own), Slot::Any, Slot::Spans(&types))) {
            Err(fault) if is_too_much(&fault) => door.addrs(about, &frames::find_links_four(Slot::Spans(&own), Slot::Any, Slot::Any, Slot::Spans(&types)))?,
            found => found?,
        };
        let own = |link: &String| home_of_link(link).and_then(account_of).is_some_and(|account| accounts.contains(&account));
        Links::read(door, found.into_iter().filter(own).collect())
    }

    /// Reads the links that `document` holds and that mark it.
    ///
    /// **Cost.** One search, and one read of the links where there are any.
    fn homed_in(door: &Door<'_>, document: &str) -> Result<Links, Fault> {
        let found = door.addrs(document, &frames::find_links_four(Slot::Spans(&[one(document)]), Slot::Any, Slot::Any, Slot::Spans(&marks())))?;
        Links::read(door, found)
    }

    /// Reads `found`, keeping each that leads from a document of the account that it is
    /// homed under.
    fn read(door: &Door<'_>, found: Vec<String>) -> Result<Links, Fault> {
        let mut out = Links::default();
        if found.is_empty() {
            return Ok(out);
        }
        let values = door.link_values(&found)?;
        for (link, value) in found.iter().zip(values) {
            let (Some(home), Some(value)) = (home_of_link(link).and_then(trunk_of), value) else { continue };
            let Some(from) = one_document(&value.from).filter(|from| account_of(from) == account_of(&home)) else { continue };
            let project = one_document(&value.to);
            if value.typed_exactly(T_STAGES_FOR) && from == home {
                out.staging.push((home, project));
            } else if value.typed_exactly(T_WORKS_ON) {
                out.works.push(Work { home, change: from, project });
            }
        }
        Ok(out)
    }

    fn is_empty(&self) -> bool {
        self.staging.is_empty() && self.works.is_empty()
    }

    /// Returns whether `document` is marked as a staging draft.
    fn stages(&self, document: &str) -> bool {
        self.staging.iter().any(|(home, _)| home == document) || self.works.iter().any(|work| work.home == document)
    }

    /// Returns the projects that `document` stages words for.
    fn projects_of(&self, document: &str) -> Vec<String> {
        let own = self.staging.iter().filter(|(home, _)| home == document).filter_map(|(_, project)| project.clone());
        own.chain(self.works.iter().filter(|work| work.home == document).filter_map(|work| work.project.clone())).collect()
    }
}

/// Returns the one document that a slot names by its own address.
pub(crate) fn one_document(slot: &[LinkSpan]) -> Option<String> {
    match slot {
        [span] if span.is_unit() => own_document(&span.start),
        _ => None,
    }
}

/// The document of a change as it was read.
struct Read {
    /// What it says, or what in it this build does not know.
    document: Result<Document, document::Fault>,
    /// Its values as they stand.
    values: Vec<Option<Vec<u8>>>,
}

impl Read {
    fn of(door: &Door<'_>, address: &str) -> Result<Read, Fault> {
        let count = door.metadata(address)?.own_count.ok_or_else(|| Fault::Shape { op: "doc_metadata".to_string(), body: format!("it says not how much {address} holds") })?;
        let too_large = |fault: &Fault| matches!(fault, Fault::Halt(halt) if answers::answer_too_large(halt));
        let values = values_of::<Fault, Unlisted>(address, count, |frame| door.read(frame), too_large).map_err(|Unlisted(fault)| door.list_fault(fault))?;
        Ok(Read { document: Document::of(&values), values })
    }

    /// Returns whether a value names `address`, whatever else it says.
    fn names(&self, address: &str) -> bool {
        let quoted = format!("\"{address}\"");
        self.values.iter().flatten().any(|value| String::from_utf8_lossy(value).contains(&quoted))
    }
}

/// The fault of a read made in parts.
struct Unlisted(ListFault<Fault>);

impl From<ListFault<Fault>> for Unlisted {
    fn from(fault: ListFault<Fault>) -> Unlisted {
        Unlisted(fault)
    }
}

/// Reads the `count` values that the document at `address` holds, in their order:
/// `None` in the place of a position with no composite value.
///
/// `read` dials one request, and `too_large` says which of its errors is an answer past
/// the dialer's cap ([`read_parts`]).
///
/// # Errors
///
/// [`read_parts`]'.
pub(crate) fn values_of<E, F: From<ListFault<E>>>(address: &str, count: u64, read: impl FnMut(&Value) -> Result<Value, E>, too_large: impl Fn(&E) -> bool) -> Result<Vec<Option<Vec<u8>>>, F> {
    let mut values: Vec<Option<Vec<u8>>> = Vec::new();
    read_parts::<E, F>(
        cut(&[count], |_| 0),
        |part| frames::retrieve_v(address, part[0].into + 1, positions(part)),
        |_| address.to_string(),
        read,
        too_large,
        |_, answer| {
            let Some(items) = answer["items"].as_array() else { return Ok(false) };
            values.extend(items.iter().map(atom_of));
            Ok(true)
        },
    )?;
    Ok(values)
}

/// Returns the bytes of a delivery's item where it is one composite value.
fn atom_of(item: &Value) -> Option<Vec<u8>> {
    match (item["atom"].as_str(), item["atom_hex"].as_str()) {
        (Some(text), _) => Some(text.as_bytes().to_vec()),
        (None, Some(bytes)) => crate::hex::decode(bytes),
        _ => None,
    }
}

/// What was read of the accounts whose documents are asked about.
struct Looked<'d> {
    door: &'d Door<'d>,
    links: Links,
    /// The documents that are asked about, less those that are public or not this
    /// reader's to read.
    asked: BTreeSet<String>,
    /// Each change's document that was read.
    read: BTreeMap<String, Read>,
}

impl<'d> Looked<'d> {
    /// Reads the links of each account that a document of `asked` belongs to. Of one
    /// that is another account's than `account` it is asked first whether it is private
    /// and may be read.
    fn over(door: &'d Door<'d>, account: &str, asked: &[String]) -> Result<Looked<'d>, Fault> {
        let is_own = |document: &String| account_of(document).as_deref() == Some(account);
        door.prefetch_metadata(asked.iter().filter(|document| !is_own(document)))?;
        let mut kept = BTreeSet::new();
        for document in asked {
            if is_own(document) || is_private(door, document)? {
                kept.insert(document.clone());
            }
        }
        let accounts: BTreeSet<String> = kept.iter().filter_map(|document| account_of(document)).collect();
        let links = Links::of_accounts(door, &accounts)?;
        if !links.is_empty() {
            door.prefetch_metadata(&kept)?;
        }
        Ok(Looked { door, links, asked: kept, read: BTreeMap::new() })
    }

    /// Returns what `document` is to a change of its own account; `None` where it is
    /// nothing to one. `itself` says that it would go out whole, and is asked about as a
    /// copy too.
    fn of(&mut self, document: &str, itself: bool) -> Result<Option<Of>, Fault> {
        if self.links.is_empty() || !self.asked.contains(document) || !is_private(self.door, document)? {
            return Ok(None);
        }
        if self.links.stages(document) {
            let projects: BTreeSet<String> = self.links.projects_of(document).into_iter().collect();
            return Ok(Some(Of::Staging { projects: projects.into_iter().collect() }));
        }
        // A file's draft was staged from a version of the file.
        let base = self.door.metadata(document)?.base.as_deref().and_then(trunk_of);
        if base.is_none() && !self.links.works.iter().any(|work| work.change == document) {
            return Ok(None);
        }
        let works = self.works_of(document)?;
        if let Some(work) = works.iter().find(|work| work.change == document) {
            return Ok(Some(Of::Change { project: work.project.clone().unwrap_or_default() }));
        }
        let Some(file) = base else { return Ok(None) };
        let held = if itself { self.made_from(document)? } else { vec![document.to_string()] };
        let mut unknown = Vec::new();
        for work in works {
            let project = work.project.clone().unwrap_or_default();
            let read = self.reads(&work.change)?;
            match &read.document {
                Ok(change) => {
                    if let Some(own) = change.files.iter().find(|own| held.contains(&own.draft)) {
                        let copied_from = (own.draft != document).then(|| own.draft.clone());
                        return Ok(Some(Of::File { file: own.file.clone(), change: work.change, project, copied_from }));
                    }
                }
                Err(_) => {
                    let names = held.iter().any(|draft| read.names(draft));
                    unknown.push((work, project, names));
                }
            }
        }
        for (work, project, names) in unknown {
            if names || work.project.is_some() && !paths_to(self.door, &project, &file)?.is_empty() {
                return Ok(Some(Of::NotKnown { change: work.change, project }));
            }
        }
        Ok(None)
    }

    /// Returns `document` and each private draft that it was staged from, the nearest
    /// first, as the board says what a draft was made from.
    fn made_from(&self, document: &str) -> Result<Vec<String>, Fault> {
        let mut out = vec![document.to_string()];
        while let Some(source) = self.door.metadata(&out[out.len() - 1])?.source.as_deref().and_then(trunk_of) {
            if out.contains(&source) || !is_private(self.door, &source)? {
                break;
            }
            out.push(source);
        }
        Ok(out)
    }

    /// Returns the changes of the account that `document` belongs to: those whose link
    /// is homed in a private document.
    fn works_of(&self, document: &str) -> Result<Vec<Work>, Fault> {
        let (owner, mut met) = (account_of(document), BTreeSet::new());
        let own: Vec<&Work> = self.links.works.iter().filter(|work| account_of(&work.home) == owner && met.insert((&work.home, &work.change))).collect();
        self.door.prefetch_metadata(own.iter().map(|work| &work.home))?;
        let mut out = Vec::new();
        for work in own {
            if is_private(self.door, &work.home)? {
                out.push(work.clone());
            }
        }
        Ok(out)
    }

    fn reads(&mut self, change: &str) -> Result<&Read, Fault> {
        if !self.read.contains_key(change) {
            let read = Read::of(self.door, change)?;
            self.read.insert(change.to_string(), read);
        }
        Ok(&self.read[change])
    }

    /// Returns the changes that `document`, which is `of` one, leads to and that are not
    /// known whole. One that does not read by now is left out: the document is stopped
    /// either way.
    fn unknown_of(&mut self, document: &str, of: &Of) -> Vec<Unknown> {
        let changes: Vec<String> = match of {
            Of::Staging { .. } => self.links.works.iter().filter(|work| work.home == document).map(|work| work.change.clone()).collect(),
            Of::Change { .. } => vec![document.to_string()],
            Of::File { change, .. } | Of::NotKnown { change, .. } => vec![change.clone()],
        };
        let changes: BTreeSet<String> = changes.into_iter().collect();
        let met = |change: String| {
            let fault = self.reads(&change).ok()?.document.as_ref().err()?.to_string();
            Some(Unknown { change, met: fault })
        };
        changes.into_iter().filter_map(met).collect()
    }
}

/// Returns whether `document` is private and this reader's to read.
fn is_private(door: &Door<'_>, document: &str) -> Result<bool, Fault> {
    match door.metadata(document) {
        Ok(metadata) => Ok(!metadata.published),
        Err(Fault::Unreadable(_) | Fault::NoSuchDocument(_)) => Ok(false),
        Err(fault) => Err(fault),
    }
}

// ── what is said ──────────────────────────────────────────────────────────

/// Returns `projects` as a sentence names them.
fn named(projects: &[String]) -> String {
    match projects {
        [one] if one.is_empty() => "a project".to_string(),
        [] => "a project".to_string(),
        [one] => format!("the project {one}"),
        [first @ .., last] => format!("the projects {} and {last}", first.join(", ")),
    }
}

impl KeptIn {
    /// Says what was stopped, why, and what gets on, for a publication of a draft.
    pub fn said(&self) -> String {
        self.told(false)
    }

    /// Says the same of a merge that would have been published.
    pub fn said_of_a_merge(&self) -> String {
        self.told(true)
    }

    fn told(&self, merges: bool) -> String {
        let document = &self.document;
        let what = self.what();
        let is_known = !matches!(self.of, Of::NotKnown { .. });
        let mut out = "Nothing was published by this: ".to_string();
        if let Some(link) = &self.link {
            let sort = if is_known { "to what belongs to a change that is not handed in" } else { "to what may belong to a change that is not handed in: that is not known" };
            out.push_str(&format!("the link {link}, which would go out with it, leads {sort}. It leads to {document}, {what}. "));
            out.push_str("No part of a change goes out by hand, and a reader of the link would see which draft it leads to. Leave the link out, or take it back, and publish again: the rest goes out as it would have");
            return out + &unknown_said(&self.unknown);
        }
        let Some(Quoted { draft, places, words }) = &self.quoted else {
            out.push_str(&if is_known { format!("{document} belongs to a change that is not handed in. It is {what}. ") } else { format!("whether {document} belongs to a change that is not handed in is not known. It is {what}. ") });
            out.push_str("No part of a change goes out by hand. It goes out when the change is handed in, which this build of skep cannot do yet, so there is nothing to do for it but to wait");
            if let Of::File { file, copied_from: Some(_), .. } = &self.of {
                out.push_str(&format!(". A draft that is staged from {file} itself is no part of the change, and goes out as a page of its own"));
            }
            return out + &unknown_said(&self.unknown);
        };
        let place = |(at, width): &(u64, u64)| if *width == 1 { format!("position {at}") } else { format!("positions {at} to {}", at + width - 1) };
        let places = places.iter().map(place).collect::<Vec<_>>().join(" and ");
        let words = words.as_ref().map(|words| format!(" (“{words}”)")).unwrap_or_default();
        let whose = if merges { "the merged text" } else { "it" };
        out.push_str(&if merges { "the merge would bring in a passage that ".to_string() } else { format!("{draft} quotes a passage that ") });
        out.push_str(if is_known { "belongs to a change that is not handed in. " } else { "may belong to a change that is not handed in: that is not known. " });
        out.push_str(&format!("It stands at {places} of {whose}{words}, and was written in {document}, {what}. "));
        out.push_str("No part of a change goes out by hand, and a reader of the page would see from which draft the passage comes, even where its words are withheld. ");
        out.push_str(&if merges { "Leave the passage out, and the rest of the merge goes out".to_string() } else { format!("Take the passage out of {draft} and publish it again: the rest goes out as it would have") });
        out + &unknown_said(&self.unknown)
    }

    /// Says what the document is.
    fn what(&self) -> String {
        let (keep, whose) = match &self.owner {
            None => ("you keep".to_string(), "your"),
            Some(owner) => (format!("the account {owner} keeps"), "its"),
        };
        match &self.of {
            Of::Staging { projects } => format!("the private draft in which {keep} the titles and the new words of {whose} changes of {}; a hidden one may be among them", named(projects)),
            Of::Change { project } => format!("the private document in which {keep} what one of {whose} changes of {} is made of, and which files it edits", named(std::slice::from_ref(project))),
            Of::File { file, change, project, copied_from } => {
                let copy = copied_from.as_ref().map(|draft| format!("a copy of {draft}, ")).unwrap_or_default();
                format!("{copy}the private draft in which {keep} the file {file} as {whose} change {change} of the project {project} has it")
            }
            Of::NotKnown { change, project } => format!("a private draft that was made from a file of the project {project}, of which {whose} change {change} is one"),
        }
    }
}

impl fmt::Display for KeptIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.said())
    }
}

/// Names the changes that are not known whole, behind another sentence.
fn unknown_said(unknown: &[Unknown]) -> String {
    unknown.iter().map(|Unknown { change, met }| format!(". The change {change} holds something that this build of skep does not know ({met}): a build that knows it can go on with it")).collect()
}

impl NotShared {
    /// Says it whole. `line` spells the act that shares one file's draft in the refused
    /// one's place.
    pub fn said(&self, line: &dyn Fn(&str) -> String) -> String {
        let NotShared { document, projects, drafts, unknown } = self;
        let mut out = format!(
            "Nothing was shared by this: {document} is the private draft in which you keep the titles and the new words of your changes of {} that are not handed in yet; a hidden one may be among them. Whoever reads the draft reads the words of all of them, so it is shared with nobody by itself. ",
            named(projects)
        );
        match drafts.as_deref() {
            None => out.push_str("What can be shared by itself is the draft of one file, as a change has it. Which those are was not read now: try again in a moment"),
            Some([]) if unknown.is_empty() => out.push_str("None of these changes has edited a file yet, so there is nothing of them to share by itself"),
            Some([]) => out.push_str("What can be shared by itself is the draft of one file, as a change has it, and this build finds none"),
            Some(drafts) => {
                out.push_str("What can be shared by itself is the draft of one file. Its reader sees the file as the change has it, but not the new words: each shows as withheld words of ");
                out.push_str(&format!("{document}. No share shows a reader the new words of one file alone. "));
                out.push_str(if drafts.len() == 1 { "The one there is:" } else { "Those there are:" });
                for FileDraft { change, file, path, draft } in drafts.iter().take(NAMED) {
                    let called = path.as_ref().map_or_else(|| format!("the file {file}"), |path| format!("{path} (the file {file})"));
                    out.push_str(&format!("\n  {called}, in the change {change}: {}", line(draft)));
                }
                if drafts.len() > NAMED {
                    out.push_str(&format!("\n  and {} more", drafts.len() - NAMED));
                }
            }
        }
        out + &unknown_said(unknown)
    }
}

impl fmt::Display for NotShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.said(&|draft| format!("share {draft}")))
    }
}

/// Says that it is not known whether `document` holds anything of a change, and in `act`
/// what was not done.
pub fn said_not_known(document: &Address, why: &str, act: &str) -> String {
    format!("whether {document} holds anything of a change that is not handed in is not known: {why}. So {act}; try again in a moment")
}
