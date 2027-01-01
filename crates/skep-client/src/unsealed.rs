//! What belongs to a change, and what no act by hand does with it.
//!
//! A change of a project is its maker's alone until it is handed in, by `skep seal`: no
//! word of it is public before, nor which files it touches (CHANGE-SETS-1006), and nothing
//! public says that a hidden one stands (CHANGE-SETS-1011). So by hand
//!
//! - no publication takes anything from it, before its seal or after: what was edited
//!   since is in no seal yet, and other changes stand in the same draft of new words
//!   (CHANGE-SETS-1363);
//! - no version is added to the public page on which it was handed in, by a publication, a
//!   merge or the board's own `version` ([`Of::Edition`], CHANGE-SETS-1362);
//! - the draft of new words is shared with nobody by itself (CHANGE-SETS-1418), and neither
//!   is the change's document before its first seal (CHANGE-SETS-1380);
//! - no public link leads to one of its private documents before its first seal, nor to the
//!   draft of new words at any time ([`no_link_to`]);
//! - no merge goes into one of its drafts ([`into_no_change`]).
//!
//! This module says which documents those are, and what whoever is stopped is told; each
//! of those acts asks it, ahead of whatever it says and asks.
//!
//! **What marks a document** ([`Of`]):
//!
//! - *a staging draft* (CODE-ORGANIZATION-1129): a link of the type stages-for, homed
//!   in the draft and leading from it (CODE-ORGANIZATION-1130), or the link of a change
//!   that keeps to the draft, which is homed there too (CODE-ORGANIZATION-1142). So a
//!   second one that two starts at one moment made is marked as the first is, and one
//!   whose own link was taken back stays marked while a change keeps to it;
//! - *the document of a change*: the link of the type works-on that leads from it;
//! - *the draft of a file*: such a document names it, also where the change has taken the
//!   file out since; and where the change brings the file in, its draft was made from no
//!   file at all. Nothing in the draft itself tells it from one that somebody staged by
//!   hand from the same file. A copy that was staged from it is marked too, by what the
//!   board says it was made from: it shows the file as the change has it. Words that are
//!   typed into the copy are nothing of the change's;
//! - *the draft that a move left behind*, by a move of the change to another state or by
//!   the line that takes one back: no document names it any more, or none does yet. A move
//!   makes each new draft from the older one, so the board leads from the one to the other,
//!   and gives the new one another version for its base. A copy by hand gets another base
//!   by a merge alone, whose mark it then bears. The one that a move left is
//!   guarded as the draft that the change names, what was typed into it too. One that a
//!   move had only just made as it was stopped reads as a copy by hand, and is guarded as
//!   one;
//! - *a draft of a new file that no change names* ([`Of::Unnamed`]), as an import leaves it
//!   that was stopped, and a change that let the file go (`skep rm`): it was made from no file, and
//!   every word of it stands in a staging draft. Its words are kept in by that, so a
//!   publication meets them there; of a link it is asked by itself, since a link names the
//!   draft and none of its words (SOURCE-CLIENT-1844);
//!
//! - *the page on which a change was handed in*, its edition: the change's title was
//!   published there from its owner's staging draft. The board writes a record of that into
//!   the draft. A judgment's words go out from the same draft, on a page of their own, and
//!   no title is among them. So neither a link of anybody's nor a page that reads
//!   like a seal makes another page one, and one that a stopped run could not name yet is
//!   one all the same.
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
//! Else one read of what the board says of the drafts, and, for each draft that is none of
//! new words, two reads for each change of the account; for a page that gets a next
//! version, one search more; and for a draft that a link leads to and that was made from no
//! file, one image of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Value};
use skep_address::Address;

use crate::address::{account_of, own_document, parse_address};
use crate::board::answers::{self, LinkSpan, ListFault};
use crate::board::frames::{self, Slot, T_CORRESPONDENCE, T_PATH, T_STAGES_FOR, T_WORKS_ON};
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

/// What a document is to a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Of {
    /// The public page on which a change was handed in: each of its versions is a seal.
    Edition {
        /// The change, by its document.
        change: Option<String>,
    },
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
        /// The file's own document; of one that the change brings in, which has none, the
        /// change's own draft of it.
        file: String,
        /// The change, by its document.
        change: String,
        /// The project.
        project: String,
        /// The change's own draft of the file, where this one is a copy that somebody
        /// staged from it, or one that a move left behind; `None` where it is that draft.
        copied_from: Option<String>,
        /// Whether a move of the change left it behind: it is no part of the change now.
        left_by_a_move: bool,
        /// Whether the change takes the file out of the project: what it had edited in it is
        /// no part of the change now, and goes out with no seal.
        taken_out: bool,
    },
    /// The draft of a new file that no change names: every word of it stands in a draft in
    /// which its account stages the new words of its changes.
    Unnamed {
        /// Each project that those words are for.
        projects: Vec<String>,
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
    /// The public page that holds the quoted words by now, where a seal has published
    /// them.
    pub published_in: Option<String>,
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
    /// The draft that the change has the file in, where a move of it left this one behind.
    pub now_in: Option<String>,
    /// Whether a move left something out of the change that is not settled yet.
    pub has_left_out: bool,
    /// Whether the change takes the file out of the project, so that the draft is no part of
    /// it now.
    pub taken_out: bool,
}

/// A share of a staging draft, or of the document of a change that was not handed in,
/// which is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotShared {
    /// The document.
    pub document: Address,
    /// Whether it is the document of a change, and no staging draft.
    pub is_a_change: bool,
    /// The projects that it is for.
    pub projects: Vec<String>,
    /// The files' drafts of the changes that keep to it, or of that change; `None` where
    /// they were not read.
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
    /// The public document that gets a next version, where it is no new one.
    pub(crate) onto: Option<&'g Address>,
    /// The drafts whose own words go out.
    pub(crate) drafts: &'g [Address],
    /// The passages of other documents.
    pub(crate) passages: &'g [Passage],
    /// The links.
    pub(crate) links: &'g [Leads],
}

/// Refuses a publication by `account` that would add a version to the page on which a
/// change was handed in (CHANGE-SETS-1362), or that takes anything of a change: where one
/// of the drafts of what `goes` belongs to one, where one of the passages was written in a
/// document that does, or where one of the links leads to one, which tells of it where it
/// stands, as a quotation does (CHANGE-SETS-1363, CHANGE-SETS-1006, CHANGE-SETS-1011).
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

/// Finds whether a next version is one of a change's page, and then the first document of a
/// change among the drafts, then among those that the
/// passages were written in, and then among those that the links lead to.
fn kept_in(door: &Door<'_>, account: &str, own: &OwnSecrets, goes: Goes<'_>) -> Result<Option<KeptIn>, Fault> {
    let Goes { into, onto, drafts, passages, links } = goes;
    let onto = onto.and_then(|onto| trunk_of(&onto.to_string())).filter(|onto| account_of(onto).as_deref() == Some(account));
    // Each once, in their order: a long draft can quote one document at each second place.
    let mut met = BTreeSet::new();
    let asked: Vec<String> = drafts.iter().chain(passages.iter().map(|passage| &passage.origin)).chain(links.iter().flat_map(|link| &link.documents)).filter_map(|document| trunk_of(&document.to_string())).filter(|document| met.insert(document.clone())).collect();
    let mut looked = Looked::over(door, account, &asked.iter().chain(&onto).cloned().collect::<Vec<_>>())?;
    if let Some(onto) = &onto {
        if let (Some(of), Some(document)) = (looked.edition(onto)?, parse_address(onto)) {
            return Ok(Some(KeptIn { document, owner: None, of, quoted: None, link: None, published_in: None, unknown: Vec::new() }));
        }
    }
    for document in &asked {
        let itself = drafts.iter().any(|draft| trunk_of(&draft.to_string()).as_ref() == Some(document));
        let is_led_to = || !itself && links.iter().any(|link| link.documents.iter().any(|end| trunk_of(&end.to_string()).as_ref() == Some(document)));
        let of = match looked.of(document, itself)? {
            None if is_led_to() => looked.unnamed(document)?,
            of => of,
        };
        let Some(of) = of else { continue };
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
        let quotes: Vec<&Passage> = passages.iter().filter(|passage| from_there(&passage.origin)).collect();
        let published_in = if is_quoted { published_in(door, document, &quotes) } else { None };
        return Ok(Some(KeptIn { document: address, owner, of, quoted, link, published_in, unknown }));
    }
    Ok(None)
}

/// Returns the span of the words of a passage, as a search asks for it.
fn span_of(passage: &Passage) -> Value {
    frames::i_span(&format!("{}.0.1.{}", passage.origin, passage.first), passage.width)
}

/// Reads the public page that holds all the words of `passages`, written in the staging
/// draft `draft`, by the records that a publication left there; `None` where a word of them
/// is in none, or that does not read.
fn published_in(door: &Door<'_>, draft: &str, passages: &[&Passage]) -> Option<String> {
    let mut page = None;
    for passage in passages {
        let query = frames::find_links_four(Slot::Spans(&[one(draft)]), Slot::Spans(&[span_of(passage)]), Slot::Any, Slot::Spans(&[one(T_CORRESPONDENCE)]));
        let found = door.addrs(draft, &query).ok()?;
        let (mut covered, mut spans) = (passage.first, Vec::new());
        for value in door.link_values(&found).ok()?.into_iter().flatten().filter(|value| value.typed_exactly(T_CORRESPONDENCE)) {
            spans.push((StoredIspan::of(value.from.first()?)?, StoredIspan::of(value.to.first()?)?.document()?));
        }
        spans.sort_by_key(|(from, _)| from.first);
        for (from, to) in spans {
            if from.first <= covered && covered < from.reach() {
                covered = from.reach();
                page = Some(to);
            }
        }
        if covered < passage.first + passage.width {
            return None;
        }
    }
    page
}

/// Returns the refusal of a look that `fault` ended.
fn not_known(document: &Address, fault: Fault) -> Fault {
    let unreachable = match &fault {
        Fault::Halt(Halt::Dial(dial)) => Some(Box::new(dial.clone())),
        _ => None,
    };
    let why = match fault {
        Fault::SessionEnded => return Fault::SessionEnded,
        Fault::Busy => "the board was busy, as often as it was asked".to_string(),
        Fault::Halt(halt) => halt.in_a_line(),
        Fault::Shape { op, .. } => format!("the board's answer to `{op}` does not read"),
        fault => fault.to_string(),
    };
    Fault::ChangeNotKnown { document: document.clone(), why, unreachable }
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
/// that is a staging draft (CHANGE-SETS-1418), or the document of a change that was not
/// handed in yet (CHANGE-SETS-1380). Only a link that is homed in a private document of
/// that account marks either.
///
/// **Cost.** Two searches, each for links that nobody else can write; and where the
/// document is one of the two, the reads of what its changes hold.
///
/// # Errors
///
/// [`NoShare`].
pub fn no_share_of_a_change(board: &Board, token: &Token, document: &Address) -> Result<(), NoShare> {
    let door = Door::new(board, token);
    let look = || -> Result<Option<NotShared>, Fault> {
        let Some(own) = trunk_of(&document.to_string()) else { return Ok(None) };
        let Some(account) = account_of(&own) else { return Ok(None) };
        let mut links = Links::found(&door, &own, frames::find_links_four(Slot::Spans(&[one(&own)]), Slot::Any, Slot::Any, Slot::Spans(&marks())))?;
        if !links.stages(&own) {
            // The link of a change stands in the staging draft, another document of the
            // same account's.
            links = Links::found(&door, &own, frames::find_links_four(Slot::Spans(&[own_documents(&account)]), Slot::Spans(&[one(&own)]), Slot::Any, Slot::Spans(&[one(T_WORKS_ON)])))?;
        }
        let is_a_change = !links.stages(&own) && links.works.iter().any(|work| work.change == own);
        if !(links.stages(&own) || is_a_change) || door.metadata(&own)?.published || (is_a_change && is_handed_in(&door, &own)?) {
            return Ok(None);
        }
        let mut projects = if is_a_change { links.works.iter().filter(|work| work.change == own).filter_map(|work| work.project.clone()).collect() } else { links.projects_of(&own) };
        projects.sort();
        projects.dedup();
        let (drafts, unknown) = drafts_of(&door, &links, |work| if is_a_change { work.change == own } else { work.home == own }).map_or((None, Vec::new()), |(drafts, unknown)| (Some(drafts), unknown));
        Ok(Some(NotShared { document: document.clone(), is_a_change, projects, drafts, unknown }))
    };
    match look() {
        Ok(None) => Ok(()),
        Ok(Some(refused)) => Err(NoShare::Refused(Box::new(refused))),
        Err(fault) => Err(match not_known(document, fault) {
            Fault::ChangeNotKnown { document, why, .. } => NoShare::NotKnown { document, why },
            _ => NoShare::SessionEnded,
        }),
    }
}

/// Finds the change of `account` that has `draft` for the draft of one of its files, or that
/// left it behind as it was moved, and the path of that file; `None` where it is none of a
/// change's.
///
/// **Cost.** One search; where the account has a change, one read of what the board says
/// of the draft, two for each change, and three for the path.
///
/// # Errors
///
/// Why it is not known, as a sentence without its stop.
pub fn file_of_a_change(board: &Board, token: &Token, account: &str, draft: &Address) -> Result<Option<(FileDraft, String)>, String> {
    let door = Door::new(board, token);
    let look = || -> Result<Option<(Of, bool, Option<String>)>, Fault> {
        let Some(own) = trunk_of(&draft.to_string()) else { return Ok(None) };
        let mut looked = Looked::over(&door, account, std::slice::from_ref(&own))?;
        let Some(of) = looked.of(&own, false)? else { return Ok(None) };
        let (has_left_out, brought) = match &of {
            Of::File { change, file, .. } => looked.reads(change)?.document.as_ref().map_or((false, None), |document| (document.has_left_out(), brought_at(document, file))),
            _ => (false, None),
        };
        Ok(Some((of, has_left_out, brought)))
    };
    match look().map(|of| of.map_or((None, false, None), |(of, has_left_out, brought)| (Some(of), has_left_out, brought))) {
        Ok((Some(Of::File { file, change, project, copied_from, left_by_a_move, taken_out }), has_left_out, brought)) => {
            let path = brought.or_else(|| path_of(&door, &project, &file));
            Ok(Some((FileDraft { change, file, path, draft: draft.to_string(), now_in: copied_from.filter(|_| left_by_a_move), has_left_out, taken_out }, project)))
        }
        Ok((Some(Of::NotKnown { change, .. }), ..)) => Err(format!("the change {change} holds something that this build of skep does not know")),
        Ok(_) => Ok(None),
        Err(Fault::SessionEnded) => Err("the board had ended the session".to_string()),
        Err(fault) => match not_known(draft, fault) {
            Fault::ChangeNotKnown { why, .. } => Err(why),
            fault => Err(fault.to_string()),
        },
    }
}

/// Reads whether the change whose document is at `change` was handed in: its document
/// says so or, where a stop left that unwritten, its title is public. One whose document
/// this build does not know whole is taken for one that was not.
fn is_handed_in(door: &Door<'_>, change: &str) -> Result<bool, Fault> {
    let Ok(document) = Read::of(door, change)?.document else { return Ok(false) };
    if document.edition.is_some() {
        return Ok(true);
    }
    let Some(staging) = document.title.document() else { return Ok(false) };
    let title = frames::i_span(&format!("{}.{}", document.title.chain, document.title.first), document.title.width);
    let query = frames::find_links_four(Slot::Spans(&[one(&staging)]), Slot::Spans(&[title]), Slot::Any, Slot::Spans(&[one(T_CORRESPONDENCE)]));
    Ok(!door.addrs(&staging, &query)?.is_empty())
}

/// Refuses that `account` adds a version to `document` by the board's own `version`, where
/// that is a page on which a change of its own was handed in (CHANGE-SETS-1362). A copy that
/// another account makes of the page is that account's, and adds nothing to it.
///
/// **Cost.** One search, and one more where the account has begun a change.
///
/// # Errors
///
/// [`Fault::OfAChange`]; [`Fault::ChangeNotKnown`]; [`Fault::SessionEnded`].
pub fn no_version_by_hand(board: &Board, token: &Token, account: &str, document: &Address) -> Result<(), Fault> {
    if account_of(&document.to_string()).as_deref() != Some(account) {
        return Ok(());
    }
    let door = Door::new(board, token);
    refuse(&door, account, &OwnSecrets::none(), Goes { into: document, onto: Some(document), drafts: &[], passages: &[], links: &[] })
}

/// What a link that is about to be written names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkEnds {
    /// The documents that it is homed in.
    pub homes: Vec<Address>,
    /// The documents that an end of it names, or names words of by their addresses.
    pub documents: Vec<Address>,
    /// The passages that an end of it names by their places: a document with the first
    /// position and how many, where that is told.
    pub places: Vec<(Address, Option<(u64, u64)>)>,
}

/// Refuses a public link by `account` that leads from or to a private document of a change:
/// the document of one that was not handed in yet or a file's draft in it, and the draft of
/// the new words at any time. Whoever reads the link would learn that the change stands
/// (CHANGE-SETS-1011), whoever wrote it. A link that is homed in private says nothing to
/// anybody, and is let by.
///
/// **Cost.** One `doc_metadata`; and where an end names a private document that the caller
/// may read, a search for the links of its account, with the reads of the changes met.
///
/// # Errors
///
/// [`Fault::OfAChange`], its [`KeptIn::link`] and [`KeptIn::quoted`] `None`;
/// [`Fault::ChangeNotKnown`]; [`Fault::SessionEnded`].
pub fn no_link_to(board: &Board, token: &Token, account: &str, named: &LinkEnds) -> Result<(), Fault> {
    let door = Door::new(board, token);
    let Some(about) = named.homes.first() else { return Ok(()) };
    let kept = || -> Result<Option<KeptIn>, Fault> {
        let trunks = |documents: &mut dyn Iterator<Item = &Address>| documents.filter_map(|document| trunk_of(&document.to_string())).collect::<BTreeSet<String>>();
        let homes = trunks(&mut named.homes.iter());
        let mut ends = trunks(&mut named.documents.iter().chain(named.places.iter().map(|(document, _)| document)));
        door.prefetch_metadata(homes.iter().chain(&ends))?;
        let mut is_public = false;
        for home in &homes {
            is_public |= matches!(door.metadata(home), Ok(metadata) if metadata.published);
        }
        if !is_public {
            return Ok(None);
        }
        // A place in a private page is stored as the words that stand there: they can be
        // those of a draft that the page quotes.
        for (document, place) in &named.places {
            let Some(document) = trunk_of(&document.to_string()) else { continue };
            if !is_private(&door, &document)? {
                continue;
            }
            let (from, width) = place.unwrap_or((1, u64::from(u32::MAX)));
            let image = door.image(&document, from, width)?;
            ends.extend(image.iter().filter_map(|ispan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document()));
        }
        let mut private = Vec::new();
        for document in ends {
            if is_private(&door, &document)? {
                private.push(document);
            }
        }
        if private.is_empty() {
            return Ok(None);
        }
        let mut looked = Looked::over(&door, account, &private)?;
        for document in &private {
            let of = match looked.of(document, true)? {
                None => looked.unnamed(document)?,
                of => of,
            };
            let Some(of) = of else { continue };
            let change = match &of {
                Of::Change { .. } => Some(document),
                Of::File { change, .. } => Some(change),
                Of::Staging { .. } | Of::Unnamed { .. } | Of::NotKnown { .. } | Of::Edition { .. } => None,
            };
            if change.map(|change| is_handed_in(&door, change)).transpose()?.unwrap_or(false) {
                continue;
            }
            let Some(address) = parse_address(document) else { continue };
            let unknown = looked.unknown_of(document, &of);
            return Ok(Some(KeptIn { document: address, owner: account_of(document).filter(|owner| owner != account), of, quoted: None, link: None, published_in: None, unknown }));
        }
        Ok(None)
    };
    kept().map_err(|fault| not_known(about, fault))?.map_or(Ok(()), |kept| Err(Fault::OfAChange(Box::new(kept))))
}

/// Refuses a merge into `draft`, a draft of `account`, where that belongs to a change of its
/// own. A merge sets the whole text of the draft that it goes into, so an edit that was made
/// there would be gone, and a place that the merge leaves open would be handed in as if
/// somebody had settled it.
///
/// **Cost.** [`refuse`]'s of one draft.
///
/// # Errors
///
/// [`Fault::OfAChange`]; [`Fault::ChangeNotKnown`]; [`Fault::SessionEnded`].
#[cfg(feature = "merge")]
pub(crate) fn into_no_change(door: &Door<'_>, account: &str, draft: &Address) -> Result<(), Fault> {
    let look = || -> Result<Option<KeptIn>, Fault> {
        // In another account's draft the board lets nobody but its owner write.
        let Some(own) = trunk_of(&draft.to_string()).filter(|own| account_of(own).as_deref() == Some(account)) else { return Ok(None) };
        let mut looked = Looked::over(door, account, std::slice::from_ref(&own))?;
        let Some(of) = looked.of(&own, false)? else { return Ok(None) };
        let unknown = looked.unknown_of(&own, &of);
        Ok(Some(KeptIn { document: draft.clone(), owner: None, of, quoted: None, link: None, published_in: None, unknown }))
    };
    look().map_err(|fault| not_known(draft, fault))?.map_or(Ok(()), |kept| Err(Fault::OfAChange(Box::new(kept))))
}

/// Why a document is not shared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoShare {
    /// It is a staging draft, or the document of a change that was not handed in.
    Refused(Box<NotShared>),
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

/// Reads the drafts of the files of each change that `is` tells, and the changes among them
/// that are not known whole.
fn drafts_of(door: &Door<'_>, links: &Links, is: impl Fn(&Work) -> bool) -> Result<(Vec<FileDraft>, Vec<Unknown>), Fault> {
    let (mut drafts, mut unknown, mut met) = (Vec::new(), Vec::new(), BTreeSet::new());
    for work in links.works.iter().filter(|work| is(work)) {
        if !met.insert(&work.change) {
            continue;
        }
        match Read::of(door, &work.change)?.document {
            Ok(document) => {
                for file in files_of(&document) {
                    let path = brought_at(&document, &file.file).or_else(|| work.project.as_deref().filter(|_| drafts.len() < NAMED).and_then(|project| path_of(door, project, &file.file)));
                    let taken_out = takes_out(&document, &file.file);
                    drafts.push(FileDraft { change: work.change.clone(), file: file.file, path, draft: file.draft, now_in: None, has_left_out: document.has_left_out(), taken_out });
                }
            }
            Err(fault) => unknown.push(Unknown { change: work.change.clone(), met: fault.to_string() }),
        }
    }
    Ok((drafts, unknown))
}

/// Returns every file's draft that the change of `document` has or had: those of the files
/// that it edits and brings in, what it had edited in one that it takes out, and what a move
/// left out of it whole, which are as private as before.
fn files_of(document: &Document) -> Vec<document::File> {
    let out = document.removed.iter().filter_map(|removed| Some(document::File { file: removed.file.clone(), draft: removed.draft.clone()?, position: 0 }));
    let left = document.left.iter().filter_map(|left| Some(document::File { file: left.key().to_string(), draft: left.draft.clone()?, position: 0 }));
    document.drafts().chain(out).chain(left).collect()
}

/// Returns whether the change of `document` takes `file` out of the project.
fn takes_out(document: &Document, file: &str) -> bool {
    document.removed.iter().any(|removed| removed.file == file)
}

/// Returns the path of the file that the change of `document` brings in and that goes by
/// `file`, its draft: the project has no path of it yet, and the change itself says it. So it
/// is with one that a move left out whole.
fn brought_at(document: &Document, file: &str) -> Option<String> {
    let brought = document.added.iter().find(|added| added.draft == file).map(|added| &added.path);
    brought.or_else(|| document.left_whole(file).map(|left| &left.path)).map(|path| shown(path.as_bytes()))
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

    /// Reads the links that the search `query` finds, `about` the document it is for.
    ///
    /// **Cost.** The search, and one read of the links where there are any.
    fn found(door: &Door<'_>, about: &str, query: Value) -> Result<Links, Fault> {
        let found = door.addrs(about, &query)?;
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
        // A file's draft was staged from a version of the file; that of a file which a
        // change brings in was made from none, and the change alone says whose it is.
        let base = self.door.metadata(document)?.base.as_deref().and_then(trunk_of);
        let works = self.works_of(document)?;
        if let Some(work) = works.iter().find(|work| work.change == document) {
            return Ok(Some(Of::Change { project: work.project.clone().unwrap_or_default() }));
        }
        let held = if itself { self.made_from(document)? } else { vec![document.to_string()] };
        let mut unknown = Vec::new();
        for work in works {
            let project = work.project.clone().unwrap_or_default();
            let read = self.reads(&work.change)?;
            let own = match &read.document {
                Ok(change) => files_of(change).into_iter().find(|own| base.as_ref() == Some(&own.file) || held.contains(&own.draft)).map(|own| (takes_out(change, &own.file), own)),
                Err(_) => {
                    let names = held.iter().any(|draft| read.names(draft));
                    unknown.push((work, project, names));
                    continue;
                }
            };
            let Some((taken_out, own)) = own else { continue };
            let is = |copied_from: Option<String>, left_by_a_move| Ok(Some(Of::File { file: own.file.clone(), change: work.change.clone(), project: project.clone(), copied_from, left_by_a_move, taken_out }));
            if own.draft == document {
                return is(None, false);
            }
            // The drafts that the change had of the file one behind the other, the newest
            // first.
            let line = match self.made_from(&own.draft) {
                // A board that was put back to an older copy can lack it.
                Err(Fault::NoSuchDocument(_)) => vec![own.draft.clone()],
                line => line?,
            };
            if self.is_left_by_a_move(document, &line)? {
                return is(Some(own.draft.clone()), true);
            }
            if held.iter().any(|draft| line.contains(draft)) {
                return is(Some(own.draft.clone()), false);
            }
        }
        for (work, project, names) in unknown {
            let is_of_its_project = || -> Result<bool, Fault> {
                let Some(file) = base.as_ref().filter(|_| work.project.is_some()) else { return Ok(false) };
                Ok(!paths_to(self.door, &project, file)?.is_empty())
            };
            if names || is_of_its_project()? {
                return Ok(Some(Of::NotKnown { change: work.change, project }));
            }
        }
        Ok(None)
    }

    /// Returns what `document`, which no change names, is where it holds a new file's words: a
    /// private draft that was made from no file, and of which every word stands in a staging
    /// draft of its own account.
    fn unnamed(&self, document: &str) -> Result<Option<Of>, Fault> {
        if self.links.is_empty() || !self.asked.contains(document) || !is_private(self.door, document)? || self.links.stages(document) {
            return Ok(None);
        }
        let metadata = self.door.metadata(document)?;
        let Some(count) = metadata.own_count.filter(|count| *count > 0 && metadata.base.is_none()) else { return Ok(None) };
        let mut projects = BTreeSet::new();
        for ispan in self.door.image(document, 1, count)? {
            let home = StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document();
            let Some(home) = home.filter(|home| self.links.stages(home) && account_of(home) == account_of(document)) else { return Ok(None) };
            projects.extend(self.links.projects_of(&home));
        }
        Ok(Some(Of::Unnamed { projects: projects.into_iter().collect() }))
    }

    /// Returns whether `document`, a public one, is a page on which a change of its own
    /// account was handed in: whether words of one of the account's staging drafts were
    /// published there, a change's title among them or one that says so itself. A change
    /// that this build does not know whole may be the one.
    fn edition(&mut self, document: &str) -> Result<Option<Of>, Fault> {
        let owner = account_of(document);
        let staging: BTreeSet<&String> = self.links.staging.iter().map(|(home, _)| home).chain(self.links.works.iter().map(|work| &work.home)).filter(|home| account_of(home) == owner).collect();
        let homes: Vec<Value> = staging.iter().map(|home| one(home)).collect();
        if homes.is_empty() || self.door.addrs(document, &frames::find_links_four(Slot::Spans(&homes), Slot::Any, Slot::Spans(&[one(document)]), Slot::Spans(&[one(T_CORRESPONDENCE)])))?.is_empty() {
            return Ok(None);
        }
        // Words that are no change's may have been published by hand before. It is a
        // change's page where a change says so, or where its title went out there.
        let works: Vec<Work> = self.links.works.iter().filter(|work| account_of(&work.home) == owner).cloned().collect();
        for work in works {
            let of_it = || Ok(Some(Of::Edition { change: Some(work.change.clone()) }));
            let Ok(change) = &self.reads(&work.change)?.document else { return of_it() };
            if change.edition.as_deref() == Some(document) {
                return of_it();
            }
            let title = frames::i_span(&format!("{}.{}", change.title.chain, change.title.first), change.title.width);
            let query = frames::find_links_four(Slot::Spans(&[one(&work.home)]), Slot::Spans(&[title]), Slot::Spans(&[one(document)]), Slot::Spans(&[one(T_CORRESPONDENCE)]));
            if !self.door.addrs(document, &query)?.is_empty() {
                return of_it();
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

    /// Returns whether a move of a change left `document` behind, where `line` are the drafts
    /// that the change had of the file: one of those, or one that a move made from one of
    /// them. A move gives the draft that it makes another base than the one that it makes it
    /// from has; so does a merge into a copy by hand, which leaves its mark there.
    fn is_left_by_a_move(&self, document: &str, line: &[String]) -> Result<bool, Fault> {
        let mut at = document.to_string();
        let mut met = BTreeSet::new();
        while !line.contains(&at) {
            let metadata = self.door.metadata(&at)?;
            let Some(source) = metadata.source.as_deref().and_then(trunk_of).filter(|source| met.insert(source.clone())) else { return Ok(false) };
            if matches!(metadata.merge, Ok(Some(_))) || !is_private(self.door, &source)? || self.door.metadata(&source)?.base == metadata.base {
                return Ok(false);
            }
            at = source;
        }
        Ok(true)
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
            Of::Unnamed { .. } | Of::Edition { .. } => Vec::new(),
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

    /// Says that no public link leads there.
    pub fn said_of_a_link(&self) -> String {
        let is_known = !matches!(self.of, Of::NotKnown { .. });
        let sort = if is_known { "a private document of a change" } else { "what may be a private document of a change: that is not known" };
        let when = if matches!(self.of, Of::Unnamed { .. }) { "No change that is handed in has it" } else if matches!(self.of, Of::Staging { .. }) { "Changes that are not handed in may stand in it at any time" } else { "The change is not handed in" };
        format!(
            "No link was written: it would be public, and it names {}, {}. That is {sort}. {when}, and whoever read the link would learn that one stands. {} A link that is homed in a private document of yours is let by{}",
            self.document,
            self.what(),
            self.way_on(),
            unknown_said(&self.unknown)
        )
    }

    /// Says that no merge goes into it.
    pub fn said_of_a_merge_into_it(&self) -> String {
        let is_known = !matches!(self.of, Of::NotKnown { .. });
        format!(
            "Nothing was merged and nothing was written: {} {}. It is {}. A merge into a change is not built yet. It would set the whole text of the draft, so the edits that were made in the change would be taken out of it, and a place that the merge leaves open would be handed in with it. The change stands as it stood. A merge into a draft that is none of a change's goes as before: `--new` makes one{}",
            self.document,
            if is_known { "belongs to a change" } else { "may belong to a change, which is not known" },
            self.what(),
            unknown_said(&self.unknown)
        )
    }

    /// Says who hands the change in, and how, as a sentence.
    fn way_on(&self) -> String {
        match (&self.owner, &self.of) {
            (Some(owner), _) => format!("It goes out only when its maker, the account {owner}, hands the change in, and nobody else can."),
            (None, Of::File { change, copied_from: Some(own), left_by_a_move: true, taken_out: false, .. }) => format!("It goes out by no line. What the change has of the file is in {own} now, and that goes out when you hand the change in, by `skep seal -m <summary> --change {change}`."),
            (None, Of::File { taken_out: true, .. }) => "It goes out by no line, and by no seal: the change takes the file out of the project now.".to_string(),
            (None, Of::Change { .. }) => format!("It goes out when you hand the change in, by `skep seal -m <summary> --change {}`.", self.document),
            (None, Of::File { change, file, .. }) if self.is_new(file) => format!("It goes out when you hand the change {change} in, which this build cannot do while the change brings a file in: a later build can, by `skep seal`."),
            (None, Of::File { change, .. }) => format!("It goes out when you hand the change in, by `skep seal -m <summary> --change {change}`."),
            (None, _) => "What is in a change goes out when you hand that one in, by `skep seal -m <summary> --change <change>`.".to_string(),
        }
    }

    fn told(&self, merges: bool) -> String {
        let document = &self.document;
        let what = self.what();
        let is_known = !matches!(self.of, Of::NotKnown { .. });
        let mut out = "Nothing was published by this: ".to_string();
        if let Of::Edition { change } = &self.of {
            let line = change.as_deref().unwrap_or("<change>");
            out.push_str(&format!("{document} is the public page on which you handed in a change, and each version of it is a seal of that change. A version made by hand would stand in the place of the newest seal, which could then never land. What puts a newer one there is `skep seal -m <summary> --change {line}`, once the change was edited. Words of another kind go into a page of their own"));
            return out;
        }
        if let Some(link) = &self.link {
            let sort = if is_known { "to what belongs to a change" } else { "to what may belong to a change: that is not known" };
            out.push_str(&format!("the link {link}, which would go out with it, leads {sort}. It leads to {document}, {what}. "));
            out.push_str("No part of a change goes out by hand, and a reader of the link would see which draft it leads to. Leave the link out, or take it back, and publish again: the rest goes out as it would have");
            return out + &unknown_said(&self.unknown);
        }
        let Some(Quoted { draft, places, words }) = &self.quoted else {
            out.push_str(&if is_known { format!("{document} belongs to a change. It is {what}. ") } else { format!("whether {document} belongs to a change is not known. It is {what}. ") });
            out.push_str("No part of a change goes out by hand. ");
            out.push_str(self.way_on().trim_end_matches('.'));
            if let Some((file, _)) = self.copied_file() {
                out.push_str(&format!(". A draft that is staged from {file} itself is no part of the change, and goes out as a page of its own"));
            }
            return out + &unknown_said(&self.unknown);
        };
        let place = |(at, width): &(u64, u64)| if *width == 1 { format!("position {at}") } else { format!("positions {at} to {}", at + width - 1) };
        let places = places.iter().map(place).collect::<Vec<_>>().join(" and ");
        let words = words.as_ref().map(|words| format!(" (“{words}”)")).unwrap_or_default();
        let whose = if merges { "the merged text" } else { "it" };
        if let Some(page) = &self.published_in {
            out.push_str(&if merges { "the merge would bring in a passage ".to_string() } else { format!("{draft} quotes a passage ") });
            out.push_str(&format!("from a private draft. It stands at {places} of {whose}{words}. Its words are public by now: they went out in {page}, when a change was handed in. But it is quoted from {document}, {what}, and a reader of the page would see that draft's address and none of the words. Quote the passage from {page} instead, and publish again"));
            return out + &unknown_said(&self.unknown);
        }
        out.push_str(&if merges { "the merge would bring in a passage that ".to_string() } else { format!("{draft} quotes a passage that ") });
        out.push_str(if is_known { "belongs to a change. " } else { "may belong to a change: that is not known. " });
        out.push_str(&format!("It stands at {places} of {whose}{words}, and was written in {document}, {what}. "));
        out.push_str("No part of a change goes out by hand, and a reader of the page would see from which draft the passage comes, even where its words are withheld. ");
        out.push_str(&self.way_on());
        out.push(' ');
        out.push_str(&if merges { "Leave the passage out, and the rest of the merge goes out".to_string() } else { format!("Take the passage out of {draft} and publish it again: the rest goes out as it would have") });
        out + &unknown_said(&self.unknown)
    }

    /// Returns whether `file`, as the change names it, is one that it brings in: such a file
    /// has no document of its own, and goes by the change's draft of it.
    fn is_new(&self, file: &str) -> bool {
        match &self.of {
            Of::File { copied_from, .. } => copied_from.as_deref().unwrap_or(&self.document.to_string()) == file,
            _ => false,
        }
    }

    /// Returns the file of the project, and the change's own draft of it, where the document
    /// is a copy of that draft that somebody staged.
    fn copied_file(&self) -> Option<(&String, &String)> {
        match &self.of {
            Of::File { file, copied_from: Some(own), left_by_a_move: false, .. } if !self.is_new(file) => Some((file, own)),
            _ => None,
        }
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
            Of::Unnamed { projects } => format!("a private draft that holds a new file, whose words stand in the draft in which {keep} the new words of {whose} changes of {}; no change names it, as after an import that was stopped, or once a change let the file go", named(projects)),
            Of::File { file, change, project, copied_from, .. } if self.is_new(file) => {
                let copy = copied_from.as_ref().map(|draft| format!("a copy of {draft}, ")).unwrap_or_default();
                format!("{copy}the private draft in which {keep} a new file that {whose} change {change} brings into the project {project}")
            }
            Of::File { file, change, project, copied_from: Some(own), left_by_a_move: true, taken_out: false } => format!("a private draft in which {keep} what {whose} change {change} of the project {project} had of the file {file} before it was moved to another state, or before that was taken back. It is no part of the change now, which has the file in {own}"),
            Of::File { file, change, project, taken_out: true, .. } => format!("a private draft in which {keep} what {whose} change {change} of the project {project} had edited in the file {file} before it took that file out"),
            Of::File { file, change, project, copied_from, .. } => {
                let copy = copied_from.as_ref().map(|draft| format!("a copy of {draft}, ")).unwrap_or_default();
                format!("{copy}the private draft in which {keep} the file {file} as {whose} change {change} of the project {project} has it")
            }
            Of::Edition { .. } => "the public page on which a change was handed in".to_string(),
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
        let NotShared { document, is_a_change, projects, drafts, unknown } = self;
        let mut out = if *is_a_change {
            format!(
                "Nothing was shared by this: {document} is the private document that says which files one of your changes of {} edits, and that change is not handed in. Who shares with whom, and when, everybody can see, so the share itself would say that a change is coming. Nobody is shown one before: once you hand it in, by `skep seal -m <summary> --change {document}`, everybody can read it. ",
                named(projects)
            )
        } else {
            format!(
                "Nothing was shared by this: {document} is the private draft in which you keep the titles and the new words of your changes of {}, of those that are not handed in too; a hidden one may be among them. Whoever reads the draft reads the words of all of them, so it is shared with nobody by itself. ",
                named(projects)
            )
        };
        let these = if *is_a_change { "This change has" } else { "None of these changes has" };
        match drafts.as_deref() {
            None => out.push_str("What can be shared by itself is the draft of one file, as a change has it. Which those are was not read now: try again in a moment"),
            Some([]) if unknown.is_empty() => out.push_str(&format!("{these} edited {} file yet, so there is no draft of one to share by itself", if *is_a_change { "no" } else { "a" })),
            Some([]) => out.push_str("What can be shared by itself is the draft of one file, as a change has it, and this build finds none"),
            Some(drafts) => {
                out.push_str("What can be shared by itself is the draft of one file. Its reader sees the file as the change has it, but not the new words: each shows as withheld words of ");
                out.push_str(&format!("{}. No share shows a reader the new words of one file alone. ", if *is_a_change { "another draft of yours".to_string() } else { document.to_string() }));
                out.push_str(if drafts.len() == 1 { "The one there is:" } else { "Those there are:" });
                for FileDraft { change, file, path, draft, .. } in drafts.iter().take(NAMED) {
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
    format!("whether {document} belongs to a change, or holds anything of one, is not known: {why}. So {act}; try again in a moment")
}
