//! Whether a draft shows its reader anything of a document that they may not read
//! (PUB-2210, PUB-2874, PUB-3034).
//!
//! What a draft quotes stands in it as the address and the length of the words, whose own
//! document says who reads them: a reader who may not is shown where they stand, whose they
//! are and how long. A link is shown whole to whoever reads the document that it stands in.
//! And a reader of the draft asks for its earlier states as for this one.
//!
//! **What is answered** is yes or no, for one sentence of a statement. Which documents they
//! are is not told. *No* is said only where it is known. Where a read fails, or where only a
//! long search would tell, the answer is *yes*: too much said wins over too little.
//!
//! **How the past is told without a walk through it.** The board's change feed names each
//! write of a draft by its kind, a page of them in one request. Words come into a draft from
//! elsewhere only by some kinds of write ([`BRINGS_NOTHING`] has the others), and every later
//! state holds no more of them than the state right behind such a write. So the states
//! behind those writes are all there is to look at, and a draft that was only typed in has
//! none. Its links stand at numbers that run without a gap, those that were taken back too,
//! so one request reads them all.
//!
//! **What it costs.** At most one page of the feed, [`STATES`] earlier states, one list of
//! links, one list of documents, and what each of [`OWNERS`] accounts has shared. A draft
//! with more of any of these is one of which it is not known: nothing is asked for each
//! link, and nothing for each state.

use std::collections::{BTreeSet, HashMap};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use skep_address::{Address, Level};

use super::{answered, in_one_line, issued, lies_in, shape_face, Grant, GrantState, Grantee};
use crate::address::{account_of, document_of, parse_address};
use crate::board::answers;
use crate::board::{frames, AtAnswer, Board, ChangesAnswer, ChangesQuery, Rejection, Token, DEFAULT_CHANGES_LIMIT};
use crate::halt::Halt;

/// How many writes of a draft are looked at. A draft with more has a long past.
const WRITES: u64 = DEFAULT_CHANGES_LIMIT;

/// How many earlier states of it are read.
const STATES: usize = 12;

/// How many of its links are read, those that were taken back among them.
const LINKS: u64 = 1_024;

/// Of how many other accounts it is asked what they have shared.
const OWNERS: usize = 12;

/// The kinds of write that bring no words in from another document: what is typed, taken
/// out or moved within the draft, and its links. Any other may, one that this client does
/// not know among them.
const BRINGS_NOTHING: [&str; 9] = ["create_new_document", "insert", "delete", "rearrange", "make_link", "edit_link", "nullify", "assert_sup", "emit"];

/// The kinds of write that leave no link in the draft.
const LINKS_NOTHING: [&str; 8] = ["create_new_document", "insert", "delete", "rearrange", "copy", "reinstate", "edit", "set_arrangement"];

/// Returns whether `draft`, which is the caller's own, shows `reader` where a document
/// stands that they may not read, by what it quotes or links to, or once did; and *yes*
/// where that is not known.
///
/// At [`Grantee::Privashed`] the reader is every account: what one of them may not read
/// counts.
pub fn shows_what_is_closed(board: &Board, token: &Token, draft: &Address, reader: &Grantee) -> bool {
    others(board, token, draft).ok().flatten().is_none_or(|others| is_any_closed(board, token, &others, reader).unwrap_or(true))
}

/// Returns each other document that `draft` names, or once named; `None` where only a long
/// search would tell.
fn others(board: &Board, token: &Token, draft: &Address) -> Result<Option<BTreeSet<String>>, Halt> {
    let draft = draft.to_string();
    let v = answered(board, Some(token), &frames::doc_metadata(&[&draft]), "reading the draft")?;
    let Some(read) = answers::sole_entry(&v).and_then(answers::metadata) else { return Ok(None) };
    let Some(born) = read.at else { return Ok(None) };
    // Whoever may read the draft is told these too, whether or not they may read them.
    let mut found: BTreeSet<String> = read.source.iter().chain(&read.base).filter_map(|source| document_of(source)).collect();
    match &read.merge {
        Ok(merge) => found.extend(merge.iter().flat_map(|merge| merge.sides.iter().chain([&merge.head])).filter_map(|named| document_of(named))),
        Err(_) => return Ok(None),
    }

    let query = ChangesQuery { since: born.saturating_sub(1), under: Some(&draft), drafts: true, limit: Some(WRITES) };
    let ChangesAnswer::Page(page) = board.changes(Some(token), &query)? else { return Ok(None) };
    // A page that does not begin with the draft's own beginning leaves out what came before.
    if page.more || page.changes.first().and_then(|row| row["at"].as_u64()) != Some(born) {
        return Ok(None);
    }
    // What a merge into it was made of is told of each state that it had then.
    for row in &page.changes {
        let of_a_merge = row["merge"]["sides"].as_array().into_iter().flatten().chain([&row["merge"]["head"], &row["base"]]);
        found.extend(of_a_merge.filter_map(|named| document_of(named.as_str()?)));
    }
    let kind = |row: &Value| row["op"].as_str().map(str::to_string);
    let is_one_of = |row: &Value, kinds: &[&str]| kind(row).is_some_and(|kind| kinds.contains(&kind.as_str()));
    let brought: Vec<Option<u64>> = page.changes.iter().filter(|row| !is_one_of(row, &BRINGS_NOTHING)).map(|row| row["at"].as_u64()).collect();
    if brought.len() > STATES {
        return Ok(None);
    }
    for at in brought {
        let Some(state) = at.map(|at| state_at(board, token, &draft, at)).transpose()?.flatten() else { return Ok(None) };
        found.extend(state);
    }
    if page.changes.iter().any(|row| !is_one_of(row, &LINKS_NOTHING)) {
        let Some(named) = named_by_links(board, token, &draft)? else { return Ok(None) };
        found.extend(named);
    }
    found.remove(&draft);
    Ok(Some(found))
}

/// Returns the documents whose words stood in `draft` at `at`; `None` where the board does
/// not give them whole in one answer.
fn state_at(board: &Board, token: &Token, draft: &str, at: u64) -> Result<Option<Vec<String>>, Halt> {
    for wait in [20, 60, 180, 0] {
        match board.op_at(Some(token), at, &frames::image(draft, 1, u64::MAX - 1))? {
            AtAnswer::Document(v) => return Ok(answers::whole_image(&v).map(|image| image.ispans().iter().filter_map(|ispan| document_of(&format!("{}.1", ispan.prefix))).collect())),
            AtAnswer::Busy if wait > 0 => thread::sleep(Duration::from_millis(wait)),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// Returns the documents that the links of `draft` name, those taken back among them;
/// `None` where it has more links than are read, or one that names a stretch of documents.
fn named_by_links(board: &Board, token: &Token, draft: &str) -> Result<Option<Vec<String>>, Halt> {
    let links: Vec<String> = (1..=LINKS).map(|number| format!("{draft}.0.2.{number}")).collect();
    let Some(answer) = board.op_list(Some(token), &frames::read_link(&links))? else { return Ok(None) };
    if Rejection::of(answer.document()).is_some() {
        return Ok(None);
    }
    let (mut named, mut reads, mut last) = (Vec::new(), true, false);
    let each = answer.each(
        |_, entry| {
            let Some(link) = answers::link_value(entry) else { return Err(()) };
            last = link.is_some();
            for span in link.iter().flat_map(|link| link.from.iter().chain(&link.to).chain(&link.ty)) {
                match document_of(&span.start) {
                    Some(document) => {
                        reads &= document != span.start || span.is_unit();
                        named.push(document);
                    }
                    // An account or a node, of which everybody may know that it stands.
                    None => reads &= span.is_unit(),
                }
            }
            Ok(())
        },
        |_| (),
    );
    Ok((each.is_ok() && reads && !last).then_some(named))
}

/// Returns whether any of `documents` is closed to `reader`.
fn is_any_closed(board: &Board, token: &Token, documents: &BTreeSet<String>, reader: &Grantee) -> Result<bool, Halt> {
    if documents.is_empty() {
        return Ok(false);
    }
    let documents: Vec<&str> = documents.iter().map(String::as_str).collect();
    if documents.len() > frames::MAX_WIRE_LIST {
        return Ok(true);
    }
    let v = answered(board, Some(token), &frames::doc_metadata(&documents), "reading what the draft names")?;
    let entries = answers::list_entries(&v).filter(|entries| entries.len() == documents.len()).ok_or_else(|| shape_face("doc_metadata", &v))?;
    let mut shared: HashMap<String, Vec<(Grant, GrantState)>> = HashMap::new();
    for (document, entry) in documents.into_iter().zip(entries) {
        let owner = match Rejection::of_entry(entry, "doc_metadata") {
            // An address at which no document was ever made: there is nothing of it to see.
            Some(rejection) if rejection.key() == "doc_not_registered" => continue,
            // The caller may not read it either, so it is not published.
            Some(rejection) if rejection.key() == "withheld" => account_of(document),
            Some(_) => return Ok(true),
            None => match answers::metadata(entry) {
                Some(read) if read.published => continue,
                Some(read) => Some(read.owner),
                None => return Ok(true),
            },
        };
        let Some((owner, document)) = owner.and_then(|owner| parse_address(&owner)).zip(parse_address(document)) else { return Ok(true) };
        if let Grantee::Account(reader) = reader {
            if *reader == owner || in_one_line(reader, &owner) {
                continue;
            }
        }
        let name = owner.to_string();
        if !shared.contains_key(&name) {
            if shared.len() == OWNERS {
                return Ok(true);
            }
            shared.insert(name.clone(), issued(board, Some(token), &name)?);
        }
        let opens = |(grant, state): &(Grant, GrantState)| *state == GrantState::Live && (grant.grantee == *reader || grant.grantee == Grantee::Privashed) && lies_in(&document, grant.reach());
        debug_assert_eq!(document.level(), Level::Document);
        if !shared[&name].iter().any(opens) {
            return Ok(true);
        }
    }
    Ok(false)
}
