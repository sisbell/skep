//! A change of the list of judges that goes in ahead of every other (CHANGE-SETS-1447,
//! CHANGE-SETS-1448).
//!
//! Who may judge is read from the state that a change lands over, so a judge whom the person
//! has taken out would else let more in. Once the person whose project it is has said yes to
//! a change of that list and of nothing else, another change waits until it has landed.
//!
//! **For as long as it could land as it was sealed,** and no longer: it has the person's yes,
//! which reads signed and which they have not taken back; its seal is the newest of its
//! change, and no giving up stands behind it; the project still has the state that it was made
//! over; and all that it rests on reads signed, with a list that this build reads whole. A
//! landing of it makes another state, and so does every other landing, so one that has landed
//! or was left behind holds nothing up.
//!
//! **Two such lists do not wait for each other.** The one that is asked about lands, and the
//! other is then left behind.
//!
//! **Where it is looked for:** among the yeses in the person's own documents of links for the
//! project, which are few and theirs alone, and not among the project's changes, which anybody
//! can add to.

use std::collections::BTreeSet;

use super::{is_of_the_record_alone, new_record};
use crate::address::account_of;
use crate::board::frames::{T_ACCEPTED, T_READ_WITH};
use crate::change::judges::PATH;
use crate::change::rests::Asks;
use crate::change::sealed;
use crate::tree::read::{home_of, Asked, Reader, Refusal};
use crate::tree::state::order;
use crate::unsealed::one_document;

/// Finds the public documents in which `account` keeps its links for the project `tree`, by
/// their addresses: one, or several where two runs have each made one (CHANGE-SETS-1281). A
/// public page that no link leads to from the project is none.
///
/// **Cost.** One query, and one `doc_metadata` for each document that it finds.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn documents_of_links(reader: &Reader<'_>, account: &str, tree: &str) -> Result<Vec<String>, Refusal> {
    let links = reader.every(Asked { from: Some(tree), ty: &[T_READ_WITH], ..Asked::default() }, |link, value| {
        let to = one_document(&value.to);
        value.typed_exactly(T_READ_WITH) && one_document(&value.from).as_deref() == Some(tree) && to.is_some() && to.as_deref() == home_of(link) && home_of(link).and_then(account_of).as_deref() == Some(account)
    })?;
    let mut documents: Vec<String> = links.iter().filter_map(|(link, _)| home_of(link).map(str::to_string)).collect();
    documents.sort_by(|a, b| order(a, b));
    documents.dedup();
    let mut public = Vec::with_capacity(documents.len());
    for document in documents {
        if reader.metadata(&document)?.is_some_and(|entry| entry["published"] == true) {
            public.push(document);
        }
    }
    Ok(public)
}

/// Finds the seal of a change of the list of judges alone that is to land before any other in
/// the project `tree`, with the position at which the person's yes to it was given; `current` being its state and `person` whose it is; `edition` is the
/// page of the change that is asked about, which waits for none of its own seals.
///
/// **Cost.** One query for the person's documents of links, and one for the yeses in each. Of
/// each seal that they name two `doc_metadata` and its words; and of one over this state what
/// [`Asks::about`] costs.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn goes_first(reader: &Reader<'_>, tree: &str, current: &str, person: &str, edition: &str) -> Result<Option<(String, Option<u64>)>, Refusal> {
    let mut seals = BTreeSet::new();
    for home in documents_of_links(reader, person, tree)? {
        for (_, value) in reader.every(Asked { home: Some(&home), ty: &[T_ACCEPTED], ..Asked::default() }, |link, value| home_of(link) == Some(home.as_str()) && value.typed_exactly(T_ACCEPTED))? {
            seals.extend(value.to.iter().filter(|span| span.is_unit() && home_of(&span.start).is_none()).map(|span| span.start.clone()));
        }
    }
    let (board, token) = reader.under();
    for seal in seals {
        let sealed = match sealed::read(reader, &seal) {
            Ok(Ok(sealed)) => sealed,
            Ok(Err(_)) => continue,
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(_) => continue,
        };
        // One that brings the list in, or takes it out, no build lands yet, so nothing waits for it.
        let is_one = sealed.says.paths().is_empty() && sealed.edition != edition && sealed.project() == Some(tree) && sealed.says.state == current && is_of_the_record_alone(&sealed);
        if !is_one || sealed::newest(reader, &sealed.edition)?.as_deref() != Some(seal.as_str()) {
            continue;
        }
        let rests = Asks::new(board, token).about(&seal, current)?;
        let their_yes = rests.voices.iter().find(|voice| voice.account == person).and_then(|voice| voice.yes()).map(|yes| yes.judgment.at);
        let reads_whole = rests.files.iter().any(|file| file.path == PATH && new_record(&file.after.bytes).is_ok());
        if let (Some(at), true, true) = (their_yes, rests.is_signed(), reads_whole) {
            return Ok(Some((seal, at)));
        }
    }
    Ok(None)
}
