//! What a merge would publish, told before anything is sent (CLIENT-2978, PUB-3025).
//!
//! Whoever publishes a merge says yes to a statement of it. [`foresee`] makes what that
//! statement is of: it composes the very shot that [`land`](super::land) would send, asks
//! everything that would refuse it, and gives the digest that the yes names it by. A merge
//! that would be refused has no statement and no digest, so nobody says yes to one and is
//! refused behind it; and no digest is made over words in which the check for secrets
//! found one (PUB-3006).
//!
//! **What the board alone would judge** is asked by reads where one tells it: whether the
//! document and the draft are the merger's, whether another version stands behind the head
//! by now, whether each document that the new version would show words of can be read, and
//! what the board prices the publication at. A board that has halted its writes, or that
//! is busy at the send, is met there.

use std::collections::BTreeSet;

use skep_address::Address;

use crate::board::Board;
use crate::leak_gate::Said;
use crate::merge::compose::Ispan;
use crate::merge::reads::{head_of, ispans_of, session_ended, stretches, Family, Merged, OnEnd, Refusal, Side};
use crate::merge::windows::{self, Answers, ShotParts, WindowPart};
use crate::publication::request::price_with;
use crate::publication::{Door, Fault};

use super::landing::Merger;
use super::shot::{draft_of, GoesOut};
use super::writer::Writer;

/// What a merge that is published from the head would make public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foreseen {
    /// The digest that a yes names it by ([`land_as_agreed`](super::land_as_agreed)).
    pub digest: String,
    /// The text of the new version, piece after piece.
    pub out: Vec<GoesOut>,
    /// How many positions of the head the new version has not.
    pub gone: u64,
    /// The versions that it marks as superseded, for good.
    pub supersedes: Vec<Address>,
    /// Each private passage with the answer that was given for it.
    pub answers: Vec<WindowPart>,
    /// What the check for secrets says of the words.
    pub said: Said,
}

/// Returns what `merged`, published from the head under `answers`, would make public, its
/// record to go into `journal`: nothing is sent.
///
/// Whether the merge is public already is not asked here: [`resume`](super::resume) finds
/// it, and a caller asks that first.
///
/// # Errors
///
/// Every refusal of [`land`](super::land)'s that a read tells: a private passage without
/// an answer, an open gap, a secret, a head that holds the merge already, a journal that
/// takes no record among them; [`Refusal::HeadMoved`] where another version stands behind
/// the head; and [`Refusal::WouldBeRefused`], [`Refusal::UnownedDraft`] and
/// [`Refusal::WindowWithheld`] for what the board would refuse.
pub fn foresee(board: &Board, merged: &Merged, merger: Merger<'_>, answers: &Answers, journal: Option<&Address>) -> Result<Foreseen, Refusal> {
    let writer = Writer::new(board, merger, OnEnd::Rerun);
    let shot = windows::step(&writer, merged, answers, None)?;
    writer.check_journal(journal, "the merge cannot land")?;
    writer.is_the_mergers(merged)?;
    let doc = &merged.inputs.doc;
    if let Some(head) = head_of(board, Some(merger.token), doc)?.filter(|head| *head != merged.inputs.head) {
        return Err(Refusal::HeadMoved { doc: doc.clone(), head });
    }
    writer.shows_what_it_may(merged, &shot)?;
    let ready = writer.ready(merged, draft_of(merged, None).as_ref(), &shot, &mut None)?;
    let price = price_with(&Door::new(board, merger.token), &ready.request).map_err(priced)?;
    if let Some((term, past)) = price.over.first() {
        return Err(Refusal::WouldBeRefused { code: "publication_over_budget", why: format!("this merge is more than one publication may carry: {term:?} is {past} past the most that the board takes") });
    }
    let held: Vec<Ispan> = ready.out.iter().map(|piece| piece.ispan.clone()).collect();
    let stood = merged.maps.first().map_or(Ok(Vec::new()), |head| ispans_of(&head.ispans))?;
    let gone = super::replaced_stretches(&stood, &held, &mut |_| {}).iter().map(|stretch| stretch.width).sum();
    Ok(Foreseen { digest: ready.digest, gone, supersedes: ready.request.supersede.clone(), answers: shot.given.clone(), said: ready.said, out: ready.out })
}

/// Returns the refusal that a fault of the price's read is.
fn priced(fault: Fault) -> Refusal {
    match fault {
        Fault::Halt(halt) => Refusal::Halt(halt),
        Fault::SessionEnded => session_ended("asking what the merge's publication costs", OnEnd::Rerun),
        fault => super::own_fault_face("the board did not say what this publication costs", format!("{fault:?}")),
    }
}

impl Writer<'_> {
    /// Checks that the document, and each draft that the merge takes words from, is the
    /// merger's own: the board takes a version of nobody else's.
    fn is_the_mergers(&self, merged: &Merged) -> Result<(), Refusal> {
        let account = self.merger.account;
        let doc = &merged.inputs.doc;
        let owner = self.reader.metadata(doc, None)?.owner;
        if owner != account {
            return Err(Refusal::WouldBeRefused { code: "not_owner", why: format!("{doc} is the account {owner}'s, and only its owner publishes a version of it: this line acts as {account}") });
        }
        for side in &merged.inputs.sides {
            if let Side::Draft { at, .. } = side {
                if self.reader.metadata(at, None)?.owner != account {
                    return Err(Refusal::UnownedDraft { draft: at.clone() });
                }
            }
        }
        Ok(())
    }

    /// Checks that the merger may read each document that the version would show words of,
    /// but for words that the head shows already, of which the board asks nothing.
    fn shows_what_it_may(&self, merged: &Merged, shot: &ShotParts) -> Result<(), Refusal> {
        let head = merged.maps.first().map_or(&[][..], |head| head.ispans.as_slice());
        let mut read = BTreeSet::new();
        for placed in shot.ispans.iter().filter(|placed| placed.family == Family::Window && !windows::carried(head, &placed.ispan)) {
            let origin = &placed.ispan.origin;
            if !read.insert(origin.clone()) {
                continue;
            }
            match self.reader.metadata(origin, None) {
                Ok(_) => {}
                Err(Refusal::Unreadable(_)) => {
                    let positions = stretches(shot.ispans.iter().map(|placed| (placed.ispan.origin == *origin && !windows::carried(head, &placed.ispan), placed.ispan.width)));
                    return Err(Refusal::WindowWithheld { origin: origin.clone(), positions });
                }
                Err(other) => return Err(other),
            }
        }
        Ok(())
    }
}
