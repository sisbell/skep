//! The states of a project one behind another, each by what its maker signed.
//!
//! A snapshot names the state that it replaces, and its record says by which act it was
//! made. Both are signed, so whoever walks from a state back by them meets every state
//! between: one that the board leaves out is named all the same by the one after it.

use std::collections::BTreeSet;
use std::rc::Rc;

use super::ground::first_of_the_record;
use super::reading::{as_read, landing, Reading, Sought};
use super::thing::{Amiss, Side, Thing, What};
use crate::board::frames::T_SNAPSHOT;
use crate::halt::Halt;
use crate::publication::StoredIspan;
use crate::tree::read::{Act, Statement, StatementFault};
use crate::verify::word::LinkRead;

/// A state, by what its snapshot and its record say, each where it holds.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::change) struct Made {
    pub(super) snapshot: String,
    /// The position of the snapshot, by the board's word.
    pub(super) at: u64,
    /// The state that it replaces.
    pub(super) replaces: Option<String>,
    /// The first word of its record, where it names one.
    pub(super) record: Option<StoredIspan>,
    /// The record's statement, as the board stores it: its bytes.
    pub(super) statement: Option<Vec<u8>>,
    /// Each version that the landing which made it names as sealed for it, where that was one
    /// commit: by the links that its one signature covers, and by no other. `None` where
    /// another act made the state, or a landing of several.
    pub(super) landed_from: Option<Vec<String>>,
}

/// A state that was read, with what was judged for it; no state where that does not hold.
pub(super) type Read = (Option<Rc<Made>>, Vec<Thing>);

/// How an act left what stood before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// It asks nobody (CHANGE-SETS-1140): an import, a sync or an undo.
    AsksNobody {
        /// Whether it can have taken an earlier landing back.
        takes_back: bool,
    },
    /// A landing.
    Landing,
    /// One that this build does not know: why, as a clause.
    Unknown(String),
}

impl Made {
    /// Returns what the record says; `None` where there is none.
    pub(super) fn says(&self) -> Option<Result<Statement, StatementFault>> {
        self.statement.as_deref().map(Statement::of)
    }

    /// Returns what the act was. That one commit was a landing is told by what was signed, and
    /// of any other act by what its record says.
    pub(super) fn kind(&self) -> Kind {
        if self.landed_from.is_some() {
            return Kind::Landing;
        }
        match self.says() {
            Some(Ok(Statement { act: Some(act), .. })) => match act {
                Act::FirstImport | Act::Commit | Act::Import => Kind::AsksNobody { takes_back: false },
                Act::Reimport | Act::Undo | Act::ForwardWrite => Kind::AsksNobody { takes_back: true },
                Act::Landing => Kind::Landing,
                Act::Other(act) => Kind::Unknown(format!("its act is `{}`, which this build does not know", crate::sheet::shown(act.as_bytes()))),
            },
            Some(Err(fault)) => Kind::Unknown(format!("the statement of its record {fault}")),
            _ => Kind::Unknown("its record names no act".to_string()),
        }
    }
}

impl Reading<'_> {
    /// Reads the state at `snapshot`, a project's of the account `owner`.
    ///
    /// # Errors
    ///
    /// A request that failed.
    pub(super) fn made(&mut self, snapshot: &str, owner: &str) -> Result<Read, Halt> {
        if let Some(read) = self.made.get(snapshot) {
            return Ok(read.clone());
        }
        let read = self.reads_made(snapshot, owner)?;
        self.made.insert(snapshot.to_string(), read.clone());
        Ok(read)
    }

    fn reads_made(&mut self, snapshot: &str, owner: &str) -> Result<Read, Halt> {
        let (mut thing, link) = self.link_of(Side::State, What::Snapshot, snapshot, owner)?;
        let Some(link) = link else { return Ok((None, vec![thing])) };
        if !as_read(&link).typed_exactly(T_SNAPSHOT) {
            thing.amiss = Some(Amiss::Another("it is no snapshot".to_string()));
            return Ok((None, vec![thing]));
        }
        let at = thing.act.as_ref().map_or(0, |act| act.position);
        let word = self.acts.hears(snapshot, false)?.word;
        let sealed = |link: &LinkRead| match link.to.as_slice() {
            [seal] if seal.is_unit() => seal.start.clone(),
            _ => String::new(),
        };
        let landed_from = landing(&word).map(|landing| landing.sealed().map(sealed).collect());
        let mut made = Made { snapshot: snapshot.to_string(), at, replaces: link.replaces.clone(), record: first_of_the_record(&link), statement: None, landed_from };
        let mut things = vec![thing];
        if let Some(first) = made.record.clone() {
            // Whatever account's document the snapshot leads from, its record has to be the
            // owner's.
            let sought = Sought { side: Side::State, what: What::Record, before: What::BeforeTheRecord, of: Some(owner) };
            let out = self.first_out(sought, &first)?;
            let holds = out.things.iter().all(Thing::holds);
            things.extend(out.things);
            made.statement = out.words.and_then(|words| words.into_iter().next());
            if !holds || made.statement.is_none() {
                return Ok((None, things));
            }
        }
        Ok((Some(Rc::new(made)), things))
    }

    /// Reads the states from the one at `snapshot` back, for as long as `goes_on` says so of
    /// each: `Err` with what does not hold where one is not read.
    ///
    /// # Errors
    ///
    /// The outer one is a request that failed.
    pub(super) fn walk_back(&mut self, snapshot: &str, owner: &str, mut goes_on: impl FnMut(&Made) -> bool) -> Result<Result<(), (String, Vec<Thing>)>, Halt> {
        let (mut at, mut met) = (Some(snapshot.to_string()), BTreeSet::new());
        while let Some(snapshot) = at.take().filter(|snapshot| met.insert(snapshot.clone())) {
            let (made, things) = self.made(&snapshot, owner)?;
            let Some(made) = made else { return Ok(Err((snapshot, things))) };
            if goes_on(&made) {
                at.clone_from(&made.replaces);
            }
        }
        Ok(Ok(()))
    }
}
