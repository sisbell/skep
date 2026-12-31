//! What this machine keeps of the project that a published import makes
//! (CHANGE-SETS-1497), in [`Known`](crate::tree::known::Known)'s files.
//!
//! **What it sent, and not what it is told.** The board could answer an import that its
//! snapshot was not taken, and serve another in its place. So the state is kept before
//! its snapshot goes out, with no address yet ([`Run::knows_what_it_sends`]), and with
//! the one that the answer gave once it is read back ([`Run::knows_its_own`]).
//!
//! **The statement is kept from the project's first public write on**
//! ([`Run::knows_it_begun`]). A run that goes on with a stopped import has the statement
//! from the board, as it has every word that is public already; what is kept of it is
//! what the first run on this machine sent.
//!
//! **Each file's bytes were held to the source** as they were read back, so each hash is
//! kept as one that was held; and so is the state, which this import made or held.
//!
//! **Nothing kept is overwritten.** Where another state stands kept at the project's
//! address, as after a board was put back and gave the address out again, or what stands
//! does not read, it stays. The project is whole on the board either way, so the run ends
//! as it would, and says that this machine did not keep it (SP-12).

use std::collections::BTreeMap;

use super::Run;
use crate::hex;
use crate::tree::known::{sha256, Entry, Kept, NotKept, Text};
use crate::tree::names::Entry as Name;
use crate::tree::plan::Plan;
use crate::tree::read::Found;
use crate::tree::source::Content;

/// Why nothing is kept of a project that a run made.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Unkept {
    /// No folder of the person's is named to keep it in, or the board has no chain.
    Nowhere,
    /// It could not be kept.
    Not(NotKept),
}

impl Run<'_> {
    /// Keeps by which record the project `tree` is being made, ahead of its first word.
    pub(super) fn knows_it_begun(&mut self, tree: &str, plan: &Plan) {
        let kept = self.is_known(tree, None, sha256(plan.statement.as_bytes()), None);
        self.keeps(kept);
    }

    /// Keeps the state that is about to be sent, whose files are the `versions`.
    pub(super) fn knows_what_it_sends(&mut self, tree: &str, plan: &Plan, versions: &[Option<String>]) {
        let kept = self.made_here(tree, None, plan, versions);
        self.keeps(kept);
    }

    /// Keeps the state that this run made, at the address that the board gave it.
    pub(super) fn knows_its_own(&mut self, tree: &str, state: &str, plan: &Plan, versions: &[Option<String>]) {
        let kept = self.made_here(tree, Some(state), plan, versions);
        self.keeps(kept);
    }

    /// Keeps the state `found`, which another run of this import made and this one held to
    /// the source. Its versions are that run's; its record is the one that all runs of an
    /// import share, so its statement is kept as it was sent and not as it was served.
    pub(super) fn knows_anothers(&mut self, found: &Found, plan: &Plan) {
        let versions: Vec<Option<String>> = plan.source.entries.iter().map(|entry| match found.state.names().at(&entry.path) {
            Some(Name::File(file)) => file.version.clone(),
            _ => None,
        }).collect();
        let kept = self.made_here(&found.state.tree().address, Some(found.state.snapshot()), plan, &versions);
        self.keeps(kept);
    }

    fn made_here(&self, tree: &str, state: Option<&str>, plan: &Plan, versions: &[Option<String>]) -> Option<Kept> {
        self.is_known(tree, state, self.statement_sent(tree, plan), Some(self.entries_of(plan, versions)))
    }

    /// Returns the SHA-256 of the statement of the project's record as this machine sent
    /// it: by what it kept as it began, where an earlier run did.
    fn statement_sent(&self, tree: &str, plan: &Plan) -> [u8; 32] {
        let begun = self.chain_kept().zip(self.seat.known()).and_then(|(chain, known)| known.kept(&chain, tree).ok().flatten());
        begun.filter(|kept| kept.state.is_none()).and_then(|kept| kept.statement).unwrap_or_else(|| sha256(plan.statement.as_bytes()))
    }

    fn entries_of(&self, plan: &Plan, versions: &[Option<String>]) -> BTreeMap<String, Entry> {
        let entry = |(k, version): (usize, &Option<String>)| {
            let entry = &plan.source.entries[k];
            let said = match &entry.content {
                Content::File { executable, .. } => Entry::File { version: version.clone().unwrap_or_default(), executable: *executable, text: self.sums.get(&k).map_or(Text::NotHad, |sum| Text::Held(*sum)) },
                Content::Symlink { target } => Entry::Symlink(sha256(target)),
            };
            (entry.path.clone(), said)
        };
        versions.iter().enumerate().map(entry).collect()
    }

    fn chain_kept(&self) -> Option<String> {
        self.board.board_term().ok().flatten().map(|term| hex::encode(&term.chain))
    }

    fn is_known(&self, tree: &str, state: Option<&str>, statement: [u8; 32], entries: Option<BTreeMap<String, Entry>>) -> Option<Kept> {
        Some(Kept { board: self.chain_kept()?, origin: self.board.dialed().to_string(), tree: tree.to_string(), state: state.map(str::to_string), statement: Some(statement), entries, held: true })
    }

    /// Keeps `kept`, and notes why where it could not be.
    fn keeps(&mut self, kept: Option<Kept>) {
        let Some((kept, known)) = kept.zip(self.seat.known()) else {
            self.unkept = Some(Unkept::Nowhere);
            return;
        };
        self.unkept = known.keep(&kept, None).err().map(Unkept::Not);
    }

    /// Says that this machine did not keep the state of the project `tree`, and what that
    /// costs; nothing where it did.
    pub(super) fn says_what_it_does_not_know(&self, tree: &str) -> Option<String> {
        let why = match self.unkept.as_ref()? {
            Unkept::Nowhere => "no key store of yours is named to keep it beside".to_string(),
            Unkept::Not(why) => why.to_string(),
        };
        Some(format!("The project is whole on the board, but this machine did not keep which state of {tree} it made, by which it would tell an older one that the board shows later: {why}."))
    }
}
