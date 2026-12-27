//! The giving up of an import that stopped.
//!
//! **To give one up is to take its tree's designation back**
//! (TREE-RECORD-1432). Nothing else is taken back, and nothing can be: what
//! landed stays, private, and counts against the account. So that is said
//! before the act (TREE-RECORD-1433), with who can read what stays, what the
//! account has used in all and that none of it comes free; and once more after
//! it, as it then stands, with how many uploaded files are among it
//! (TREE-RECORD-1856). The count takes a pass over what the record holds and
//! changes no decision, so it comes after.
//!
//! **A run may be at work on the tree still.** It reads the designation before
//! it brings in more words and before it makes a state, and stops where it is
//! gone (TREE-RECORD-1434): what is on its way by then is all that comes in,
//! and whoever gives the import up is told so.

use std::collections::BTreeSet;

use super::checks::{key_of_source, listed_with, open};
use super::ended::{ended, said_of_an_upload, Stop};
use super::goes_on::ends_of_the_words;
use super::{record, Act, Answer, Ending, Run, Seat, SourceAt, Stays, Stopped, Wanted};
use crate::board::{frames, Board};
use crate::media::upload::{deposits, Deposits};
use crate::tree::home::{designated_by, Came, Listed};
use crate::tree::plan::said::{bytes, day, unfinished, who_reads};
use crate::tree::plan::uploads::Stored;
use crate::tree::read::{home_of, Statement};
use crate::tree::source::class::Rule;
use crate::tree::typed::{Settings, Typed};

/// Gives up an import that stopped: its tree's designation is taken back, and
/// the tree is on no list from then on.
///
/// The tree is the one of a source, by what its record says it was made of;
/// or the one at an address, which serves a tree that stopped before its title
/// and so says nothing of a source. `seat` is told what stays before anything
/// is written.
///
/// A published tree is refused: its designation stands in a published
/// document, and to take one back there is signed.
pub fn abandon(board: &Board, which: &Stopped, settings: &Settings, seat: &mut dyn Seat) -> Answer {
    let own = seat.own_secrets();
    let _patiently = board.patiently();
    // The options play no part: a tree is given up whatever it was made under.
    let (source, typed) = match which {
        Stopped::Of(source) => (source.clone(), source.typed(settings)),
        Stopped::Tree(_) => (SourceAt::Folder(std::path::PathBuf::new()), Typed::over(std::path::Path::new(""), None, settings.clone())),
    };
    let wanted = Wanted { source, published: false, rule: Rule::default(), name: None, act: Act::Continue, settings: settings.clone(), built_from: None };
    let mut answer = Answer::new(typed, None);
    if let Stopped::Tree(tree) = which {
        answer.by_tree = Some(tree.clone());
    }
    let (health, session) = match open(board, seat) {
        Ok(opened) => opened,
        Err(none) => return ended(answer, Act::Make, none.stop).told(own.beside(None)),
    };
    let trusts = health.body["auth"]["local_trust"].as_bool();
    let mut run = Run::new(board, &session, &wanted, &own, seat, &super::record::System, answer);
    let given_up = run.given_up(which, trusts);
    let Run { answer, .. } = run;
    match given_up {
        Ok(()) => answer,
        Err(stop) => ended(answer, Act::Make, stop),
    }
    .told(own.beside(None))
}

impl Run<'_> {
    fn given_up(&mut self, which: &Stopped, trusts_its_machine: Option<bool>) -> Result<(), Stop> {
        let stated = self.trees()?;
        let tree = match which {
            Stopped::Tree(address) => {
                let listed = stated.into_iter().map(|(listed, _)| listed).find(|listed| listed.tree.address == *address);
                listed.ok_or_else(|| Stop::refused(format!("{} is no tree of your account {}, or is on its list no more. `{}` lists them.", crate::tree::source::shown(address.as_bytes()), self.account, self.answer.typed.trees())))?
            }
            Stopped::Of(source) => {
                let key = key_of_source(source)?;
                let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).collect();
                // One whose statement does not read is given up all the same,
                // where it says that it is of this source.
                let unread = stated.iter().find(|(listed, stated)| listed.came.is_stopped() && matches!(stated, Some(Err(unread)) if unread.key.as_ref() == Some(&key))).map(|(listed, _)| listed.clone());
                match (self.latest_stopped(&of_it)?, unread) {
                    (Some((listed, _)), _) | (None, Some(listed)) => listed,
                    (None, None) => match of_it.into_iter().find(|(listed, _)| listed.came.snapshot().is_some()) {
                        Some((finished, _)) => finished,
                        None => {
                            return Err(Stop::refused(format!(
                                "No import of this stopped, so there is none to give up. One that stopped before its tree was named after its source is given up by its address, with `--tree`: `{}` lists it.",
                                self.answer.typed.trees()
                            )))
                        }
                    },
                }
            }
        };
        let address = tree.tree.address.clone();
        match &tree.came {
            Came::Finished { snapshot, .. } => return Err(Stop::refused(format!("{address} is whole, with its state {snapshot}: only an import that stopped is given up."))),
            Came::Short(reached) if !reached.is_stopped() => return Err(Stop::refused(format!("The import of {address} did not stop: its state was taken back since, and there is nothing to give up."))),
            Came::Short(_) if tree.tree.published => return Err(Stop::refused(format!("{address} is a published tree, whose designation is taken back under a signature. This build gives up private ones alone."))),
            Came::Short(_) => {}
        }
        let designation = designated_by(&self.reader(), &address)?.ok_or_else(|| Stop::Failed(format!("the designation of {address} is not there")))?;
        let stays = self.what_stays(&tree)?;
        let used = deposits(self.board, Some(self.token)).map_err(|fault| said_of_an_upload(&fault));
        for line in self.said_before(&tree, &stays, &used, trusts_its_machine, which) {
            self.tell(&line);
        }

        self.seat.begins();
        let id = self.id();
        let home = home_of(&designation).unwrap_or(&address).to_string();
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&tree.record);
        self.write(&frames::nullify(&home, &designation, Some(&id)))?;
        // From here on the giving up stands, whatever a read says.
        self.answer.ending = Ending::Done;
        let stays = self.what_stays(&tree).unwrap_or(stays);
        let counted = self.counted(&tree);
        let mut said = vec![format!("The import is given up: the tree {address} is on no list any more, and no import goes on with it."), format!("What it brought in stays on this board for good, private: {stays}. {} can read it.", capital(&who_reads(trusts_its_machine)))];
        said.extend(self.said_after(&counted));
        said.push(AT_WORK.to_string());
        self.answer.stays = Some(counted);
        self.answer.trees = vec![tree];
        self.answer.said = said;
        Ok(())
    }

    /// Says what documents of the import stand.
    fn what_stays(&self, tree: &Listed) -> Result<String, Stop> {
        let address = &tree.tree.address;
        let Some(record) = &tree.record else { return Ok(format!("the tree {address}, one empty page")) };
        Ok(match self.reader().holding(record)?.len().saturating_sub(1) {
            0 => format!("the tree {address} and the draft of its record {record}, with every word that came in"),
            files => format!("the tree {address}, the draft of its record {record}, with every word that came in, and {files} {} of its files", if files == 1 { "draft" } else { "drafts" }),
        })
    }

    /// Returns what is said before the act (SOURCE-CLIENT-1705).
    fn said_before(&self, tree: &Listed, stays: &str, used: &Result<Deposits, String>, trusts_its_machine: Option<bool>, which: &Stopped) -> Vec<String> {
        let mut said = vec![format!("What this import brought in stays on this board for good, private: {stays}. {} can read it.", capital(&who_reads(trusts_its_machine)))];
        if tree.record.is_none() {
            said.push(NOTHING_LEADS_THERE.to_string());
        }
        let files = if tree.record.is_none() { "Any files that it uploaded and placed stay too." } else { "The files that it uploaded and placed stay too." };
        said.push(match used {
            Ok(Deposits { base, pending, .. }) => format!(
                "{files} To give it up frees none of their room: {} has used {} in all, {} by what its records name and {} sent and not named yet.",
                self.account,
                bytes(base.saturating_add(*pending)),
                bytes(*base),
                bytes(*pending)
            ),
            Err(why) => format!("{files} To give it up frees none of their room. How much {} has used in all was not read: {why}.", self.account),
        });
        said.push("No import goes on with this tree afterwards. The next one of the same source begins anew.".to_string());
        said.push(match which {
            Stopped::Of(SourceAt::Folder(folder)) => match record::is_held(folder) {
                Ok(true) => format!("A run holds this folder now, so it is still at work. {AT_WORK}"),
                Ok(false) => "No run holds this folder now.".to_string(),
                Err(fault) => format!("Whether a run holds this folder now is not known: {fault}."),
            },
            _ => format!("Whether a run is still at work on it cannot be told from here. {AT_WORK}"),
        });
        said
    }

    /// Counts the uploaded files that the record of `tree` names, and those of
    /// the account that nothing names.
    fn counted(&self, tree: &Listed) -> Stays {
        let own = tree.record.as_ref().map(|record| self.placed_in(record, tree.label.as_deref().unwrap_or_default()));
        let named = match &own {
            Some(Ok(named)) => named.clone(),
            _ => BTreeSet::new(),
        };
        let uploaded = own.and_then(Result::ok).map(|named| (named.len() as u64, named.iter().map(|(_, size)| size).sum()));
        let let_go = deposits(self.board, Some(self.token)).ok().map(|deposits| {
            let begun: u64 = deposits.uploads.iter().map(|open| open.offset).sum();
            let mut free: Vec<_> = deposits.deposits.iter().filter(|deposit| !deposit.lapsed && !named.contains(&(deposit.hash, deposit.size))).collect();
            let sum = |free: &[&crate::media::upload::Deposit]| free.iter().map(|deposit| deposit.size).sum::<u64>();
            // A file under a lease may be another record's by now. The board's
            // own sum says whether one of these is.
            if sum(&free) != deposits.pending.saturating_sub(begun) {
                let others = self.placed_elsewhere(&tree.tree.address);
                free.retain(|deposit| !others.contains(&(deposit.hash, deposit.size)));
            }
            (free.len() as u64, sum(&free), free.iter().map(|deposit| deposit.expires).max())
        });
        Stays { uploaded, let_go }
    }

    /// Returns the stored files whose cells stand in the draft `record`.
    fn placed_in(&self, record: &str, label: &[u8]) -> Result<BTreeSet<Stored>, Stop> {
        let opening = self.opening(record)?;
        let stands = self.draft(record)?.stands.saturating_sub(opening.ahead);
        if let Some(took) = &opening.took {
            let words = ends_of_the_words(label, took);
            return Ok(took.values().zip(words).filter(|(row, end)| row.upload && *end <= stands).map(|(row, _)| (row.cell.hash, row.cell.size)).collect());
        }
        // A commit's record has no list: each of its values is a byte of a
        // text, or a cell.
        let mut placed = BTreeSet::new();
        if stands > 1 {
            self.each_value(&[(record, opening.ahead + 1, stands - 1)], |_, value| {
                if value.len() > 1 {
                    placed.extend(skep_cell::parse(&value).ok().map(|cell| (cell.hash, cell.size)));
                }
            })?;
        }
        Ok(placed)
    }

    /// Returns the stored files that the records of the account's other private
    /// trees name, as far as they read.
    fn placed_elsewhere(&self, but: &str) -> BTreeSet<Stored> {
        let others = self.trees().unwrap_or_default().into_iter().map(|(listed, _)| listed).filter(|listed| listed.tree.address != but);
        others.filter_map(|listed| self.placed_in(listed.record.as_ref()?, listed.label.as_deref().unwrap_or_default()).ok()).flatten().collect()
    }

    /// Says what stays of the uploaded files, and what the board lets go
    /// (SOURCE-CLIENT-1702).
    fn said_after(&self, stays: &Stays) -> Vec<String> {
        let files = |n: u64| if n == 1 { "1 uploaded file".to_string() } else { format!("{n} uploaded files") };
        let mut said = vec![match stays.uploaded {
            Some((0, _)) => format!("No uploaded file stays with it, so none of it counts against {}.", self.account),
            Some((n, size)) => format!("{}, {}, {} on this board and still {} against {}.", files(n), bytes(size), if n == 1 { "stays" } else { "stay" }, if n == 1 { "counts" } else { "count" }, self.account),
            None if self.answer.record.is_none() => format!("{NOTHING_LEADS_THERE} No count of them can be given."),
            None => "How many uploaded files stay with it was not read.".to_string(),
        }];
        said.push(match stays.let_go {
            Some((0, _, _)) => "No other file of the account's lies on the board with nothing to name it.".to_string(),
            Some((n, size, by)) => format!("{} more, {}, {} named by nothing in this account, and the board lets {} go{}.", files(n), bytes(size), if n == 1 { "is" } else { "are" }, if n == 1 { "it" } else { "them" }, by.map_or_else(String::new, |by| format!(" by {}", day(by)))),
            None => "What the account has sent and nothing names was not read.".to_string(),
        });
        if let Ok(deposits) = deposits(self.board, Some(self.token)) {
            said.extend(deposits.uploads.iter().map(|open| format!("An unfinished upload of this account stands: {}.", unfinished(open))));
        }
        said
    }
}

/// What a run that is still at work does once its tree is given up.
const AT_WORK: &str = "A run of it that is still at work brings in no words after the giving up but those already on their way, and gives the tree no state.";

/// What may stand where a stop left no title.
const NOTHING_LEADS_THERE: &str = "Nothing leads from the tree to a draft of its record, so words and uploaded files of this import may stand on the board that nothing leads to.";

/// Returns `text` with a capital first.
fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}
