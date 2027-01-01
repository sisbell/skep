//! The giving up of an import that stopped.
//!
//! **To give one up is to take its tree's designation back**
//! (TREE-RECORD-1432). Nothing else is taken back, and nothing can be: what
//! landed stays, private at a look and public at a published project as far as it
//! had gone out, and counts against the account. So that is said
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
//!
//! **A published import waits for a yes to it** (TREE-RECORD-1844): a word typed by a
//! person, or the digest of the act, the board and the tree. How much of the import
//! stands is told and is no part of that, since a run still at work adds to it at
//! every moment, and to give it up is the one thing that stops such a run.

use std::collections::BTreeSet;

use super::checks::{key_of_source, listed_with, open, read_source, rule_of, LISTS_THE_RUNS};
use super::ended::{ended, said_of_an_upload, Stop};
use super::goes_on::{ends_of_the_words, laid_out};
use super::public::{Of, THIS_RUN};
use super::stands::told_without_a_session;
use super::{record, Act, Answer, Ending, Run, Seat, SourceAt, Stays, Stopped, Wanted, Word};
use crate::address::account_of;
use crate::board::{frames, Board};
use crate::media::upload::{deposits, Deposits};
use crate::hex;
use crate::tree::home::{designated_by, Came, Listed};
use crate::tree::plan::digest::{Digest, GIVES_UP};
use crate::tree::plan::said::{bytes, day, sentence, unfinished, who_reads};
use crate::tree::plan::uploads::Stored;
use crate::tree::read::{home_of, Refusal, Statement};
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
/// A published one is given up once a person has typed the word for it, or where
/// `yes` is the digest of this giving up; a look is with neither.
pub fn abandon(board: &Board, which: &Stopped, yes: Option<&str>, settings: &Settings, seat: &mut dyn Seat) -> Answer {
    let own = seat.own_secrets();
    let _patiently = board.patiently();
    // The options play no part: a tree is given up whatever it was made under.
    let (source, typed) = match which {
        Stopped::Of(source) => (source.clone(), source.typed(settings)),
        Stopped::Tree(_) => (SourceAt::Folder(std::path::PathBuf::new()), Typed::over(std::path::Path::new(""), None, settings.clone())),
    };
    let wanted = Wanted { source, published: false, rule: Rule::default(), name: None, act: Act::Continue, settings: settings.clone(), built_from: None, reference: None, yes: yes.map(str::to_string), proof: None, allow_dirty: false };
    let mut answer = Answer::new(typed, None);
    answer.typed.dials(board.dialed());
    if let Stopped::Tree(tree) = which {
        answer.by_tree = Some(tree.clone());
    }
    // Its tree may be a project's: what is public of it is then not nothing.
    answer.public.import = Of::NotRead;
    answer.board = Some(board.dialed().to_string());
    let (health, session) = match open(board, seat, &answer.typed) {
        Ok(opened) => opened,
        Err(none) => {
            let answer = told_without_a_session(board, &wanted, &own, seat, &record::System, answer, &none.stop);
            return ended(answer, Act::Make, none.stop).told(own.beside(None));
        }
    };
    let trusts = health.body["auth"]["local_trust"].as_bool();
    answer.public.trusts_its_machine = trusts;
    let mut run = Run::new(board, &session, &wanted, &own, seat, &record::System, answer);
    run.reached = Some((health.venue(board.dialed()).map_err(|halt| halt.in_a_line()), health.reached_at(board.dialed())));
    let given_up = run.given_up(which, trusts);
    if given_up.is_err() {
        run.looks_once_more();
    }
    let Run { answer, .. } = run;
    match given_up {
        Ok(()) => answer,
        Err(stop) => ended(answer, Act::Make, stop),
    }
    .told(own.beside(None))
}

impl Run<'_> {
    fn given_up(&mut self, which: &Stopped, trusts_its_machine: Option<bool>) -> Result<(), Stop> {
        self.seat.doing(Some(super::doing::GIVES_UP));
        let stated = self.trees()?;
        let tree = match which {
            Stopped::Tree(address) => {
                match stated.iter().map(|(listed, _)| listed).find(|listed| listed.tree.address == *address) {
                    Some(listed) => listed.clone(),
                    None => return Err(self.none_of_that_address(address)?),
                }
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
                            if let Some(gone) = self.given_up_before(&stated, &key)? {
                                return Err(gone);
                            }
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
        self.answer.public.import = if tree.tree.published { Of::AProject } else { Of::ALook };
        match &tree.came {
            Came::Finished { snapshot, .. } if tree.tree.published => {
                self.one_is_whole(&tree);
                self.answer.public.told = true;
                return Err(Stop::refused(format!("{address} is whole, with its state {snapshot}, and is public for good: only an import that stopped is given up.")));
            }
            Came::Finished { snapshot, .. } => return Err(Stop::refused(format!("{address} is whole, with its state {snapshot}: only an import that stopped is given up."))),
            Came::Short(reached) if !reached.is_stopped() => return Err(Stop::refused(format!("The import of {address} did not stop: its state was taken back since, and there is nothing to give up."))),
            Came::Short(_) => {}
        }
        let designations = designated_by(&self.reader(), &tree.tree)?;
        if tree.tree.published {
            return self.given_up_in_public(which, tree, &designations);
        }
        if designations.is_empty() {
            return Err(Stop::Failed(format!("the designation of {address} is not there")));
        }
        let stays = self.what_stays(&tree)?;
        let used = deposits(self.board, Some(self.token)).map_err(|fault| said_of_an_upload(&fault));
        for line in self.said_before(&tree, &stays, &used, trusts_its_machine, which) {
            self.tell(&line);
        }

        self.seat.begins();
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&tree.record);
        for designation in &designations {
            let id = self.id();
            let home = home_of(designation).unwrap_or(&address).to_string();
            self.write(&frames::nullify(&home, designation, Some(&id)))?;
        }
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

    /// Returns the refusal of a giving up by an address that is on the account's list
    /// no more, or never was: of one that was given up already, that it was.
    fn none_of_that_address(&mut self, address: &str) -> Result<Stop, Stop> {
        if account_of(address).as_ref() == Some(&self.account) {
            if let Err(gone @ Refusal::GivenUp { .. }) = self.reader().current(address) {
                self.answer.tree = Some(address.to_string());
                self.answer.public.was_given_up();
                if matches!(gone, Refusal::GivenUp { published: false, .. }) {
                    self.answer.public.import = Of::ALook;
                }
                return Ok(Stop::refused(format!("{} {}", sentence(&gone.to_string()), if self.answer.public.publishes() { THIS_RUN } else { "Nothing was written by this run." })));
            }
        }
        Ok(Stop::refused(format!("{} is no tree of your account {}, or is on its list no more. `{}` lists them.", crate::tree::source::shown(address.as_bytes()), self.account, self.answer.typed.trees())))
    }

    /// Gives up the published import of `tree`, which `designations` list, once it has
    /// a yes.
    fn given_up_in_public(&mut self, which: &Stopped, tree: Listed, designations: &[String]) -> Result<(), Stop> {
        let address = tree.tree.address.clone();
        if self.signer.is_none() {
            return Err(super::signed::no_signer());
        }
        self.stands_there(&tree);
        if designations.is_empty() {
            self.answer.designated = false;
            return Err(Stop::refused(format!("The import of {address} was given up since the list of your projects was read, and is on it no more.")));
        }
        let board = self.board.board_term().map_err(Stop::halt)?.ok_or_else(|| Stop::Failed("which board this is was not read".to_string()))?;
        let mut digest = Digest::of(GIVES_UP);
        digest.field(hex::encode(&board.chain));
        digest.field(self.board.dialed().to_string());
        digest.field(&address);
        let digest = digest.end();
        self.answer.digest = Some(digest.clone());

        let stands = self.stands_in_public(which, &tree, false)?;
        let used = deposits(self.board, Some(self.token)).map_err(|fault| said_of_an_upload(&fault));
        let mut before = vec![format!("To give up the import of {address} takes it off the list of your projects, for good. What this import brought in stays on this board:")];
        before.extend(stands);
        before.extend(tree.record.is_none().then(|| NOTHING_LEADS_THERE.to_string()));
        before.push(format!("Any file that it uploaded and placed stays too, and to give it up frees none of their room. {}", self.used_in_all(&used)));
        before.push("No import goes on with this project afterwards. The next one of the same source begins anew, and publishes every word again.".to_string());
        before.push(match which {
            Stopped::Of(SourceAt::Folder(folder)) => match record::is_held(folder) {
                Ok(true) => format!("A run on this machine holds this folder now, so it is still at work here. {STILL_GOES_OUT}"),
                Ok(false) => format!("No run on this machine holds this folder now. The import may be of a folder at this same path on another machine, where one can be at work still. {STILL_GOES_OUT}"),
                Err(fault) => format!("Whether a run holds this folder now is not known: {fault}. {STILL_GOES_OUT}"),
            },
            _ => format!("Whether a run is still at work on it no read of the board tells; on the machine that began it, `{LISTS_THE_RUNS}` lists each import that is at work there. {STILL_GOES_OUT}"),
        });
        match (&self.wanted.yes, self.seat.can_say_yes()) {
            (Some(yes), _) if *yes == digest => before.iter().for_each(|line| self.tell(line)),
            (Some(_), _) => return Err(Stop::GivingUpWaits { said: before, digest, restated: true }),
            (None, false) => return Err(Stop::GivingUpWaits { said: before, digest, restated: false }),
            (None, true) => {
                before.iter().for_each(|line| self.tell(line));
                self.seat.doing(None);
                if !self.seat.says_yes(Word::GivesUp) {
                    return Err(Stop::Declined);
                }
            }
        }

        self.seat.doing(Some(super::doing::GIVES_UP));
        self.seat.begins();
        for designation in designations {
            let home = home_of(designation).unwrap_or_default().to_string();
            self.take_back(&home, designation)?;
        }
        // From here on the giving up stands, whatever a read says.
        self.answer.ending = Ending::Done;
        (self.answer.designated, self.designation) = (false, None);
        let mut said = vec![format!("The import is given up: the project {address} is on no list any more, and no import goes on with it. What it brought in stays on this board for good:")];
        said.extend(self.stands_in_public(which, &tree, true).unwrap_or_else(|_| {
            let mut before = self.answer.public.said(Some(&address), false, tree.record.as_deref(), None);
            before.push("That was read ahead of the giving up: the read behind it got no answer.".to_string());
            before
        }));
        let counted = self.counted(&tree);
        said.extend(self.said_after(&counted));
        said.push(self.used_in_all(&deposits(self.board, Some(self.token)).map_err(|fault| said_of_an_upload(&fault))));
        said.push(format!("The next import of the same {} begins anew, and publishes every word again.", if matches!(which, Stopped::Of(SourceAt::Folder(_))) { "folder" } else { "source" }));
        said.push(STILL_GOES_OUT.to_string());
        self.answer.stays = Some(counted);
        self.answer.trees = vec![tree];
        self.answer.said = said;
        Ok(())
    }

    /// Says what of the published import `tree` is public and what stays private.
    ///
    /// Which files' words are out is told where the line names the commit, and of a folder
    /// by the list in its private draft; from the public record alone the names of the
    /// files are read, and not where each one ends. `is_over` once the import is given up:
    /// no line finds it by its commit then.
    fn stands_in_public(&mut self, which: &Stopped, tree: &Listed, is_over: bool) -> Result<Vec<String>, Stop> {
        let on_the_list = self.answer.designated;
        let Some(record) = &tree.record else { return Ok(self.answer.public.said(Some(&tree.tree.address), on_the_list, None, None)) };
        let far = self.reads_how_far(&tree.tree.address, record)?;
        let statement = crate::tree::home::stated(&self.reader(), std::slice::from_ref(tree))?.pop().flatten().and_then(Result::ok);
        let own = self.own.beside(Some(self.token));
        // A commit's draft has no list, and is not asked for one.
        let listed = if statement.as_ref().is_none_or(|statement| statement.from_a_folder) { self.entries_taken(far.draft.as_deref())? } else { None };
        let entries = match (listed, which, &statement) {
            (Some(entries), ..) => Some(entries),
            (None, Stopped::Of(at @ SourceAt::Commit { .. }), Some(statement)) => read_source(&Wanted { source: at.clone(), ..self.wanted.clone() }, &rule_of(statement), own).ok().map(|source| source.entries),
            _ => None,
        };
        if let Some(entries) = &entries {
            self.reaches_into(entries, &laid_out(tree.label.as_deref().unwrap_or_default(), entries), far.head.extent);
        }
        let mut said = self.answer.public.said(Some(&tree.tree.address), on_the_list, Some(record), None);
        if entries.is_none() && is_over {
            said.push("Which files' words are among them was not read: this line names no commit.".to_string());
        } else if entries.is_none() {
            said.push(format!(
                "Which files' words are among them is not known from here: the line that names the commit, `{}`, says it, as long as the import is not given up. Afterwards no line does.",
                match statement.as_ref().and_then(|statement| statement.commit.as_deref()) {
                    Some(commit) => self.answer.typed.over_words("<a clone that holds it>").over_commit(commit).gives_up(),
                    None => self.answer.typed.over_words("<folder>").over_revision("<commit>").gives_up(),
                }
            ));
        }
        if let (true, Some((Ok(venue), _))) = (self.answer.public.has_words(), &self.reached) {
            said.push(format!("Who reads what is public of it: {}.", venue.who_reads()));
        }
        Ok(said)
    }

    /// Says what the account has used of its room in all.
    fn used_in_all(&self, used: &Result<Deposits, String>) -> String {
        match used {
            Ok(Deposits { base, pending, .. }) => format!("{} has used {} in all, {} by what its records name and {} sent and not named yet.", self.account, bytes(base.saturating_add(*pending)), bytes(*base), bytes(*pending)),
            Err(why) => format!("How much {} has used in all was not read: {why}.", self.account),
        }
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
                Ok(true) => format!("A run on this machine holds this folder now, so it is still at work. {AT_WORK}"),
                Ok(false) => "No run on this machine holds this folder now.".to_string(),
                Err(fault) => format!("Whether a run holds this folder now is not known: {fault}."),
            },
            _ => format!("Whether a run is still at work on it cannot be told from here. {AT_WORK}"),
        });
        said
    }

    /// Counts the uploaded files that the record of `tree` names, and those of
    /// the account that nothing names.
    fn counted(&self, tree: &Listed) -> Stays {
        let own = tree.record.as_ref().map(|record| if tree.tree.published { self.placed_in_public(record) } else { self.placed_in(record, tree.label.as_deref().unwrap_or_default()) });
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

    /// Returns the stored files whose cells stand in the public record `record`, and in
    /// the draft that it was published from.
    fn placed_in_public(&self, record: &str) -> Result<BTreeSet<Stored>, Stop> {
        // The first position is the statement.
        let head = self.head_of(record)?;
        let draft = self.draft_of(record)?;
        // Of a folder all of them were placed before its project was made, and the list in
        // the draft, which was read by now, names them.
        if let (true, Some(draft)) = (self.answer.public.lists > 0, &draft) {
            if let Some(took) = self.begun_with(draft)?.took {
                return Ok(took.values().filter(|row| row.upload).map(|row| (row.cell.hash, row.cell.size)).collect());
            }
        }
        let mut placed = if head.extent > 1 { self.cells_at(&head.member, 1, head.extent - 1)? } else { BTreeSet::new() };
        if let Some(draft) = draft {
            placed.extend(self.cells_of_its_own(&draft)?);
        }
        Ok(placed)
    }

    /// Returns the stored files whose cells stand in the draft `draft` and are not
    /// public: what was published of it stands there by the record's addresses.
    pub(super) fn cells_of_its_own(&self, draft: &str) -> Result<BTreeSet<Stored>, Stop> {
        let (mut placed, mut at) = (BTreeSet::new(), 0);
        for span in self.arranged(draft, self.draft(draft)?.stands)?.spans {
            if span.document().as_deref() == Some(draft) {
                placed.extend(self.cells_at(draft, at, span.width)?);
            }
            at += span.width;
        }
        Ok(placed)
    }

    /// Returns the stored files whose cells stand in `document` at the `width` positions
    /// from `at` on.
    fn cells_at(&self, document: &str, at: u64, width: u64) -> Result<BTreeSet<Stored>, Stop> {
        let mut cells = BTreeSet::new();
        self.each_value(&[(document, at, width)], |_, value| {
            // A byte of a text is no cell.
            if value.len() > 1 {
                cells.extend(skep_cell::parse(&value).ok().map(|cell| (cell.hash, cell.size)));
            }
        })?;
        Ok(cells)
    }

    /// Returns the stored files that the records of the account's other
    /// trees name, as far as they read.
    pub(super) fn placed_elsewhere(&self, but: &str) -> BTreeSet<Stored> {
        let others = self.trees().unwrap_or_default().into_iter().map(|(listed, _)| listed).filter(|listed| listed.tree.address != but);
        // A landing's record names the files that it brought, and the first one those of the
        // import.
        let of = |listed: Listed| {
            let records: BTreeSet<&String> = listed.record.iter().chain(listed.first_record()).collect();
            let placed = |record: &String| if listed.tree.published { self.placed_in_public(record) } else { self.placed_in(record, listed.label.as_deref().unwrap_or_default()) };
            records.into_iter().filter_map(|record| placed(record).ok()).flatten().collect::<BTreeSet<Stored>>()
        };
        others.flat_map(of).collect()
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
            Some((n, size, by)) => format!("{}{}, {}, {} named by nothing in this account, and the board lets {} go{}.", files(n), if matches!(stays.uploaded, Some((0, _))) { "" } else { " more" }, bytes(size), if n == 1 { "is" } else { "are" }, if n == 1 { "it" } else { "them" }, by.map_or_else(String::new, |by| format!(" by {}", day(by)))),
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

/// The same of a published import, whose every write is public.
const STILL_GOES_OUT: &str = "A run of it that is still at work can bring out one publication more after the giving up, the one that is on its way by then, and names no next command. It makes no state, unless that one was its state: the project is then whole, and on no list of yours.";

/// What may stand where a stop left no title.
const NOTHING_LEADS_THERE: &str = "Nothing leads from the tree to a draft of its record, so words and uploaded files of this import may stand on the board that nothing leads to.";

/// Returns `text` with a capital first.
pub(super) fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}
