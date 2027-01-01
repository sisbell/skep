//! The import of a git commit or of a folder as a published tree: its yes, its act,
//! and the going on with one that stopped.
//!
//! **The yes is to a plan, and to no other** (TREE-RECORD-1711, TREE-RECORD-1712).
//! A person is shown the plan and types a word; a program gives the plan's digest
//! on its line. Either way the whole plan is made afresh behind the yes, the
//! revision and the source read once more, and the act begins only where it comes
//! to the digest that the yes was given to. Where it does not, what moved is said:
//! a person is shown the new plan and asked again, and a program is answered
//! `restated`, with nothing sent or written.
//!
//! **The order of the act** (TREE-RECORD-1655):
//!
//! 1. the folder of the proof is made and tried (`proof`);
//! 2. each file that goes by the upload is sent;
//! 3. the staging draft is minted, and takes the words that go out first, the
//!    statement ahead of them (`parts`);
//! 4. all that would become public is judged for secrets again, as it now stands in
//!    hand, and the account's projects are looked at again: where they are not as the
//!    plan has them the act is stated again (TREE-RECORD-1829);
//! 5. the tree is minted, and designated from the owner's document 1: nothing is
//!    public before;
//! 6. the record goes out, part by part, the tree's title with the first;
//! 7. each file gets its page, with its name in the one write (`signed`), and each
//!    symlink its name, in the order of the paths; then the pieces are made;
//! 8. all of it is read back as a stranger reads it and held to the source, and
//!    written into the folder of the proof and held to it there;
//! 9. the designation is read again, the snapshot written, and read back.
//!
//! What this machine then knows of the project it keeps beside the person's keys
//! (`knows`): from step 5 on, by which record it is made, ahead of the snapshot, all of
//! it, and once that is read back its address.
//!
//! Of a commit no folder's record is written, and no file of the folder that its line
//! names is changed (SOURCE-CLIENT-1110).
//!
//! **A folder can change while it is imported**, so its import does more
//! (TREE-RECORD-1023, TREE-RECORD-1867):
//!
//! - it holds the folder's lock from the yes to its end. Where it had to wait for
//!   another run there the plan is made again, and a yes to another plan fits no more;
//! - the disk is asked whether it exchanges two files before anything is sent, since
//!   the act ends by making the folder a working one (TREE-RECORD-1606);
//! - the folder is looked at once more right before the first write of step 3: what came,
//!   changed or went until then brings the plan and the yes again;
//! - the draft takes the list of what was taken first, then **every** word of the
//!   record, and nothing is public before all of them stand there. Before each insert the
//!   files whose words are in it are looked at: one that changed by then ends the run,
//!   with nothing public and no project made;
//! - behind the state it writes the folder's record (`working`).
//!
//! **A stop before the first word is public leaves nothing to finish**
//! (TREE-RECORD-1430): the same line begins anew, and an empty page that was listed
//! by then is given up by its address. **From the first word on** only the continue
//! finishes it, from the board alone and by the record's own options
//! (TREE-RECORD-1380, TREE-RECORD-1426); it waits for a yes of its own.

use std::collections::BTreeMap;

use super::checks::rule_of;
use super::doing;
use super::ended::Out;
use super::goes_on::Found;
use super::ground::is_alone;
use super::proof::Proof;
use super::public::Of;
use super::signed::Head;
use super::stands::Far;
use super::staging::{list_of, took, Draft, Stood};
use super::uploads::Again;
use super::working::Working;
use super::{Act, Ending, Next, Run, Step, Stop, Word, REMADE};
use crate::allow::Lines;
use crate::board::{Health, Venue};
use crate::leak_gate::Answer as Judged;
use crate::sheet::shell_word;
use crate::tree::home::{self, Listed};
use crate::tree::export::a_folders_name;
use crate::tree::plan::afterwards::{taken_out_later, what_changes_it};
use crate::tree::plan::folder::becomes;
use crate::tree::plan::whole::RecordWords;
use crate::tree::plan::Plan;
use crate::tree::read::Statement;
use crate::tree::record::{self, Held};
use crate::tree::source::{shown, Content};
use crate::tree::state::Tree;
use crate::tree::typed::for_another;

/// What a yes is given to, and what goes out under it.
pub(super) struct Planned {
    pub plan: Box<Plan>,
    /// Every word of the record, as this run read them of the source.
    pub words: RecordWords,
    /// What stands of the import that is gone on with; `None` for a new one.
    pub resumes: Option<Resumes>,
}

/// What stands of a published import that stopped.
#[derive(Debug, Clone)]
pub(super) struct Resumes {
    pub tree: Tree,
    /// The link that designates it.
    pub designation: String,
    /// The newest part of its record.
    pub head: Head,
    /// Its staging draft, where one is found.
    pub draft: Option<String>,
    /// The record's statement, as it stands.
    pub statement: String,
}

/// What a line of a published import comes to once its checks are made.
pub(super) enum Way {
    /// This act, once it has its yes.
    Do(Planned),
    /// No act on the board: a project of this folder stands. The folder's record may be
    /// owed.
    Stands(Box<Working>),
    /// Nothing: the answer says why.
    Nothing,
}

impl Run<'_> {
    /// Makes a published import, goes on with one, or shows its plan.
    pub(super) fn publishes(&mut self, health: &Health) -> Result<(), Stop> {
        self.answer.public.import = Of::AProject;
        self.reached = Some((health.venue(self.board.dialed()).map_err(|halt| halt.in_a_line()), health.reached_at(self.board.dialed())));
        let mut held: Option<Held> = None;
        let ended = self.publishes_under_a_lock(health, &mut held);
        if let Some(held) = held {
            // What this run made in the folder goes, but for the record of a project.
            held.leave();
        }
        ended
    }

    /// Does so under the folder's lock, where a folder is read: it stands in `held` from
    /// the moment that it is taken.
    fn publishes_under_a_lock(&mut self, health: &Health, held: &mut Option<Held>) -> Result<(), Stop> {
        let mut before: Option<Box<Plan>> = None;
        let mut remade = 0;
        self.seat.doing(Some(doing::PLANS));
        loop {
            let way = match self.way_to_publish(health) {
                // A file moved between the reading that the plan is of and the next.
                Err(Stop::Changed(_)) if !self.answer.wrote && remade < REMADE => {
                    remade += 1;
                    continue;
                }
                way => way?,
            };
            let Planned { plan, words, resumes } = match way {
                Way::Do(planned) => planned,
                Way::Nothing => return Ok(()),
                Way::Stands(working) if self.wanted.act == Act::Plan || !working.owes => return self.ends_over(*working, None),
                Way::Stands(working) => {
                    if held.is_none() && self.takes_the_folder(held)? {
                        continue;
                    }
                    return self.ends_over(*working, held.as_ref());
                }
            };
            self.answer.found_in(&plan);
            if self.wanted.act == Act::Plan {
                return self.ends_at_the_plan(*plan);
            }
            if plan.stops() {
                return Err(Stop::Secrets { plan, out: Out::Nothing });
            }
            let digest = plan.digest().map_err(|lacks| Stop::NotRead(format!("what the yes would be given to is not known whole: {}", lacks.join("; "))))?;
            if self.yes.as_ref() != Some(&digest) {
                if self.wanted.yes.is_some() {
                    return Err(Stop::Restated { plan });
                }
                let moved = before.as_ref().map(|before| before.moved_to(&plan)).unwrap_or_default();
                self.asks_for_a_yes(&plan, &moved, before.is_some())?;
                (self.yes, before) = (Some(digest), Some(plan));
                self.seat.doing(Some(doing::PLANS_AGAIN));
                continue;
            }
            if before.is_none() {
                // A program's yes, to a plan that it has read.
                self.show(&plan);
            }
            // What another run did in the folder while this one waited for it is met by
            // the checks made again (TREE-RECORD-1865).
            if held.is_none() && self.takes_the_folder(held)? {
                before = Some(plan);
                continue;
            }
            let goes_on = resumes.is_some();
            self.seat.begins();
            let mut changed = false;
            let planned = plan.clone();
            let done = match self.steps_in_public(*plan, &words, resumes, held.as_ref()) {
                Err(Stop::Failed(_)) if self.seat.interrupted() => Err(Stop::Interrupted),
                // A file moved before the first write: the plan holds no longer.
                Err(Stop::Changed(_)) if !self.answer.wrote && !goes_on && remade < REMADE => {
                    changed = true;
                    Ok(())
                }
                done => done,
            };
            if changed {
                remade += 1;
                before = Some(planned);
                self.seat.doing(Some(doing::PLANS_AGAIN));
                continue;
            }
            if goes_on {
                (self.answer.adopted, self.answer.landed) = (Some(self.kept), Some(self.made));
            }
            return done;
        }
    }

    /// Shows the plan, whole, ahead of the act.
    fn show(&mut self, plan: &Plan) {
        self.answer.before.extend(plan.ahead_of_the_act());
        self.seat.shown(plan);
    }

    /// Shows `plan` to a person and waits for their word; `again` where they gave one
    /// to a plan that no longer holds.
    ///
    /// # Errors
    ///
    /// [`Stop::Declined`] at a no; [`Stop::NoYes`] where nobody is there to ask.
    pub(super) fn asks_for_a_yes(&mut self, plan: &Plan, moved: &[String], again: bool) -> Result<(), Stop> {
        if !self.seat.can_say_yes() {
            return Err(Stop::NoYes { plan: Box::new(plan.clone()) });
        }
        if again {
            let what = if moved.is_empty() { "what the yes was given to".to_string() } else { moved.join("; ") };
            self.tell(&format!("Since the plan was shown this has moved: {}. The plan as it is now:", plan.struck().over(&what)));
        }
        if self.ended_uploads {
            self.tell("The word that ended the uploads was no yes to this. The plan comes first, and then the yes.");
        }
        self.show(plan);
        self.seat.doing(None);
        let word = match (plan.published, &plan.goes_on_with) {
            (false, _) => Word::IsRead,
            (true, Some(_)) => Word::GoesOn,
            (true, None) => Word::Publishes,
        };
        match self.seat.says_yes(word) {
            true => Ok(()),
            false => Err(Stop::Declined),
        }
    }

    /// Ends the run at its plan, as the act would end (TREE-RECORD-1709).
    fn ends_at_the_plan(&mut self, plan: Plan) -> Result<(), Stop> {
        super::checks::planned(&mut self.answer, plan);
        // What refuses the act does so whatever the board would have answered.
        let stops = self.answer.ending == Ending::Refused;
        self.unasked.take().filter(|_| !stops).map_or(Ok(()), |why| Err(Stop::not_known(&why)))
    }

    // ── the act ───────────────────────────────────────────────────────

    /// Takes the steps of the act in their one order. No write follows one that
    /// failed.
    fn steps_in_public(&mut self, mut plan: Plan, words: &RecordWords, resumes: Option<Resumes>, held: Option<&Held>) -> Result<(), Stop> {
        self.answer.plan = Some(Box::new(plan.clone()));
        self.seat.doing(Some(doing::TRIES));
        if let Some(held) = held {
            held.trial(self.filesystem, plan.source.entries.iter().map(|entry| entry.path.as_str()))?;
        }
        let proof = Proof::made(self.wanted.proof.as_deref())?;
        for line in proof.others_left() {
            self.tell(&line);
        }
        proof.tried(&plan, self.filesystem)?;
        drop(proof);
        self.goes_on()?;
        self.seat.doing(Some(doing::SENDS));
        self.send_files(&plan)?;

        self.goes_on()?;
        if resumes.is_none() {
            // The last look at a folder ahead of the first write.
            Again::of(&plan.source).lists_the_same(&self.rule)?;
            Again::of(&plan.source).unmoved()?;
        }

        self.seat.doing(Some(if held.is_some() { doing::GATHERS_ALL } else { doing::GATHERS }));
        let (mut draft, mut staged) = self.staging_draft(resumes.as_ref(), &plan, words)?;
        let from = resumes.as_ref().map_or(0, |resumes| resumes.head.extent);
        let part = plan.editions.iter().flatten().map(|edition| edition.positions.end).find(|end| *end > from).unwrap_or(plan.words.positions);
        // No word of a folder is public before the last of them is gathered.
        let first = if held.is_some() { plan.words.positions } else { part };
        if from + staged.width < first {
            self.stage_part(&mut draft, &plan, words, from + staged.width..first, &mut staged)?;
        }
        self.seat.doing(Some(doing::JUDGES));
        let (tree, mut judged, head) = match resumes {
            Some(Resumes { tree, designation, head, .. }) => {
                let judged = self.judged_again(&mut plan, words, head.extent)?;
                (self.designation, self.answer.designated) = (Some(designation), true);
                (tree.address, judged, Some(head))
            }
            None => {
                let judged = self.as_the_yes_had_it(&mut plan, words)?;
                let tree = self.opens_in_public()?;
                self.knows_it_begun(&tree, &plan);
                (tree, judged, None)
            }
        };
        self.answer.step = Step::Words;
        self.seat.doing(Some(doing::PUBLISHES));
        let head = self.publish_words(&tree, &plan, words, &mut judged, &mut draft, &mut staged, head)?;
        self.answer.step = Step::Names;
        self.seat.doing(Some(doing::PAGES));
        let stood = self.stood(&head)?;
        let (versions, found) = self.make_pages(&tree, &plan, &stood)?;
        self.answer.step = Step::State;
        let names = self.make_pieces(&tree, &plan, &versions, &found.links, &found)?;
        let others = self.seal_in_public(&tree, &plan, &stood, &versions, &names)?;
        if let Some(held) = held {
            self.answer.owed = "the folder's record";
            self.keeps_the_folder(&tree, &plan, &versions, held)?;
        }
        self.answer.ending = Ending::Landed;
        self.answer.said = self.said_in_public(&plan, others);
        self.answer.said.extend(self.says_what_it_does_not_know(&tree));
        self.tells_a_reader(&tree, Some(&plan.label));
        self.answer.plan = Some(Box::new(plan));
        Ok(())
    }

    /// Returns the draft that the words are gathered in, with those that stand there
    /// already and are not public. A new one takes the list of what was taken of a folder
    /// first, with the folder's key (TREE-RECORD-1025, TREE-RECORD-1771).
    fn staging_draft(&mut self, resumes: Option<&Resumes>, plan: &Plan, words: &RecordWords) -> Result<(Draft, super::parts::Staged), Stop> {
        let (draft, staged) = match resumes.and_then(|resumes| Some((resumes, resumes.draft.as_ref()?))) {
            Some((resumes, address)) => {
                let draft = self.draft(address)?;
                let staged = self.taken_up(&draft, words, resumes.head.extent, plan.words.positions)?;
                (draft, staged)
            }
            None => {
                let list = plan.a_folder().map(|folder| list_of(&took(&plan.source.entries), Some(&folder.key))).unwrap_or_default();
                let draft = self.new_draft(&list)?;
                (draft, super::parts::Staged::default())
            }
        };
        self.answer.public.stages(&draft.address, staged.width);
        Ok((draft, staged))
    }

    /// Judges all that would become public once more, by the keys and the owner's
    /// lines as they stand now (PUB-2831). `out` positions of the record are public
    /// already: what is met there is told and stops nothing (PUB-2851).
    fn judged_again(&mut self, plan: &mut Plan, words: &RecordWords, out: u64) -> Result<Judged, Stop> {
        let own = self.seat.own_secrets();
        let (board, token, account) = (self.board, self.token, self.account.clone());
        let mut read: Option<Lines> = None;
        let mut lines = || read.get_or_insert_with(|| Lines::read_for(board, token, &account)).clone();
        if !plan.let_pass.is_empty() {
            plan.by_these_lines(&lines());
        }
        let looked = words.looked_through(plan, &own, Some(self.token), 0, &mut lines);
        plan.takes_in(words, &own, &looked);
        // What is public already is judged with the rest, to be told; and the rest by
        // itself, to be let out.
        let rest = if out > 0 { words.looked_through(plan, &own, Some(self.token), out, &mut lines) } else { looked };
        plan.is_out(out, &rest);
        plan.unread_keys(&own);
        self.answer.found_in(plan);
        let stopped = |plan: &Plan| Stop::Secrets { plan: Box::new(plan.clone()), out: if out > 0 { Out::Taken } else { Out::Staged } };
        if plan.stops() {
            return Err(stopped(plan));
        }
        self.answer.leaked = !(plan.matches.is_empty() && plan.not_judged.is_empty());
        rest.map_err(|_| stopped(plan))
    }

    /// Holds the act to its yes a last time before anything is public: what would go
    /// out is judged again, and the account's projects are looked at again. Where
    /// either is not as the yes had it the act is stated again over the words that are
    /// staged (TREE-RECORD-1829, TREE-RECORD-1960).
    fn as_the_yes_had_it(&mut self, plan: &mut Plan, words: &RecordWords) -> Result<Judged, Stop> {
        loop {
            let judged = self.judged_again(plan, words, 0)?;
            let before = plan.clone();
            if let Some(publishing) = &mut plan.ground.publishing {
                let stated = self.trees()?;
                let others = self.others(&stated, plan.of_commit.as_deref(), &plan.label, &plan.source)?;
                self.answer.public.alone = is_alone(&others, plan.of_commit.as_deref());
                publishing.others = Ok(others);
            }
            let digest = plan.digest().map_err(|lacks| Stop::NotRead(format!("what the yes was given to is not known whole any more: {}", lacks.join("; "))))?;
            if self.yes.as_ref() == Some(&digest) {
                return Ok(judged);
            }
            if self.wanted.yes.is_some() {
                return Err(Stop::Restated { plan: Box::new(plan.clone()) });
            }
            let moved = before.moved_to(plan);
            self.asks_for_a_yes(plan, &moved, true)?;
            self.goes_on()?;
            self.yes = Some(digest);
        }
    }

    /// Mints the tree and lists it as a project: the first public writes.
    fn opens_in_public(&mut self) -> Result<String, Stop> {
        let (tree, _) = self.mint_published()?;
        self.answer.tree = Some(tree.clone());
        self.answer.public.made = true;
        let id = self.id();
        let form = home::designation(&tree, &self.account, true, Some(&id)).map_err(|fault| Stop::Failed(format!("a link of the tree could not be composed ({fault:?})")))?;
        let designation = self.signed_link(&form)?;
        self.answer.designated = true;
        self.designation = Some(designation);
        Ok(tree)
    }

    /// Returns where every word of the public record stands.
    fn stood(&self, head: &Head) -> Result<Stood, Stop> {
        self.arranged(&head.member, head.extent)
    }

    /// Publishes the page of each file that has none, names the symlinks, and returns
    /// each file's version with the links that name them, as they stand on the board.
    fn make_pages(&mut self, tree: &str, plan: &Plan, words: &Stood) -> Result<(Vec<Option<String>>, Found), Stop> {
        let entries = &plan.source.entries;
        let of = entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).count() as u64;
        let found = self.found(tree, 0, plan, words)?;
        // Every page that a name leads to, those of a run beside this one too.
        self.answer.public.pages = Some(found.named);
        let mut stand = found.documents.iter().flatten().count() as u64;
        for (k, entry) in entries.iter().enumerate() {
            let path = super::look::path_words(plan, words, k);
            match &entry.content {
                Content::File { executable, .. } if found.documents[k].is_none() => {
                    let at = &plan.words.entries[k].content;
                    self.publish_file(tree, &words.of(at.start, at.end - at.start), &path, *executable)?;
                    self.made.files += 1;
                    self.made.names += 1 + u64::from(*executable);
                    stand += 1;
                    self.answer.public.pages = self.answer.public.pages.map(|pages| pages + 1);
                    self.seat.came(stand, of);
                }
                Content::Symlink { .. } if found.links.path[k].is_none() => {
                    let at = &plan.words.entries[k].content;
                    let id = self.id();
                    let form = crate::meta::symlink(tree, &path, &words.of(at.start, at.end - at.start), Some(&id)).map_err(|fault| Stop::Failed(format!("a link of the tree could not be composed ({fault:?})")))?;
                    self.signed_link(&form)?;
                    self.made.names += 1;
                }
                _ => {}
            }
        }
        // A page's links have the addresses that its own write gave them: they are
        // read of the tree, where another run of this import may have written too.
        let kept = std::mem::take(&mut self.kept);
        let stands = self.found(tree, 0, plan, words)?;
        self.kept = kept;
        self.answer.public.pages = Some(stands.named);
        let lacks: Vec<String> = (0..entries.len()).filter(|k| stands.links.path[*k].is_none()).map(|k| plan.told_path(k)).collect();
        if !lacks.is_empty() {
            return Err(Stop::Mismatched { files: lacks, stands: true });
        }
        let versions = stands.documents.iter().map(|document| document.as_ref().map(|document| format!("{document}.1"))).collect();
        Ok((versions, stands))
    }

    /// Reads the whole project back as a stranger reads it, proves it on the disk, and
    /// only then writes the snapshot that makes it one.
    fn seal_in_public(&mut self, tree: &str, plan: &Plan, words: &Stood, versions: &[Option<String>], names: &[String]) -> Result<Option<String>, Stop> {
        let proof = Proof::made(self.wanted.proof.as_deref())?;
        self.seat.doing(Some(doing::READS_BACK));
        let designation = self.designation.clone().unwrap_or_default();
        self.stranger = true;
        let sealed = self.seal(tree, &designation, plan, words, versions, names, Some(&proof));
        self.stranger = false;
        sealed
    }

    // ── what an earlier run left ──────────────────────────────────────

    /// Reads what a run needs to go on with the published import `listed`, which stopped
    /// and has come so `far`: to nothing that leads to its record, where that is `None`.
    ///
    /// # Errors
    ///
    /// [`Stop::GivenUp`] where it is on its account's list no more; [`Stop::Refused`]
    /// where nothing can go on with it; what fails of a read.
    pub(super) fn resumes(&mut self, listed: &Listed, far: Option<Far>) -> Result<Resumes, Stop> {
        let address = &listed.tree.address;
        let no = |what: &str| Stop::before(format!("The import of {address} cannot be gone on with: {what}. The way that is left is to give it up."), Next::Abandon { tree: address.clone() });
        let Far { head, draft } = far.ok_or_else(|| no("nothing leads to its record"))?;
        let designation = home::designated_by(&self.reader(), &listed.tree)?.into_iter().next().ok_or(Stop::GivenUp)?;
        let statement = self.values(&head.member, 0, 1)?.pop().and_then(|value| String::from_utf8(value).ok()).ok_or_else(|| no("its record does not begin with a statement"))?;
        Ok(Resumes { tree: listed.tree.clone(), designation, head, draft, statement })
    }

    /// Finds the draft that the record `record` was published from.
    pub(super) fn draft_of(&self, record: &str) -> Result<Option<String>, Stop> {
        Ok(home::staging_draft(&self.reader(), &self.account, record)?)
    }

    /// Goes by the record of the stopped `listed`: its options, its name and its
    /// statement.
    pub(super) fn begun_by_its_record(&mut self, statement: &Statement, listed: &Listed) {
        self.rule = rule_of(statement);
        self.begun_by(statement, listed.label.as_deref());
    }

    // ── what is said ──────────────────────────────────────────────────

    /// Says what a landing made, and how one goes on from there. Of a folder it opens with
    /// what the folder is from then on (SOURCE-CLIENT-1527).
    fn said_in_public(&self, plan: &Plan, others: Option<String>) -> Vec<String> {
        let tree = self.answer.tree.as_deref().unwrap_or_default();
        let snapshot = self.answer.snapshot.as_ref().map_or("", |base| base.snapshot.as_str());
        let files = crate::tree::plan::said::files(plan.source.entries.len() as u64);
        let named = plan.names_a_commit();
        let follows = named.as_ref().and_then(|(commit, _)| commit.reference);
        let of = match (plan.a_folder(), &named) {
            (None, Some((commit, _))) => format!("commit {} with its {files}", commit.id),
            (Some(folder), Some((commit, _))) => format!("the folder {} with its {files}, which is commit {}", shown(folder.real.as_os_str().as_encoded_bytes()), commit.id),
            (Some(folder), None) => format!("the folder {} as it stood, with its {files}", shown(folder.real.as_os_str().as_encoded_bytes())),
            (None, None) => files,
        };
        let mut said = vec![format!("The project {}, {tree}, is published: {of}, whose state is {snapshot}. Its record is {}.", shown(&plan.label), self.answer.record.as_deref().unwrap_or_default())];
        match plan.a_folder() {
            Some(folder) => said.extend(becomes(&self.answer.typed, &folder.real, follows, Some(tree), None)),
            None => said.push(format!("Nothing was written in the repository or its folder, no `{}` among it: this project has no working folder until its files are written out.", record::FOLDER)),
        }
        if let Some(hand) = others {
            said.push(format!("Another run made that state{hand}, and this one found it and made none."));
        }
        said.push("All of it was read back as a stranger reads it, and written out into a folder of its own, and both are the source: every path, mode and byte. Nobody ran this project's own tests from there.".to_string());
        said.extend(self.answer.public.stays_private(None));
        if self.answer.adopted.is_some() || plan.goes_on_with.is_some() {
            let count = |made: super::Made| format!("{} pages, {} of the links that name them and {} of the pieces", made.files, made.names, made.pieces);
            said.push(format!("Found from the run before: the project, its record as far as it was public and {}. Made by this one: {}.", count(self.kept), count(self.made)));
        }
        said.extend(self.answer.public.made_again().map(|line| format!("{line} The project's state names one for each file.")));
        if plan.a_folder().is_some() {
            said.extend(self.answer.since.as_ref().map(|since| since.beside_a_project(follows.is_some())).unwrap_or_default());
        }
        said.push(match follows {
            Some(reference) => format!("It follows {}.", shown(reference)),
            None => "It follows no branch.".to_string(),
        });
        said.push(what_changes_it(follows.is_some(), &plan.another_beside_it()));
        said.push(taken_out_later(named.as_ref().map(|(commit, root)| (commit.id, commit.reference.is_some(), *root)), Some(tree)));
        said
    }

    /// Notes what stands at the end of the answer over the published project `tree`,
    /// called `label`, all of it together (SOURCE-CLIENT-1308, PUB-1965): which project
    /// it is and on which board, who can read it, that this takes no key and no
    /// account, and the line by which another writes its files out.
    ///
    /// The line names the board as others reach it and nothing else of this machine;
    /// and no folder, but where what the project is called is no name for one.
    pub(super) fn tells_a_reader(&mut self, tree: &str, label: Option<&[u8]>) {
        let Some((venue, at)) = &self.reached else { return };
        let folder = label.and_then(a_folders_name);
        let line = for_another(&format!("skep export {}{}", shell_word(tree), if folder.is_some() { "" } else { " project" }), at);
        let takes = format!("It takes no key and no account, only the skep command. {{who}} this line: `{line}`. It makes a folder called {} where it is typed.", folder.unwrap_or("project"));
        let name = label.map_or_else(String::new, |label| format!("{}, ", shown(label)));
        let who = match venue {
            Ok(venue) => format!("Published there for good: {}.", venue.who_reads()),
            Err(why) => format!("Published there for good: anyone who can reach that board can read it. Whether it is a notebook, which this device alone may reach, is not known: {why}."),
        };
        let mut closes = vec![
            format!("Your project: {name}{tree}, on the board {at}. {who}"),
            match venue {
                Ok(Venue::Notebook { on_a_network: false }) => takes.replace("{who}", "Whoever uses this device takes the files by"),
                _ => takes.replace("{who}", "Whoever wants its files types"),
            },
        ];
        closes.extend(match venue {
            Ok(Venue::Notebook { on_a_network: false }) => Some(format!("It works on no other device, since the notebook at {at} is bound to no network. To give the files to somebody elsewhere, type it yourself and send them the folder that it makes, without the hidden `{}` in it.", record::FOLDER)),
            Ok(Venue::Notebook { on_a_network: true }) => Some(format!("That line works wherever {at} can be reached: on the network that its owner bound this notebook to, and nowhere else.")),
            _ => None,
        });
        (self.answer.closes, self.answer.taken_by) = (closes, Some(line));
    }
}

/// Reads the words of the record that `plan` lays out of its source, each file held
/// to the plan's own reading of it.
///
/// `held` are the bytes, by their places, of the files that the source does not have any
/// more and whose words are public already.
pub(super) fn words_of(plan: &Plan, held: &BTreeMap<usize, Vec<u8>>) -> Result<RecordWords, Stop> {
    let words = RecordWords::gathered(plan, |which, take| {
        let (known, to_read): (Vec<usize>, Vec<usize>) = which.iter().partition(|k| held.contains_key(k));
        known.into_iter().try_for_each(|k| take(k, held[&k].clone()))?;
        Again::of(&plan.source).each(&to_read, take)
    })?;
    if words.is_whole() { Ok(words) } else { Err(Stop::Failed("the words of the record are not as its plan lays them out".to_string())) }
}
