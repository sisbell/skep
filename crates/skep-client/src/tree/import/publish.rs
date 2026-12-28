//! The import of a git commit as a published tree: its yes, its act, and the going
//! on with one that stopped.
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
//! 7. each file gets its page, with its name in the one write (`signed`); then the
//!    symlinks are named, and the pieces made;
//! 8. all of it is read back as a stranger reads it and held to the source, and
//!    written into the folder of the proof and held to it there;
//! 9. the designation is read again, the snapshot written, and read back.
//!
//! No folder's record is written: a commit's import leaves none, and changes no
//! file of the folder that its line names (SOURCE-CLIENT-1110).
//!
//! **A stop before the first word is public leaves nothing to finish**
//! (TREE-RECORD-1430): the same line begins anew, and an empty page that was listed
//! by then is given up by its address. **From the first word on** only the continue
//! finishes it, from the board alone and by the record's own options
//! (TREE-RECORD-1380, TREE-RECORD-1426); it waits for a yes of its own.

use super::checks::rule_of;
use super::ended::Out;
use super::goes_on::Found;
use super::proof::Proof;
use super::signed::Head;
use super::staging::{Draft, Stood};
use super::uploads::Again;
use super::{Act, Ending, Next, Run, Step, Stop, Word};
use crate::address::account_of;
use crate::allow::Lines;
use crate::board::frames::{self, T_CORRESPONDENCE};
use crate::board::Health;
use crate::leak_gate::Answer as Judged;
use crate::publication::StoredIspan;
use crate::tree::home::{self, Listed};
use crate::tree::plan::editions::Words;
use crate::tree::plan::public::taken_out_later;
use crate::tree::plan::said::Struck;
use crate::tree::plan::whole::RecordWords;
use crate::tree::plan::Plan;
use crate::tree::read::{home_of, Asked, Statement};
use crate::tree::source::{shown, Content, Origin, Source};
use crate::tree::state::Tree;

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
    /// Nothing: the answer says why.
    Nothing,
}

impl Run<'_> {
    /// Makes a published import, goes on with one, or shows its plan.
    pub(super) fn publishes(&mut self, health: &Health) -> Result<(), Stop> {
        self.answer.public.publishes = true;
        self.answer.public.trusts_its_machine = health.body["auth"]["local_trust"].as_bool();
        let mut before: Option<Box<Plan>> = None;
        let Planned { plan, words, resumes } = loop {
            let Way::Do(planned) = self.way_to_publish(health)? else { return Ok(()) };
            self.answer.found_in(&planned.plan);
            if self.wanted.act == Act::Plan {
                return self.ends_at_the_plan(*planned.plan);
            }
            if planned.plan.stops() {
                return Err(Stop::Secrets { plan: planned.plan, out: Out::Nothing });
            }
            let digest = planned.plan.digest().map_err(|lacks| Stop::NotRead(format!("what the yes would be given to is not known whole: {}", lacks.join("; "))))?;
            let moved = before.as_ref().map(|before| before.moved_to(&planned.plan)).unwrap_or_default();
            if self.yes.as_ref() == Some(&digest) {
                if before.is_none() {
                    // A program's yes, to a plan that it has read.
                    self.show(&planned.plan);
                }
                break planned;
            }
            if self.wanted.yes.is_some() {
                return Err(Stop::Restated { plan: planned.plan });
            }
            self.asks_for_a_yes(&planned.plan, &moved, before.is_some())?;
            (self.yes, before) = (Some(digest), Some(planned.plan));
        };
        let goes_on = resumes.is_some();
        self.seat.begins();
        let done = match self.steps_in_public(*plan, &words, resumes) {
            Err(Stop::Failed(_)) if self.seat.interrupted() => Err(Stop::Interrupted),
            done => done,
        };
        if goes_on {
            (self.answer.adopted, self.answer.landed) = (Some(self.kept), Some(self.made));
        }
        done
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
    fn asks_for_a_yes(&mut self, plan: &Plan, moved: &[String], again: bool) -> Result<(), Stop> {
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
        match self.seat.says_yes(if plan.goes_on_with.is_some() { Word::GoesOn } else { Word::Publishes }) {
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
    fn steps_in_public(&mut self, mut plan: Plan, words: &RecordWords, resumes: Option<Resumes>) -> Result<(), Stop> {
        self.answer.plan = Some(Box::new(plan.clone()));
        Proof::made(self.wanted.proof.as_deref())?.tried(&plan, self.filesystem)?;
        self.goes_on()?;
        self.send_files(&plan)?;

        let (mut draft, mut staged) = self.staging_draft(resumes.as_ref(), words, plan.words.positions)?;
        let from = resumes.as_ref().map_or(0, |resumes| resumes.head.extent);
        let first = plan.editions.iter().flatten().map(|edition| edition.positions.end).find(|end| *end > from).unwrap_or(plan.words.positions);
        if from + staged.width < first {
            self.stage_part(&mut draft, &plan, words, from + staged.width..first, &mut staged)?;
        }
        let (tree, mut judged, head) = match resumes {
            Some(Resumes { tree, designation, head, .. }) => {
                let judged = self.judged_again(&mut plan, words, head.extent)?;
                (self.designation, self.answer.designated) = (Some(designation), true);
                (tree.address, judged, Some(head))
            }
            None => {
                let judged = self.as_the_yes_had_it(&mut plan, words)?;
                (self.opens_in_public()?, judged, None)
            }
        };
        self.answer.step = Step::Words;
        let head = self.publish_words(&tree, &plan, words, &mut judged, &mut draft, &mut staged, head)?;
        self.answer.step = Step::Names;
        let stood = self.stood(&head)?;
        let (versions, found) = self.make_pages(&tree, &plan, &stood)?;
        self.answer.step = Step::State;
        let names = self.make_pieces(&tree, &plan, &versions, &found.links, &found)?;
        let others = self.seal_in_public(&tree, &plan, &stood, &versions, &names)?;
        self.answer.ending = Ending::Landed;
        self.answer.said = self.said_in_public(&plan, others);
        self.answer.plan = Some(Box::new(plan));
        Ok(())
    }

    /// Returns the draft that the words are gathered in, with those that stand there
    /// already and are not public.
    fn staging_draft(&mut self, resumes: Option<&Resumes>, words: &RecordWords, upto: u64) -> Result<(Draft, super::parts::Staged), Stop> {
        let (draft, staged) = match resumes.and_then(|resumes| Some((resumes, resumes.draft.as_ref()?))) {
            Some((resumes, address)) => {
                let draft = self.draft(address)?;
                let staged = self.taken_up(&draft, words, resumes.head.extent, upto)?;
                (draft, staged)
            }
            None => {
                let id = self.id();
                let (address, minted) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
                (Draft { address, stands: 0, as_of: minted }, super::parts::Staged::default())
            }
        };
        self.answer.public.draft = Some(draft.address.clone());
        self.answer.public.staged = staged.width;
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
        plan.takes_in(&looked);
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
                publishing.others = Ok(self.others(&stated, plan.of_commit.as_deref(), &plan.label)?);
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
        self.answer.public.pages = found.documents.iter().flatten().count() as u64;
        for (k, entry) in entries.iter().enumerate() {
            let path = super::look::path_words(plan, words, k);
            match &entry.content {
                Content::File { executable, .. } if found.documents[k].is_none() => {
                    let at = &plan.words.entries[k].content;
                    self.publish_file(tree, &words.of(at.start, at.end - at.start), &path, *executable)?;
                    self.made.files += 1;
                    self.made.names += 1 + u64::from(*executable);
                    self.answer.public.pages += 1;
                    self.seat.came(self.answer.public.pages, of);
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
        let designation = self.designation.clone().unwrap_or_default();
        self.stranger = true;
        let sealed = self.seal(tree, &designation, plan, words, versions, names, Some(&proof));
        self.stranger = false;
        sealed
    }

    // ── what an earlier run left ──────────────────────────────────────

    /// Reads what stands of the published import `listed`, which stopped.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where nothing can go on with it; what fails of a read.
    pub(super) fn resumes(&mut self, listed: &Listed) -> Result<Resumes, Stop> {
        let address = &listed.tree.address;
        let no = |what: &str| Stop::before(format!("The import of {address} cannot be gone on with: {what}. The way that is left is to give it up."), Next::Abandon { tree: address.clone() });
        let record = listed.record.clone().ok_or_else(|| no("nothing leads to its record"))?;
        let designation = home::designated_by(&self.reader(), &listed.tree)?.into_iter().next().ok_or_else(|| no("its designation is not there"))?;
        let head = self.head_of(&record)?;
        let statement = self.values(&head.member, 0, 1)?.pop().and_then(|value| String::from_utf8(value).ok()).ok_or_else(|| no("its record does not begin with a statement"))?;
        let draft = self.draft_of(&record)?;
        Ok(Resumes { tree: listed.tree.clone(), designation, head, draft, statement })
    }

    /// Finds the draft that the record `record` was published from: the home of the
    /// correspondence link whose end holds the record's first position
    /// (TREE-RECORD-1365).
    pub(super) fn draft_of(&self, record: &str) -> Result<Option<String>, Stop> {
        let first = format!("{record}.0.1.1");
        let own = |link: &str| home_of(link).and_then(account_of).as_deref() == Some(&self.account);
        let holds_the_first = |span: &StoredIspan| span.document().as_deref() == Some(record) && span.first <= 1 && 1 < span.reach();
        let links = self.reader().every(Asked { to: Some(&first), ty: &[T_CORRESPONDENCE], ..Asked::default() }, |link, value| own(link) && value.typed_exactly(T_CORRESPONDENCE) && value.to.iter().filter_map(StoredIspan::of).any(|span| holds_the_first(&span)))?;
        Ok(links.into_iter().next().and_then(|(link, _)| home_of(&link).map(str::to_string)))
    }

    /// Notes in the answer what is public of the stopped import that `resumes` is of,
    /// whose record holds `source` as `words` lays it out.
    pub(super) fn stands_so_far(&mut self, resumes: &Resumes, source: &Source, words: &Words) -> Result<(), Stop> {
        self.answer.public.publishes = true;
        let struck = Struck::scan(self.own.beside(Some(self.token)), source.entries.iter().map(|entry| entry.path.as_bytes()));
        self.answer.public.reaches(&source.entries, words, resumes.head.extent, &|k| struck.over(&shown(source.entries[k].path.as_bytes())));
        self.answer.public.draft.clone_from(&resumes.draft);
        let links = self.reader().every_in(std::slice::from_ref(&resumes.tree.address), &[frames::T_PATH])?;
        self.answer.public.pages = links.len() as u64;
        if let Some(draft) = &resumes.draft {
            let stands = self.draft(draft)?.stands;
            let own: u64 = self.arranged(draft, stands)?.spans.iter().filter(|span| span.document().as_deref() == Some(draft)).map(|span| span.width).sum();
            self.answer.public.staged = own;
        }
        Ok(())
    }

    /// Goes by the record of the stopped `listed`: its options, its name and its
    /// statement.
    pub(super) fn begun_by_its_record(&mut self, statement: &Statement, listed: &Listed) {
        self.rule = rule_of(statement);
        self.begun_by(statement, listed.label.as_deref());
    }

    // ── what is said ──────────────────────────────────────────────────

    /// Says what a landing made, and how one goes on from there.
    fn said_in_public(&self, plan: &Plan, others: Option<String>) -> Vec<String> {
        let Origin::Commit(read) = &plan.source.origin else { return Vec::new() };
        let tree = self.answer.tree.as_deref().unwrap_or_default();
        let snapshot = self.answer.snapshot.as_ref().map_or("", |base| base.snapshot.as_str());
        let files = plan.source.entries.len();
        let mut said = vec![format!(
            "The project {}, {tree}, is published: commit {} with its {files} {}, whose state is {snapshot}. Its record is {}.",
            shown(&plan.label),
            read.commit,
            if files == 1 { "file" } else { "files" },
            self.answer.record.as_deref().unwrap_or_default()
        )];
        if let Some(hand) = others {
            said.push(format!("Another run made that state{hand}, and this one found it and made none."));
        }
        said.push("All of it was read back as a stranger reads it, and written out into a folder of its own, and both are the source: every path, mode and byte. Nobody ran this project's own tests from there.".to_string());
        if self.answer.adopted.is_some() || plan.goes_on_with.is_some() {
            let count = |made: super::Made| format!("{} pages, {} of the links that name them and {} of the pieces", made.files, made.names, made.pieces);
            said.push(format!("Found from the run before: the project, its record as far as it was public and {}. Made by this one: {}.", count(self.kept), count(self.made)));
        }
        said.push(match &read.reference {
            Some(reference) => format!("It follows {}: a commit there comes in when somebody runs `skep sync`, which this build does not have yet. While it follows that branch no change can be begun in it in skep.", shown(reference)),
            None => "It follows no branch, and is changed in skep.".to_string(),
        });
        said.push(taken_out_later(read.reference.is_some(), &read.root, &read.commit, Some(tree)));
        said
    }
}

/// Reads the words of the record that `plan` lays out of its source, each file held
/// to the plan's own reading of it.
pub(super) fn words_of(plan: &Plan) -> Result<RecordWords, Stop> {
    let words = RecordWords::gathered(plan, |which, take| Again::of(&plan.source).each(which, take))?;
    if words.is_whole() { Ok(words) } else { Err(Stop::Failed("the words of the record are not as its plan lays them out".to_string())) }
}
