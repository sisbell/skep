//! What comes before a published import's yes: its checks, what it is told of the
//! account's projects and looks, and its plan.
//!
//! **Which project a line means is told by the commit, or by the folder's own name and
//! path** (TREE-RECORD-1769, TREE-RECORD-1771): one of it that stopped, before one that
//! is finished. The one that stopped is gone on
//! with on purpose alone (TREE-RECORD-1424). A finished one, by the same options, is
//! what was asked for, and nothing is written (TREE-RECORD-1759); under others the
//! line is refused, and each that differs is named (TREE-RECORD-1760). One that its
//! owner took off their list answers for no line (TREE-RECORD-1968).
//!
//! **Each other project that may be this one is named** ([`Run::others`]), since a
//! second one would else be published for good with nobody told: of a commit that
//! this repository holds, of the same name, listed with nothing in it, given up, off
//! the list, or with a record that does not read. What is said of each is what the
//! digest is taken over, so a yes that was given before one of them stood, was given
//! up or was taken off the list fits no more.
//!
//! **A continue goes by the record** (TREE-RECORD-1426, TREE-RECORD-1741): by its
//! options, its branch, its statement and the bounds that it was cut by, whatever
//! build wrote it; and it stops at a member that this build does not know
//! (TREE-RECORD-1832).

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::checks::{chain_of, commit_id, given_by, key_of_source, label_of, lacks_a_commit, listed_with, named_options, nothing_comes_in, of_this_board, past, read_source, rule_of, unknown_member, Stated};
use super::ended::{shown_all, Stop, Then};
use super::goes_on::laid_out;
use super::public::{Of, THIS_RUN};
use super::publish::{words_of, Planned, Way};
use super::stands::Far;
use super::staging::took;
use super::{Act, Next, Run, SourceAt};
use crate::allow::Lines;
use crate::board::Health;
use crate::derive::walk_to_set;
use crate::leak_gate::Own;
use crate::sheet::shell_word;
use crate::tree::home::{self, Came, Listed, Unstated};
use crate::tree::plan::afterwards::NOT_YET;
use crate::tree::plan::editions::EditionBound;
use crate::tree::plan::public::{BesideLook, LookOf, Other, Publishing, Stands};
use crate::tree::plan::folder::is_dirty;
use crate::tree::plan::{plan, Ground, OfGit, Plan, Terms, Told};
use crate::tree::read::{OutsideKey, Reached, Statement};
use crate::tree::record::{self, Standing};
use crate::tree::source::commit::{branches_of, holds, named_with_its_branch, Branches, NamedBy};
use crate::tree::source::folder::{By, Head, Key, WorkTree};
use crate::tree::source::{shown, Origin, Source};
use crate::tree::statement as word;
use crate::tree::typed::Options;

/// Gives `source` the branch that its tree is to follow, or none.
pub(super) fn following(source: &mut Source, reference: Option<Vec<u8>>) {
    if let Origin::Commit(read) = &mut source.origin {
        if reference.is_some() {
            read.named_by = NamedBy::Branch;
        }
        read.reference = reference;
    }
}

/// Reads which branches hold the commit that `source`, read at `at`, is, beside the one
/// that its tree is to follow; none where it is no whole commit.
pub(super) fn branches(at: &SourceAt, source: &Source) -> Result<Branches, String> {
    let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = at;
    let Some(commit) = commit_id(source) else { return Ok(Branches::default()) };
    branches_of(folder, commit, reference_of(source)).map_err(|refused| refused.to_string())
}

/// Returns the folder that the line names and the root of its repository, each with the
/// key that a project made of it has.
fn folders_here(source: &Source) -> Vec<(OutsideKey, PathBuf)> {
    let (real, root) = match &source.origin {
        Origin::Commit(read) => (None, Some(&read.root)),
        Origin::Folder(folder) => (Some(&folder.real), match &folder.by {
            By::Git(WorkTree { root, .. }) | By::ItsFilesIgnored { root, .. } => Some(root),
            By::ItsFiles => None,
        }),
    };
    let key = |at: &PathBuf| {
        let Key { name, path_sha256 } = Key::of(at.as_os_str().as_encoded_bytes());
        (OutsideKey::Folder { name, path_sha256 }, at.clone())
    };
    let mut here: Vec<(OutsideKey, PathBuf)> = real.into_iter().chain(root).map(key).collect();
    here.dedup();
    here
}

impl Run<'_> {
    /// Makes every check there is before a published import's yes, and its plan; or
    /// says in the answer that there is nothing to do.
    pub(super) fn way_to_publish(&mut self, health: &Health) -> Result<Way, Stop> {
        let (planning, goes_on) = (self.wanted.act == Act::Plan, self.wanted.act == Act::Continue);
        if self.signer.is_none() && !planning {
            return Err(super::signed::no_signer());
        }
        // What the folder says of itself takes no board.
        let folder = self.looks_at_the_folder()?;
        self.has_a_home(health)?;
        let mut of_a_project = false;
        if let Some((at, standing)) = &folder {
            // The act ends by writing the folder's record, which names the board by it.
            self.chain = Some(chain_of(self.board)?);
            if let Standing::Record(record) = standing {
                of_a_project = self.is_of_a_project(at, record)?;
            }
        }
        let key = key_of_source(&self.wanted.source)?;
        let stated = self.trees_as_read()?;
        self.of_this_one_and_unread(&stated, &key)?;
        let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).collect();
        if let (Some((at, standing)), true) = (&folder, of_a_project) {
            return self.in_its_own_folder(at, standing, &stated);
        }
        let at = folder.as_ref().map(|(at, _)| at.clone());
        match (self.latest_stopped(&of_it)?, goes_on) {
            (Some((tree, statement)), false) => {
                let mut stop = self.stopped_already(&tree, &statement, at.as_deref())?;
                // The one that this line would be answered with, were the other not there.
                let whole = of_it.iter().find(|(listed, _)| listed.tree.published && listed.came.snapshot().is_some());
                if let (Stop::Refused { said, .. }, Some((whole, _))) = (&mut stop, whole) {
                    said.push(format!("A published project of this {} stands too, and is whole: {}.", if at.is_some() { "folder" } else { "commit" }, whole.tree.address));
                }
                return Err(stop);
            }
            (Some((tree, statement)), true) => return self.resumed_plan(health, &tree, &statement, at.as_deref()),
            (None, _) => self.none_stands(&stated),
        }
        // The newest is the one that was imported last, whatever has landed in which since.
        let mut finished: Vec<(Listed, Statement)> = of_it.iter().filter(|(listed, _)| listed.tree.published && listed.came.snapshot().is_some()).cloned().collect();
        finished.sort_by_key(|(listed, _)| std::cmp::Reverse(listed.first_snapshot().and_then(|(_, at)| at)));
        if let (Some((at, standing)), Some((listed, statement))) = (&folder, finished.first()) {
            // Its record was never written, or was lost: with a continue as with the line
            // that began it, this run writes it.
            return self.stands_here(at, standing, listed, statement);
        }
        if let Some((listed, _)) = finished.first() {
            self.one_is_whole(listed);
        }
        if goes_on {
            let Some((listed, statement)) = finished.first() else { return Err(self.none_to_go_on_with(&stated, &key)?) };
            self.is_finished(listed, statement);
            return Ok(Way::Nothing);
        }
        if finished.is_empty() {
            self.is_nobodys_space(folder.as_ref().map(|(_, standing)| standing))?;
        }
        let (own_secrets, token) = (self.own, self.token);
        let own = own_secrets.beside(Some(token));
        let rule = self.wanted.rule.clone();
        let mut source = self.read_by(&rule, own)?;
        if let Some(reference) = self.reference_given() {
            following(&mut source, Some(reference));
        }
        if !finished.is_empty() {
            self.published_already(&finished, &source)?;
            return Ok(Way::Nothing);
        }
        let label = label_of(self.wanted, &source);
        let looks: Vec<(Listed, Statement)> = of_it.into_iter().filter(|(listed, _)| !listed.tree.published && listed.came.snapshot().is_some()).collect();
        let commit = commit_id(&source).map(str::to_string);
        let others = self.others(&stated, commit.as_deref(), &label, &source)?;
        self.answer.public.alone = is_alone(&others, commit.as_deref());
        let publishing = Publishing {
            venue: health.venue(self.board.dialed()).map_err(|halt| halt.in_a_line()),
            anchored: self.anchored(),
            others: Ok(others),
            look: self.beside_a_look(&stated, commit.as_deref(), &key, &source, own).map(Ok)?,
            branches: branches(&self.wanted.source, &source),
        };
        let stored = self.stored_by(&looks, &source, own)?;
        let ground = Ground { stored, publishing: Some(publishing), ..self.ground(Err("only a private import's plan says it".to_string()), Ok(Vec::new()), None) };
        let (told, unread) = self.told(health);
        let lines = OnceCell::new();
        let (board, account) = (self.board, self.account.clone());
        let read_lines = || lines.get_or_init(|| Lines::read_for(board, token, &account)).clone();
        let mut plan = self.plans_to_publish(source, &label, &ground, told, own, &read_lines)?;
        self.begun(&plan);
        if let Some(refused) = nothing_comes_in(&plan).or_else(|| lacks_a_commit(&plan)) {
            return Err(self.with_its_plan(plan, refused));
        }
        let words = words_of(&plan, &BTreeMap::new())?;
        plan.takes_in(&words, own_secrets, &words.looked_through(&plan, own_secrets, Some(token), 0, read_lines));
        self.lines_unasked(&plan);
        let plan = self.ready_to_send(plan, unread, planning)?;
        if let (Some(at), true) = (&at, planning) {
            self.apart(at, &plan)?;
        }
        Ok(Way::Do(Planned { plan: Box::new(plan), words, resumes: None }))
    }

    /// Returns the branch that the line names by `--ref`, by its full name.
    fn reference_given(&self) -> Option<Vec<u8>> {
        self.wanted.reference.as_ref()?;
        self.answer.line.as_ref()?.reference.clone()
    }

    fn plans_to_publish(&mut self, source: Source, label: &[u8], ground: &Ground, told: Told, own: Own<'_>, lines: &dyn Fn() -> Lines) -> Result<Plan, Stop> {
        let terms = Terms { published: true, rule: &self.rule, label, ground, typed: &self.answer.typed, commit: self.wanted.built_from.as_deref(), own, lines, named: self.wanted.name.is_some() };
        let mut plan = plan(source, &terms, told, &BTreeMap::new(), &self.bounds).map_err(past)?;
        plan.given = given_by(self.wanted);
        self.lines_unasked(&plan);
        Ok(plan)
    }

    // ── the account ───────────────────────────────────────────────────

    /// Reads whether the account that holds the keys has an anchor among them.
    fn anchored(&self) -> Result<bool, String> {
        let walk = walk_to_set(self.board, &self.account).map_err(|halt| format!("its keys were not read ({})", halt.in_a_line()))?;
        Ok(walk.set.enrolled.iter().any(|key| key.anchor))
    }

    /// Returns each published project of the account that may be the one that an
    /// import of `source`, which is `commit` where it is one, called `label`, would
    /// make: of that commit or another that the repository holds, made of the folder or
    /// the repository's root here (TREE-RECORD-1688), by its name and path or by its own
    /// record, of the same name, or one that may be of anything.
    ///
    /// # Errors
    ///
    /// What fails of a read: none is taken for a project that does not stand
    /// (SP-14).
    pub(super) fn others(&self, stated: &Stated, commit: Option<&str>, label: &[u8], source: &Source) -> Result<Vec<Other>, Stop> {
        let listed: Vec<Listed> = stated.iter().map(|(listed, _)| listed.clone()).collect();
        let reader = self.reader();
        let off = home::taken_back(&reader, &self.account, &listed)?;
        let off = self.with_what_they_state(off)?;
        let on = stated.iter().filter(|(listed, _)| listed.tree.published).map(|(listed, stated)| (listed.clone(), stated.clone(), true));
        let all: Vec<(Listed, Option<Result<Statement, Unstated>>, bool)> = on.chain(off.into_iter().map(|(listed, stated)| (listed, stated, false))).collect();
        let commit_of = |stated: &Option<Result<Statement, Unstated>>| if let Some(Ok(statement)) = stated { statement.commit.clone() } else { None };
        let ids: BTreeSet<String> = all.iter().filter_map(|(_, stated, _)| commit_of(stated)).collect();
        let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = &self.wanted.source;
        let held = holds(folder, &ids).map_err(|refused| Stop::Failed(refused.to_string()))?;
        let here = folders_here(source);
        // A folder that was renamed or moved since has another key, and its own record.
        let mut recorded: Vec<(String, PathBuf)> = Vec::new();
        for (_, at) in &here {
            if let Some(config) = record::own(at).ok().flatten() {
                if of_this_board(self.board, &config)? {
                    recorded.push((config.tree, at.clone()));
                }
            }
        }
        let mut others: Vec<Other> = Vec::new();
        for (listed, stated, on_the_list) in all {
            let commit_of_it = commit_of(&stated);
            let held_here = commit_of_it.as_ref().is_some_and(|id| held.contains(id) || Some(id.as_str()) == commit);
            let stands = match (&listed.came, on_the_list, &stated) {
                (_, true, Some(Err(unread))) => Stands::Unread(format!("its statement {}", unread.fault)),
                (Came::Finished { .. }, true, _) => Stands::Whole,
                (Came::Finished { .. }, false, _) => Stands::OffTheList,
                (Came::Short(Reached::Tree), true, _) => Stands::Empty,
                (Came::Short(reached), true, _) if reached.is_stopped() => Stands::Stopped,
                (Came::Short(_), true, _) => Stands::Unread("none of its states is one that counts".to_string()),
                (Came::Short(_), false, _) => Stands::GivenUp,
            };
            let key = if let Some(Ok(statement)) = &stated { statement.key.as_ref() } else { None };
            let by_its_record = || recorded.iter().find(|(tree, _)| *tree == listed.tree.address).map(|(_, at)| at.clone());
            let by_its_key = here.iter().find(|(own, _)| key == Some(own)).map(|(_, at)| at.clone());
            let known_by_its_key = by_its_key.is_some();
            let made_of = by_its_key.or_else(by_its_record);
            let may_be_this = held_here || made_of.is_some() || listed.label.as_deref() == Some(label) || matches!(stands, Stands::Empty | Stands::Unread(_)) || stands == Stands::GivenUp && (listed.label.is_none() || matches!(stated, Some(Err(_))));
            if may_be_this {
                others.push(Other { listed, stands, commit: commit_of_it, held_here, by_its_record: made_of.is_some() && !known_by_its_key, made_of });
            }
        }
        Ok(others)
    }

    /// Returns the newest finished look of the account at the source `key` names, at
    /// `commit`, or at another commit that the repository holds, beside what `source`
    /// brings in; and one whose record says that much and cannot be gone by further, with
    /// why.
    fn beside_a_look(&self, stated: &Stated, commit: Option<&str>, key: &OutsideKey, source: &Source, own: Own<'_>) -> Result<Option<BesideLook>, Stop> {
        // What a look is of, the commit where it names one, with its statement or what is
        // wrong with that. The very folder that comes in needs no commit.
        let of = |stated: &'_ Option<Result<Statement, Unstated>>| match stated {
            Some(Ok(statement)) if statement.key.as_ref() == Some(key) => Some((None, Ok(statement.clone()))),
            Some(Ok(statement)) => Some((Some(statement.commit.clone()?), Ok(statement.clone()))),
            Some(Err(unread)) if unread.key.as_ref() == Some(key) => Some((None, Err(format!("its statement {}", unread.fault)))),
            Some(Err(unread)) => match &unread.key {
                Some(OutsideKey::Commit { id }) => Some((Some(id.clone()), Err(format!("its statement {}", unread.fault)))),
                _ => None,
            },
            None => None,
        };
        let mut looks: Vec<(&Listed, Option<String>, Result<Statement, String>)> = stated.iter().filter(|(listed, _)| !listed.tree.published && listed.came.snapshot().is_some()).filter_map(|(listed, stated)| of(stated).map(|(commit, statement)| (listed, commit, statement))).collect();
        // By its snapshot, and never by the tree's own mint (TREE-RECORD-1767).
        looks.sort_by_key(|(listed, ..)| std::cmp::Reverse(listed.came.snapshot().and_then(|(_, at)| at)));
        let ids: BTreeSet<String> = looks.iter().filter_map(|(_, commit, _)| commit.clone()).collect();
        let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = &self.wanted.source;
        let held = holds(folder, &ids).map_err(|refused| Stop::Failed(refused.to_string()))?;
        let Some((look, its_commit, statement)) = looks.into_iter().find(|(_, id, _)| id.as_ref().is_none_or(|id| held.contains(id))) else { return Ok(None) };
        let another = its_commit.filter(|its| Some(its.as_str()) != commit);
        let not_compared = |why: String| Ok(Some(BesideLook { listed: look.clone(), of: LookOf::NotCompared { another: another.clone(), why } }));
        let statement = match statement {
            Ok(statement) => statement,
            Err(why) => return not_compared(why),
        };
        if let Some(member) = statement.unknown.first() {
            return not_compared(format!("its record holds a member that this build does not know, `{}`", shown(member.as_bytes())));
        }
        if let Some(another) = another {
            return Ok(Some(BesideLook { listed: look.clone(), of: LookOf::Another(another) }));
        }
        let before = match (&statement.key, &look.record) {
            // A folder's look has the list of what it took.
            (Some(crate::tree::read::OutsideKey::Folder { .. }), Some(record)) => self.opening(record)?.took,
            _ => Some(took(&read_source(self.wanted, &rule_of(&statement), own)?.entries)),
        };
        let Some(before) = before else { return not_compared("the list of what it took does not read".to_string()) };
        let now = took(&source.entries);
        let come = now.keys().filter(|path| !before.contains_key(*path)).cloned().collect();
        let gone = before.keys().filter(|path| !now.contains_key(*path)).cloned().collect();
        let changed = now.iter().filter(|(path, row)| before.get(*path).is_some_and(|before| !before.same(row))).map(|(path, _)| path.clone()).collect();
        Ok(Some(BesideLook { listed: look.clone(), of: LookOf::Same { come, changed, gone } }))
    }

    /// Returns the refusal of a continue where nothing of the source `key` names
    /// stopped: one that was given up is told as that.
    pub(super) fn none_to_go_on_with(&mut self, stated: &Stated, key: &OutsideKey) -> Result<Stop, Stop> {
        Ok(self.given_up_before(stated, key)?.unwrap_or_else(|| self.none_stopped()))
    }

    /// Returns the refusal of a line that would go on with an import of the source
    /// `key` names, or give one up, where the newest one of it was given up already:
    /// nobody goes on with it, and its words stay public (TREE-RECORD-1432).
    /// `stated` are the projects that are on the list.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(super) fn given_up_before(&mut self, stated: &Stated, key: &OutsideKey) -> Result<Option<Stop>, Stop> {
        let listed: Vec<Listed> = stated.iter().map(|(listed, _)| listed.clone()).collect();
        let reader = self.reader();
        let off = self.with_what_they_state(home::taken_back(&reader, &self.account, &listed)?)?;
        let gone: Vec<(Listed, Statement)> = listed_with(&off, key).filter(|(listed, _)| listed.came.is_stopped()).collect();
        let Some((listed, statement)) = gone.into_iter().max_by_key(|(listed, _)| listed.started.map(|moment| moment.at)) else { return Ok(None) };
        self.begun_by(&statement, listed.label.as_deref());
        self.was_given_up(&listed);
        Ok(Some(Stop::refused(self.says_it_was_given_up(&listed))))
    }

    /// Notes in the answer that `listed` was given up: what of it is public was not
    /// counted, and all that is said of it the refusal says.
    pub(super) fn was_given_up(&mut self, listed: &Listed) {
        self.answer.tree = Some(listed.tree.address.clone());
        self.answer.record.clone_from(&listed.record);
        self.answer.trees = vec![listed.clone()];
        self.answer.public.was_given_up();
    }

    /// Says of the project `listed` that it was given up, and what stays of it.
    pub(super) fn says_it_was_given_up(&self, listed: &Listed) -> String {
        let address = &listed.tree.address;
        let name = listed.label.as_deref().map_or_else(String::new, |label| format!(" {},", shown(label)));
        let stays = if listed.record.is_some() { "What it had published by then stays public for good" } else { "It stays public as one empty page" };
        format!("The import of your project{name} {address}, was given up, and no import goes on with it. {stays}. {THIS_RUN}{}", self.answer.publishes_again())
    }

    // ── one that is finished ──────────────────────────────────────────

    /// Ends the run where one of `finished`, the newest first, is what the line asks
    /// for; and refuses where none is under its options.
    fn published_already(&mut self, finished: &[(Listed, Statement)], source: &Source) -> Result<(), Stop> {
        let mut differs = Vec::new();
        for (listed, statement) in finished {
            let these = self.differing(statement, listed.label.as_deref(), source, false);
            if these.is_empty() && statement.unknown.is_empty() {
                self.is_finished(listed, statement);
                return Ok(());
            }
            differs.push(these);
        }
        let (listed, statement) = &finished[0];
        let address = &listed.tree.address;
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&listed.record);
        self.answer.trees = vec![listed.clone()];
        self.answer.public.told = true;
        let commit = statement.commit.as_deref().unwrap_or_default();
        let name = listed.label.as_deref().map_or_else(String::new, |label| format!(" {},", shown(label)));
        let Some(first) = differs.into_iter().next().filter(|differs| !differs.is_empty()) else {
            self.answer.public.told = false;
            return Err(unknown_member(address, listed.record.as_deref(), "holds a member that this build does not know, so it cannot say whether this line is of the same import", statement.by.as_deref(), &self.answer.typed.trees()));
        };
        self.answer.differing_options = first.iter().map(|(option, _)| option.to_string()).collect();
        let mut said = vec![format!("Commit {commit} is published already, as your project{name} {address}, under other options than this line gives: {}. Nothing was sent or written.", named_options(&first))];
        said.extend(self.what_changes_them(&first, address, commit));
        said.push("The same line under its own options finds it whole, and writes nothing.".to_string());
        Err(Stop::Refused { said, then: Then::Nothing })
    }

    /// Names the act that changes each of the options `differs` of the project at
    /// `address`, which is of `commit`; and, where the branch is another and stands at
    /// another commit, the project of it beside this one (TREE-RECORD-1952,
    /// TREE-RECORD-1963, TREE-RECORD-1964).
    fn what_changes_them(&self, differs: &[(&'static str, String)], address: &str, commit: &str) -> Vec<String> {
        let has = |option: &str| differs.iter().any(|(own, _)| *own == option);
        let mut said = Vec::new();
        if has("--name") {
            said.push(format!("What a project is called is changed by `skep relabel {address} <name>`. {NOT_YET}"));
        }
        if let (true, Some(reference)) = (has("--ref"), &self.wanted.reference) {
            said.push(format!("Which branch it follows is set by `skep sync {address} --ref {}`. {NOT_YET}", shell_word(reference)));
            let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = &self.wanted.source;
            if named_with_its_branch(folder, reference).is_ok_and(|(stands, _)| stands != commit) {
                let at = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.clone());
                let options = Options { published: true, rule: &self.wanted.rule, name: self.wanted.name.as_deref(), reference: None, proof: None, allow_dirty: false };
                let line = self.answer.typed.over_folder(&at).over_revision(&shell_word(reference)).makes(options, false);
                said.push(format!("That branch stands at another commit. A project of it beside this one: `{line}`, which shows its plan first."));
            }
        }
        if has("--exclude") || has("--per-byte") {
            said.push(format!("Which files it leaves out, and how one comes in, is changed by an import of its commit into it, with `--replace` and `--tree`. {NOT_YET}"));
        }
        said
    }

    /// Ends the run with the published project `listed`, which is what was asked for.
    fn is_finished(&mut self, listed: &Listed, statement: &Statement) {
        self.begun_by(statement, listed.label.as_deref());
        self.stands_whole(listed);
        self.answer.designated = true;
        let address = &listed.tree.address;
        let (snapshot, at) = listed.came.snapshot().map(|(snapshot, at)| (snapshot.to_string(), at)).unwrap_or_default();
        let hand = self.witnessed(at);
        let name = listed.label.as_deref().map_or_else(String::new, |label| format!(" {},", shown(label)));
        self.answer.said = vec![
            format!("Commit {} is published already, as your project{name} {address}, whose state {snapshot} was made{hand}. This run wrote nothing.", statement.commit.as_deref().unwrap_or_default()),
            match &statement.reference {
                Some(reference) => format!("It follows {}.", shown(reference)),
                None => "It follows no branch.".to_string(),
            },
        ];
        if let Some(first) = &listed.first {
            self.answer.said.push(format!("That commit is its first state, {}. What has landed in it since came by no commit.", first.snapshot));
        }
        self.tells_a_reader(address, listed.label.as_deref());
        // Which branch the revision went through is no option of the line's; whoever
        // typed it may take it for one.
        let through = self.answer.line.as_ref().and_then(|line| line.reference.as_ref()).filter(|through| statement.reference.as_ref() != Some(through));
        if let Some(through) = through {
            self.answer.said.push(format!("This line named the commit through {}. Which branch a published project follows is set by `skep sync {address} --ref <branch>`. {NOT_YET}", shown(through)));
        }
    }

    // ── one that stopped ──────────────────────────────────────────────

    /// Plans what is still to go of the stopped `tree`, by its own record.
    ///
    /// Of a folder, at `at`, what the first start took of it goes by its list: a file
    /// that is still needed and is another by now, or one that is left out, stops it
    /// before any write; what of a file is public already comes from the board, where the
    /// folder does not have it any more (TREE-RECORD-1024, TREE-RECORD-1868).
    fn resumed_plan(&mut self, health: &Health, tree: &Listed, statement: &Statement, at: Option<&Path>) -> Result<Way, Stop> {
        let address = tree.tree.address.clone();
        self.stands_there(tree);
        self.begun_by_its_record(statement, tree);
        self.goes_on_as_nobodys_space(&address)?;
        let far = tree.record.as_ref().map(|record| self.reads_how_far(&address, record)).transpose()?;
        let gives_up = self.answer.typed.gives_up_tree(&address);
        if let Some(member) = statement.unknown.first() {
            return Err(unknown_member(&address, tree.record.as_deref(), &format!("holds a member that this build cannot go by, `{}`", shown(member.as_bytes())), statement.by.as_deref(), &gives_up));
        }
        let resumes = self.resumes(tree, far)?;
        let (own_secrets, token) = (self.own, self.token);
        let own = own_secrets.beside(Some(token));
        let rule = rule_of(statement);
        let mut source = self.read_by(&rule, own)?;
        following(&mut source, statement.reference.clone());
        let label = tree.label.clone().unwrap_or_default();
        let mut held = BTreeMap::new();
        if let Some(at) = at {
            if let Some(begun) = &mut self.answer.begun {
                begun.allow_dirty = is_dirty(&source);
            }
            let landed = self.landed_in_public(&resumes, statement)?;
            (source, held) = self.as_it_was_taken(landed, source, &label, &rule, own, at)?;
        }
        let words = laid_out(&label, &source.entries);
        self.reaches_into(&source.entries, &words, resumes.head.extent);
        let differs = self.differing(statement, tree.label.as_deref(), &source, true);
        if !differs.is_empty() {
            let begun = self.answer.line_of(&Next::Begin).unwrap_or_default();
            let said = format!("The import of {address} was started under other options than this line gives: {}. It goes on under its own, with none of them on the line: `{}`. It was begun as `{begun}`.", named_options(&differs), self.answer.typed.goes_on());
            self.answer.differing_options = differs.into_iter().map(|(option, _)| option.to_string()).collect();
            return Err(Stop::before(said, Next::Continue));
        }
        // Of a folder every file was placed before its project was made.
        if at.is_none() {
            self.sent_and_unnamed(&source.entries, &words, &Far { head: resumes.head.clone(), draft: resumes.draft.clone() })?;
        }
        let (mut told, unread) = self.told(health);
        if let Some(recorded) = bound_of(&resumes.statement) {
            // The record goes on by the bounds that it was begun by.
            if let Some(now) = told.bound.as_ref().ok().filter(|now| now.positions < recorded.positions || now.units < recorded.units) {
                return Err(Stop::refused(format!(
                    "The import of {address} cannot go on now: its record {} was cut into parts of at most {} positions in {} units, and this board takes {} in {} now. It goes on once the board takes that much again: `{}`. The other way is to give it up: `{gives_up}`.",
                    resumes.head.record,
                    recorded.positions,
                    recorded.units,
                    now.positions,
                    now.units,
                    self.answer.typed.goes_on()
                )));
            }
            told.bound = told.bound.map(|_| recorded);
        }
        let placed = |end: u64| at.is_some() || end <= resumes.head.extent;
        let stored = source.entries.iter().zip(&words.entries).filter(|(_, words)| placed(words.content.end)).filter_map(|(entry, _)| super::uploads::uploaded(entry)).map(|cell| (cell.hash, cell.size)).collect();
        let publishing = Publishing { venue: health.venue(self.board.dialed()).map_err(|halt| halt.in_a_line()), anchored: Ok(true), others: Ok(Vec::new()), look: Ok(None), branches: Ok(Branches::default()) };
        let ground = Ground { stored, publishing: Some(publishing), ..self.ground(Err("only a private import's plan says it".to_string()), Ok(Vec::new()), None) };
        let lines = OnceCell::new();
        let (board, account) = (self.board, self.account.clone());
        let read_lines = || lines.get_or_init(|| Lines::read_for(board, token, &account)).clone();
        let mut plan = self.plans_to_publish(source, &label, &ground, told, own, &read_lines)?;
        // The one that stands is the one the project will have.
        plan.statement.clone_from(&resumes.statement);
        plan.goes_on_with = Some(address.clone());
        plan.since = Some(self.answer.since.clone().unwrap_or_default());
        plan.of_commit.clone_from(&statement.commit);
        plan.recorded = at.map(|_| OfGit { commit: statement.commit.clone(), reference: statement.reference.clone(), git_version: statement.git_version.clone() });
        let words = words_of(&plan, &held)?;
        plan.takes_in(&words, own_secrets, &words.looked_through(&plan, own_secrets, Some(token), 0, read_lines));
        plan.is_out(resumes.head.extent, &words.looked_through(&plan, own_secrets, Some(token), resumes.head.extent, read_lines));
        self.lines_unasked(&plan);
        plan.so_far = self.answer.public.said(Some(&address), true, Some(&resumes.head.record), None);
        plan.so_far.extend(self.answer.unplaced());
        if plan.told.uploads == Ok(false) && !plan.uploads.to_send.is_empty() {
            let said = format!(
                "This board takes no uploads now, and the import of {address} still has to send {}: {}. It goes on once the board takes them again: `{}`. The other way is to give it up: `{gives_up}`.",
                if plan.uploads.to_send.len() == 1 { "a file" } else { "files" },
                shown_all(&plan.uploads.to_send),
                self.answer.typed.goes_on()
            );
            return Err(self.with_its_plan(plan, Stop::refused(said)));
        }
        let plan = self.ready_to_send(plan, unread, false)?;
        Ok(Way::Do(Planned { plan: Box::new(plan), words, resumes: Some(resumes) }))
    }

    /// Returns whether a continue of this line's source is of a published import: the
    /// one that stopped last is, or a finished one stands and none stopped.
    pub(super) fn continues_a_published_one(&mut self) -> Result<bool, Stop> {
        let key = key_of_source(&self.wanted.source)?;
        let stated = self.trees()?;
        let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).collect();
        let stopped = self.latest_stopped(&of_it)?;
        self.answer.trees.clear();
        self.trees_read = Some(stated.clone());
        if stopped.is_none() && of_it.iter().all(|(listed, _)| listed.came.snapshot().is_none()) {
            self.of_this_one_and_unread(&stated, &key)?;
            // A page that an import of it may have left is public, and says of nothing
            // what it was begun for.
            self.none_stands(&stated);
            if let Some(gone) = self.given_up_before(&stated, &key)? {
                return Err(gone);
            }
            if self.answer.public.left_a_page() {
                self.answer.public.import = Of::AProject;
                return Err(self.none_stopped());
            }
        }
        // Kept, so that a run whose next read gets no answer knows whose words are out.
        stopped.iter().filter(|(listed, _)| listed.tree.published).for_each(|(listed, _)| self.stands_there(listed));
        Ok(stopped.map_or_else(|| of_it.iter().any(|(listed, _)| listed.tree.published && listed.came.snapshot().is_some()), |(listed, _)| listed.tree.published))
    }

    /// Returns the refusal of a continue where nothing of its source stopped, or was given
    /// up. One of a folder is known by the folder's name and path, so it says that one
    /// which was renamed or moved since is not found by its line.
    pub(super) fn none_stopped(&self) -> Stop {
        let moved = match self.wanted.source {
            SourceAt::Folder(_) => format!(" One of a folder is gone on with where the folder is called as it was, and stands at the same path as then: `{}` lists each that stopped.", self.answer.typed.trees()),
            SourceAt::Commit { .. } => String::new(),
        };
        Stop::refused(format!("No import of this stopped, so there is none to go on with.{moved}"))
    }
}

/// Returns the branch that the tree of `source` is to follow.
fn reference_of(source: &Source) -> Option<&[u8]> {
    match &source.origin {
        Origin::Commit(read) => read.reference.as_deref(),
        Origin::Folder(folder) => match &folder.by {
            By::Git(WorkTree { head: Some(Head { reference, whole: true, .. }), .. }) => reference.as_deref(),
            _ => None,
        },
    }
}

/// Returns whether none of `others` is of the same source as an import of `commit`, or
/// of a folder: that nothing of it was published is then so of every run.
pub(super) fn is_alone(others: &[Other], commit: Option<&str>) -> bool {
    others.iter().all(|other| other.made_of.is_none() && (other.commit.is_none() || other.commit.as_deref() != commit))
}

/// Reads the bounds that a statement says its record was cut by.
fn bound_of(statement: &str) -> Option<EditionBound> {
    let members: Value = serde_json::from_str(statement).ok()?;
    Some(EditionBound { positions: members[word::POSITION_BUDGET].as_u64()?, units: members[word::UNIT_BUDGET].as_u64()? })
}
