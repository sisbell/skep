//! Who stands in a landing's commit: its author, who committed it, who helped, and whose
//! accept let it in.
//!
//! **Whose change it is.** The person whose project it is stands as the author of a change
//! of their own, and of one that an agent of theirs made, which is then named as co-author
//! (TREE-RECORD-2056, TREE-RECORD-2058). A change of another person has that person as its
//! author, and the project's own as who committed it. Another is who stands neither at nor
//! beneath the project's person, by the addresses and, where a part of an account was given
//! away, by the keys that opened it when the change landed (CHANGE-SETS-1200).
//!
//! **No e-mail address is guessed, and none comes from the board.** That of the project's
//! person is `user.email` of the repository. That of another stands under a setting that
//! names the board and their account ([`setting_of`]), since an account's address holds on
//! one board alone; without it the run stops and names it.
//!
//! **An account is named** by the label of the one device key in its first key record, with
//! its address behind it (PUB-1880, TREE-RECORD-2078).

use std::collections::HashMap;

use super::message::named;
use super::repo::{Repo, Setting, Who};
use super::{No, Stop};
use crate::address::parent_account;
use crate::board::Board;
use crate::change::judged::{holding, NotTold, Of, Verdict};
use crate::change::judges::PATH;
use crate::change::standing::waits_for_the_person;
use crate::change::whose::{has_keys, person_of, stands_beneath, Brought, Change, Nobody, Whose, Yes};
use crate::derive::records::credential_records;
use crate::hex;
use crate::tree::read::{Found, Reader};

/// The setting that gives the one e-mail address of every co-author's line.
pub const CO_AUTHOR_EMAIL: &str = "skep.coAuthorEmail";

/// Returns the setting that gives the e-mail address of `account`, somebody else than the
/// project's person, on the board whose first record has the chain `board`.
pub fn setting_of(board: &[u8; 32], account: &str) -> String {
    format!("skep.{}.{account}.authorEmail", hex::encode(board))
}

/// The person whose project it is, as the repository's settings name them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The name and the address.
    pub who: Who,
    /// The file that gives the name.
    pub name_from: String,
    /// The file that gives the address.
    pub email_from: String,
}

/// Reads a setting that goes into a commit, which git would else cut or make up.
fn setting(repo: &Repo, key: &str) -> Result<Option<Setting>, Stop> {
    let Some(mut setting) = repo.setting(key)? else { return Ok(None) };
    setting.value = setting.value.trim().to_string();
    if setting.value.contains(['<', '>']) || setting.value.contains(char::is_control) {
        return Err(No::new("setting", format!("the setting `{key}` in {} holds a sign that git puts into no commit: `<`, `>` or a line break", setting.file)).into());
    }
    Ok(Some(setting))
}

/// Returns who the settings say that the project's person is.
///
/// # Errors
///
/// Where the files of settings lack the name or the address (TREE-RECORD-2056).
pub(super) fn owner(repo: &Repo) -> Result<Owner, Stop> {
    let needs = |key: &str, what: &str| {
        setting(repo, key)?.ok_or_else(|| {
            let no = No::new("no_author", format!("no file of git's settings gives `{key}`, {what} that stands as the author, so no commit is made: git would make one up. What the environment or a `git -c` says is not gone by"));
            Stop::from(no.way(format!("`git config {key} <yours>` in this repository sets it.")))
        })
    };
    let (name, email) = (needs("user.name", "the name")?, needs("user.email", "the e-mail address")?);
    Ok(Owner { who: Who { name: name.value, email: email.value }, name_from: name.file, email_from: email.file })
}

/// What stands in the commit of one change.
pub(super) struct Stand {
    pub(super) author: Who,
    /// The one that the address of the author comes from, where it is another person.
    pub(super) author_from: Option<String>,
    pub(super) co_authors: Vec<String>,
    pub(super) accepted_by: Vec<String>,
    /// Whose accept the change needed and lacked, each as a sentence ends.
    pub(super) lacking: Vec<String>,
}

/// Who stands in the commits of a run.
pub(super) struct People<'p> {
    board: &'p Board,
    repo: &'p Repo,
    chain: [u8; 32],
    /// The account of the person whose project it is.
    person: String,
    owner: &'p Owner,
    labels: HashMap<String, Option<String>>,
    co_author_email: Option<String>,
}

/// A landing, as far as it is asked who stands in it.
pub(super) struct Lands<'o> {
    pub(super) state: &'o str,
    pub(super) at: u64,
    pub(super) seal: &'o str,
    pub(super) maker: &'o str,
    /// Each path that it changes, with its file's document.
    pub(super) files: &'o [(String, String)],
}

impl<'p> People<'p> {
    pub(super) fn of(board: &'p Board, repo: &'p Repo, chain: [u8; 32], project_owner: &str, owner: &'p Owner) -> Result<People<'p>, Stop> {
        let person = person_of(project_owner).unwrap_or_else(|| project_owner.to_string());
        Ok(People { board, repo, chain, person, owner, labels: HashMap::new(), co_author_email: setting(repo, CO_AUTHOR_EMAIL)?.map(|setting| setting.value) })
    }

    pub(super) fn owner(&self) -> &Owner {
        self.owner
    }

    /// Returns the name of `account`, as the message and the answer give it.
    fn name(&mut self, account: &str) -> Result<String, Stop> {
        if !self.labels.contains_key(account) {
            let records = credential_records(self.board, account, &[])?;
            let devices: Vec<_> = records.genesis().into_iter().flat_map(|first| &first.enrolled).filter(|key| !key.anchor).collect();
            let label = if let [one] = devices.as_slice() { one.label().map(str::to_string) } else { None };
            self.labels.insert(account.to_string(), label);
        }
        Ok(named(self.labels[account].as_deref(), account))
    }

    /// Returns the person who answers for what `maker` wrote, as it stood just before the
    /// position `before`: the account at or above theirs that somebody was given, and never
    /// an agent.
    fn behind(&self, maker: &str, before: u64) -> Result<String, Stop> {
        let mut at = person_of(maker).unwrap_or_else(|| maker.to_string());
        if at == self.person || stands_beneath(self.board, &at, &self.person, Some(before))? {
            return Ok(self.person.clone());
        }
        // A part of an account that nobody was given is its holder's.
        while !has_keys(self.board, &at, Some(before))? {
            match parent_account(&at) {
                Some(above) => at = above,
                None => return Ok(maker.to_string()),
            }
        }
        Ok(at)
    }

    /// Returns who stands in the commit of the change `of`, which went over `beneath`.
    ///
    /// # Errors
    ///
    /// Where another person made it and no setting gives their e-mail address; where a
    /// judgment holds what this build does not know, or it could not be determined whom the
    /// project names as its judges; and what fails of a read.
    pub(super) fn stand(&mut self, reader: &mut Reader<'_>, beneath: &Found, of: &Lands<'_>) -> Result<Stand, Stop> {
        let behind = self.behind(of.maker, of.at)?;
        let (author, author_from) = if behind == self.person {
            (self.owner.who.clone(), None)
        } else {
            let (key, name) = (setting_of(&self.chain, &behind), self.name(&behind)?);
            let Some(email) = setting(self.repo, &key)? else {
                return Err(No::new("no_author", format!("the change that made the state {} is {name}'s, who then stands as its author in git, and no file of git's settings gives an e-mail address for them. None is taken from the board, and none is guessed", of.state))
                    .way(format!("Ask them which address may be read in git for good; then `git config {key} <theirs>` in this repository sets it."))
                    .knowing("setting", &key)
                    .into());
            };
            (Who { name, email: email.value }, Some(email.file))
        };
        let mut co_authors = Vec::new();
        if of.maker != behind {
            let email = self.co_author_email.as_ref().map(|email| format!(" <{email}>")).unwrap_or_default();
            co_authors.push(format!("{}{email}", self.name(of.maker)?));
        }
        let (accepted_by, lacking) = self.accepts(reader, beneath, of, behind == self.person)?;
        Ok(Stand { author, author_from, co_authors, accepted_by, lacking })
    }

    /// Returns a value for each account whose accept the change needed and had, just before it
    /// landed, and for each accept that was lacking; and those apart (TREE-RECORD-2059).
    fn accepts(&mut self, reader: &mut Reader<'_>, beneath: &Found, of: &Lands<'_>, by_the_person: bool) -> Result<(Vec<String>, Vec<String>), Stop> {
        let whose = Whose::read(reader, beneath)?;
        let is_of_the_record_alone = of.files.iter().all(|(path, _)| path == PATH);
        let change = Change { maker: of.maker.to_string(), is_of_the_record_alone, before: Some(of.at), ..Change::default() };
        let accepted = |account: &str, is_the_person: bool| match holding(reader, &Of { seal: of.seal, account, is_the_person, before: Some(of.at) }) {
            Ok(holds) => Ok(holds.is_some_and(|holds| holds.judgment.verdict == Verdict::Accepted)),
            Err(NotTold::Refused(refusal)) => Err(Stop::from(refusal)),
            Err(unknown) => Err(No::new("not_known", format!("whose accept let the state {} in is not known: {unknown}. A build of skep that knows it can go on", of.state)).into()),
        };
        let (mut lines, mut lacking) = (Vec::new(), Vec::new());
        if !is_of_the_record_alone {
            // A commit says for good whose accept was not found, so it says so of nobody where
            // it could not be determined who judges.
            if let Err(nobody @ (Nobody::NotTold(_) | Nobody::NotBrought(Brought::Unknown { .. }))) = whose.judges() {
                return Err(No::new("not_known", format!("whose accept the change that made the state {} needed is not known: {nobody}", of.state)).into());
            }
            let mut judges = Vec::new();
            if let Ok(words) = whose.words_of_the_judges(self.board, &change)? {
                for word in words.iter().filter(|word| matches!(word.yes, Yes::Counts { .. }) && word.account != whose.person) {
                    if accepted(&word.account, false)? {
                        judges.push(word.account.clone());
                    }
                }
            }
            if judges.is_empty() {
                lines.push("not found, of any judge".to_string());
                lacking.push("that of a judge".to_string());
            }
            for judge in judges {
                lines.push(self.name(&judge)?);
            }
        }
        if of.files.iter().any(|(path, document)| waits_for_the_person(&whose, path, document)) {
            if accepted(&whose.person, true)? {
                let role = if by_the_person { "the author" } else { "who committed it" };
                lines.push(format!("{}, {role} ({})", super::message::line(self.owner.who.name.as_bytes()), whose.person));
            } else {
                lines.push(format!("not found, of the person whose project it is ({})", whose.person));
                lacking.push(format!("that of the person whose project it is, {}", whose.person));
            }
        }
        Ok((lines, lacking))
    }
}
