//! What is said before a share or a privash, and waits for a yes (PUB-2202).
//!
//! **Six paragraphs, always** ([`PARAGRAPHS`]), at one draft with one account, at a whole
//! account and at a privash:
//!
//! 1. what is opened, to whom, on which board and until when, in one first sentence
//!    (PUB-2204); which account does it; and that this is on record for good;
//! 2. that the past goes too: every word that ever stood there, and the earlier states as
//!    far back as the board keeps them (PUB-2205, PUB-1251);
//! 3. that nothing was looked through for secrets (PUB-2972);
//! 4. what the reader can do with it (PUB-2208, PUB-2971);
//! 5. what taking it back does and does not do, and when nobody can (PUB-2206, PUB-2207,
//!    PUB-2209);
//! 6. who stands behind the account (PUB-1246, PUB-1247).
//!
//! What applies to this share alone is a sentence in the paragraph that it belongs to, and
//! where it is known not to apply it is not said. In the first: that the draft is one file
//! of a private tree and holds no words of its own (TREE-RECORD-1753); a reader who reads
//! it already by the line of accounts (PUB-3062); a wider share that stands (PUB-3029); and
//! each withdrawal that this undoes (PUB-1293), all of them, however many, since a yes from
//! before one of them is no yes to this. In the second: what the draft quotes or links to
//! ([`outline`]), which at a whole account is said always, since a draft that is written
//! later can quote as well. In the third: that the reader can try guesses at a value that
//! was let past the check for secrets (PUB-2918).
//!
//! **What a yes is given to** ([`Statement::sworn`]) is every word of it but what stands in
//! brackets beside an address: a draft's first line and the name of a reader's key are
//! there for a person to know an address by. The one changes as somebody types in the draft,
//! and either can fail to be read on one of two runs. Nothing that is opened hangs on them.

use skep_address::Address;
use skep_client::allow;
use skep_client::halt::Halt;
use skep_client::share::shown::{Label, Labels};
use skep_client::share::{agent_space_of, in_one_line, outline, Before, Grant, Grantee, KeyState, CUSTODY_NOTE};

use super::{where_its_words_stand, Reach, Run};

/// How many paragraphs a statement has.
pub(super) const PARAGRAPHS: usize = 6;

/// What a key's name is, said wherever one stands.
pub(super) const KEY_NAME_NOTE: &str = "A key name is only what somebody typed for an account's first key, and proves nothing.";

/// A statement, as it is shown and as a yes is given to it.
pub(super) struct Statement {
    /// Its paragraphs, as they are said.
    pub(super) said: [String; PARAGRAPHS],
    /// The same without what stands in brackets beside an address.
    pub(super) sworn: [String; PARAGRAPHS],
}

/// What is known of a share, of which its statement speaks.
struct Facts<'f> {
    run: &'f Run<'f>,
    reach: &'f Reach,
    prefix: &'f Address,
    grantee: &'f Grantee,
    before: &'f Before,
    /// What is said of a file of a private tree.
    in_a_tree: Option<String>,
    /// Whether the draft shows where a document stands that the reader may not read, or
    /// that is not known.
    shows_closed: bool,
    /// Whether the reader can try guesses at a value; `None` where it is not known.
    guesses: Option<bool>,
}

/// Returns the statement of a share of `prefix` with `grantee`, over `before`.
///
/// # Errors
///
/// Only that of the read which says whether the draft is one file of a private tree:
/// whether the share opens anything is then not known. What else is not read is said as
/// that, or as if it applied.
pub(super) fn statement(run: &Run<'_>, labels: &Labels<'_>, reach: &Reach, prefix: &Address, grantee: &Grantee, before: &Before) -> Result<Statement, Halt> {
    let token = run.issuer.token;
    let (in_a_tree, shows_closed) = match reach {
        Reach::Document(document) => (where_its_words_stand(run.board, token, document)?, outline::shows_what_is_closed(run.board, token, document, grantee)),
        Reach::WholeAccount => (None, true),
    };
    let guesses = allow::key_lies_in(run.board, token, run.issuer.account, prefix).ok();
    let facts = Facts { run, reach, prefix, grantee, before, in_a_tree, shows_closed, guesses };
    Ok(Statement { said: facts.paragraphs(&|address| beside(labels, address)), sworn: facts.paragraphs(&|address| address.to_string()) })
}

/// Returns `address` with what a person knows it by behind it in brackets: an account with
/// the name of its first key, a draft with its first line.
pub(super) fn beside(labels: &Labels<'_>, address: &Address) -> String {
    let is_account = address.level() == skep_address::Level::Account;
    let label = if is_account { labels.name(address) } else { labels.first_line(address) };
    let known_by = match (&label, label.quoted(), is_account) {
        (_, Some(text), true) => format!("key name: {text}"),
        (_, Some(text), false) => format!("first line: {text}"),
        (Label::None(why), _, true) => format!("no key name: {why}"),
        (Label::None(why), _, false) => format!("no first line: {why}"),
        (_, _, true) => "its key name could not be read".to_string(),
        (_, _, false) => "its first line could not be read".to_string(),
    };
    format!("{address} ({known_by})")
}

/// Returns who reads by a share with `grantee`.
pub(super) fn reader_of(grantee: &Grantee, name: &dyn Fn(&Address) -> String) -> String {
    match grantee {
        Grantee::Account(reader) => name(reader),
        Grantee::Privashed => "every account on this board".to_string(),
    }
}

/// Returns what a grant opens: a draft, or everything of its giver's under an account.
pub(super) fn opened_by(grant: &Grant, name: &dyn Fn(&Address) -> String) -> String {
    let reach = grant.reach();
    match reach.level() {
        skep_address::Level::Account => format!("everything of yours under {reach}"),
        _ if grant.names_a_long_one() => reach.to_string(),
        _ => name(reach),
    }
}

/// Returns `parts` as one list in a sentence.
fn listed(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [first @ .., last] => format!("{}; and {last}", first.join("; ")),
    }
}

impl Facts<'_> {
    /// Returns the paragraphs, each address spelled by `name`.
    fn paragraphs(&self, name: &dyn Fn(&Address) -> String) -> [String; PARAGRAPHS] {
        let all = [self.opened(name), self.past(), self.secrets(), self.can_do(), self.taken_back(), self.behind()];
        all.map(|sentences| sentences.join(" "))
    }

    fn with_all(&self) -> bool {
        *self.grantee == Grantee::Privashed
    }

    fn whole(&self) -> bool {
        matches!(self.reach, Reach::WholeAccount)
    }

    /// The first: what is opened, to whom, where and until when, and on what record.
    fn opened(&self, name: &dyn Fn(&Address) -> String) -> Vec<String> {
        let (board, account, prefix) = (self.run.board.dialed(), self.run.issuer.account, self.prefix);
        let what = match self.reach {
            Reach::Document(draft) => format!("the draft {}, with all of its past and whatever is written in it later,", name(draft)),
            Reach::WholeAccount => format!("everything of yours under {prefix}, each draft that you have there now and each that you write there later, with all of its past,"),
        };
        let whom = match self.grantee {
            Grantee::Account(reader) => format!("{}, on the board {board}", name(reader)),
            Grantee::Privashed => format!("every account on the board {board}, those that join later among them and never a guest"),
        };
        let mut said = vec![format!("This opens {what} to {whom}, until you take it back.")];
        said.extend(self.in_a_tree.iter().map(|words| format!("{words}.")));
        if self.whole() {
            said.push("Among it are your mailbox, every private letter that you wrote, and the documents that the board keeps for you there.".to_string());
        }
        if let Grantee::Account(reader) = self.grantee {
            if in_one_line(reader, self.run.account) {
                let stands = if account.len() > reader.to_string().len() { "above" } else { "beneath" };
                said.push(format!("Their account stands {stands} yours, so they read all of that already, with no share, and will whatever you take back: this adds a public record and no reading."));
            }
        }
        if !self.before.wider.is_empty() {
            let wider: Vec<String> = self.before.wider.iter().map(|grant| format!("{}, which opens {} to {}", grant.at, self.opened_again(grant, name), self.reader_again(grant, name))).collect();
            let by = if wider.len() == 1 { "a share that stands" } else { "shares that stand" };
            said.push(format!("{} already, by {by}: {}. Taking {} back does not end this one.", if self.with_all() { "Every account reads it" } else { "They read it" }, listed(&wider), if wider.len() == 1 { "that" } else { "those" }));
        }
        said.push(match self.grantee {
            Grantee::Account(_) => format!("Your account {account} shares it, and that stays on the public record for good, with both accounts."),
            Grantee::Privashed => format!("Your account {account} shares it, and that stays on the public record for good, with your name and not theirs."),
        });
        if let KeyState::Revoked(revocation) = &self.before.key {
            said.push(format!("You took this same share back before, by the record {}. This shares it again, and both earlier records stay.", revocation.at));
        }
        if !self.before.undoes.is_empty() {
            let undone: Vec<String> = self.before.undoes.iter().map(|undone| format!("{} with {}, by the record {}", self.opened_again(&undone.grant, name), self.reader_again(&undone.grant, name), undone.by)).collect();
            let by = if undone.len() == 1 { "the share of".to_string() } else { format!("{} shares:", undone.len()) };
            let whom = if self.with_all() { "every account" } else { "them" };
            said.push(if self.whole() {
                format!("You had closed some of this before, by taking back {by} {}. This opens it again, to {whom} alone.", listed(&undone))
            } else {
                format!("You had closed this draft before, by taking back {by} {}. This opens it to {whom} again, and nothing beyond it.", listed(&undone))
            });
        }
        said
    }

    /// What another grant opens, named by its first line only where the statement did not
    /// name it yet.
    fn opened_again(&self, grant: &Grant, name: &dyn Fn(&Address) -> String) -> String {
        if grant.reach() == self.prefix && !self.whole() { "this draft".to_string() } else { opened_by(grant, name) }
    }

    /// Who reads by another grant, named the same way.
    fn reader_again(&self, grant: &Grant, name: &dyn Fn(&Address) -> String) -> String {
        if grant.grantee == *self.grantee && !self.with_all() { "them".to_string() } else { reader_of(&grant.grantee, name) }
    }

    /// The second: the past.
    fn past(&self) -> Vec<String> {
        let whose = if self.whole() { "The past of each" } else { "That past" };
        let mut said = vec![format!("{whose} is every word that ever stood in it, however long ago it was taken out and before this share too, for as long as the share and the board stand; and its earlier states, with the time and device of each change, as far back as the board keeps them.")];
        if self.shows_closed {
            said.push(match (self.whole(), self.with_all()) {
                (true, _) => "Where one of them, now or later, quotes or links to something outside this share that they may not read, another account's above all, or once quoted it, they see that it is there, whose it is and how long, and not its words.".to_string(),
                (_, false) => "Where this draft quotes or links to something that they may not read, or once quoted it, they see that it is there, whose it is and how long, and not its words.".to_string(),
                (_, true) => "Where this draft quotes or links to something that not every account may read, or once quoted it, the others see that it is there, whose it is and how long, and not its words.".to_string(),
            });
        }
        if self.with_all() {
            said.push("It stays a draft that you can go on changing, and everybody sees each change, and that it is yours. To rework it past recognition without that, put what you keep into a new draft, as new words, share that one and take this one back.".to_string());
        }
        said
    }

    /// The third: secrets.
    fn secrets(&self) -> Vec<String> {
        let mut said = vec![if self.whole() {
            "Skep has looked through none of these drafts for secrets, nor through their past, and will look through none that you write later.".to_string()
        } else {
            "Skep has not looked through this draft for secrets, nor through its past.".to_string()
        }];
        let they = if self.with_all() { "every account" } else { "them" };
        match self.guesses {
            Some(false) => {}
            Some(true) => said.push(format!("You let a value past the check for secrets, now or once. What this opens lets {they} try guesses at that value, for good.")),
            None => said.push(format!("Whether you ever let a value past the check for secrets could not be read. If you did, this may let {they} try guesses at it, for good.")),
        }
        said
    }

    /// The fourth: what a reader can do.
    fn can_do(&self) -> Vec<String> {
        let (read, they, either) = if self.with_all() { ("What it reads any account can hand on", "It", "only that account") } else { ("What they read they can hand on", "They", "only they") };
        let (words, shape) = if self.whole() { ("the words of any of these drafts", "how a draft") } else { ("its words", "how it") };
        vec![
            format!("{read}, and taking the share back undoes none of it. {they} can publish {words}, or a fork that shows {shape} is laid out, for good. {they} can share a private copy with one account or with all, and make the links in it again on a public page, where everybody sees which words each link is about: {either} can take these back."),
            "Doing this again and again shows how the draft was shaped over time, and how much of it there was.".to_string(),
        ]
    }

    /// The fifth: taking it back.
    fn taken_back(&self) -> Vec<String> {
        let mut said = vec!["Taking it back only stops later reading: the record stays, and so does what was fetched by then.".to_string()];
        said.push(if self.with_all() {
            "Nobody is notified, but each account's program finds the share by itself and may fetch the text before anybody opens it.".to_string()
        } else {
            "They are not notified, but their program finds the share by itself and may fetch the text before they open it.".to_string()
        });
        if self.with_all() {
            said.push("Once you take it back, whatever links to it or quotes it shows a dead reference, and whoever wrote that may complain to you.".to_string());
        }
        said.push("Only you can take it back, and only while a key of yours opens this account: if you lose every key, it stays shared for good.".to_string());
        said
    }

    /// The sixth: who stands behind the account.
    fn behind(&self) -> Vec<String> {
        let mut said = vec![CUSTODY_NOTE.to_string()];
        match self.grantee {
            Grantee::Account(reader) => {
                if let Some(owner) = agent_space_of(reader) {
                    said.push(format!("{reader} is in the agent space of {owner}, so that holds for it."));
                }
            }
            Grantee::Privashed => said.push("Agents are among the accounts of this board.".to_string()),
        }
        if !self.with_all() || self.before.undoes.iter().any(|undone| undone.grant.grantee != Grantee::Privashed) {
            said.push(KEY_NAME_NOTE.to_string());
        }
        said
    }
}
