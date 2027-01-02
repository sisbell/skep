//! What still lets a reader in once one share is taken back (PUB-3024).
//!
//! A revocation ends the one share that it names. So before it is written, behind it, and
//! also where it writes nothing, everything is named by which the reader still reads any of
//! what that share is over: each other share of the giver's that stands, wider, narrower or
//! over the same, with them, with every account, or with an account above or beneath theirs,
//! each with the line that ends it; the line of accounts, by which whoever stands above or
//! beneath the giver reads with no share (PUB-1022); and that the document is published.
//!
//! At a privash's revoke the reader is every account. So each share with any one of them
//! counts, and the line of accounts where anybody at all stands on it.
//!
//! **Nothing here holds a revoke up** (PUB-2964). Each of these is read by itself, and what
//! was not read is said to be not known, to a script too, and never to be none. That a
//! reader reads no further is said only where all of it was read and none is left.
//!
//! **For a script** there are two members. `still_open_by` is a list: of each share its
//! address, and `"tree"` and `"published"` for the two ways that are no share. It is empty
//! only where the reader reads no further, and `null` where any part is not known.
//! `still_read` has the parts apart, each `null` by itself.

use serde_json::{json, Value};
use skep_address::Address;
use skep_address::Level;
use skep_client::board::Token;
use skep_client::halt::Halt;
use skep_client::share::shown::Labels;
use skep_client::share::{self, anybody_in_line, in_one_line, is_published, Grant, Grantee};

use super::statement::{beside, opened_by, reader_of};
use super::Run;

/// Whether the grant is still to be taken back as the rest is told, or not any more.
#[derive(Clone, Copy)]
pub(super) enum When {
    Ahead,
    Now,
}

/// What is known of the other ways in, beside one grant.
pub(super) struct Left {
    /// Each other share by which the reader, or an account on their line, still reads.
    shares: Result<Vec<Grant>, Halt>,
    /// Whether the reader, or at a privash anybody, stands above or beneath the giver.
    tree: Result<bool, Halt>,
    /// Whether what it is over is one document, and published.
    published: Result<bool, Halt>,
}

impl Left {
    /// Reads it for the account at work, under its session where `token` is given.
    ///
    /// Once two of its reads had no answer the rest is not asked: a revoke that waits for
    /// them leaves the reader reading.
    pub(super) fn of(run: &Run<'_>, token: Option<&Token>, grant: &Grant) -> Left {
        // Nothing can stand at such an address, so nobody reads by it or beside it.
        if grant.names_a_long_one() {
            return Left { shares: Ok(Vec::new()), tree: Ok(false), published: Ok(false) };
        }
        let shares = share::issued(run.board, token, run.issuer.account).map(|issued| share::still_open(grant, &issued));
        let tree = match &grant.grantee {
            Grantee::Account(reader) => Ok(in_one_line(reader, run.account)),
            Grantee::Privashed => anybody_in_line(run.board, run.account),
        };
        let gone = [shares.as_ref().err(), tree.as_ref().err()].into_iter().flatten().filter(|halt| matches!(halt, Halt::Dial(_))).count();
        let published = match grant.reach().level() {
            Level::Document if gone < 2 => is_published(run.board, token, grant.reach()),
            Level::Document => Err(Halt::face("it was not asked", "the board had stopped answering", "type the line again")),
            _ => Ok(false),
        };
        Left { shares, tree, published }
    }

    /// Returns one that is not known, for the reason `why`.
    pub(super) fn not_read(run: &Run<'_>, grant: &Grant, why: &Halt) -> Left {
        let tree = match &grant.grantee {
            Grantee::Account(reader) => Ok(in_one_line(reader, run.account)),
            Grantee::Privashed => Err(why.clone()),
        };
        Left { shares: Err(why.clone()), tree, published: Err(why.clone()) }
    }

    /// Returns whether all of it was read and no way in is left.
    pub(super) fn is_none(&self) -> bool {
        matches!((&self.shares, &self.tree, &self.published), (Ok(shares), Ok(false), Ok(false)) if shares.is_empty())
    }

    /// Returns what is said of it, a line each; nothing where no way in is left.
    pub(super) fn said(&self, run: &Run<'_>, grant: &Grant, labels: &Labels<'_>, when: When) -> Vec<String> {
        let name = |address: &Address| beside(labels, address);
        let all = grant.grantee == Grantee::Privashed;
        let who = if all { "somebody".to_string() } else { reader_of(&grant.grantee, &|address| address.to_string()) };
        let mut said = Vec::new();
        match &self.shares {
            Ok(shares) => {
                if !shares.is_empty() {
                    let (count, they) = if shares.len() == 1 { ("ANOTHER SHARE".to_string(), "stands") } else { (format!("{} OTHER SHARES", shares.len()), "stand") };
                    said.push(match when {
                        When::Ahead => format!("{count} {they} by which {who} reads it, or some of it, and this does not end {}:", if shares.len() == 1 { "it" } else { "them" }),
                        When::Now => format!("STILL OPEN NOW: {count} {they} by which {who} still reads it, or some of it:"),
                    });
                }
                said.extend(shares.iter().map(|other| {
                    format!("  another grant stands: {}, by which {} reads {}{}. To take it back: `{}`", other.at, reader_of(&other.grantee, &name), opened_by(other, &name), self.whose(grant, other), run.takes_back(&other.at))
                }));
            }
            Err(halt) => said.push(format!("what else you have shared could not be read ({}), so it is not known whether another grant lets {who} read {}. `{}` shows each, once the board answers it", halt.in_a_line(), grant.prefix, run.lists())),
        }
        match (&self.tree, &grant.grantee) {
            (Ok(true), Grantee::Account(reader)) => said.push(format!("{reader} still reads it with no share: that account stands on one line with yours, above or beneath it, and no revoke ends that.")),
            (Ok(true), Grantee::Privashed) => said.push("Every account above or beneath yours still reads it with no share, and no revoke ends that.".to_string()),
            (Ok(false), _) => {}
            (Err(halt), _) => said.push(format!("Whether an account stands beneath yours could not be read ({}). Each that does still reads it with no share, and no revoke ends that.", halt.in_a_line())),
        }
        match &self.published {
            Ok(true) => said.push(format!("{} is published, so everybody reads it, for good, and no revoke ends that.", grant.reach())),
            Ok(false) => {}
            Err(halt) => said.push(format!("Whether {} is published could not be read ({}). Where it is, everybody reads it for good.", grant.reach(), halt.in_a_line())),
        }
        said
    }

    /// Returns what has to be said of the reader of `other` beside that of `grant`, where
    /// it is another account on one line with theirs.
    fn whose(&self, grant: &Grant, other: &Grant) -> String {
        match (&grant.grantee, &other.grantee) {
            (Grantee::Account(reader), Grantee::Account(another)) if reader != another => {
                let stands = if another.to_string().len() > reader.to_string().len() { "beneath" } else { "above" };
                format!(", and that account stands {stands} {reader}: whoever controls the one may control the other")
            }
            _ => String::new(),
        }
    }

    /// Adds both members to a revoke's document.
    pub(super) fn told(&self, run: &Run<'_>, document: &mut Value) {
        document["still_open_by"] = match (&self.shares, &self.tree, &self.published) {
            (Ok(shares), Ok(tree), Ok(published)) => {
                let besides = [(*tree, "tree"), (*published, "published")].into_iter().filter(|(is_so, _)| *is_so).map(|(_, way)| way.to_string());
                json!(shares.iter().map(|other| other.at.to_string()).chain(besides).collect::<Vec<_>>())
            }
            _ => Value::Null,
        };
        document["still_read"] = json!({
            "shares": self.shares.as_ref().ok().map(|shares| shares.iter().map(|other| json!({
                "at": other.at.to_string(),
                "prefix": other.prefix.to_string(),
                "grantee": other.grantee.text(),
                "take_back": run.takes_back(&other.at),
            })).collect::<Vec<_>>()),
            "tree": self.tree.as_ref().ok(),
            "published": self.published.as_ref().ok(),
        });
    }
}
