//! The statement that a yes names, and what became of each (CLIENT-2950,
//! CLIENT-2360, CLIENT-2367; PUB-1766).
//!
//! Each opening of a publication, each count and each answer that tells of a
//! change is a STATEMENT of what would go out, and has a name of its own: the
//! member `statement` beside `draft`, the draft it is of. A name is minted from
//! OS entropy and carries the run of the shell that minted it, so no other ever
//! has it, in another session or after a new start. A confirm says by that name
//! what its yes is to. It publishes the publication whose newest statement has the
//! name, whether that one stands or is held behind another, and no other.
//!
//! **What became of one** ([`Fate`]). A name that is not its draft's newest
//! publishes nothing, and is told what became of it: it was published, where and
//! as which version; a newer one followed it; or it was given up, by a cancel or
//! with its session. Where the answer to its request was lost, or to that of a newer
//! one, the board is asked: while it shows no version the request may still land, and
//! nobody is told that nothing went out. A confirm that names none is told where the
//! name stands.
//!
//! **How long.** The fates are kept for the shell's life, past the end of the
//! session, and of the newest [`KEPT`] statements. Past either the shell says that
//! it knows no more, and that an opening of the draft tells whether it went out
//! (the `gone_out` module of `skep_client::publication`).

use std::collections::{BTreeMap, VecDeque};

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::halt::Face;

use crate::refs;
use crate::refusal::{Name, Refusal};

use super::refused_json;

/// How many statements' fates are kept.
const KEPT: usize = 4096;

/// What became of a statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Fate {
    /// It is the newest of its draft's publication.
    Newest,
    /// A newer one took its place: the one named.
    Followed(String),
    /// What it said was published.
    Published {
        /// The version.
        member: Address,
        /// The position it was committed at.
        at: u64,
    },
    /// The publication was cancelled, or went with its session, with nothing
    /// under way.
    GivenUp,
    /// The publication ended so while nobody knew whether its request had landed:
    /// a version of the draft made past this position is what it made.
    Unanswered {
        /// The position the request was composed at.
        since: u64,
    },
}

/// One statement: the family it was made in, its draft, and what became of it.
#[derive(Debug, Clone)]
pub(super) struct Stated {
    pub(super) key: (String, u64),
    pub(super) draft: Address,
    pub(super) fate: Fate,
}

/// The statements that the shell remembers, oldest first.
#[derive(Debug, Default)]
pub(super) struct Statements {
    by_name: BTreeMap<String, Stated>,
    order: VecDeque<String>,
}

impl Statements {
    /// Makes a statement of `draft` and returns its name; `before`, where one is
    /// given, is followed by it.
    pub(super) fn make(&mut self, key: &(String, u64), draft: &Address, run: &str, before: Option<&str>) -> String {
        let name = refs::statement_reference(run);
        if let Some(before) = before {
            self.becomes(before, Fate::Followed(name.clone()));
        }
        self.by_name.insert(name.clone(), Stated { key: key.clone(), draft: draft.clone(), fate: Fate::Newest });
        self.order.push_back(name.clone());
        while self.order.len() > KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.by_name.remove(&oldest);
            }
        }
        name
    }

    /// Notes what became of the statement `name`, where it is remembered.
    pub(super) fn becomes(&mut self, name: &str, fate: Fate) {
        if let Some(stated) = self.by_name.get_mut(name) {
            stated.fate = fate;
        }
    }

    /// Returns the statement `name` of `key`'s family, where it is remembered.
    pub(super) fn of(&self, key: &(String, u64), name: &str) -> Option<Stated> {
        self.by_name.get(name).filter(|stated| stated.key == *key).cloned()
    }

    /// Returns the newest statement that followed `name`, one after the other.
    pub(super) fn last_after(&self, key: &(String, u64), name: &str) -> Option<Stated> {
        let mut stated = self.of(key, name)?;
        while let Fate::Followed(next) = &stated.fate {
            stated = self.of(key, next)?;
        }
        Some(stated)
    }
}

/// What a yes is told that publishes nothing for the statement it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Became {
    /// It named none, and a publication stands; `under_way` says that a request lost
    /// its answer, so that it may still land.
    NotNamed { under_way: bool },
    /// What it named was published, as this version.
    Published(Address),
    /// A newer statement followed what it named; with the version that one was
    /// published as, where it was.
    Followed(Option<Address>),
    /// The publication it named was given up, and nothing of it went out.
    GivenUp,
    /// The request may still land: its answer was lost, and the board shows no
    /// version of it yet.
    MayLand,
    /// The shell knows nothing of the name, or no more.
    NotKnown,
}

impl Became {
    fn word(&self) -> &'static str {
        match self {
            Became::NotNamed { .. } => "not_named",
            Became::Published(_) => "published",
            Became::Followed(_) => "followed",
            Became::GivenUp => "given_up",
            Became::MayLand => "may_land",
            Became::NotKnown => "not_known",
        }
    }

    /// Returns what is said of it, in the bridge's one form of a halt.
    fn face(&self, draft: Option<&str>, trunk: impl Fn(&Address) -> String) -> Face {
        let draft_of = draft.map_or_else(|| "the draft".to_string(), |d| format!("the draft {d}"));
        let again = format!("open {draft_of} again (publication.open), as it was opened: where it went out, the opening with `mint` names the page and the version, and the confirm of one with `doc` the version that holds it all");
        let (state, cause, act) = match self {
            Became::NotNamed { under_way } => (
                format!("this yes published nothing: it does not say what it is to{}", if *under_way { "; an earlier request, whose answer was lost, may still land" } else { "" }),
                "a yes names one statement of what would go out, and publishes that and no other".to_string(),
                "send `statement` with it: the member of that name in the answer that you say yes to — the opening's, the newest count's, or the answer's that told what had changed".to_string(),
            ),
            Became::Published(member) => (
                format!("nothing more was published: what the yes names went out already, as {member}"),
                format!("{member} is a version of {} and holds it", trunk(member)),
                format!("read {member}; what was written into {draft_of} since goes out as the next version of {0}: open the draft with `doc` {0}", trunk(member)),
            ),
            Became::Followed(Some(member)) => (
                format!("nothing more was published: a newer statement followed the one that the yes names, and that one went out, as {member}"),
                format!("{member} is a version of {} and holds what the newer statement said", trunk(member)),
                format!("read {member}; what was written into {draft_of} since goes out as the next version of {0}: open the draft with `doc` {0}", trunk(member)),
            ),
            Became::Followed(None) => (
                "nothing was published: a newer statement followed the one that the yes names".to_string(),
                "what would go out was said anew since, by a count, by an answer that told of a change or by another opening".to_string(),
                format!("read the newer one and name that; where you do not have it, open {draft_of} again (publication.open): it says what would go out now"),
            ),
            Became::GivenUp => (
                "nothing was published: the publication that the yes names was given up".to_string(),
                "it was cancelled, or it went with its session, and no request of it was under way".to_string(),
                again,
            ),
            Became::MayLand => (
                "nobody knows yet whether what the yes names went out: its request may still land".to_string(),
                "the answer to the request was lost, and the board shows no version of it so far; one that the board has received is carried out all the same".to_string(),
                format!("wait a moment, then {again}"),
            ),
            Became::NotKnown => (
                "this yes published nothing, and this program does not know the statement that it names: whether that one went out before is not known here".to_string(),
                "the statement was made before this program was started, or too many were made since, or the name is misspelt".to_string(),
                again,
            ),
        };
        Face { state, cause, act, path: None }
    }

    /// Returns the members that tell it: the name as it was given, `became`, the
    /// draft it is of, the version and its document where one stands, and the
    /// halt's three words.
    pub(super) fn members(&self, named: Option<&str>, draft: Option<&Address>) -> Value {
        let trunk = |member: &Address| skep_client::publication::trunk_of(&member.to_string()).unwrap_or_else(|| member.to_string());
        let draft = draft.map(ToString::to_string);
        let mut out = json!({"statement": named, "became": self.word(), "refusal": Refusal::halt(self.face(draft.as_deref(), trunk)).to_value()});
        if let Some(draft) = &draft {
            out["draft"] = json!(draft);
        }
        if let Became::Published(member) | Became::Followed(Some(member)) = self {
            out["member"] = json!(member.to_string());
            out["doc"] = json!(trunk(member));
        }
        out
    }

    /// Returns it as a confirm answers it: the arm `other_statement`.
    pub(super) fn answer(&self, named: Option<&str>, draft: Option<&Address>) -> Value {
        refused_json("other_statement", self.members(named, draft))
    }

    /// Returns it as a count is refused.
    pub(super) fn refusal(&self, named: Option<&str>, draft: Option<&Address>) -> Refusal {
        Refusal::shell(Name::OTHER_STATEMENT, self.members(named, draft))
    }
}
