//! What an import would bring in, and what it would make, as one value.
//!
//! A plan is a pure function of a [`Source`], of what the person said
//! ([`Terms`]) and of what the board answered ([`Told`] of the account's room,
//! [`Ground`] of what stands there): it reads no disk and no board, and writes
//! nothing. It is the whole of a first import, made ahead
//! of the first write, so that every fault that can be known by then is met
//! then (TREE-RECORD-1664). A later act on a tree that stands
//! is planned over that tree, and is none of this.
//!
//! **What it holds**: the files that come in and those left out, each with its
//! reason; the record's statement, which `statement` writes; its words and
//! where they are cut into editions ([`editions`]); what goes by the media
//! upload ([`uploads`]); how many e-mail addresses stand in the texts
//! ([`addresses`]); what the check for secrets found; and the pieces of the
//! tree ([`divide`]). [`said`] puts it in words.
//!
//! **What is looked through for secrets** is what would come in and nothing
//! else (PUB-2843): each file, in the reading that gave its hash; its path;
//! a symlink's target; the tree's name; and what the statement holds of the
//! person's, which is the folder's or the branch's name, the `--exclude`
//! patterns and the `--per-byte` paths. A name that holds a secret is told by
//! what it is and never spelled. A private import is told what was found and
//! goes on; a plan of a published one is judged as the act would be, and ends
//! as a refusal of it ([`Plan::stops`]). What is told of a file that holds one
//! has no fingerprint of it, git's own id among them (TREE-RECORD-1955).
//!
//! **What a board alone knows is said as not known** where no board answered:
//! no number of editions, and nothing of an account's room. An answer that is
//! missing is never read as one that a board gave.
//!
//! **What is to be published** has more said of it ([`public`], and of a folder
//! `folder`), and its plan has a digest, by which a yes names it. Its record is judged
//! for secrets as one text besides (`whole`).
//!
//! **On a board that takes no uploads** the plan holds every file all the same.
//! Whether the act stops there turns on whether one is still to be sent, which
//! [`Uploads::to_send`] says (TREE-RECORD-1084).
//!
//! **What is refused** ([`Past`]): a state its own reader would not read back,
//! by its two bounds; a version or a request past the runs either may have; a
//! statement no request could carry; and files past what the account may hold.

pub mod addresses;
pub(in crate::tree) mod afterwards;
pub mod editions;
pub(in crate::tree) mod folder;
pub mod public;
pub mod said;
pub mod since;
pub mod uploads;

pub(crate) mod digest;
pub(crate) mod statement;
mod stopped;
pub(in crate::tree) mod whole;
pub(in crate::tree) use statement::{arm_word, by};
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use unicode_normalization::is_nfc;

use crate::board::LinkSpan;
use crate::leak_gate::kinds::{holds_keys_by_name, Secret};
use crate::allow::Lines;
use crate::allow::values::Values;
use crate::leak_gate::{look_at_name, sort_by_lines, InThing, Kind, LetPass, LinesRead, Match, Own, Place, Unjudged, Unlooked, UNSPELLED};
use crate::media::upload::Deposits;
use crate::share::Grantee;
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::price::REQUEST_BODY_BYTES;

use super::home::Listed;
use super::read;
use super::source::class::{Arms, Form, Rule};
use super::source::folder::By;
use super::source::{shown, Content, Entry, Origin, Source};
use super::state::divide::{divide, Division, Placed, PlacedKind};
use super::typed::Typed;
use public::Publishing;
use since::Since;
use editions::{runs_in, Edition, EditionBound, Record, Words};
use uploads::{PastLimit, Stored, Uploads};

/// What a person says of an import, beside where its files are.
#[derive(Clone, Copy)]
pub struct Terms<'t> {
    /// Whether the tree is published, or private.
    pub published: bool,
    /// The rule the source was read by.
    pub rule: &'t Rule,
    /// What the tree is called: the record's first text.
    pub label: &'t [u8],
    /// Where it would be written, and what stands there.
    pub ground: &'t Ground,
    /// The lines that go on with the import or give it up.
    pub typed: &'t Typed,
    /// The commit that this build is of; `None` where no commit holds what was
    /// built.
    pub commit: Option<&'t str>,
    /// The secrets the person's own client holds, which its names are compared
    /// with as its files were.
    pub own: Own<'t>,
    /// Asks for the lines by which the account's owner lets a value pass. It is
    /// asked once, and only where something was found.
    pub lines: &'t dyn Fn() -> Lines,
    /// Whether the line gave the tree its name, and not the source.
    pub named: bool,
}

/// It prints what it says of the import, and not how the lines are asked for.
impl fmt::Debug for Terms<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Terms { published, rule, label, ground, typed, commit, own, lines: _, named } = self;
        f.debug_struct("Terms").field("published", published).field("rule", rule).field("label", label).field("ground", ground).field("typed", typed).field("commit", commit).field("own", own).field("named", named).finish_non_exhaustive()
    }
}

/// The board an import would write to, and what stands there that bears on it.
///
/// Each answer that is not there gives the reason in its place, as
/// [`Told`]'s do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ground {
    /// The board; `None` where none was named.
    pub board: Option<Named>,
    /// Who holds a grant of the whole account, and so reads each document of
    /// it that is yet to be made (TREE-RECORD-1758).
    pub readers: Result<Vec<Grantee>, String>,
    /// The account's own trees that the act turns on: one that holds this
    /// source already, and one whose import stopped before its title, which
    /// nothing on the board ties to what it was made of (TREE-RECORD-1430,
    /// TREE-RECORD-1431).
    pub trees: Result<Vec<Listed>, String>,
    /// The account's own trees whose record does not read, each with what is
    /// wrong with it: any of them may be of this source (TREE-RECORD-1838).
    pub unread: Vec<(Listed, String)>,
    /// The files that this tree's own record names, or a finished look of the
    /// same source: none of them is sent again (TREE-RECORD-1670).
    pub stored: BTreeSet<Stored>,
    /// The finished look of the same source that a second one would stand
    /// beside (TREE-RECORD-1768).
    pub older_look: Option<Listed>,
    /// What the plan of a published import is told besides; `None` for any other.
    pub publishing: Option<Publishing>,
}

/// A board, by its two names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The origin it is dialed at.
    pub origin: String,
    /// The origin that somebody else reaches it at ([`Health::reached_at`](crate::board::Health::reached_at)).
    pub reached_at: String,
    /// The first value of its chain, in hexadecimal; `None` where it has none
    /// yet.
    pub chain: Option<String>,
}

impl Ground {
    /// Returns what is known where the board was asked nothing, for the reason
    /// `why`.
    pub fn nothing(why: &str) -> Ground {
        Ground { board: None, readers: Err(why.to_string()), trees: Err(why.to_string()), unread: Vec::new(), stored: BTreeSet::new(), older_look: None, publishing: None }
    }
}

/// What a board told of itself and of an account.
///
/// Each answer that is not there gives the reason in its place, as a person
/// would read it: no board was named, say, or what the board refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Whether it takes uploads.
    pub uploads: Result<bool, String>,
    /// Its bound on an edition.
    pub bound: Result<EditionBound, String>,
    /// What the account has sent, and may use.
    pub deposits: Result<Deposits, String>,
    /// The account the import would be made by.
    pub account: Result<String, String>,
    /// The account whose agent space that one is, where it is one.
    pub space_of: Option<String>,
    /// Whether it trusts the machine it runs on, so that anything running there
    /// reads what the account reads.
    pub trusts_its_machine: Result<bool, String>,
}

impl Told {
    /// Returns what is known where the board was asked nothing, for the reason
    /// `why`.
    pub fn nothing(why: &str) -> Told {
        let not_known = || why.to_string();
        Told { uploads: Err(not_known()), bound: Err(not_known()), deposits: Err(not_known()), account: Err(not_known()), space_of: None, trusts_its_machine: Err(not_known()) }
    }
}

/// The bounds a plan is held to.
///
/// They are the reader's and the wire's own, and stand as inputs so that each
/// can be met by a small source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most addresses a state's pieces and its snapshot may name
    /// ([`read::BUDGET`]).
    pub addresses: u64,
    /// The most positions a state's names may take ([`read::MAX_WORDS`]).
    pub name_positions: u64,
    /// The most bytes they may take ([`read::MAX_WORD_BYTES`]).
    pub name_bytes: u64,
    /// The most runs of positions one version may name (TREE-RECORD-1312).
    pub version_runs: u64,
    /// The most that one request may place ([`MAX_WIRE_ISPANS`],
    /// TREE-RECORD-1313).
    pub request_runs: u64,
    /// The most bytes of one request's body ([`REQUEST_BODY_BYTES`]).
    pub body: u64,
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds {
            addresses: read::BUDGET,
            name_positions: read::MAX_WORDS,
            name_bytes: read::MAX_WORD_BYTES,
            version_runs: 1 << 18,
            request_runs: MAX_WIRE_ISPANS as u64,
            body: REQUEST_BODY_BYTES as u64,
        }
    }
}

/// The bytes of a request's body that are kept for what stands beside its
/// values: its addresses, its figures and its hashes.
const BESIDE: u64 = 1024;

/// The bound a plan passes, with what it comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Past {
    /// The addresses its pieces and snapshot would name.
    Addresses {
        /// How many.
        count: u64,
        /// The most a reader takes.
        bound: u64,
    },
    /// The positions its names would take.
    NamePositions {
        /// How many.
        count: u64,
        /// The most a reader takes.
        bound: u64,
    },
    /// The bytes its names would take.
    NameBytes {
        /// How many.
        count: u64,
        /// The most a reader keeps.
        bound: u64,
    },
    /// The runs of positions a file's version would name.
    VersionRuns {
        /// The file.
        path: String,
        /// How many.
        count: u64,
        /// The most a version may name.
        bound: u64,
    },
    /// The runs of positions that one request would place.
    RequestRuns {
        /// The file whose version it would publish.
        path: String,
        /// How many.
        count: u64,
        /// The most a request may place.
        bound: u64,
    },
    /// The bytes of the statement, as the request that writes it spells it.
    Statement {
        /// The commit it names, where it names one.
        commit: Option<String>,
        /// How many.
        count: u64,
        /// The most a request leaves it.
        bound: u64,
    },
    /// The bytes that go by the upload.
    Limit(PastLimit),
}

impl fmt::Display for Past {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Past::Addresses { count, bound } => write!(f, "the tree would name {count} addresses, and no reader takes a state of more than {bound}"),
            Past::NamePositions { count, bound } => write!(f, "the names of the files take {count} positions, and no reader takes a state whose names take more than {bound}"),
            Past::NameBytes { count, bound } => write!(f, "the names of the files take {count} bytes, and no reader keeps more than {bound}"),
            Past::VersionRuns { path, count, bound } => write!(f, "{path} would be a version of {count} runs, and a version has at most {bound}"),
            Past::RequestRuns { path, count, bound } => write!(f, "{path} would be placed as {count} runs, and one request places at most {bound}"),
            Past::Statement { commit, count, bound } => {
                f.write_str("the record's statement")?;
                if let Some(commit) = commit {
                    write!(f, " of commit {commit}")?;
                }
                write!(f, " takes {count} bytes, and one request leaves it at most {bound}: fewer `--exclude` patterns or `--per-byte` paths make it shorter")
            }
            Past::Limit(PastLimit { sum, pending, limit }) => write!(
                f,
                "the files that go by upload come to {sum} bytes, and with the {pending} bytes this account has sent and not yet placed that is past the {limit} it may use: `--exclude` leaves files out"
            ),
        }
    }
}

impl std::error::Error for Past {}

/// A first import, planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Whether the tree is published, or private.
    pub published: bool,
    /// What the tree is called.
    pub label: Vec<u8>,
    /// The files that come in and the paths left out.
    pub source: Source,
    /// The arms that left anything out.
    pub arms: Arms,
    /// The `--exclude` patterns, as they were given.
    pub exclude: Vec<Vec<u8>>,
    /// Those of [`Plan::exclude`] that match nothing the source holds.
    pub exclude_unmet: Vec<Vec<u8>>,
    /// The paths given to be taken a byte a value that name no file here.
    pub per_byte_unmet: Vec<Vec<u8>>,
    /// Those of them that are left out, which the record does not name.
    pub per_byte_left_out: Vec<Vec<u8>>,
    /// The names that come in and are not in Unicode's NFC form.
    pub not_nfc: Vec<String>,
    /// How many e-mail addresses stand in the texts (TREE-RECORD-1697).
    pub addresses: u64,
    /// Each secret found in what would come in, in the order of the files, the
    /// names of the act last.
    pub matches: Vec<Match>,
    /// Each that a line of the account's owner lets pass.
    pub let_pass: Vec<LetPass>,
    /// Whose lines they were held against, and whether those could be read.
    pub lines: LinesRead,
    /// What the check for secrets could not judge.
    pub not_judged: Vec<Unjudged>,
    /// What it did not look into: each file that is no text.
    pub not_looked_into: Vec<Unlooked>,
    /// What the board told, and why not what it did not.
    pub told: Told,
    /// Where it would be written, and what stands there.
    pub ground: Ground,
    /// What goes by the upload.
    pub uploads: Uploads,
    /// The record's statement, as it would stand.
    pub statement: String,
    /// Where the record's words would stand.
    pub words: Words,
    /// The editions the record would be cut into; `None` where no board gave
    /// its bound.
    pub editions: Option<Vec<Edition>>,
    /// The tree's pieces, and its snapshot.
    pub division: Division,
    /// The lines that go on with the import or give it up.
    pub typed: Typed,
    /// What the source is beside what an earlier run took of it, where the plan
    /// is of a continue: the plan then says what the tree holds and will, and
    /// nothing of the folder as it is by now.
    pub since: Option<Since>,
    /// The commit that the tree's record names, where it names one.
    pub of_commit: Option<String>,
    /// What the record of a published folder says of git, where a continue goes by it:
    /// how the folder stands to HEAD by now is no word on that.
    pub(in crate::tree) recorded: Option<OfGit>,
    /// The rule that the source was read by.
    pub rule: Rule,
    /// Whether the line gave the tree its name, and not the source.
    pub named: bool,
    /// What the line gave besides, which a line made of it gives too.
    pub(in crate::tree) given: Given,
    /// The published tree that a continue goes on with.
    pub goes_on_with: Option<String>,
    /// The private tree that a continue goes on with, which the yes to it names.
    pub(in crate::tree) of_look: Option<String>,
    /// What is public of the import that a continue goes on with, and what stays
    /// private. It moves while another run is at work, and is no part of what the yes
    /// is given to.
    pub(in crate::tree) so_far: Vec<String>,
    /// How many positions of the record are public already, at a continue: a secret
    /// that lies in those alone is told, and stops nothing.
    pub(in crate::tree) out: u64,
    /// Whether the look over the rest of the record stops the act.
    rest_stops: bool,
    /// Where a run stood as it met what the check for secrets found.
    pub(in crate::tree) met_at: MetAt,
    /// The kinds of secret in the folder's own name, where the project is called
    /// otherwise, so that the name stays in the private draft.
    in_private: Vec<Kind>,
    /// The places among the entries of the files of which no fingerprint is
    /// told: each that holds a secret, or could not be judged.
    unprinted: BTreeSet<usize>,
    /// Of each match that files make between them, by its place, the files without which
    /// it is none.
    apart: Vec<(Place, Vec<usize>)>,
    /// What strikes out each secret that a name told here holds.
    hidden: said::Struck,
}

/// What a line gives an import that is no part of what comes in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(in crate::tree) struct Given {
    /// Whether it asks for the plan alone.
    pub plans: bool,
    /// The folder that the proof is made in, where it names one.
    pub proof: Option<PathBuf>,
    /// Whether it takes a folder as it stands, with what HEAD does not hold.
    pub allow_dirty: bool,
}

/// What a record says of the git commit that its files are, where they are one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(in crate::tree) struct OfGit {
    /// The commit's id.
    pub commit: Option<String>,
    /// The branch that the tree follows.
    pub reference: Option<Vec<u8>>,
    /// The git that read it.
    pub git_version: Option<String>,
}

/// Where a run stood as it met what the check for secrets found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::tree) enum MetAt {
    /// At its plan, with nothing written.
    #[default]
    ThePlan,
    /// Once words were gathered in the draft, and before any was public.
    TheDraft,
    /// Once words were public.
    ThePublicWords,
}

/// Returns the names that a plan tells beside those that come in, none of which
/// the check for secrets has looked through.
fn told_names<'n>(source: &'n Source, ground: &'n Ground) -> Vec<&'n [u8]> {
    let mut names: Vec<&[u8]> = source.left_out.iter().map(|left| &left.path[..]).collect();
    names.extend(source.idle.unmet.iter().chain(source.idle.unreached.iter().map(|unreached| &unreached.line)).map(|line| &line.pattern[..]));
    match &source.origin {
        Origin::Commit(read) => names.push(read.root.as_os_str().as_encoded_bytes()),
        Origin::Folder(folder) => {
            names.push(folder.real.as_os_str().as_encoded_bytes());
            names.extend(folder.nested.iter().map(Vec::as_slice));
            if let By::Git(tree) = &folder.by {
                let lacks = tree.head.as_ref().map(|head| &head.lacks);
                names.extend([Some(&tree.absent), Some(&tree.sparse), lacks].into_iter().flatten().flat_map(|listing| &listing.every).map(Vec::as_slice));
            }
        }
    }
    let trees = ground.trees.iter().flatten().chain(ground.unread.iter().map(|(tree, _)| tree)).chain(&ground.older_look);
    names.extend(trees.filter_map(|tree| tree.label.as_deref()));
    names.extend(Plan::others_names(ground.publishing.as_ref()));
    names
}

/// Plans a first import of `source`.
///
/// `published` gives the paths whose words a record of the tree has published
/// before, each with the span they stand at: such a path is not written again.
/// A first import has none.
///
/// # Errors
///
/// The first bound that is passed, in the order [`Past`] names them.
pub fn plan(source: Source, terms: &Terms<'_>, told: Told, published: &BTreeMap<String, LinkSpan>, bounds: &Bounds) -> Result<Plan, Past> {
    let arms = Arms::of(&source.left_out);
    let entries = &source.entries;
    let Secrets { matches, let_pass, lines, not_judged, not_looked_into, in_private, unprinted, .. } = Secrets::of(&source, terms);
    // A name that holds a secret is spelled nowhere, by no refusal either.
    let in_names = said::Struck::of(matches.iter().filter_map(Match::in_a_name).chain(let_pass.iter().filter_map(LetPass::in_a_name)));
    // Nor by a line that is given to be typed: the folder that was named can stand
    // beneath the root, and be no name of the source's.
    let line = terms.typed.goes_on();
    let hidden = said::Struck::scan(terms.own, told_names(&source, terms.ground).into_iter().chain([line.as_bytes()])).and(&in_names);

    let division = divide(&entries.iter().map(|entry| Placed { path: &entry.path, kind: kind_of(&entry.content) }).collect::<Vec<Placed<'_>>>());
    let (count, bound) = (division.addresses(), bounds.addresses);
    if count > bound {
        return Err(Past::Addresses { count, bound });
    }
    // An import writes each byte of a path, and of a target, at a position of
    // its own.
    let count = entries.iter().map(|entry| entry.path.len() as u64 + if let Content::Symlink { target } = &entry.content { target.len() as u64 } else { 0 }).sum();
    if count > bounds.name_positions {
        return Err(Past::NamePositions { count, bound: bounds.name_positions });
    }
    if count > bounds.name_bytes {
        return Err(Past::NameBytes { count, bound: bounds.name_bytes });
    }

    let edition = told.bound.as_ref().ok().copied();
    // A path that is left out stands in no record (TREE-RECORD-1726).
    let (per_byte_left_out, per_byte): (BTreeSet<Vec<u8>>, BTreeSet<Vec<u8>>) = terms.rule.per_byte().iter().cloned().partition(|path| source.leaves_out(path));
    let statement = statement::first_import(&statement::Facts { source: &source, published: terms.published, rule: terms.rule, per_byte: &per_byte, arms, bound: edition, commit: terms.commit });
    let body = bounds.body.saturating_sub(BESIDE);
    // The request that writes it holds it as a string of JSON's.
    let count = serde_json::Value::from(statement.as_str()).to_string().len() as u64;
    if count > body {
        return Err(Past::Statement { commit: statement::commit_of(&source.origin).map(|commit| commit.id.to_string()), count, bound: body });
    }

    let record = Record { statement: statement.len() as u64, label: terms.label, entries, published };
    let words = record.words();
    let editions = edition.map(|bound| record.editions(bound, body));
    if let Some(editions) = &editions {
        for (entry, count) in entries.iter().zip(runs_in(editions, words.entries.iter().map(|words| &words.content))) {
            let path = || hidden.over(&shown(entry.path.as_bytes()));
            if count > bounds.version_runs {
                return Err(Past::VersionRuns { path: path(), count, bound: bounds.version_runs });
            }
            if count > bounds.request_runs {
                return Err(Past::RequestRuns { path: path(), count, bound: bounds.request_runs });
            }
        }
    }
    let uploads = Uploads::of(entries, told.deposits.as_ref().ok(), &terms.ground.stored).map_err(Past::Limit)?;

    let paths: BTreeSet<&[u8]> = entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).map(|entry| entry.path.as_bytes()).collect();
    Ok(Plan {
        of_commit: statement::commit_of(&source.origin).map(|commit| commit.id.to_string()),
        recorded: None,
        published: terms.published,
        label: terms.label.to_vec(),
        arms,
        exclude: terms.rule.exclude().to_vec(),
        exclude_unmet: terms.rule.unmet(entries.iter().map(|entry| (entry.path.as_bytes(), false)).chain(source.left_out.iter().map(|left| (&left.path[..], left.folder)))),
        per_byte_unmet: per_byte.into_iter().filter(|path| !paths.contains(&path[..])).collect(),
        per_byte_left_out: per_byte_left_out.into_iter().collect(),
        not_nfc: entries.iter().filter(|entry| !is_nfc(&entry.path)).map(|entry| entry.path.clone()).collect(),
        addresses: entries.iter().map(|entry| if let Content::File { upload: false, reading, .. } = &entry.content { reading.addresses } else { 0 }).sum(),
        matches,
        let_pass,
        lines,
        not_judged,
        not_looked_into,
        told,
        ground: terms.ground.clone(),
        uploads,
        statement,
        words,
        editions,
        division,
        typed: terms.typed.clone(),
        since: None,
        in_private,
        unprinted,
        apart: Vec::new(),
        hidden,
        rule: terms.rule.clone(),
        named: terms.named,
        given: Given::default(),
        goes_on_with: None,
        of_look: None,
        so_far: Vec::new(),
        out: 0,
        rest_stops: false,
        met_at: MetAt::ThePlan,
        source,
    })
}

impl Plan {
    /// Says how `later`, a plan of the same act made again, differs from this
    /// one, each thing by itself; nothing where it brings in the same and says
    /// the same (TREE-RECORD-1865). A file whose times alone moved is the same
    /// (TREE-RECORD-1866).
    pub(in crate::tree) fn moved_to(&self, later: &Plan) -> Vec<String> {
        let of = |plan: &'_ Plan| plan.source.entries.iter().map(|entry| (entry.path.clone(), entry.clone())).collect::<BTreeMap<String, Entry>>();
        let (before, now) = (of(self), of(later));
        let mut moved: Vec<String> = Vec::new();
        for (path, entry) in &before {
            let path_shown = shown(path.as_bytes());
            match now.get(path) {
                Some(other) if other.is_as(entry) => {}
                Some(_) => moved.push(format!("{path_shown} changed")),
                None if later.source.leaves_out(path.as_bytes()) => moved.push(format!("{path_shown} is left out now")),
                None => moved.push(format!("{path_shown} is gone")),
            }
        }
        moved.extend(now.keys().filter(|path| !before.contains_key(*path)).map(|path| format!("{} came", shown(path.as_bytes()))));
        // Skep's own folder comes with the lock, and is no part of the source.
        let left = |plan: &Plan| plan.source.left_out.iter().filter(|left| left.why.arm().is_some()).map(|left| (left.path.clone(), left.why.to_string())).collect::<BTreeSet<(Vec<u8>, String)>>();
        let (left_before, left_now) = (left(self), left(later));
        // What came in and is left out now is told by then.
        let told = |path: &[u8]| std::str::from_utf8(path).is_ok_and(|path| before.contains_key(path) || now.contains_key(path));
        moved.extend(left_now.difference(&left_before).filter(|(path, _)| !told(path)).map(|(path, _)| format!("{} is left out", shown(path))));
        if moved.is_empty() && self.statement != later.statement {
            moved.push("what the record will say of it".to_string());
        }
        if self.ground.readers != later.ground.readers {
            moved.push("who holds a grant of the whole account".to_string());
        }
        let trees = |plan: &Plan| plan.ground.trees.as_ref().ok().map(|trees| trees.iter().map(|tree| tree.tree.address.clone()).collect::<Vec<String>>());
        let older = |plan: &Plan| plan.ground.older_look.as_ref().map(|look| look.tree.address.clone());
        if trees(self) != trees(later) || older(self) != older(later) {
            moved.push("which trees of yours stand".to_string());
        }
        let public = |plan: &Plan| plan.ground.publishing.as_ref().map(|publishing| (publishing.others.clone(), publishing.look.clone()));
        let stand = |plan: &Plan| public(plan).map(|(others, look)| (others.ok().map(|others| others.into_iter().map(|other| (other.listed.tree.address, other.listed.label, other.stands, other.commit)).collect::<Vec<_>>()), look.ok().flatten().map(|look| (look.listed.tree.address, look.of))));
        if stand(self) != stand(later) {
            moved.push("which projects and looks of yours stand, or how".to_string());
        }
        if self.label != later.label {
            moved.push("what the project is called".to_string());
        }
        if self.let_pass != later.let_pass {
            moved.push("what the owner's lines let pass".to_string());
        }
        moved
    }
}

/// What the check for secrets says of a source and of what a person said of it.
#[derive(Default)]
struct Secrets {
    matches: Vec<Match>,
    let_pass: Vec<LetPass>,
    lines: LinesRead,
    /// Each text that the check failed on, with the text.
    failed: Vec<(Place, Option<Secret>)>,
    not_judged: Vec<Unjudged>,
    not_looked_into: Vec<Unlooked>,
    /// The kinds that stand in the folder's own name, where that goes out nowhere.
    in_private: Vec<Kind>,
    /// The places among the entries of what holds one or could not be judged,
    /// what a line lets pass among them.
    unprinted: BTreeSet<usize>,
}

impl Secrets {
    /// Gathers what was found in the files of `source` as they were read, and
    /// looks through what stands in none of them.
    ///
    /// A path left out is no entry, so it is read by nobody and told by
    /// nothing.
    fn of(source: &Source, terms: &Terms<'_>) -> Secrets {
        let mut secrets = Secrets::in_files(source, terms.own);
        let folder = if let Origin::Folder(folder) = &source.origin { Some(&folder.key.name) } else { None };
        // A tree that was given no name has the folder's, told once.
        if folder.is_none_or(|name| name != terms.label) {
            secrets.name(terms.own, terms.label, "the tree's name".to_string());
        }
        match folder {
            // At a project that is called otherwise it goes out nowhere: it stands in the
            // private draft, and is told and stops nothing (TREE-RECORD-1771).
            Some(name) if terms.published && name != terms.label => {
                let found = look_at_name(terms.own, name).unwrap_or_default();
                secrets.in_private.extend(found.into_iter().map(|found| found.kind));
            }
            Some(name) => {
                secrets.name(terms.own, name, "the folder's name".to_string());
            }
            None => {}
        }
        if let Some(reference) = statement::commit_of(&source.origin).and_then(|commit| commit.reference) {
            secrets.name(terms.own, reference, "the branch's name".to_string());
        }
        for (n, pattern) in terms.rule.exclude().iter().enumerate() {
            secrets.name(terms.own, pattern, format!("`--exclude` pattern {}", n + 1));
        }
        for (n, path) in terms.rule.per_byte().iter().enumerate() {
            secrets.name(terms.own, path, format!("path {} that `--per-byte` names", n + 1));
        }
        if !secrets.matches.is_empty() || !secrets.failed.is_empty() {
            let lines = (terms.lines)();
            (secrets.matches, secrets.failed, secrets.let_pass) = sort_by_lines(secrets.matches, secrets.failed, &lines);
            secrets.lines = lines.read();
        }
        secrets.not_judged.extend(secrets.failed.drain(..).map(|(place, _)| Unjudged::Failed(place)));
        secrets.not_judged.extend(terms.own.unread().iter().cloned().map(Unjudged::Key));
        secrets
    }

    /// Gathers what was found in the files of `source` as they were read, and in
    /// their paths.
    fn in_files(source: &Source, own: Own<'_>) -> Secrets {
        let mut secrets = Secrets::default();
        let commit = if let Origin::Commit(read) = &source.origin { Some(read.commit.clone()) } else { None };
        let in_a_folder = commit.is_none();
        for (n, entry) in source.entries.iter().enumerate() {
            let of_it = nth_file(n);
            let told_before = secrets.matches.len() + secrets.failed.len();
            // A path that holds a secret is not spelled, wherever it is told.
            let named = if secrets.name(own, entry.path.as_bytes(), format!("{THE_PATH}{of_it}")) { shown(entry.path.as_bytes()) } else { format!("{of_it}{UNSPELLED}") };
            let place = |line: Option<u64>| Place::File { path: named.clone(), line, commit: commit.clone() };
            match &entry.content {
                Content::Symlink { target } => {
                    secrets.name(own, target, format!("{THE_TARGET}{named}"));
                }
                Content::File { reading, .. } => {
                    let made_for_keys = reading.finds.found.iter().any(|found| found.kind == Kind::KeyStore);
                    if holds_keys_by_name(entry.path.as_bytes(), in_a_folder) && !made_for_keys {
                        secrets.matches.push(Match::by_its_name(Kind::KeyStore, place(None), reading.finds.whole.clone()));
                    }
                    secrets.matches.extend(reading.finds.found.iter().map(|found| Match::of(found.clone(), place(Some(found.line)))));
                    if reading.finds.failed {
                        secrets.failed.push((place(None), reading.finds.whole.clone()));
                    }
                    if reading.form == Form::Binary {
                        secrets.not_looked_into.push(Unlooked::Packed(named));
                    }
                }
            }
            if secrets.matches.len() + secrets.failed.len() > told_before {
                secrets.unprinted.insert(n);
            }
        }
        secrets
    }

    /// Looks through a name, which is told as `what`, and returns whether it
    /// was judged and holds nothing.
    fn name(&mut self, own: Own<'_>, name: &[u8], what: String) -> bool {
        match look_at_name(own, name) {
            Ok(found) if found.is_empty() => return true,
            Ok(found) => self.matches.extend(found.into_iter().map(|found| Match::of(found, Place::Thing(what.clone())))),
            Err(_) => self.failed.push((Place::Thing(what), Some(Secret::of(name)))),
        }
        false
    }
}

/// Returns what the `n`th file that comes in is told as where its path is not spelled.
fn nth_file(n: usize) -> String {
    format!("file {} of those that come in", n + 1)
}

/// Returns the entry of `source` whose file a place tells as `told`.
pub(super) fn entry_told<'s>(source: &'s Source, told: &str) -> Option<&'s Entry> {
    source.entries.iter().enumerate().find(|(n, entry)| shown(entry.path.as_bytes()) == told || format!("{}{UNSPELLED}", nth_file(*n)) == told).map(|(_, entry)| entry)
}

/// What a match in the path of a file that comes in is told by, ahead of which file
/// it is.
const THE_PATH: &str = "the path of ";

/// The same of what a symlink that comes in points to.
const THE_TARGET: &str = "the target of the symlink ";

/// Returns the values that stand in the files of `source` and in their paths, for
/// the account's owner to pick from.
pub(super) fn values_of(source: &Source, own: Own<'_>, lines: &Lines) -> Values {
    let Secrets { matches, failed, mut not_judged, not_looked_into, .. } = Secrets::in_files(source, own);
    not_judged.extend(own.unread().iter().cloned().map(Unjudged::Key));
    let (matches, failed, let_pass) = sort_by_lines(matches, failed, lines);
    Values::of(InThing { matches, let_pass, failed, unjudged: not_judged, unlooked: not_looked_into }, lines)
}

/// Returns which links name an entry.
fn kind_of(content: &Content) -> PlacedKind {
    match content {
        Content::Symlink { .. } => PlacedKind::Symlink,
        Content::File { executable: true, .. } => PlacedKind::Executable,
        Content::File { .. } => PlacedKind::File,
    }
}
