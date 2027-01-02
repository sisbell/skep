//! The landing of a sealed change: what it would write, or why it cannot land, and the act.
//!
//! A landing makes what a maker sealed the project's next state, by one commit that is public
//! for good, so everything is worked out before it is sent (CHANGE-SETS-1143). [`plan`] does
//! that and sends nothing: it reads the change and the state beneath it once, tells every
//! thing that keeps the change out, and composes each version, each link and the record that
//! the landing would write. [`act::land`] lands it: it plans all of it once more just before it
//! writes, holds the board's own word to that, signs, and sends what was composed.
//!
//! The parts: `checked` looks the words through for secrets; [`composed`] makes up the one
//! commit; `signed` spells what its signature is made over; [`foretold`] holds what the board
//! says beforehand to what was sealed; `stands` looks whether a landing stands; [`since`] tells
//! what came between the last look and the commit; and [`act`] is the run.
//!
//! **A change that is in the project already** is told as that ahead of everything else
//! (CHANGE-SETS-1168, [`standing::InProject`]), and nothing is composed of it.
//!
//! **Why it cannot land is one read** (CHANGE-SETS-1404). The causes are those of
//! [`standing`](crate::change::standing), which whoever shows a change or judges it is given
//! too. Beside them stand those that only whoever lands can look for ([`KeepsOut`]): what this
//! machine last knew of the project (CHANGE-SETS-1497), a secret in the words that the change
//! brings in (CHANGE-SETS-1288), and the size of the whole (CHANGE-SETS-1221). Whose act
//! comes next goes by these too: a secret and a size are the maker's to mend
//! (CHANGE-SETS-1510).
//!
//! **Everything is made of one reading** (CHANGE-SETS-1289, CHANGE-SETS-1487). The digest, the
//! files, the pieces that are written again and the record beneath are what
//! [`rests`](crate::change::rests) handed back, and no request of it is sent a second time. Each
//! other list of judges that has the person's yes is looked at by a reading of its own, which
//! asks for the state beneath once more; nothing that lands is taken from that. Another plan
//! reads all of it anew.
//!
//! **What this build does not know stops it** (CODE-ORGANIZATION-1128). Where the record of the
//! state beneath has a member more than this build knows, nothing lands, since the landing's own
//! record goes on from it ([`KeepsOut::NotKnownBeneath`]).
//!
//! **"Not yet" is told apart** ([`KeepsOut::is_not_yet`], CHANGE-SETS-1166): a change that can
//! land as it is sealed once something else has happened, from one that has to be handed in
//! again. Where a seal or a state never reads signed it is "not yet" all the same, and what
//! comes next is said.
//!
//! **Only the account that owns the project lands** (CHANGE-SETS-1145). Anybody else is told
//! which that is ([`NoPlan::NotTheOwners`]), and nothing more.
//!
//! **How the text beneath each file was held** (CHANGE-SETS-1490, CHANGE-SETS-1499). No look is
//! made whether it reads signed. It is held to the SHA-256 in the record of an earlier act, or
//! to one that this machine had and that was itself held; and the record of the landing says of
//! each file which of these it was. A text that differs from either lands nothing. Where the
//! project's older records do not hold together none of them holds a text, and that is told as
//! the cause ([`Planned::older_records`]).
//!
//! **What only the board could tell** is not looked for here ([`UNASKED`], CHANGE-SETS-1387):
//! it is asked once the record's words are staged, and a plan stages nothing.

#[cfg(feature = "merge")]
pub mod act;
mod checked;
pub mod composed;
pub mod foretold;
#[cfg(feature = "merge")]
mod signed;
#[cfg(feature = "merge")]
pub mod since;
#[cfg(feature = "merge")]
mod stands;

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::address::account_of;
use crate::board::{Board, LinkValue, Token};
use crate::change::judges::PATH;
use crate::change::rests::{Asks, Changed, NoDigest, Rests, RetiredSince, Stretch};
use crate::change::sealed::{self, Another, At, NoSeal, Sealed};
use crate::change::standing::{self, Cause, InProject, Mends, Since, Standing};
use crate::change::whose::person_of;
use crate::leak_gate::{OwnSecrets, Said, Stopped};
use crate::tree::known::{sha256, Entry, Fault, Known, Shown, Text, Verdict};
use crate::tree::landed::{says_landing, BaseHeld, Beneath, FileLanded, FileNow, Landed};
use crate::tree::plan::statement::by;
use crate::tree::read::{Found, Reader, Refusal};
use crate::verify::reader::Reader as Signatures;

use composed::{Landing, NoLanding, Over};

/// What a plan does not find, since it asks the board for no word on the landing.
pub const UNASKED: &str = "The board was not asked what it would make of this landing, since that is asked only once the record of the landing stands in a private draft. So whether it takes the landing, by its size and by all else that it looks at, is not known.";

/// Whose landing is asked about.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// The board.
    pub board: &'a Board,
    /// The session, where one is open.
    pub token: Option<&'a Token>,
    /// The account that asks; `None` for a guest.
    pub account: Option<&'a str>,
    /// The seal, by its version's address.
    pub seal: &'a str,
    /// The secrets that this machine holds.
    pub own: &'a OwnSecrets,
    /// What this machine last knew of each project.
    pub known: &'a Known,
    /// The commit that this build is of; `None` where no commit holds what was built.
    pub commit: Option<&'a str>,
}

/// Why nothing is told of a landing.
#[derive(Debug, Clone, PartialEq)]
pub enum NoPlan {
    /// What stands there is no seal that this build knows whole.
    NoSeal(Box<At>),
    /// Files of the seal, which this names, have another text than the one whose SHA-256 it
    /// gives. Nothing is landed then, and nothing sent back.
    AnotherText(String, Another),
    /// Another account owns the project, and so lands in it.
    NotTheOwners(Box<NotTheOwners>),
    /// A read failed, or the board refused it.
    Refused(Refusal),
}

impl From<Refusal> for NoPlan {
    fn from(refusal: Refusal) -> NoPlan {
        NoPlan::Refused(refusal)
    }
}

/// Whose act a landing is, for whoever does not own the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotTheOwners {
    /// The project.
    pub tree: String,
    /// The account that owns it.
    pub owner: String,
    /// The person whose project it is.
    pub person: String,
    /// The account that made the change.
    pub maker: String,
}

/// Something that keeps a change from landing.
#[derive(Debug, Clone, PartialEq)]
pub enum KeepsOut {
    /// What whoever shows the change or judges it is told too.
    Cause(Cause),
    /// The board shows the project otherwise than this machine last knew it.
    KnownOtherwise(Box<Shown>),
    /// What this machine last knew of it cannot be read, or cannot be held to the board.
    KnownNotRead(Fault),
    /// The text beneath this file is another than it has to be.
    TextBeneath {
        /// The file, by its path.
        path: String,
        /// What it was held to.
        held_to: HeldTo,
    },
    /// The record of the state beneath does not read, so what it says of what an import leaves
    /// out cannot go on: why, as a clause.
    RecordBeneath(String),
    /// The record of the state beneath holds what this build does not know.
    NotKnownBeneath {
        /// Each member, by its name.
        members: Vec<String>,
        /// The build that wrote it, as the record says.
        by: Option<String>,
    },
    /// The board answers the last look otherwise than the first: each thing that it gives
    /// otherwise, as a clause (CHANGE-SETS-1289).
    ReadOtherwise(Vec<&'static str>),
    /// These keys were retired between the two looks. What they signed counts as it did, but is
    /// told ahead of a landing that rests on it (CHANGE-SETS-1514), which this run's was not.
    RetiredMeanwhile(Vec<RetiredSince>),
    /// Something that looks like a secret stands in the words that the change brings in.
    Secret(Box<Stopped>),
    /// The landing is larger than one commit holds: each limit that it passes.
    TooLarge(Vec<Over>),
}

/// What the text beneath a file was held to, and differs from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldTo {
    /// The SHA-256 in the record of an earlier act of the project.
    TheRecord,
    /// The one that this machine had.
    ThisMachine,
}

impl KeepsOut {
    /// Returns whose act mends what none but whoever lands is told; `None` for a cause, which
    /// says it itself, and where a later build alone goes on.
    fn mended_by(&self) -> Option<Mends> {
        match self {
            KeepsOut::Secret(_) | KeepsOut::TooLarge(_) => Some(Mends::Maker),
            KeepsOut::KnownOtherwise(_) | KeepsOut::KnownNotRead(_) | KeepsOut::TextBeneath { .. } => Some(Mends::Owner),
            KeepsOut::Cause(_) | KeepsOut::RecordBeneath(_) | KeepsOut::NotKnownBeneath { .. } | KeepsOut::ReadOtherwise(_) | KeepsOut::RetiredMeanwhile(_) => None,
        }
    }

    /// Returns whether the change can land as it is sealed once this is over, or the answer is
    /// "not yet" all the same (CHANGE-SETS-1166, CHANGE-SETS-1476).
    pub fn is_not_yet(&self) -> bool {
        match self {
            KeepsOut::Cause(cause) => match cause {
                Cause::Newer(_) | Cause::NewerUnread(..) | Cause::Recorded(_) | Cause::Moved { .. } | Cause::Versions(_) | Cause::RecordUnread(_) => false,
                Cause::Declined { .. }
                | Cause::Asked { .. }
                | Cause::NotKnown { .. }
                | Cause::Follows(_)
                | Cause::NoJudge(_)
                | Cause::NoneCounts(_)
                | Cause::NoYes(_)
                | Cause::NoYesOfThePerson { .. }
                | Cause::NotTakenIn(_)
                | Cause::NotSigned { .. }
                | Cause::NotTold(_)
                | Cause::NoDigest(_)
                | Cause::ReadTwoWays
                | Cause::YesLacks { .. }
                | Cause::CountsOn(_)
                | Cause::GoesFirst(_)
                | Cause::ListsFiles(_)
                | Cause::LandedNotKnown { .. } => true,
            },
            KeepsOut::KnownOtherwise(_) | KeepsOut::KnownNotRead(_) | KeepsOut::TextBeneath { .. } | KeepsOut::RecordBeneath(_) | KeepsOut::NotKnownBeneath { .. } | KeepsOut::ReadOtherwise(_) | KeepsOut::RetiredMeanwhile(_) => true,
            KeepsOut::Secret(_) | KeepsOut::TooLarge(_) => false,
        }
    }

    /// Returns whether the same line can land the change with nobody acting first.
    pub fn passes_by_itself(&self) -> bool {
        matches!(self, KeepsOut::Cause(Cause::ReadTwoWays) | KeepsOut::ReadOtherwise(_) | KeepsOut::RetiredMeanwhile(_))
    }
}

/// What a landing of a sealed change comes to.
#[derive(Debug, Clone)]
pub struct Planned {
    /// The seal.
    pub sealed: Sealed,
    /// Where the change stands, with all that the landing would rest on. Whose act comes next
    /// goes by each thing that keeps it out, and not by the causes alone.
    pub standing: Standing,
    /// Each thing that keeps it out, the causes first that whoever shows it is told; none
    /// where it would land, and none where it is in the project already
    /// ([`Planned::is_in_since`]).
    pub keeps_out: Vec<KeepsOut>,
    /// What the landing would write; `None` where that cannot be worked out, for one of those.
    pub landing: Option<Landing>,
    /// What this machine last knew of the project, beside what the board shows; `None` where
    /// that could not be told.
    pub known: Option<Shown>,
    /// What the check for secrets says of the words, where nothing in them stops it.
    pub checked: Option<Said>,
    /// Why no older record of the project holds the text beneath a file, where one of those was
    /// held to less for it: as a clause.
    pub older_records: Option<String>,
    /// What is said once a run of all that it rests on (CHANGE-SETS-1498).
    pub rests_on: [&'static str; 2],
    /// The state beneath as the one reading gave it.
    pub(crate) ground: Ground,
}

/// The state beneath a landing, whole, by the reading that the landing was planned by.
#[derive(Debug, Clone)]
pub(crate) struct Ground {
    /// The state.
    pub(crate) found: Found,
    /// Each link of the project that was read, by its address.
    pub(crate) links: BTreeMap<String, LinkValue>,
}

impl Planned {
    /// Returns whether it would land.
    pub fn lands(&self) -> bool {
        self.keeps_out.is_empty() && self.landing.is_some()
    }

    /// Returns the landing by which the change is in the project already, where it is.
    pub fn is_in_since(&self) -> Option<&Since> {
        if let InProject::Since(since) = &self.standing.is_in { Some(since) } else { None }
    }

    /// Returns whether it can land as it is sealed once something else has happened: whether
    /// each thing that keeps it out is over by itself or by another's act.
    pub fn is_not_yet(&self) -> bool {
        !self.keeps_out.is_empty() && self.keeps_out.iter().all(KeepsOut::is_not_yet)
    }

    /// Returns whether it changes the list of who judges the project: the landing's record does
    /// not hold the person's yes to that yet.
    pub fn changes_the_judges(&self) -> bool {
        self.sealed.says.files.iter().any(|file| file.path() == PATH)
    }
}

/// Returns whether a landing would write nothing of `file`: each of its words stands where it
/// did.
pub(crate) fn stays_as_it_is(file: &Changed) -> bool {
    file.before == file.after && file.parts.iter().all(|part| matches!(part, Stretch::Stays(_)))
}

/// Works out what the landing of `asked` would write, and tells all that keeps the change out.
/// Nothing is written, on the board or on this machine.
///
/// **Cost.** What [`Asks::about`] costs, and what [`standing::read`] reads beside that, each
/// request sent once; where something has landed, two requests for each state back to the
/// record that names a changed file; what [`Known::beside`] reads; one query for the
/// document of links; and the owner's lines, where the check for secrets finds anything. All of
/// it twice where the answer is one that a landing can make which came between two of its reads.
///
/// # Errors
///
/// [`NoPlan`]. That the change cannot land is no error.
pub fn plan(asked: &Asked<'_>) -> Result<Planned, NoPlan> {
    let planned = planned(asked)?;
    // Another run can land between two reads of one plan. What a run on this machine keeps here
    // is then newer than the state that was read before, and a link to the seal is not there yet
    // where the state is. That looks as a board does which was put back, or keeps something
    // back: so neither is said before a second plan, from nothing, says the same. Nor is a plan
    // gone by of which one part was read over another state than the rest.
    let can_be_between = |one: &KeepsOut| matches!(one, KeepsOut::KnownOtherwise(_) | KeepsOut::Cause(Cause::LandedNotKnown { .. }));
    let is_of_two_states = planned.ground.found.acted.snapshot != planned.standing.current;
    if is_of_two_states || planned.keeps_out.iter().any(can_be_between) { self::planned(asked) } else { Ok(planned) }
}

/// Works it out once.
fn planned(asked: &Asked<'_>) -> Result<Planned, NoPlan> {
    let Asked { board, token, account, seal, .. } = *asked;
    let answered = Rc::default();
    let asks = Asks::new(board, token);
    let (rests, signatures) = asks.over_its_own(seal, Rc::clone(&answered))?;
    let mut reader = Reader::new(board, token).in_one_reading(Rc::clone(&answered));
    let Some(sealed) = rests.sealed.clone() else {
        return Err(match sealed::at(&reader, seal)? {
            // It read as none a moment ago.
            At::Seal(_) => NoPlan::Refused(Refusal::shape("retrieve_v")),
            other => NoPlan::NoSeal(Box::new(other)),
        });
    };
    if !sealed.says.paths().is_empty() {
        return Err(NoPlan::NoSeal(Box::new(At::WithPaths(Box::new(sealed)))));
    }
    if let Err(NoDigest::NoSeal(NoSeal::Another(another))) = &rests.digest {
        return Err(NoPlan::AnotherText(sealed.version, another.clone()));
    }
    let tree = sealed.project().unwrap_or_default().to_string();
    let owner = account_of(&tree).unwrap_or_default();
    let (Some(token), true) = (token, account == Some(owner.as_str())) else {
        let person = person_of(&owner).unwrap_or_else(|| owner.clone());
        return Err(NoPlan::NotTheOwners(Box::new(NotTheOwners { tree, owner, person, maker: sealed.says.maker.clone() })));
    };

    let mut standing = standing::over(board, &mut reader, &sealed, rests)?;
    // The lowest position at which the newest seal, the judgments and the state were read.
    let read_at = reader.oldest().into_iter().chain(asks.judged_at()).min().ok_or_else(|| Refusal::shape("doc_metadata"))?;
    let mut keeps_out: Vec<KeepsOut> = standing.causes.iter().cloned().map(KeepsOut::Cause).collect();
    let current = reader.current(&tree)?;
    let ground = |reader: &Reader<'_>, found| Ground { found, links: reader.links_read(&tree).map(|(address, link)| (address.clone(), link.clone())).collect() };
    let rests_on = |asks: &Asks<'_>| asks.rests_on().unwrap_or([crate::verify::word::RESTS_ON, crate::change::rests::KEPT_BACK]);
    if !matches!(standing.is_in, InProject::No) {
        // What this machine knew, and what the words hold, keeps nothing out that is in.
        return Ok(Planned { rests_on: rests_on(&asks), ground: ground(&reader, current), sealed, standing, keeps_out, landing: None, known: None, checked: None, older_records: None });
    }
    let known = asked.known.beside(board, &mut reader, &tree, Some(&current)).and_then(|shown| shown.read_by_signatures(&reader));
    let known = match known {
        Ok(shown) => Some(shown),
        Err(Fault::Read(refusal)) => return Err(NoPlan::Refused(*refusal)),
        Err(fault) => {
            keeps_out.push(KeepsOut::KnownNotRead(fault));
            None
        }
    };
    if let Some(shown) = known.as_ref().filter(|shown| matches!(shown.verdict, Verdict::Later { .. } | Verdict::Another(_))) {
        keeps_out.push(KeepsOut::KnownOtherwise(Box::new(shown.clone())));
    }

    let (mut landing, mut checked, mut older_records) = (None, None, None);
    // Over another state than its own nothing is worked out, nor of what does not read signed.
    let is_ready = standing.rests.digest.is_ok() && !standing.causes.iter().any(|cause| matches!(cause, Cause::Moved { .. } | Cause::NotTakenIn(_) | Cause::NotSigned { .. } | Cause::NotTold(_)));
    if is_ready {
        if let Some(record) = record(asked, &signatures, &standing, known.as_ref(), read_at, &mut keeps_out, &mut older_records)? {
            let links = standing::ahead::documents_of_links(&reader, &owner, &tree)?.into_iter().next();
            match composed::composed(&standing.rests, record, links, seal, &tree, &owner) {
                Ok(made) => {
                    keeps_out.extend(Some(made.over()).filter(|over| !over.is_empty()).map(KeepsOut::TooLarge));
                    landing = Some(made);
                }
                Err(NoLanding::TooLarge(over)) => keeps_out.push(KeepsOut::TooLarge(over)),
                Err(NoLanding::DoesNotFit(path)) => return Err(NoPlan::Refused(Refusal::Halt(crate::halt::Halt::face(format!("what would be sent of {path} does not make the file that was sealed"), "the parts of the seal and the version beneath do not fit each other", "nothing was written; report it")))),
            }
        }
        let statement = landing.as_ref().map(|landing| landing.statement.clone());
        match checked::checked(asked, token, &owner, &standing.rests.files, statement.as_deref()) {
            Ok(said) => checked = Some(said),
            Err(stopped) => keeps_out.push(KeepsOut::Secret(stopped)),
        }
    }
    standing.turns_with(&sealed.says.maker, &keeps_out.iter().filter_map(KeepsOut::mended_by).collect::<Vec<_>>());
    Ok(Planned { rests_on: rests_on(&asks), ground: ground(&reader, current), sealed, standing, keeps_out, landing, known, checked, older_records })
}

/// Returns each member of a landing's `statement` that the form which this build knows lacks,
/// with the build that wrote it.
fn more_than_its_form(statement: &[u8]) -> Option<(Vec<String>, Option<String>)> {
    use crate::tree::statement as word;
    let of_the_form = [word::TYPE, word::ACT, word::SCHEMA, word::BASE, word::BASE_STATEMENT_SHA256, word::BASE_HELD, word::READ, word::READ_AT, word::FILES, word::EXCLUDE, word::PER_BYTE, word::PER_FILE_CAP, word::RAN, word::BY];
    let value: serde_json::Value = serde_json::from_slice(statement).ok()?;
    let more: Vec<String> = value.as_object()?.keys().filter(|name| !of_the_form.contains(&name.as_str())).cloned().collect();
    (!more.is_empty()).then(|| (more, value[word::BY].as_str().map(str::to_string)))
}

/// Makes what the landing's record says (CHANGE-SETS-1499), and adds to `keeps_out` what the
/// text beneath a file, or the record beneath, comes to where that keeps the change out. Where
/// the older records hold no text, and one was held to less for it, `older_records` gets why.
fn record(asked: &Asked<'_>, signatures: &Signatures<'_>, standing: &Standing, known: Option<&Shown>, read_at: u64, keeps_out: &mut Vec<KeepsOut>, older_records: &mut Option<String>) -> Result<Option<Landed>, Refusal> {
    let rests: &Rests = &standing.rests;
    let Some(read) = rests.digest.as_ref().ok().and_then(|digest| crate::hex::decode32(digest)) else { return Ok(None) };
    let before = keeps_out.len();
    let options = match rests.record.as_ref().map(|record| &record.says) {
        None => None,
        Some(Ok(says)) => {
            let is_a_landings = rests.record.as_ref().is_some_and(|record| says_landing(&record.statement));
            if !is_a_landings && !says.unknown.is_empty() {
                keeps_out.push(KeepsOut::NotKnownBeneath { members: says.unknown.clone(), by: says.by.clone() });
            }
            Some(&says.options)
        }
        Some(Err(fault)) => {
            keeps_out.push(KeepsOut::RecordBeneath(fault.to_string()));
            None
        }
    };
    // A landing's record of a later form can say more than goes on from it here.
    if let Some((fault, statement)) = rests.record.as_ref().filter(|record| says_landing(&record.statement)).and_then(|record| Some((Landed::of(&record.statement).err()?, &record.statement))) {
        keeps_out.push(match more_than_its_form(statement) {
            Some((members, by)) => KeepsOut::NotKnownBeneath { members, by },
            None => KeepsOut::RecordBeneath(fault.to_string()),
        });
    }
    let mut files = Vec::with_capacity(rests.files.len());
    let mut project = signatures.project(standing.whose.tree.as_str())?;
    for file in rests.files.iter().filter(|file| !stays_as_it_is(file)) {
        let now = sha256(&file.before.bytes);
        let recorded = match project.recorded(&file.path)? {
            Ok(Some(Some(FileNow { sha256, .. }))) => Some(sha256),
            Ok(_) => None,
            // Where the records do not hold they hold no text either.
            Err(met) => {
                older_records.get_or_insert_with(|| crate::tree::known::met(&met));
                None
            }
        };
        let here = known.and_then(|known| known.kept.as_ref()).and_then(|kept| kept.entries.as_ref()).and_then(|entries| entries.get(&file.path)).and_then(|entry| match entry {
            Entry::File { version, text, .. } if *version == file.version => Some(*text),
            _ => None,
        });
        let differs = match (recorded, here) {
            (Some(hash), _) if hash != now => Some(HeldTo::TheRecord),
            (_, Some(Text::Held(hash) | Text::Served(hash))) if hash != now => Some(HeldTo::ThisMachine),
            _ => None,
        };
        keeps_out.extend(differs.map(|held_to| KeepsOut::TextBeneath { path: file.path.clone(), held_to }));
        let beneath = match (recorded, here) {
            (Some(_), _) => Beneath::Recorded,
            (None, Some(Text::Held(_))) => Beneath::Kept,
            _ => Beneath::NotLookedAt,
        };
        files.push(FileLanded { path: file.path.clone(), now: Some(FileNow { executable: file.after.executable, sha256: sha256(&file.after.bytes) }), beneath: Some(beneath) });
    }
    if keeps_out.len() > before {
        return Ok(None);
    }
    files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let base_held = match known.map(|known| &known.verdict) {
        Some(Verdict::Same) => BaseHeld::Kept,
        Some(Verdict::Follows { .. }) => BaseHeld::Follows,
        _ => BaseHeld::NothingKept,
    };
    Ok(Some(Landed {
        base: rests.state.clone(),
        base_statement: rests.record.as_ref().map(|record| sha256(&record.statement)),
        base_held,
        read,
        read_at,
        files,
        exclude: options.and_then(|options| options.exclude.clone()).unwrap_or_default(),
        per_byte: options.and_then(|options| options.per_byte.clone()).unwrap_or_default(),
        // One that an older record does not give is the one that this build goes by.
        per_file_cap: options.map(|options| options.per_file_cap.unwrap_or(crate::tree::import::PER_FILE_CAP)),
        by: by(asked.commit),
    }))
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Whose act mends what only whoever lands finds is as it is told to them.
    #[test]
    fn what_only_a_landing_finds_is_mended_by_the_maker_or_the_owner() {
        let path = || "a.txt".to_string();
        for (found, mended_by) in [
            (KeepsOut::TooLarge(vec![Over { figure: "stretches".into(), value: 2, limit: 1, path: None }]), Some(Mends::Maker)),
            (KeepsOut::TextBeneath { path: path(), held_to: HeldTo::TheRecord }, Some(Mends::Owner)),
            (KeepsOut::RecordBeneath(path()), None),
            (KeepsOut::Cause(Cause::ReadTwoWays), None),
            (KeepsOut::ReadOtherwise(vec!["the seal"]), None),
            (KeepsOut::RetiredMeanwhile(vec![]), None),
        ] {
            assert_eq!(found.mended_by(), mended_by, "{found:?}");
        }
    }

    /// A member that the form of a landing's record lacks is named, with the build that wrote it.
    #[test]
    fn a_member_more_than_the_form_is_named_with_its_build() {
        let of = |more: &str| more_than_its_form(format!(r#"{{"type":"snapshot","act":"landing","schema":1,"base":"1.0.1.0.64.0.2.9","ran":"nothing"{more},"by":"skep 9"}}"#).as_bytes());
        assert_eq!(of(""), None);
        assert_eq!(of(r#","flags":[]"#), Some((vec!["flags".to_string()], Some("skep 9".to_string()))));
        assert_eq!(more_than_its_form(b"[]"), None);
    }
}
