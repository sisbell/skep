//! Whether a sealed change is in its project already, told by the landing's own signature.
//!
//! A landing writes one link from its record to what was sealed for it, in the one commit that
//! makes the project's new state (CHANGE-SETS-1152). That link is how anybody finds from a seal
//! that it landed. But the project's owner can write another one by hand at any time, and
//! whoever runs the board can put one there that nobody signed. So a link counts only where the
//! signature covers it of the landing that it was made with (CHANGE-SETS-1395), and the answer
//! is one of three ([`InProject`]).
//!
//! - **It is in** ([`Since`]): the landing of one of the project's states reads *signed*, and
//!   its signature covers the one link from its record to this seal. That others have landed
//!   since alters nothing of it.
//! - **It is not known:** a link to the seal was made with one of the project's states, and it
//!   cannot be told whether that landing's signature covers it, or the landing has two such
//!   links. So it is where the landing's own record is of a later form, which can say what this
//!   build does not read. And so it is where the record of the state that followed gives the
//!   digest of this very seal and no link that counts is served. Nobody is told then that the
//!   change is not in, nor sent to move it or to hand it in again.
//! - **Nothing says that it is in.** Any other link of the owner's to the seal alters nothing
//!   of that.
//!
//! **A record that this build does not know** is named beside the answer ([`Recorded`]): a later
//! build can have acts that say something of a seal, as where a change is sent back
//! (CODE-ORGANIZATION-1166), and what one says is not guessed at. It keeps a seal out that has
//! not landed.
//!
//! Only links in public documents count: what stands in a private one only its owner is shown,
//! and everybody is to be told the same.

use std::collections::BTreeMap;
use std::rc::Rc;

use serde_json::Value;

use crate::address::account_of;
use crate::board::answers::testimony;
use crate::board::frames::T_SEALED_FOR;
use crate::board::LinkValue;
use crate::change::judged::says as judged_says;
use crate::change::rests::thing::Reads;
use crate::change::{judges, sealed};
use crate::meta::content;
use crate::publication::StoredIspan;
use crate::tree::landed::Misread;
use crate::tree::read::{home_of, Act, Asked, Reader, Refusal};
use crate::tree::{landed, statement};
use crate::unsealed::document as kept;
use crate::verify::reader::Reader as Signatures;
use crate::verify::word::{Covers, Landing, Word};

/// Whether a sealed change is in its project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InProject {
    /// Nothing that counts says that it is.
    No,
    /// It is, since this landing.
    Since(Box<Since>),
    /// It is not known.
    NotKnown {
        /// Why, as a clause.
        why: String,
        /// The link to the seal that is in question, where one is served.
        link: Option<String>,
        /// The state that it was made with, where that is known.
        state: Option<String>,
    },
}

/// The landing by which a change is in its project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Since {
    /// The state that it made.
    pub state: String,
    /// The state that it went over.
    pub over: String,
    /// The position of the board at which all of it stands.
    pub at: u64,
    /// When that was, in milliseconds since the Unix epoch, where the board says it.
    pub time: Option<u64>,
    /// Its link to the seal.
    pub link: String,
    /// The statement of its record, as its signature covers it.
    pub statement: Option<Vec<u8>>,
}

impl Since {
    /// Returns the position as of which the lander looked, by the landing's own record: the
    /// board's word.
    pub fn read_at(&self) -> Option<u64> {
        Some(landed::Landed::of(self.statement.as_deref()?).ok()?.read_at)
    }
}

/// A link to the seal from the record of an act that this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The link.
    pub link: String,
    /// What the record calls its act, or its own kind; or why that is not known, as a clause.
    pub act: Result<String, String>,
}

/// What a look for the landing of a seal came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Looked {
    /// Whether the change is in.
    pub is_in: InProject,
    /// Each link from a record of an act that is not known here.
    pub recorded: Vec<Recorded>,
}

/// Tells whether the change of the seal `sealed` is in its project, by the links that are served.
///
/// **Cost.** One query where the owner has written no link to the seal; and for each that there
/// is its home, and the landing that it was made with.
///
/// # Errors
///
/// What fails of a read.
pub fn is_in(reader: &mut Reader<'_>, sealed: &sealed::Sealed) -> Result<InProject, Refusal> {
    let tree = sealed.project().unwrap_or_default();
    let owner = account_of(tree).unwrap_or_default();
    Ok(looked(reader, &Seal { seal: &sealed.version, tree, owner: &owner, over: None })?.is_in)
}

/// The seal that is asked about.
#[derive(Clone, Copy)]
pub(crate) struct Seal<'s> {
    /// Its version's address.
    pub(crate) seal: &'s str,
    /// The project.
    pub(crate) tree: &'s str,
    /// The account that owns it.
    pub(crate) owner: &'s str,
    /// The state that the change was made over, and the digest of what was read of the seal:
    /// by these a landing is known whose link the board keeps back.
    pub(crate) over: Option<(&'s str, &'s str)>,
}

/// What one link to the seal says.
enum Says {
    Is(InProject),
    /// It was made with no landing that its signature speaks of, or by an act that this build
    /// does not know.
    Another,
}

/// Returns whether `value` is the record of an act, or another record, that this build does not
/// know: what it calls itself. `None` of what it knows, and of what is no record.
fn not_known_here(value: &[u8]) -> Option<String> {
    let says: Value = serde_json::from_slice(value).ok()?;
    let text = |name: &str| says[name].as_str().map(str::to_string);
    let kind = text(statement::TYPE)?;
    if kind == statement::TYPE_SNAPSHOT {
        return match text(statement::ACT).map(|act| Act::of(&act)) {
            Some(Act::Other(act)) => Some(act),
            Some(_) => None,
            None => Some("a record that names no act".to_string()),
        };
    }
    let known = [sealed::says::TYPE, judged_says::TYPE, judges::TYPE, kept::TYPE];
    (!known.contains(&kind.as_str())).then_some(kind)
}

/// Tells whether the change of the seal `of` is in its project.
///
/// **Cost.** One query where the owner has written no link to the seal. For each that there is
/// its home, and the landing that it was made with, whole, or the first word that it leads from.
/// Where the project has another state than the change was made over, the statement of the one
/// that followed.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn looked(reader: &mut Reader<'_>, of: &Seal<'_>) -> Result<Looked, Refusal> {
    let Seal { seal, tree, owner, over } = *of;
    let (board, token) = reader.under();
    let links = reader.every_of(owner, Asked { to: Some(seal), ty: &[T_SEALED_FOR], ..Asked::default() }, |_, value| value.to_exactly(seal))?;
    let signatures = match reader.answers() {
        Some(answered) => Signatures::new(board, token).in_one_reading(answered),
        None => Signatures::new(board, token).in_one_reading(Rc::default()),
    };
    let mut line = Line { reader, tree, states: None, at: BTreeMap::new() };
    let (mut since, mut not_known, mut recorded) = (None::<Since>, None::<InProject>, Vec::new());
    for (link, value) in links {
        let is_public = match home_of(&link) {
            Some(home) => line.reader.metadata(home)?.is_some_and(|entry| entry["published"] == true),
            None => false,
        };
        if !is_public {
            continue;
        }
        match made_with(&mut line, &signatures, seal, &link, &value)? {
            // Two landings of one seal cannot both stand on an honest board: the first counts.
            Says::Is(InProject::Since(found)) => since = Some(since.filter(|since| since.at <= found.at).unwrap_or(*found)),
            Says::Is(found) => not_known = not_known.or(Some(found)),
            Says::Another => recorded.extend(leads_from(line.reader, &link, &value)?.map(|act| Recorded { link, act })),
        }
    }
    let is_in = match (since, not_known) {
        (Some(mut since), _) => {
            since.time = time_of(line.reader, &signatures, &since)?;
            InProject::Since(Box::new(since))
        }
        (None, Some(not_known)) => not_known,
        (None, None) => match over {
            Some((over, digest)) => line.followed_by(over, digest)?,
            None => InProject::No,
        },
    };
    Ok(Looked { is_in, recorded })
}

/// The project's states, the first one first, read where a link needs them.
struct Line<'l, 'b> {
    reader: &'l mut Reader<'b>,
    tree: &'l str,
    states: Option<Vec<String>>,
    at: BTreeMap<String, Option<u64>>,
}

impl Line<'_, '_> {
    fn states(&mut self) -> Result<&[String], Refusal> {
        if self.states.is_none() {
            self.states = Some(self.reader.honored(self.tree)?.1);
        }
        Ok(self.states.as_deref().unwrap_or_default())
    }

    /// Returns the state of the project that was made at the position `at`.
    fn made_at(&mut self, at: u64) -> Result<Option<String>, Refusal> {
        for state in self.states()?.to_vec().into_iter().rev() {
            let own = match self.at.get(&state) {
                Some(own) => *own,
                None => {
                    let own = self.reader.link_held(self.tree, &state)?.and_then(|link| link.at);
                    self.at.insert(state.clone(), own);
                    own
                }
            };
            match own {
                Some(own) if own == at => return Ok(Some(state)),
                // Each state stands behind the one that it replaced.
                Some(own) if own < at => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Tells whether the state that followed `over` was made by a landing whose record gives
    /// `digest`: then that landing was this seal's, and its link is kept back.
    fn followed_by(&mut self, over: &str, digest: &str) -> Result<InProject, Refusal> {
        let states = self.states()?;
        let Some(next) = states.iter().position(|state| state == over).and_then(|at| states.get(at + 1)).cloned() else { return Ok(InProject::No) };
        let bytes = self.reader.statements_as_stored(self.tree, std::slice::from_ref(&next))?.pop().flatten();
        let says: Value = bytes.and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or(Value::Null);
        if says[statement::ACT] != statement::ACT_LANDING || says[statement::READ] != digest {
            return Ok(InProject::No);
        }
        Ok(InProject::NotKnown { why: format!("the record of the landing that made the state {next} gives the digest of this very seal, and the board serves no link from it to the seal that the landing's signature covers"), link: None, state: Some(next) })
    }
}

/// Tells what the link at `link` says, by the act that it was made with.
fn made_with(line: &mut Line<'_, '_>, signatures: &Signatures<'_>, seal: &str, link: &str, value: &LinkValue) -> Result<Says, Refusal> {
    let word = signatures.word_of(link).map_err(Refusal::Halt)?.word;
    if let Some(landing) = covers(&word, link).filter(|landing| landing.project == line.tree) {
        let not_known = |why: String| Says::Is(InProject::NotKnown { why, link: Some(link.to_string()), state: Some(landing.state.clone()) });
        let named = landing.sealed().count();
        if named != 1 {
            return Ok(not_known(format!("the landing that made the state {} has {named} links to what was sealed for it, where a landing has one, and nobody goes by either", landing.state)));
        }
        if !line.states()?.contains(&landing.state) {
            return Ok(not_known(format!("the landing that made the state {} names this seal, and that state is none of those that lead to the newest one that the board shows", landing.state)));
        }
        let leads_to_it = landing.sealed().next().is_some_and(|own| own.address == link && matches!(&own.to[..], [to] if to.is_unit() && to.start == seal));
        if let (true, Some(at)) = (leads_to_it, value.at) {
            // That an act signed the link does not say what the act did with the seal.
            let statement = landing.statement();
            if statement.is_some_and(|statement| not_known_here(statement).is_some()) {
                return Ok(Says::Another);
            }
            if let Some(Err(Misread::LaterForm(form))) = statement.map(landed::Landed::of) {
                return Ok(not_known(format!("the landing that made the state {} signed that link, and the statement of its record is of a later form, {form}, which this build does not know", landing.state)));
            }
            return Ok(Says::Is(InProject::Since(Box::new(Since { state: landing.state.clone(), over: landing.replaced.clone(), at, time: None, link: link.to_string(), statement: statement.map(<[u8]>::to_vec) }))));
        }
        return Ok(not_known("the board gives that link in two ways".to_string()));
    }
    let Some(at) = value.at else {
        return Ok(Says::Is(InProject::NotKnown { why: "the board does not say when that link was made, so not whether a landing made it".to_string(), link: Some(link.to_string()), state: None }));
    };
    let Some(state) = line.made_at(at)? else { return Ok(Says::Another) };
    // It stands where that state was made. A signature that fits without it says that it is
    // none of that act's (wire.md §Landings).
    let of_the_state = signatures.word_of(&state).map_err(Refusal::Halt)?.word;
    if matches!(of_the_state, Word::Signed(_)) {
        return Ok(Says::Another);
    }
    Ok(Says::Is(InProject::NotKnown { why: format!("the state {state} was made together with that link, and {state} {}, so it cannot be told whether the landing's signature covers it", Reads::of(&of_the_state, &state)), link: Some(link.to_string()), state: Some(state) }))
}

/// Returns the landing that `word` is of, where its signature covers the link at `link`.
fn covers<'w>(word: &'w Word, link: &str) -> Option<&'w Landing> {
    let Word::Signed(signed) = word else { return None };
    let Covers::Landing { landing, .. } = &signed.covers else { return None };
    landing.links.iter().any(|own| own.address == link).then_some(&**landing)
}

/// Returns what the record calls itself that `link` leads from, where this build does not know
/// it; why that is not known, where its first word is not given; and `None` else.
fn leads_from(reader: &Reader<'_>, link: &str, value: &LinkValue) -> Result<Option<Result<String, String>>, Refusal> {
    let Some(first) = content(&value.from).and_then(|words| words.into_iter().next()) else { return Ok(None) };
    match reader.words(link, 0, &[&[StoredIspan { width: 1, ..first }]]) {
        Ok(words) => Ok(words.first().and_then(|word| not_known_here(word)).map(Ok)),
        Err(refusal) if refusal.is_of_the_read() => Err(refusal),
        Err(refusal) => Ok(Some(Err(format!("what it leads from is not given here: {refusal}")))),
    }
}

/// Tells when the landing of `since` was made, by what the board says of its record.
fn time_of(reader: &Reader<'_>, signatures: &Signatures<'_>, since: &Since) -> Result<Option<u64>, Refusal> {
    let word = signatures.word_of(&since.link).map_err(Refusal::Halt)?.word;
    let Some(record) = covers(&word, &since.link).and_then(Landing::record).map(|record| record.version.clone()) else { return Ok(None) };
    Ok(reader.metadata(&record)?.filter(|entry| entry["at"].as_u64() == Some(since.at)).and_then(|entry| testimony(&entry)).map(|testimony| testimony.time))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a later build records is told from what this one knows, and from words that are no
    /// record at all.
    #[test]
    fn a_record_of_an_act_that_is_not_known_is_told_from_any_other() {
        for known in [r#"{"type":"snapshot","act":"landing"}"#, r#"{"type":"snapshot","act":"commit","base":null}"#, r#"{"type":"seal","schema":1}"#, r#"{"type":"judgment"}"#, r#"{"act":"sent_back"}"#, "l", "12", "[]", ""] {
            assert_eq!(not_known_here(known.as_bytes()), None, "{known}");
        }
        for (other, called) in [(r#"{"type":"snapshot","act":"sent_back"}"#, "sent_back"), (r#"{"type":"sending"}"#, "sending"), (r#"{"type":"snapshot"}"#, "a record that names no act"), (r#"{"type":"snapshot","act":7}"#, "a record that names no act")] {
            assert_eq!(not_known_here(other.as_bytes()).as_deref(), Some(called), "{other}");
        }
    }
}
