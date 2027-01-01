//! What a move left out of a change whole: what one side did to a file as such met what the
//! other did, and no single line says it (CODE-ORGANIZATION-1139, CHANGE-SETS-1062).
//!
//! **Three kinds** ([`What`]): edits in a file that the project has no more; a file that the
//! change brings in, where the project has another by now or none can lie; and the removal of
//! a file that was edited since. Both did the same is none of them, and is let go by the move
//! (CODE-ORGANIZATION-1415).
//!
//! **Each is shown from the change's document alone** ([`all`]), in any session: the file as
//! it was stands in the state that the document names, the change's text at the addresses
//! that it keeps, and what the project has in the state that the change is over now. So what
//! a draft holds by then does not count.

use super::lines::{cut, hunks, spans_of, Numbers, Replaced, TooAlike};
use super::{act_of, since, ActOn, Row, Side};
use crate::change::document::{Left, What};
use crate::change::sealed_for::Seals;
use crate::change::Kept;
use crate::media::MAX_FILE_BYTES;
use crate::tree::names::{Entry, File as Named, Names};
use crate::tree::read::{FileRead, Found, Reader, Refusal};
use crate::tree::source::class::is_text;

/// A file that a move left out whole, with all that is shown of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Apart {
    /// What the change's document says of it.
    pub left: Left,
    /// What the project has at its path, in the state that the change is over now.
    pub stands: Stands,
    /// What the one side edited, each with what stood there before: the change in a file
    /// that is gone, the project in one that the change takes out. None where the change
    /// brings the file in.
    pub edits: Vec<Hunk>,
    /// The whole file as the change brings it in; `None` at the two others.
    pub change: Option<Vec<Row>>,
    /// The whole file as the project has it there, where the change brings one in and a file
    /// stands at that very path.
    pub project: Option<Vec<Row>>,
    /// Why some of these lines are not shown, as a clause.
    pub not_shown: Option<String>,
    /// Each act of the project since the older state that did it, in order; one that left
    /// nothing there is told as one that only took out.
    pub acts: Vec<ActOn>,
}

/// Lines that one side has otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk {
    /// The lines as they stood, numbered as in the older state.
    pub before: Vec<Row>,
    /// Those that stand in their place.
    pub now: Vec<Row>,
}

/// What a state has at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stands {
    /// Nothing, and a file can lie there.
    Nothing,
    /// This file.
    File(Named),
    /// A symlink to this.
    Symlink(Vec<u8>),
    /// A file or a symlink stands at this path, where a folder would have to be.
    Inside(String),
    /// A folder, with these paths beneath it.
    Folder(Vec<String>),
}

/// Returns what `names` has at `path`.
pub(super) fn stands(names: &Names, path: &str) -> Stands {
    match names.at(path) {
        Some(Entry::File(file)) => return Stands::File(file.clone()),
        Some(Entry::Symlink(symlink)) => return Stands::Symlink(symlink.target.clone()),
        None => {}
    }
    if let Some(above) = path.match_indices('/').map(|(at, _)| &path[..at]).find(|above| names.at(above).is_some()) {
        return Stands::Inside(above.to_string());
    }
    let beneath: Vec<String> = if names.has_beneath(path) { names.iter().map(Entry::path).filter(|own| own.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))).map(str::to_string).collect() } else { Vec::new() };
    if beneath.is_empty() { Stands::Nothing } else { Stands::Folder(beneath) }
}

/// Reads each file that a move left out of the change `kept` whole, in the order of its
/// document; the one that goes by `only` alone, where that is given.
///
/// **Cost.** Nothing where there is none; else the two states and each state between them, and
/// of each file two texts.
///
/// # Errors
///
/// What fails of a read. A text that cannot be shown is told with its file.
pub fn all(reader: &mut Reader<'_>, kept: &Kept, only: Option<&str>) -> Result<Vec<Apart>, Refusal> {
    let lefts: Vec<&Left> = kept.document().left.iter().filter(|left| only.is_none_or(|only| only == left.key())).collect();
    if lefts.is_empty() {
        return Ok(Vec::new());
    }
    let current = reader.at_address(&kept.document().state)?;
    let mut seals = Seals::new(reader, kept.tree().unwrap_or_default());
    lefts.into_iter().map(|left| shown(reader, &mut seals, left, &current)).collect()
}

/// Shows `left`, over `current`, the state that the change was moved to.
pub(super) fn shown(reader: &mut Reader<'_>, seals: &mut Seals<'_>, left: &Left, current: &Found) -> Result<Apart, Refusal> {
    let old = reader.at_address(&left.state)?;
    let stands = stands(current.state.names(), &left.path);
    let version = |found: &Found| left.file.as_ref().and_then(|file| found.state.names().of(file)).and_then(|file| file.version.clone());
    let mut apart = Apart { left: left.clone(), edits: Vec::new(), change: None, project: None, not_shown: None, acts: acts(reader, seals, left, &old, current)?, stands };
    let change = || reader.words("a file of the change", 0, &[&left.change]).map(|mut texts| texts.pop().unwrap_or_default());
    match left.what {
        What::Added => {
            match read(change())? {
                Ok(bytes) => apart.change = Some(rows(&bytes)),
                Err(why) => apart.not_shown = Some(format!("the change's own text of it was not read: {why}")),
            }
            if let Stands::File(Named { version: Some(version), .. }) = &apart.stands {
                match text(reader, version)? {
                    Ok(bytes) => apart.project = Some(rows(&bytes)),
                    Err(why) => apart.not_shown = Some(format!("as the project has it, {why}")),
                }
            }
        }
        What::Edited | What::Removed => {
            let before = side(reader, version(&old))?;
            let now = match left.what {
                What::Edited => read(change())?.and_then(|bytes| cut(&bytes, &left.change).map(|lines| Side { bytes, lines }).ok_or_else(|| "the board gave another number of words than stand at its addresses".to_string())),
                _ => side(reader, version(current))?,
            };
            match before.and_then(|before| now.map(|now| (before, now))) {
                Ok((before, now)) => match edits(&before, &now) {
                    Ok(edits) => apart.edits = edits,
                    Err(TooAlike) => apart.not_shown = Some("the same lines stand in it too many times over for its edits to be told".to_string()),
                },
                Err(why) => apart.not_shown = Some(why),
            }
        }
    }
    Ok(apart)
}

/// Returns what was read, or why it was not as a clause, where the board was there to answer.
fn read(came: Result<Vec<u8>, Refusal>) -> Result<Result<Vec<u8>, String>, Refusal> {
    match came {
        Ok(bytes) => Ok(Ok(bytes)),
        Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => Err(refusal),
        Err(refusal) => Ok(Err(refusal.to_string())),
    }
}

/// Reads the text at `version`, or why it is none, as a clause.
fn text(reader: &Reader<'_>, version: &str) -> Result<Result<Vec<u8>, String>, Refusal> {
    Ok(match reader.text_at(version, MAX_FILE_BYTES)?.came.read {
        FileRead::Whole(bytes) if is_text(&bytes) => Ok(bytes),
        FileRead::Whole(_) | FileRead::Stored { .. } => Err("it is no text".to_string()),
        FileRead::Refused(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => return Err(refusal),
        FileRead::Refused(refusal) => Err(format!("it was not read: {refusal}")),
        FileRead::Short(_) | FileRead::Unknown(_) => Err("the board does not give all of it".to_string()),
    })
}

/// Reads the text at `version` by its lines.
fn side(reader: &Reader<'_>, version: Option<String>) -> Result<Result<Side, String>, Refusal> {
    let Some(version) = version else { return Ok(Err("a state of the project names no version of it".to_string())) };
    let bytes = match text(reader, &version)? {
        Ok(bytes) => bytes,
        Err(why) => return Ok(Err(why)),
    };
    let image = match crate::change::doubt::image(reader, &version, None)? {
        Ok(image) => image,
        Err(_) => return Ok(Err("where its words stand was not read".to_string())),
    };
    let image: Vec<_> = image.into_iter().map(|(chain, first, width)| crate::publication::StoredIspan { chain, first, width }).collect();
    Ok(cut(&bytes, &image).map(|lines| Side { bytes, lines }).ok_or_else(|| "the board gave another number of words than it says it has".to_string()))
}

fn edits(before: &Side, now: &Side) -> Result<Vec<Hunk>, TooAlike> {
    let mut numbers = Numbers::default();
    let (was, is) = (numbers.of(&before.lines), numbers.of(&now.lines));
    let hunk = |(from, to): Replaced| Hunk { before: before.rows(from), now: now.rows(to) };
    Ok(hunks(&was, &is)?.into_iter().map(hunk).collect())
}

/// Returns whether two texts have the same words, each by its address.
pub(super) fn is_the_same(one: &Side, other: &Side) -> bool {
    spans_of(&one.lines) == spans_of(&other.lines)
}

fn rows(bytes: &[u8]) -> Vec<Row> {
    bytes.split_inclusive(|byte| *byte == b'\n').zip(1..).map(|(line, number)| Row { number: Some(number), words: line.to_vec() }).collect()
}

/// Returns each act since the state `old` that gave the file of `left`, or its path, another
/// thing than it had.
fn acts(reader: &mut Reader<'_>, seals: &mut Seals<'_>, left: &Left, old: &Found, current: &Found) -> Result<Vec<ActOn>, Refusal> {
    let of = |found: &Found| {
        let names = found.state.names();
        match &left.file {
            Some(file) => names.of(file).map_or(Stands::Nothing, |file| Stands::File(file.clone())),
            None => stands(names, &left.path),
        }
    };
    let (mut acts, mut last) = (Vec::new(), of(old));
    for passed in since(reader, old, current)? {
        let now = if passed.snapshot == current.acted.snapshot { of(current) } else { of(&reader.at_address(&passed.snapshot)?) };
        if now != last {
            acts.push(ActOn { only_took_out: now == Stands::Nothing, ..act_of(reader, seals, &passed)? });
        }
        last = now;
    }
    Ok(acts)
}
