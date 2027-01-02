//! The places that a move left out of a change, shown again for as long as they are not
//! settled, and what became of each since (CODE-ORGANIZATION-1127, CHANGE-SETS-1429).
//!
//! **From the change's document alone.** It keeps each place by addresses, and what stands
//! at an address never changes (CHANGE-SETS-1067). The two states that the change was moved
//! between stand for good too. So each place is shown as the move showed it ([`Shown`]),
//! in any session and whatever a draft holds by then: what stood there before, both sides,
//! the lines around and each act of the project that altered it.
//!
//! **The older draft gives two things more:** which numbers the change's lines had, and
//! which other edits of the file went along beside the place. It is taken as it stands, and
//! where it was written in since, as it stood at one of its last [`MOST`] writes: the one
//! by which laying it over the project's text leaves out these very places. Where none does,
//! or the board has the draft no more, the change's lines are read at their addresses and
//! have no number ([`Row::number`]).
//!
//! **What became of a place** ([`Since`]) is told by the file's draft as it stands, held to
//! the text that the move left. It says whether the maker edited there, and never whether
//! that edit is the one which was left out: nobody but they can tell.

use std::ops::Range;

use super::lines::{became, cut, found_again, laid, spans_of, stood, Became, From as Comes, Line, Numbers, Out, TooAlike, Twofold};
use super::landed::{words_of, Words};
use super::{acts_on, Over, Row, Run, Shown, Side};
use crate::board::{Board, Token};
use crate::change::document::{File, Place};
use crate::change::doubt::{image, writes, MOST};
use crate::change::sealed_for::Seals;
use crate::change::Kept;
use crate::publication::StoredIspan;
use crate::tree::names::File as Named;
use crate::tree::read::{Found, Reader, Refusal};

/// A place that is not settled yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Again {
    /// What the change's document says of it.
    pub place: Place,
    /// The file's path in the state that the change is over; its document where that state
    /// has no such file.
    pub path: String,
    /// The place as the move showed it, but that [`Shown::now_at`] is of the file as it
    /// stands now; or why it is not shown, as a clause.
    pub shown: Result<Shown, String>,
    /// What became of it since the move.
    pub since: Since,
    /// What the file has there now, in the change.
    pub now: Vec<Row>,
}

/// What became of a place since the move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Since {
    /// The file reads there as the move left it, so the edit is not in the change.
    AsLeft,
    /// It reads otherwise there.
    Edited,
    /// The project's lines stand there still, and a line right beside them reads otherwise.
    Beside,
    /// That was not told: why, as a clause.
    NotTold(String),
}

/// Reads each place that a move left out of the change `kept`, in the order of its
/// document; of the file whose document is `only` alone, where that is given.
///
/// **Cost.** Nothing where there is none; else the two states, each state between them and
/// each version that those have of the files; and of each file four texts with their images,
/// and where its older draft was written in since a walk of the feed over that, and
/// [`MOST`] images of it.
///
/// # Errors
///
/// What fails of a read. What cannot be shown of one place is told with that place.
pub fn again(board: &Board, token: &Token, reader: &mut Reader<'_>, kept: &Kept, only: Option<&str>) -> Result<Vec<Again>, Refusal> {
    let places: Vec<&Place> = kept.document().places.iter().filter(|place| only.is_none_or(|only| only == place.file)).collect();
    if places.is_empty() {
        return Ok(Vec::new());
    }
    let run = Run { board, token, change: kept.address(), made: Default::default(), wrote: false };
    let current = reader.at_address(&kept.document().state)?;
    let mut came: Vec<Option<Again>> = places.iter().map(|_| None).collect();
    let mut states: Vec<&str> = places.iter().map(|place| place.state.as_str()).collect();
    states.sort_unstable();
    states.dedup();
    let mut seals = Seals::new(reader, kept.tree().unwrap_or_default());
    for state in states {
        let old = reader.at_address(state)?;
        of_a_state(&run, reader, &mut seals, kept, [&old, &current], &places, &mut came)?;
    }
    Ok(came.into_iter().flatten().collect())
}

/// The places of one file, with what they are shown from.
struct Of {
    /// Where each stands among all that were asked for.
    at: Vec<usize>,
    /// The file with the older draft.
    own: File,
    named: Named,
    versions: [String; 2],
}

/// Puts what is to be shown of each of `places` that was made over the first of the two
/// `states` where it belongs in `came`.
fn of_a_state(run: &Run<'_>, reader: &mut Reader<'_>, seals: &mut Seals<'_>, kept: &Kept, states: [&Found; 2], places: &[&Place], came: &mut [Option<Again>]) -> Result<(), Refusal> {
    let [old, current] = states;
    let mut files: Vec<Of> = Vec::new();
    for (k, place) in places.iter().enumerate().filter(|(_, place)| place.state == old.acted.snapshot) {
        if let Some(of) = files.iter_mut().find(|of| of.own.file == place.file && of.own.draft == place.draft) {
            of.at.push(k);
            continue;
        }
        let version = |found: &Found| found.state.names().of(&place.file).and_then(|file| file.version.clone());
        let Some((named, versions)) = current.state.names().of(&place.file).zip(version(old).zip(version(current))) else {
            came[k] = Some(not_shown(place, &place.file, "a state of the project names no version of the file"));
            continue;
        };
        files.push(Of { at: vec![k], own: File { file: place.file.clone(), draft: place.draft.clone(), position: 0, imported: Vec::new() }, named: named.clone(), versions: [versions.0, versions.1] });
    }
    let landed = words_of(reader, kept)?;
    let mut over = Vec::new();
    for of in &files {
        let its: Vec<&Place> = of.at.iter().map(|k| places[*k]).collect();
        match lays_again(run, reader, old, of, &its, landed.as_ref())? {
            Ok(laid) => over.push((of, laid)),
            Err(why) => of.at.iter().zip(&its).for_each(|(k, place)| came[*k] = Some(not_shown(place, &of.named.path, &why))),
        }
    }
    let (of, over): (Vec<&Of>, Vec<Over<'_>>) = over.into_iter().unzip();
    let mut acts = acts_on(run, reader, seals, old, current, &over)?.into_iter();
    for (of, file) in of.into_iter().zip(&over) {
        let now = match kept.document().files.iter().find(|own| own.file == of.own.file) {
            Some(own) if reader.metadata(&own.draft)?.is_some() => match run.side(reader, &own.draft, None)? {
                Ok(Some(side)) => Ok(side),
                Ok(None) => Err("the file was written in while it was read".to_string()),
                Err(why) => Err(format!("as the change has the file now, {why}")),
            },
            _ => Err("the board does not have the draft of the file".to_string()),
        };
        for (k, out) in of.at.iter().zip(&file.out) {
            let mut shown = file.shown(out, acts.next().unwrap_or_default());
            // Of a place that was found again the document says more than was read.
            shown.place = places[*k].clone();
            let (since, now) = match &now {
                Ok(now) => match since(file, out, now) {
                    Ok((since, at)) => {
                        shown.now_at = at.start as u64 + 1;
                        (since, now.rows(at))
                    }
                    Err(TooAlike) => (Since::NotTold("the same lines stand in the file too many times over".to_string()), Vec::new()),
                },
                Err(why) => (Since::NotTold(why.clone()), Vec::new()),
            };
            came[*k] = Some(Again { place: places[*k].clone(), path: file.new.path.clone(), shown: Ok(shown), since, now });
        }
    }
    Ok(())
}

fn not_shown(place: &Place, path: &str, why: &str) -> Again {
    Again { place: place.clone(), path: path.to_string(), shown: Err(why.to_string()), since: Since::NotTold(why.to_string()), now: Vec::new() }
}

/// Lays the change's text of a file over the project's once more, with `places` for what is
/// left out, in their order; the inner error is why that cannot be done. `landed` has the
/// words that the change's seals published, where it was handed in: what the older state has of
/// them has landed.
fn lays_again<'o>(run: &Run<'_>, reader: &Reader<'_>, old: &'o Found, of: &'o Of, places: &[&Place], landed: Option<&Words>) -> Result<Result<Over<'o>, String>, Refusal> {
    let mut sides = Vec::with_capacity(2);
    for (version, whose) in of.versions.iter().zip(["the older state", "the state that it was moved to"]) {
        match run.side(reader, version, None)? {
            Ok(Some(side)) => sides.push(side),
            Ok(None) => return Ok(Err(format!("the file as {whose} has it was not read whole"))),
            Err(why) => return Ok(Err(format!("as {whose} has the file, {why}"))),
        }
    }
    let Ok([before, project]) = <[Side; 2]>::try_from(sides) else { return Ok(Err("a text of the file was not read".to_string())) };
    let has = spans_of(&before.lines);
    let landed = landed.map(|words| (words, has.as_slice()));
    // What the older draft holds, and then what it held.
    let mut tried = Over { own: of.own.clone(), new: &of.named, over: (&old.acted.snapshot, old.state.at().unwrap_or_default()), versions: [&of.versions[0], &of.versions[1]], sides: [before, Side { bytes: Vec::new(), lines: Vec::new() }, project], lines: Vec::new(), along: 0, out: Vec::new(), is_numbered: true, has_base: true };
    if reader.metadata(&of.own.draft)?.is_some() {
        if let Ok(Some(side)) = run.side(reader, &of.own.draft, landed)? {
            tried.sides[1] = side;
            if leaves_out(&mut tried, places) {
                return Ok(Ok(tried));
            }
        }
        let wrote = writes(reader, &of.own.draft, old.state.at().unwrap_or_default())?;
        for write in wrote.iter().rev().skip(1).take(MOST) {
            let Ok(spans) = image(reader, &of.own.draft, Some(write.at))? else { break };
            let spans: Vec<StoredIspan> = spans.into_iter().map(|(chain, first, width)| StoredIspan { chain, first, width }).collect();
            let spans = match landed {
                Some((words, has)) => words.became(reader, &spans, has)?,
                None => spans,
            };
            // A text that lacks a place's own words is not asked for.
            if places.iter().any(|place| !place.change.iter().all(|span| holds(&spans, span))) {
                continue;
            }
            let Some(side) = at_addresses(reader, &[&spans])?.and_then(|mut sides| sides.pop()) else { break };
            tried.sides[1] = side;
            if leaves_out(&mut tried, places) {
                return Ok(Ok(tried));
            }
        }
    }
    by_addresses(reader, tried, places)
}

/// Returns whether `spans` hold each word of `span` in one stretch.
fn holds(spans: &[StoredIspan], span: &StoredIspan) -> bool {
    spans.iter().any(|own| own.chain == span.chain && own.first <= span.first && span.reach() <= own.reach())
}

/// Lays the change's side of `tried` over the project's, and returns whether `places` are
/// what is left out by that.
fn leaves_out(tried: &mut Over<'_>, places: &[&Place]) -> bool {
    let laid = {
        let mut numbers = Numbers::default();
        let [before, change, project] = tried.sides.each_ref().map(|side| numbers.of(&side.lines));
        laid(&before, &change, &project)
    };
    let Ok(laid) = laid else { return false };
    (tried.lines, tried.along) = (laid.lines, laid.along);
    // Of more than these, as where the draft was edited once more, these alone are shown.
    let all: Vec<(Place, Out)> = laid.out.into_iter().map(|out| (tried.place(&out), out)).collect();
    let its: Option<Vec<Out>> = places.iter().map(|place| all.iter().find(|(own, _)| own == *place).map(|(_, out)| out.clone())).collect();
    its.is_some_and(|its| {
        tried.out = its;
        true
    })
}

/// Reads the texts that stand at the addresses `of`, each by its lines; `None` where the
/// board does not give them.
fn at_addresses(reader: &Reader<'_>, of: &[&[StoredIspan]]) -> Result<Option<Vec<Side>>, Refusal> {
    let texts = match reader.words("the lines of a place", 0, of) {
        Ok(texts) => texts,
        Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => return Err(refusal),
        Err(_) => return Ok(None),
    };
    Ok(texts.into_iter().zip(of).map(|(bytes, spans)| cut(&bytes, spans).map(|lines| Side { bytes, lines })).collect())
}

/// Finds each of `places` in the two texts of the project by its addresses, and reads the
/// change's lines at theirs.
fn by_addresses<'o>(reader: &Reader<'_>, mut tried: Over<'o>, places: &[&Place]) -> Result<Result<Over<'o>, String>, Refusal> {
    let spans: Vec<&[StoredIspan]> = places.iter().map(|place| place.change.as_slice()).collect();
    let Some(sides) = at_addresses(reader, &spans)? else { return Ok(Err("the board does not give the change's lines at their addresses".to_string())) };
    let (mut change, mut ranges): (Side, Vec<Range<usize>>) = (Side { bytes: Vec::new(), lines: Vec::new() }, Vec::new());
    for side in sides {
        let (from, base) = (change.lines.len(), change.bytes.len());
        change.lines.extend(side.lines.into_iter().map(|line| Line { at: line.at.start + base..line.at.end + base, spans: line.spans }));
        change.bytes.extend(side.bytes);
        ranges.push(from..change.lines.len());
    }
    tried.sides[1] = change;
    let mut out = Vec::with_capacity(places.len());
    {
        let mut numbers = Numbers::default();
        let [before, change, project] = tried.sides.each_ref().map(|side| numbers.of(&side.lines));
        for (place, range) in places.iter().zip(ranges) {
            let Some(at) = stood(&tried.sides[0].lines, &place.before, place.above.as_deref(), place.below.as_deref(), place.copy.0) else {
                return Ok(Err("its lines do not stand in the older state as the change's document says".to_string()));
            };
            match found_again(&before, at, &change[range.clone()], range, &project, place.kind, place.copy) {
                Ok(found) => out.push(found),
                Err(TooAlike) => return Ok(Err("the same lines stand in the file too many times over".to_string())),
            }
        }
    }
    (tried.lines, tried.along, tried.out, tried.is_numbered) = ((0..tried.sides[2].lines.len()).map(Comes::Project).collect(), 0, out, false);
    Ok(Ok(tried))
}

/// Tells what became of the place `out` of `file` in the text `now`, and where what stands
/// there now stands.
fn since(file: &Over<'_>, out: &Out, now: &Side) -> Result<(Since, Range<usize>), TooAlike> {
    let [_, change, project] = &file.sides;
    let left: Vec<(&Line, &[u8])> = file.lines.iter().map(|line| match line {
        Comes::Project(k) => (&project.lines[*k], &project.bytes[project.lines[*k].at.clone()]),
        Comes::Change(k) => (&change.lines[*k], &change.bytes[change.lines[*k].at.clone()]),
    }).collect();
    let at = |k: usize| file.lines.iter().position(|line| *line == Comes::Project(k));
    // Between the project's own first line there and its last or, where it has none, right
    // behind the line above.
    let place = if out.project.is_empty() {
        let from = out.project.start.checked_sub(1).and_then(at).map_or(0, |above| above + 1);
        from..from
    } else {
        let from = at(out.project.start).unwrap_or_default();
        from..at(out.project.end - 1).map_or(from, |last| last + 1).max(from)
    };
    let left_lines: Vec<Line> = left.iter().map(|(line, _)| (*line).clone()).collect();
    let mut numbers = Numbers::default();
    let lines = [numbers.of(&left_lines), numbers.of(&now.lines)];
    let mut words = std::collections::HashMap::new();
    let mut reads = |bytes: Vec<u8>| {
        let next = words.len() as u32;
        *words.entry(bytes).or_insert(next)
    };
    let left_reads: Vec<u32> = left.iter().map(|(_, bytes)| reads(bytes.to_vec())).collect();
    let now_reads: Vec<u32> = now.lines.iter().map(|line| reads(now.bytes[line.at.clone()].to_vec())).collect();
    let (became, at) = became(Twofold { lines: &lines[0], reads: &left_reads }, &place, Twofold { lines: &lines[1], reads: &now_reads })?;
    Ok((
        match became {
            Became::AsLeft => Since::AsLeft,
            Became::Edited => Since::Edited,
            Became::Beside => Since::Beside,
        },
        at,
    ))
}
