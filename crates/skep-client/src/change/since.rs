//! What a newer seal of a change does otherwise than an older one, file by file, and whose
//! each difference is (CHANGE-SETS-1112).
//!
//! [`since`] takes two seals of one change, each with the [`Look`] at it. It sets each file
//! side by side as the one seal and as the other would make it. A file that one of them
//! leaves alone is there as the state beneath that one has it. So a file that the maker put
//! back is told too, and so is one that came into the change since.
//!
//! **By identity** (CHANGE-SETS-1109). A word is known by its permanent address: a kept one
//! by where the version beneath has it, a new one by where the seal's page has it, which is
//! the address that an earlier seal gave it. So what the older seal held reads as standing,
//! wherever it stands now.
//!
//! **Three kinds of words** ([`Whose`]). What the older seal held has no mark of its own. Of
//! what differs, a line is the project's only where that is certain: where the whole of it
//! stands word for word in the version beneath, and that version itself has it otherwise
//! than the version beneath the older seal. Every other line that differs is the maker's,
//! one in which words of both stand among them. So whoever reads the maker's lines alone has
//! read all that the maker put in, took out or moved.
//!
//! **A line of neither.** One that came from the project and that the maker then took out, or
//! wrote over, stands in no seal as the project has it, so no row shows it gone. Such lines
//! are counted by themselves ([`File::taken_out`]), and a file that has one is an edited one.
//!
//! Where a file was not moved to another version nothing of it can be the project's, and
//! nothing more is read for it.
//!
//! **The summary** ([`Since::summary`]) is set side by side by its words alone, line by line:
//! one that is another is typed anew, whole, so by their addresses all its words are new ones,
//! and whoever reads it is to find the sentence that was altered.

use std::collections::BTreeSet;

use serde_json::Value;

use super::sealed::says::{Part, Place};
use super::sealed::{published, Look, OfAnEdit, Sealed};
use crate::board::Image;
use crate::media::MAX_FILE_BYTES;
use crate::publication::StoredIspan;
use crate::text::compare::held;
use crate::tree::read::{FileRead, Reader, Refusal};

/// Whose a difference between two seals is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// The change's maker put it there, took it out or moved it since the older seal.
    Makers,
    /// It came from the project, as the change was moved to a later state of that.
    Projects,
}

/// How many lines differ, by what became of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Count {
    /// Those that are new.
    pub added: u64,
    /// Those that are gone.
    pub removed: u64,
    /// Those that stand elsewhere, with their words the same.
    pub moved: u64,
}

/// A file that the two seals make otherwise.
#[derive(Debug, Clone, PartialEq)]
pub struct File {
    /// Its path, from the project's root.
    pub path: String,
    /// Its document.
    pub document: String,
    /// Whether the older seal changes it, and whether the newer one does.
    pub is_in: (bool, bool),
    /// The comparison, as [`shown::File::compared`](super::shown::File::compared) has it.
    pub compared: Value,
    /// Of each row of that whose it is; `None` for one that is no difference.
    pub whose: Vec<Option<Whose>>,
    /// How many lines are the maker's.
    pub makers: Count,
    /// How many are the project's.
    pub projects: Count,
    /// How many lines came from the project that the newer seal does not have so: the maker took
    /// them out again, or wrote over them.
    pub taken_out: u64,
    /// Whether it could be run by the older seal, and may be by the newer.
    pub executable: (bool, bool),
    /// Whose that is, where the two differ.
    pub mode_is: Option<Whose>,
    /// Whether the texts hold the same passages so many times over that they were not set
    /// side by side. All of the one is then shown as gone and of the other as new, and as
    /// the maker's.
    pub is_apart: bool,
}

impl File {
    /// Returns whether anything of the difference is the maker's.
    pub fn is_edited(&self) -> bool {
        self.makers != Count::default() || self.taken_out > 0 || self.mode_is == Some(Whose::Makers)
    }
}

/// What a newer seal does otherwise than an older one of the same change.
#[derive(Debug, Clone, PartialEq)]
pub struct Since {
    /// The files that the two make otherwise: what the maker edited most first, then what
    /// the project alone altered.
    pub files: Vec<File>,
    /// The paths of those that either seal changes and that both make alike.
    pub alike: Vec<String>,
    /// The state that the older one is over, and the newer one's, where those are two.
    pub moved: Option<(String, String)>,
    /// Whether the two have one summary, word for word.
    pub is_one_summary: bool,
    /// The two summaries line by line, as [`File::compared`] has it but with no notes; `None`
    /// where they are one.
    pub summary: Option<Value>,
}

impl Since {
    /// Returns whether the maker has edited any file since the older seal.
    pub fn is_edited(&self) -> bool {
        self.files.iter().any(File::is_edited)
    }
}

/// One seal's side of a file.
struct Side<'s> {
    version: Option<String>,
    /// The bytes of that version.
    beneath: Vec<u8>,
    /// Whether the state beneath lets it be run.
    ran: bool,
    /// The file as the seal would make it.
    bytes: Vec<u8>,
    runs: bool,
    parts: Vec<Part>,
    places: &'s Image,
    is_in: bool,
}

/// Tells what the seal `newer` does otherwise than `older`, an earlier one of the same
/// change, each given with the look at it.
///
/// **Cost.** The reads of the two states; for each file that one of the two alone changes,
/// the text of its version beneath the other; and for each whose version is another beneath
/// the two, one `image` of each.
///
/// # Errors
///
/// What fails of a read.
///
/// **Precondition.** Neither seal brings a file in or takes one out: this build compares no
/// such file ([`At::WithPaths`](super::sealed::At::WithPaths)).
pub fn since(reader: &mut Reader<'_>, older: (&Sealed, &Look), newer: (&Sealed, &Look)) -> Result<Since, Refusal> {
    debug_assert!(older.0.says.paths().is_empty() && newer.0.says.paths().is_empty(), "a file that is compared nowhere");
    let mut documents: Vec<(&str, &str)> = [newer, older].into_iter().flat_map(|(sealed, look)| look.edits(sealed)).map(|file| (file.says.file.as_str(), file.says.path.as_str())).collect();
    documents.sort_by(|one, other| one.0.cmp(other.0));
    documents.dedup_by(|one, other| one.0 == other.0);
    let (mut files, mut alike) = (Vec::new(), Vec::new());
    for (document, path) in documents {
        let (was, is) = (side(reader, older, document)?, side(reader, newer, document)?);
        match file(reader, document, path, &was, &is)? {
            Some(file) => files.push(file),
            None => alike.push(path.to_string()),
        }
    }
    let lines = |count: &Count| count.added + count.removed + count.moved;
    files.sort_by(|a: &File, b: &File| b.is_edited().cmp(&a.is_edited()).then_with(|| lines(&b.makers).cmp(&lines(&a.makers))).then_with(|| a.path.cmp(&b.path)));
    alike.sort();
    let (was, is) = (&older.0.summary, &newer.0.summary);
    let states = (&older.0.says.state, &newer.0.says.state);
    Ok(Since { files, alike, moved: (states.0 != states.1).then(|| (states.0.clone(), states.1.clone())), is_one_summary: was == is, summary: (was != is).then(|| summaries(was, is)) })
}

/// Sets two texts side by side by their words alone: no word of the one is known to be a word
/// of the other, and lines that read alike are shown as standing.
fn by_words(was: &[u8], is: &[u8]) -> Option<Value> {
    held((&run("before", 1, was.len() as u64)?, was), (&run("now", 1, is.len() as u64)?, is))
}

/// Sets two summaries side by side, line by line.
fn summaries(was: &[u8], is: &[u8]) -> Value {
    // Each gets a line break at its end, which it has not of its own: the last line would else
    // read as another one wherever a line was added behind it.
    let ended = |text: &[u8]| [text, b"\n"].concat();
    let mut compared = by_words(&ended(was), &ended(is)).unwrap_or_default();
    // That a line was typed again says nothing here: all of it was.
    if let Some(members) = compared.as_object_mut() {
        members.remove("notes");
    }
    compared
}

/// Reads the side of the seal `of` of the file `document`.
fn side<'s>(reader: &mut Reader<'_>, (sealed, look): (&Sealed, &'s Look), document: &str) -> Result<Side<'s>, Refusal> {
    if let Some(OfAnEdit { says, before, after }) = look.edits(sealed).find(|file| file.says.file == document) {
        return Ok(Side { version: Some(says.version.clone()), beneath: before.bytes.clone(), ran: before.executable, bytes: after.bytes.clone(), runs: after.executable, parts: says.parts.clone(), places: &look.places, is_in: true });
    }
    let found = reader.at_address(&sealed.says.state)?;
    let named = found.state.names().of(document);
    let (version, ran) = (named.and_then(|file| file.version.clone()), named.is_some_and(|file| file.executable.is_some()));
    let beneath = match &version {
        Some(version) => match reader.text_at(version, MAX_FILE_BYTES)?.came.read {
            FileRead::Whole(bytes) => bytes,
            // The other seal changes its words, so it was a text there.
            _ => return Err(Refusal::shape("retrieve_v")),
        },
        None => Vec::new(),
    };
    let parts = if beneath.is_empty() { Vec::new() } else { vec![Part::Kept(Place { at: 1, width: beneath.len() as u64 })] };
    Ok(Side { version, bytes: beneath.clone(), beneath, ran, runs: ran, parts, places: &look.places, is_in: false })
}

/// Sets the two sides of a file side by side; `None` where they are alike.
fn file(reader: &Reader<'_>, document: &str, path: &str, was: &Side<'_>, is: &Side<'_>) -> Result<Option<File>, Refusal> {
    let is_moved = was.version != is.version;
    let image = |side: &Side<'_>| match &side.version {
        // Of one version the places themselves name its words.
        _ if !is_moved => Ok(run("kept", 1, side.beneath.len() as u64)),
        Some(version) => super::sealed::places_of(reader, version, side.beneath.len() as u64),
        None => Ok(run("kept", 1, 0)),
    };
    let (beneath_was, beneath_is) = (image(was)?, image(is)?);
    let images = |side: &Side<'_>, beneath: &Option<Image>| laid(&side.parts, beneath.as_ref()?, side.places);
    let compared = images(was, &beneath_was).zip(images(is, &beneath_is)).and_then(|(before, now)| held((&before, &was.bytes), (&now, &is.bytes)));
    let is_apart = compared.is_none();
    let compared = compared.or_else(|| by_words(&was.bytes, &is.bytes)).unwrap_or_default();
    let mode_is = (was.runs != is.runs).then_some(if was.runs == was.ran && is.runs == is.ran { Whose::Projects } else { Whose::Makers });
    let theirs = match (is_moved && !is_apart, &beneath_was, &beneath_is) {
        (true, Some(before), Some(now)) => held((before, &was.beneath), (now, &is.beneath)).map(|own| Altered::of(&own)).unwrap_or_default(),
        _ => Altered::default(),
    };
    let (kept_was, kept_is) = (kept_lines(was), kept_lines(is));
    let stands: BTreeSet<u64> = kept_is.iter().flatten().copied().collect();
    let taken_out = theirs.came.difference(&stands).count() as u64;
    if compared["outcome"] == "unchanged" && mode_is.is_none() && taken_out == 0 {
        return Ok(None);
    }
    let (mut makers, mut projects) = (Count::default(), Count::default());
    let rows = compared["rows"].as_array().map(Vec::as_slice).unwrap_or_default();
    let whose = rows.iter().map(|row| {
        let (sign, numbers) = read(row.as_str()?)?;
        let beneath = |kept: &[Option<u64>], n: u64| kept.get(n.checked_sub(1)? as usize).copied().flatten();
        let all = |kept: &[Option<u64>], of: &BTreeSet<u64>| numbers.clone().all(|n| beneath(kept, n).is_some_and(|line| of.contains(&line)));
        let is_the_projects = match sign {
            '+' | '>' => all(&kept_is, &theirs.came),
            _ => all(&kept_was, &theirs.went),
        };
        let (whose, count) = if is_the_projects { (Whose::Projects, &mut projects) } else { (Whose::Makers, &mut makers) };
        match sign {
            '+' => count.added += 1,
            '-' => count.removed += 1,
            '>' => count.moved += 1,
            // Where they went to says it once more.
            _ => {}
        }
        Some(whose)
    });
    let whose: Vec<Option<Whose>> = whose.collect();
    // Words that were typed again as they stood can leave no row that differs.
    if makers == Count::default() && projects == Count::default() && mode_is.is_none() && taken_out == 0 && compared["notes"].is_null() && rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(File { path: path.to_string(), document: document.to_string(), is_in: (was.is_in, is.is_in), compared, whose, makers, projects, taken_out, executable: (was.runs, is.runs), mode_is, is_apart }))
}

/// Returns the image of `width` positions that stand side by side from `first` on.
fn run(chain: &str, first: u64, width: u64) -> Option<Image> {
    Image::tiled((width > 0).then(|| (chain.to_string(), first, width)))
}

/// Returns the address of each word of a file that is put together of `parts`, `beneath`
/// those of the version beneath and `page` those of the seal's page.
fn laid(parts: &[Part], beneath: &Image, page: &Image) -> Option<Image> {
    let mut pieces = Vec::new();
    for part in parts {
        let (of, Place { at, width }) = match part {
            Part::Kept(place) => (beneath, *place),
            Part::New(place) | Part::Imported(place) => (page, *place),
            Part::Public { .. } => {
                let StoredIspan { chain, first, width } = published(part)?;
                pieces.push((chain, first, width));
                continue;
            }
        };
        let ispans = of.ispans();
        let first = ispans.partition_point(|ispan| ispan.ordinal + ispan.width <= at);
        for ispan in ispans[first..].iter().take_while(|ispan| ispan.ordinal < at + width) {
            let (from, upto) = (ispan.ordinal.max(at), (ispan.ordinal + ispan.width).min(at + width));
            pieces.push((ispan.prefix.clone(), ispan.first + (from - ispan.ordinal), upto - from));
        }
    }
    Image::tiled(pieces)
}

/// The lines that one version of a file has otherwise than another, by their numbers: those
/// that came or moved in the later one, and those that went or moved in the earlier.
#[derive(Default)]
struct Altered {
    came: BTreeSet<u64>,
    went: BTreeSet<u64>,
}

impl Altered {
    fn of(compared: &Value) -> Altered {
        let mut altered = Altered::default();
        for (sign, numbers) in compared["rows"].as_array().into_iter().flatten().filter_map(|row| read(row.as_str()?)) {
            if matches!(sign, '+' | '>') { &mut altered.came } else { &mut altered.went }.extend(numbers);
        }
        altered
    }
}

/// Reads a row of a comparison: its sign, and the numbers of its lines. That of `<` are the
/// lines before. `None` for a row that is no difference.
fn read(row: &str) -> Option<(char, std::ops::RangeInclusive<u64>)> {
    let sign = row.chars().next().filter(|sign| matches!(sign, '+' | '-' | '>' | '<'))?;
    let (head, words) = row[1..].split_once('\t')?;
    let numbers = |text: &str| text.split(|c: char| !c.is_ascii_digit()).filter(|part| !part.is_empty()).map(str::parse).collect::<Result<Vec<u64>, _>>().ok();
    if sign != '<' {
        let n = head.parse().ok()?;
        return Some((sign, n..=n));
    }
    let (before, _) = words.split_once(" moved to ")?;
    let numbers = numbers(before)?;
    Some((sign, *numbers.first()?..=*numbers.last()?))
}

/// Returns for each line of the file as the seal makes it the line of the version beneath
/// that it is, whole and word for word; `None` where it is none.
fn kept_lines(side: &Side<'_>) -> Vec<Option<u64>> {
    let mut starts: Vec<u64> = vec![1];
    starts.extend(side.beneath.iter().enumerate().filter(|(_, byte)| **byte == b'\n').map(|(at, _)| at as u64 + 2));
    // Stretches of the file, each with where it stands beneath; those that go on are one.
    let (mut stretches, mut at) = (Vec::<(u64, u64, Option<u64>)>::new(), 0);
    for part in &side.parts {
        let (from, upto) = (at, at + part.width());
        at = upto;
        let kept = if let Part::Kept(place) = part { Some(place.at) } else { None };
        match stretches.last_mut() {
            Some((start, end, Some(first))) if kept == Some(*first + (*end - *start)) => *end = upto,
            _ => stretches.push((from, upto, kept)),
        }
    }
    let (mut from, mut k) = (0, 0);
    let lines = side.bytes.split_inclusive(|byte| *byte == b'\n').map(|line| {
        let upto = from + line.len() as u64;
        while stretches.get(k).is_some_and(|(_, end, _)| *end <= from) {
            k += 1;
        }
        let first = stretches.get(k).filter(|(_, end, _)| *end >= upto).and_then(|(start, _, first)| Some((*first)? + (from - start)));
        from = upto;
        let first = first?;
        let n = starts.binary_search(&first).ok()?;
        let ends = first + line.len() as u64;
        // The last line of the version ends where that does.
        let is_whole = starts.get(n + 1).map_or(ends == side.beneath.len() as u64 + 1, |next| *next == ends);
        is_whole.then_some(n as u64 + 1)
    });
    lines.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side<'s>(beneath: &str, page: &str, parts: Vec<Part>, places: &'s Image) -> Side<'s> {
        let bytes = crate::change::sealed::put_together(&parts, beneath.as_bytes(), page.as_bytes(), &[]).unwrap();
        Side { version: None, beneath: beneath.as_bytes().to_vec(), ran: false, bytes, runs: false, parts, places, is_in: true }
    }

    fn kept(at: u64, width: u64) -> Part {
        Part::Kept(Place { at, width })
    }

    /// Of two summaries the line that was altered is shown, with those around it, and no other
    /// is called new; one that was added behind the last alters only itself.
    #[test]
    fn of_two_summaries_the_altered_line_is_shown() {
        let rows = |was: &str, is: &str| {
            let compared = summaries(was.as_bytes(), is.as_bytes());
            assert!(compared["notes"].is_null(), "{compared}");
            compared["rows"].as_array().unwrap().iter().map(|row| row.as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        assert_eq!(rows("The door stuck.\nIt is red.\nIt opens.", "The door stuck.\nIt is blue.\nIt opens."), ["@@ -1,3 +1,3 @@", " 1\tThe door stuck.", "-2\tIt is red.", "+2\tIt is blue.", " 3\tIt opens."]);
        assert_eq!(rows("The door stuck.", "The door stuck.\nIt opens."), ["@@ -1,1 +1,2 @@", " 1\tThe door stuck.", "+2\tIt opens."]);
        assert_eq!(rows("One.", "Another."), ["@@ -1,1 +1,1 @@", "-1\tOne.", "+1\tAnother."]);
    }

    /// A line is one of the version beneath only where all of it is, from its start to its
    /// end, and in one piece.
    #[test]
    fn a_line_is_kept_only_whole() {
        let places = run("page", 1, 9).unwrap();
        let of = |parts| kept_lines(&side("one\ntwo\nthree", "xy\nz", parts, &places));
        assert_eq!(of(vec![kept(1, 13)]), [Some(1), Some(2), Some(3)]);
        assert_eq!(of(vec![kept(1, 4), kept(5, 9)]), [Some(1), Some(2), Some(3)], "two that go on are one");
        assert_eq!(of(vec![kept(5, 4), kept(1, 4), Part::New(Place { at: 2, width: 3 }), kept(9, 5)]), [Some(2), Some(1), None, Some(3)]);
        assert_eq!(of(vec![kept(1, 2), kept(7, 2), kept(9, 4)]), [None, None], "a part of a line is none");
        assert_eq!(of(vec![]), []);
    }

    /// The rows are read by their sign and their numbers, whatever the words behind hold.
    #[test]
    fn a_row_is_read_by_what_stands_ahead_of_its_words() {
        assert_eq!(read("+12\t<\t(lines 1–2 moved to 3–4)"), Some(('+', 12..=12)));
        assert_eq!(read("<\t(lines 3–5 moved to 9–11)"), Some(('<', 3..=5)));
        assert_eq!(read("<\t(line 3 moved to 9)"), Some(('<', 3..=3)));
        for none in [" 1\t+2", "@@ -1,2 +1,2 @@", "\\ no line break at the end"] {
            assert_eq!(read(none), None);
        }
    }

    /// A word keeps its address through the page that an older seal gave it on.
    #[test]
    fn each_word_stands_at_its_own_address() {
        let beneath = run("v", 11, 8).unwrap();
        let page = Image::tiled([("a".to_string(), 1, 3), ("b".to_string(), 7, 3)]).unwrap();
        let parts = [kept(3, 2), Part::New(Place { at: 2, width: 4 }), Part::Public { address: "1.0.2.0.8.0.1.3".to_string(), width: 2 }];
        let all: Vec<_> = laid(&parts, &beneath, &page).unwrap().ispans().iter().map(|one| (one.prefix.clone(), one.first, one.width)).collect();
        assert_eq!(all, [("v".to_string(), 13, 2), ("a".to_string(), 2, 2), ("b".to_string(), 7, 2), ("1.0.2.0.8.0.1".to_string(), 3, 2)]);
    }
}
