//! What a sealed change does to each file, told by the very bytes that were read of it.
//!
//! [`files`] takes a [`Look`] and reads nothing more. So what is shown, line by line, is
//! what the digest of that look is made of (CHANGE-SETS-1481).
//!
//! **By identity** (CHANGE-SETS-1109). A word that the change kept is the same one at its
//! new place, by the seal's own word of where it came from: so a passage that was only
//! moved reads as moved, and one that was taken out and typed again as new, with that
//! said beside it. The comparison is [`compare`](crate::text::compare)'s, as `skep diff`
//! draws a draft's. Its bytes are those that the look laid side by side, so a kept word
//! cannot read otherwise than the one beneath it.
//!
//! **The figures are this reader's own** ([`File::lines`]). A seal says of each file how
//! many lines come, go and move, and that is its maker's word. They are counted again, by
//! the same rule, and [`File::is_told_so`] says whether the seal has them so.
//!
//! **The order** ([`Rank`], CHANGE-SETS-1106): the files that wait for the person's own
//! yes; then those that have no new line to count, one whose lines were only moved among
//! them, since little is to be read there and a move or a mode can still change what a
//! program does; and then the others, the largest change first, by the lines that come and
//! go. A moved line does not count in that. Files alike in this stand by their paths.

use serde_json::Value;

use super::foreseen::lines::{counted, Lines};
use super::sealed::says::{Moved, Part, Place};
use super::sealed::{published, Look, OfAnEdit, Sealed};
use crate::board::Image;
use crate::publication::StoredIspan;
use crate::text::compare::held;

/// Why a file stands where it does in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// It waits for the yes of the person whose project it is.
    ThePersons,
    /// It has no new line to count: its lines were only moved, it may now be run or no
    /// longer, or it reads as it did. One that may now be run stands here whatever else is
    /// new in it.
    NoNewLine,
    /// By the size of the change to it.
    BySize,
}

/// Words that a change brought into a file by reference, and that some other document
/// published first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brought {
    /// The document.
    pub from: String,
    /// The first and the last line of the changed file that hold them.
    pub lines: (u64, u64),
    /// How many bytes they are.
    pub bytes: u64,
}

/// What a sealed change does to one file.
#[derive(Debug, Clone, PartialEq)]
pub struct File {
    /// Its path, from the project's root.
    pub path: String,
    /// Its document.
    pub document: String,
    /// Where it stands in the list.
    pub rank: Rank,
    /// How many lines come, go and move, as they were counted here.
    pub lines: Lines,
    /// Which lines moved, told by their words.
    pub moves: Vec<Moved>,
    /// Whether the seal says the same of its lines.
    pub is_told_so: bool,
    /// Whether it could be run, and whether it may be with the change.
    pub executable: (bool, bool),
    /// The comparison: `outcome`, `lines`, `bytes`, `rows` and `notes`, as
    /// [`compare::diff`](crate::text::compare::diff) answers them.
    pub compared: Value,
    /// Whether the texts hold the same passages so many times over that they were not set
    /// side by side: every line of the one is then shown as gone, and of the other as new.
    pub is_apart: bool,
    /// The words of others that it takes in (CHANGE-SETS-1109).
    pub brought: Vec<Brought>,
}

impl File {
    /// Returns how many lines come and go, those that only moved left out.
    pub fn size(&self) -> u64 {
        let Lines { come, go, moved, .. } = self.lines;
        (come + go).saturating_sub(2 * moved)
    }
}

/// Tells what `sealed` does to each of the files of `look`, in the order in which they are
/// listed; `waits` says of a path and a document whether it waits for the person's own yes.
///
/// **Precondition.** The seal brings no file in and takes none out: this build shows neither,
/// and whoever asks has stopped at one ([`At::WithPaths`](super::sealed::At::WithPaths)).
pub fn files(sealed: &Sealed, look: &Look, waits: impl Fn(&str, &str) -> bool) -> Vec<File> {
    debug_assert!(sealed.says.paths().is_empty(), "a file that is shown nowhere");
    let one = |OfAnEdit { says, before, after }: OfAnEdit<'_>| {
        let (lines, moves) = counted(&before.bytes, &after.bytes);
        let told = &says.lines;
        let is_told_so = (told.come, told.go, told.moved, told.is_exact) == (lines.come, lines.go, lines.moved, lines.is_exact) && told.moves == moves;
        let executable = (before.executable, after.executable);
        let compared = images(before.bytes.len() as u64, &says.parts).and_then(|(was, is)| held((&was, &before.bytes), (&is, &after.bytes)));
        let is_apart = compared.is_none();
        let compared = compared.or_else(|| {
            let whole = |side: &str, bytes: &[u8]| Image::tiled((!bytes.is_empty()).then(|| (side.to_string(), 1, bytes.len() as u64)));
            held((&whole("before", &before.bytes)?, &before.bytes), (&whole("after", &after.bytes)?, &after.bytes))
        });
        let mut told = File { path: says.path.clone(), document: says.file.clone(), rank: Rank::BySize, lines, moves, is_told_so, executable, compared: compared.unwrap_or_default(), is_apart, brought: brought(sealed, look, &says.parts, &after.bytes) };
        told.rank = if waits(&says.path, &says.file) {
            Rank::ThePersons
        } else if told.size() == 0 || executable.0 != executable.1 {
            Rank::NoNewLine
        } else {
            Rank::BySize
        };
        told
    };
    let mut files: Vec<File> = look.edits(sealed).map(one).collect();
    files.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| b.size().cmp(&a.size())).then_with(|| a.path.cmp(&b.path)));
    files
}

/// Returns the addresses by which the words of a file are known before the change and
/// with it: a kept word by its place beneath, a new one by its place in the seal, and one
/// that another document published by its own address.
fn images(before: u64, parts: &[Part]) -> Option<(Image, Image)> {
    // Neither is an address of the board's, so none of a document reads as one.
    let (kept, new) = ("kept".to_string(), "new".to_string());
    let was = Image::tiled((before > 0).then(|| (kept.clone(), 1, before)))?;
    let of = |part: &Part| match part {
        Part::Kept(Place { at, width }) => Some((kept.clone(), *at, *width)),
        Part::New(Place { at, width }) | Part::Imported(Place { at, width }) => Some((new.clone(), *at, *width)),
        Part::Public { .. } => published(part).map(|StoredIspan { chain, first, width }| (chain, first, width)),
    };
    Some((was, Image::tiled(parts.iter().map(of).collect::<Option<Vec<_>>>()?)?))
}

/// Finds the words of `parts` that a document other than the change's own page published
/// first, `after` the file's bytes with the change.
fn brought(sealed: &Sealed, look: &Look, parts: &[Part], after: &[u8]) -> Vec<Brought> {
    let mut all: Vec<Brought> = Vec::new();
    // The byte that the walk stands at, and its line.
    let (mut at, mut line) = (0usize, 1u64);
    let mut takes = |width: u64, from: Option<String>| {
        let words = &after[at..at + width as usize];
        let ends = words.iter().filter(|byte| **byte == b'\n').count() as u64;
        let last = line + ends - u64::from(words.last() == Some(&b'\n'));
        if let Some(from) = from {
            match all.last_mut() {
                Some(own) if own.from == from && own.lines.1 + 1 >= line => (own.lines.1, own.bytes) = (last.max(own.lines.1), own.bytes + width),
                _ => all.push(Brought { from, lines: (line, last), bytes: width }),
            }
        }
        (at, line) = (at + width as usize, line + ends);
    };
    for part in parts {
        match part {
            Part::Kept(place) => takes(place.width, None),
            Part::Public { .. } => takes(part.width(), published(part).and_then(|words| words.document())),
            Part::New(Place { at, width }) | Part::Imported(Place { at, width }) => {
                // The page itself can quote.
                let ispans = look.places.ispans();
                let first = ispans.partition_point(|ispan| ispan.ordinal + ispan.width <= *at);
                for ispan in ispans[first..].iter().take_while(|ispan| ispan.ordinal < at + width) {
                    let (from, upto) = (ispan.ordinal.max(*at), (ispan.ordinal + ispan.width).min(at + width));
                    let document = StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }.document();
                    takes(upto - from, document.filter(|document| *document != sealed.edition));
                }
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sealed::says::{Counted, Edited, File as Says, Form, Says as Statement};
    use crate::change::sealed::{put_together, Both, Side};

    /// A seal of `files`, each its text before, its parts and whether it may be run then,
    /// over the page `page`, whose words from `quoted` on stand in another document.
    fn sealed(page: &str, quoted: u64, files: &[(&str, &str, Vec<Part>, bool)]) -> (Sealed, Look) {
        let place = |at, width| Place { at, width };
        let own = |k: usize| format!("1.0.1.0.{}", 66 + k);
        let after: Vec<Vec<u8>> = files.iter().map(|(_, before, parts, _)| put_together(parts, before.as_bytes(), page.as_bytes(), &vec![b"quoted\n".to_vec(); parts.len()]).unwrap()).collect();
        let says = files.iter().zip(&after).enumerate().map(|(k, ((path, before, parts, executable), after))| {
            let (Lines { come, go, moved, is_exact }, moves) = counted(before.as_bytes(), after);
            Says::Edited(Edited { path: path.to_string(), file: own(k), version: format!("{}.1", own(k)), executable: *executable, sha256: None, lines: Counted { come, go, moved, is_exact, moves }, parts: parts.clone() })
        });
        let says = Statement { form: Form::First, exclude: Vec::new(), per_byte: Vec::new(), maker: "1.0.1".to_string(), state: "1.0.1.0.64.0.2.9".to_string(), read_at: 1, title: place(2, 1), summary: place(3, 1), files: says.collect(), by: String::new() };
        let both = files.iter().zip(after).enumerate().map(|(k, ((path, before, _, executable), after))| Both {
            path: path.to_string(),
            file: Some(own(k)),
            before: Some(Side { bytes: before.as_bytes().to_vec(), executable: false }),
            after: Some(Side { bytes: after, executable: *executable }),
        });
        let width = page.len() as u64 + 1;
        let pieces = [("1.0.1.0.70.0.1", 1, quoted - 1), ("1.0.3.0.9.0.1", 5, width + 1 - quoted)];
        let places = Image::tiled(pieces.into_iter().filter(|piece| piece.2 > 0).map(|(chain, first, width)| (chain.to_string(), first, width))).unwrap();
        (Sealed::for_a_test("1.0.1.0.70.1", says, page.as_bytes()), Look { files: both.collect(), digest: String::new(), places })
    }

    fn kept(at: u64, width: u64) -> Part {
        Part::Kept(Place { at, width })
    }

    fn new(at: u64, width: u64) -> Part {
        Part::New(Place { at, width })
    }

    fn rows(file: &File) -> Vec<&str> {
        file.compared["rows"].as_array().unwrap().iter().map(|row| row.as_str().unwrap()).collect()
    }

    /// A kept line at another place reads as moved, one typed again as new, and words of
    /// another document are told with it, also where the page is what quotes them.
    #[test]
    fn a_moved_line_reads_as_moved_and_a_quoted_one_names_its_document() {
        let before = "one red door\ntwo grey walls\nthree green trees\n";
        let page = "tsone red door\nfrom afar\n";
        let moved = vec![kept(14, 33), kept(1, 13)];
        let typed = vec![kept(14, 33), new(4, 13)];
        let quoted = vec![kept(1, 46), Part::Public { address: "1.0.2.0.8.0.1.3".to_string(), width: 7 }, new(17, 10)];
        let (sealed, look) = sealed(page, 17, &[("moved", before, moved, false), ("typed", before, typed, false), ("quoted", before, quoted, false)]);
        let files = files(&sealed, &look, |_, _| false);
        let of = |path: &str| files.iter().find(|file| file.path == path).unwrap();
        assert!(rows(of("moved")).contains(&">3\tone red door") && !rows(of("moved")).iter().any(|row| row.starts_with(['+', '-'])), "{:?}", rows(of("moved")));
        assert!(rows(of("typed")).contains(&"+3\tone red door") && of("typed").compared["notes"][0]["kind"] == "retyped", "{:?}", of("typed"));
        assert_eq!((of("typed").lines.moved, of("typed").size()), (1, 0), "by its words it moved");
        assert_eq!(of("quoted").brought, [Brought { from: "1.0.2.0.8".to_string(), lines: (4, 4), bytes: 7 }, Brought { from: "1.0.3.0.9".to_string(), lines: (5, 5), bytes: 10 }]);
        assert!(of("moved").brought.is_empty() && of("typed").brought.is_empty() && files.iter().all(|file| file.is_told_so));
    }

    /// The files that wait for the person first, then those with no new line, then the
    /// largest change; and figures that the seal gives otherwise are found.
    #[test]
    fn the_list_stands_by_what_there_is_to_read() {
        let (before, page) = ("one red door\ntwo grey walls\n", "tsnew line\nnew line\nnew line\n");
        let all = |lines: u64| vec![kept(1, 28), new(4, 9 * lines)];
        let (mut sealed, look) = sealed(page, 31, &[
            ("large", before, all(3), false),
            ("b-small", before, all(1), false),
            ("a-small", before, all(1), false),
            ("mode", before, all(2), true),
            ("moved", before, vec![kept(14, 15), kept(1, 13)], false),
            ("keys", before, all(1), false),
        ]);
        let Says::Edited(large) = &mut sealed.says.files[0] else { unreachable!() };
        large.lines.come = 1;
        let files = files(&sealed, &look, |path, _| path == "keys");
        assert_eq!(files.iter().map(|file| (file.path.as_str(), file.rank, file.size())).collect::<Vec<_>>(), [
            ("keys", Rank::ThePersons, 1),
            ("mode", Rank::NoNewLine, 2),
            ("moved", Rank::NoNewLine, 0),
            ("large", Rank::BySize, 3),
            ("a-small", Rank::BySize, 1),
            ("b-small", Rank::BySize, 1),
        ]);
        assert_eq!(files.iter().filter(|file| !file.is_told_so).map(|file| file.path.as_str()).collect::<Vec<_>>(), ["large"]);
    }

    /// Two texts that share no word have rows too, a file that was emptied and one that was
    /// empty among them.
    #[test]
    fn a_file_with_no_word_left_of_it_is_shown_line_by_line() {
        let (sealed, look) = sealed("tsnew line\n", 13, &[("all", "old line\n", vec![new(4, 9)], false), ("emptied", "old line\n", vec![], false), ("filled", "", vec![new(4, 9)], false)]);
        let files = files(&sealed, &look, |_, _| false);
        let of = |path: &str| rows(files.iter().find(|file| file.path == path).unwrap());
        assert_eq!(of("all")[1..], ["-1\told line", "+1\tnew line"]);
        assert_eq!((of("emptied")[1..].to_vec(), of("filled")[1..].to_vec()), (vec!["-1\told line"], vec!["+1\tnew line"]));
    }
}
