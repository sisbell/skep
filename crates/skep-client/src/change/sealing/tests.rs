use std::ops::Range;

use super::super::document::{Added, Document};
use super::super::foreseen::composed::{composed, Comes, Imported, Is as IsPiece, Of, Published};
use super::super::foreseen::lines::Lines;
use super::super::foreseen::{Is, Read, Stands, Stretch, Touched};
use super::super::sealed::says::{File, Part, Place};
use super::super::sealed::put_together;
use crate::publication::StoredIspan;
use crate::tree::record::Hash;

const STAGING: &str = "1.0.1.0.69.0.1";
const EDITION: &str = "1.0.1.0.79.0.1";

fn read(path: &str, before: &str, words: &str, stretches: Vec<(Range<usize>, Stands)>) -> Read {
    let lines = Lines { come: 1, go: 1, moved: 0, is_exact: true };
    let touched = Touched { path: path.to_string(), is: Is::Edited, document: Some("1.0.1.0.66".to_string()), version: Some("1.0.1.0.66.1".to_string()), draft: Some("1.0.1.0.72".to_string()), lines: Some(lines), hash: Hash::of(words.as_bytes()), bytes: words.len() as u64, executable: false };
    Read { touched, before: before.as_bytes().to_vec(), words: words.as_bytes().to_vec(), stretches: stretches.into_iter().map(|(at, stands)| Stretch { at, stands }).collect(), moves: Vec::new() }
}

fn new(first: u64) -> Stands {
    Stands::New(STAGING.to_string(), first)
}

fn seal(files: &[Read], published: &Published) -> super::Composed {
    seal_of(files, published, &Imported::default())
}

fn seal_of(files: &[Read], published: &Published, imported: &Imported) -> super::Composed {
    let title = StoredIspan { chain: STAGING.to_string(), first: 1, width: 4 };
    composed(&Of { maker: "1.0.1", state: "1.0.1.0.64.0.2.9", read_at: 9, by: "a build", title: (&title, b"Mend"), summary: "It stuck.", summary_stands: None, files, published, imported })
}

/// The page opens with the title and the summary, each stretch of new words stands on a
/// line of its own, and a word that two files take stands there once.
#[test]
fn the_page_opens_with_what_the_change_is_for_and_holds_each_new_word_once() {
    let files = [
        read("a.txt", "one red door\n", "one blue door\n", vec![(0..4, Stands::Kept(1)), (4..8, new(10)), (8..14, Stands::Kept(8))]),
        read("b.txt", "", "lue and more\n", vec![(0..3, new(11)), (3..13, new(20))]),
    ];
    let seal = seal(&files, &Published::default());
    let page = seal.page();
    assert_eq!(String::from_utf8_lossy(&page), "Mend\n\nIt stuck.\n\nblue\n and more\n");
    assert_eq!((seal.says.title, seal.says.summary), (Place { at: 2, width: 4 }, Place { at: 8, width: 9 }));
    for (file, read) in seal.says.files.iter().zip(&files) {
        assert_eq!(put_together(file.parts(), &read.before, &page, &[]).as_ref(), Some(&read.words), "{}", file.path());
    }
    assert_eq!(seal.says.files[1].parts()[0], Part::New(Place { at: 20, width: 3 }), "the words of the first file");
    // What is typed for it is the summary and the line ends, and nothing of the change.
    assert_eq!(seal.typed, "\n\nIt stuck.\n\n\n");
    let ispans = seal.ispans(&StoredIspan { chain: STAGING.to_string(), first: 100, width: 15 });
    assert_eq!((ispans[0].first, ispans[1].first), (100 + seal.typed.len() as u64, 1), "the statement stands first, and then the title");
    assert_eq!(ispans.iter().map(|span| span.width).sum::<u64>(), page.len() as u64 + 1);
}

/// Words that an earlier seal published are placed by the address that they have in the
/// edition, also a part of a stretch; the rest come from the draft.
#[test]
fn words_that_a_seal_published_are_placed_by_their_public_address() {
    let mut published = Published::default();
    let span = |chain: &str, first, width| StoredIspan { chain: chain.to_string(), first, width };
    published.add(span(STAGING, 1, 4), span(EDITION, 2, 4));
    published.add(span(STAGING, 12, 3), span(EDITION, 40, 3));
    let files = [read("a.txt", "", "abcdefgh", vec![(0..8, new(10))])];
    let seal = seal(&files, &published);
    let comes: Vec<(&[u8], &Comes)> = seal.pieces.iter().filter(|piece| matches!(piece.is, IsPiece::Title | IsPiece::File(..))).map(|piece| (piece.words.as_slice(), &piece.comes)).collect();
    let (draft, edition) = (|first| Comes::Draft(STAGING.to_string(), first), |first| Comes::Edition(EDITION.to_string(), first));
    assert_eq!(comes, [(&b"Mend"[..], &edition(2)), (b"ab", &draft(10)), (b"cde", &edition(40)), (b"fgh", &draft(15))]);
    assert_eq!(seal.says.files[0].parts(), [Part::New(Place { at: 19, width: 8 })], "one stretch of the page");
    let things = seal.things("{}");
    assert_eq!(things.iter().filter(|(.., is_new)| !is_new).count(), 2, "the title and the words that are public");
}

/// Each stretch says whether an import typed it, by where its words stand in the staging draft:
/// in whichever file they stand, and also where an earlier seal published a part of them.
#[test]
fn a_word_is_told_as_imported_wherever_it_stands_and_no_other_is() {
    let span = |first, width| StoredIspan { chain: STAGING.to_string(), first, width };
    let added = Added { path: "new.txt".to_string(), draft: "1.0.1.0.73".to_string(), position: 1, imported: vec![span(20, 4), span(24, 6)] };
    let document = Document { state: String::new(), title: span(1, 4), edition: None, places: vec![], left: vec![], removed: vec![], added: vec![added], files: vec![] };
    let of = |is: Is, file: Read| Read { touched: Touched { is, document: None, version: None, ..file.touched.clone() }, ..file };
    let files = [
        read("a.txt", "", "xxGHIJ", vec![(0..2, new(40)), (2..6, new(26))]),
        of(Is::New, read("new.txt", "", "abcdefGHIJ typed", vec![(0..10, new(20)), (10..16, new(30))])),
    ];
    let mut published = Published::default();
    published.add(span(22, 3), StoredIspan { chain: EDITION.to_string(), first: 7, width: 3 });
    let seal = seal_of(&files, &published, &Imported::of(&document));
    assert_eq!(String::from_utf8_lossy(&seal.page()), "Mend\n\nIt stuck.\n\nxx\nGHIJ\nabcdef\n typed");
    let place = |at, width| Place { at, width };
    assert_eq!(seal.says.files[0].parts(), [Part::New(place(19, 2)), Part::Imported(place(22, 4))]);
    assert_eq!(seal.says.files[1].parts(), [Part::Imported(place(27, 6)), Part::Imported(place(22, 4)), Part::New(place(34, 6))]);
    let File::New(told) = &seal.says.files[1] else { panic!("{:?}", seal.says.files[1]) };
    assert_eq!(told.sha256, super::sha256(b"abcdefGHIJ typed"));
    assert_eq!(put_together(&told.parts, b"", &seal.page(), &[]).as_deref(), Some(&b"abcdefGHIJ typed"[..]));
}
