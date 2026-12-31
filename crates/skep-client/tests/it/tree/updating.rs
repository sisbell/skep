//! A change moved to a later state of its project, by `skep_client::change::update`: WHAT
//! GOES ALONG, held by its bytes and by the address of each word; WHAT MET, run by run, with
//! all three texts read again from the change's document alone; WHO ALTERED IT, one act
//! after another; WHAT STOPS A MOVE, with the board where it was; and THE OLDER DRAFTS, which
//! nothing lets out by hand.
//!
//! No command makes a second state of a project yet, so each is made by hand here: a
//! version that keeps the addresses of the lines that it leaves alone, and a record that
//! says by which act it came.

use std::collections::BTreeMap;

use skep_client::board::frames::T_SEALED_FOR;
use skep_client::board::{ChangesAnswer, ChangesQuery};
use skep_client::change::back::{takes_back, way_back, Closed};
use skep_client::change::document::{Kind, Place};
use skep_client::change::edit::{put, Target};
use skep_client::change::mend::{settle, How};
use skep_client::change::update::again::{again, Again, Since};
use skep_client::change::update::{update, Cause, Came, Moved, NotMoved, Row, Shown, Why};
use skep_client::change::{begin, plan, read as read_change, Kept};
use skep_client::text::edit::Pair;
use skep_client::tree::names::{Entry, File};
use skep_client::tree::read::{Act, FileRead, Reader};
use skep_client::unsealed::{file_of_a_change, no_link_to, no_version_by_hand, LinkEnds};

use super::*;

const TEXT: &str = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n";

/// What a file's next version is put together from: lines that the last one has, by their
/// numbers from 1, or new words, once in a version.
enum Of<'o> {
    Lines(u64, u64),
    New(&'o str),
}
use Of::{Lines, New};

/// A published project of plain files, whose states a test makes one by one, and a change.
struct Bench {
    rig: Rig,
    tree: String,
    /// Each path with its path link, its document and its current version.
    files: Vec<(String, String, String, String)>,
    more: Vec<String>,
    last: Option<String>,
    change: String,
}

impl Bench {
    fn new(files: &[(&str, &str)]) -> Bench {
        let rig = Rig::new();
        let tree = rig.document();
        rig.designate(&tree);
        let mut bench = Bench { rig, tree, files: Vec::new(), more: Vec::new(), last: None, change: String::new() };
        for (path, text) in files {
            let (document, version) = bench.rig.file(text);
            let link = bench.name(path, &document);
            bench.files.push((path.to_string(), link, document, version));
        }
        let state = bench.state(statement::ACT_FIRST_IMPORT, &[]);
        let mut reader = bench.reader();
        let found = reader.at_address(&state).expect("the state");
        let plan = plan(bench.rig.board, &bench.rig.token, &mut reader, ACCOUNT, &found, "Mend the door").expect("a plan");
        bench.change = begin(bench.rig.board, &bench.rig.token, &reader, &plan).expect("begun").address;
        bench
    }

    fn reader(&self) -> Reader<'static> {
        // The token outlives each test: its rig is leaked with the board.
        let token: &'static Token = Box::leak(Box::new(self.rig.token.clone()));
        Reader::new(self.rig.board, Some(token))
    }

    fn name(&self, path: &str, document: &str) -> String {
        let said = Said { record: self.rig.record(&json!({statement::TYPE: "words"}), path), text: path.to_string() };
        self.rig.name(meta::path(&self.tree, &[said.at(path)], document, None))
    }

    /// Makes the state that has the files as they are now, by the act `act`, which landed
    /// `seals`.
    fn state(&mut self, act: &str, seals: &[&str]) -> String {
        self.state_of(json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act}), seals)
    }

    fn state_of(&mut self, statement: Value, seals: &[&str]) -> String {
        let record = self.rig.record(&statement, "");
        for seal in seals {
            self.rig.names(&self.tree, &[words(&record, 1, 1)], &[seal], T_SEALED_FOR, None);
        }
        let holds: Vec<&str> = self.files.iter().flat_map(|(_, link, _, version)| [version.as_str(), link]).chain(self.more.iter().map(String::as_str)).collect();
        let state = self.rig.names(&self.tree, &[words(&record, 1, 1)], &holds, T_SNAPSHOT, self.last.as_deref());
        self.last = Some(state.clone());
        state
    }

    fn at(&mut self, path: &str) -> &mut (String, String, String, String) {
        self.files.iter_mut().find(|(own, ..)| own == path).expect("a file")
    }

    /// Where each word of `address` was written: the address of each byte.
    fn addresses(&self, address: &str) -> Vec<String> {
        let image = read(self.rig.board, Some(&self.rig.token), &frames::image(address, 1, 1 << 20));
        let mut out = Vec::new();
        for ispan in image["ispans"].as_array().expect("ispans") {
            let (chain, first) = ispan["i_start"].as_str().expect("a start").rsplit_once('.').expect("a number");
            let (first, width): (u64, u64) = (first.parse().unwrap(), ispan["width"].as_str().unwrap().parse().unwrap());
            out.extend((first..first + width).map(|n| format!("{chain}.{n}")));
        }
        out
    }

    fn bytes(&self, address: &str) -> Vec<u8> {
        match self.reader().text_at(address, 1 << 24).expect("the read").came.read {
            FileRead::Whole(bytes) => bytes,
            other => panic!("{address}: {other:?}"),
        }
    }

    fn text(&self, address: &str) -> String {
        String::from_utf8(self.bytes(address)).expect("UTF-8")
    }

    /// Gives the file at `path` a next version of `parts`, whose kept lines keep their
    /// addresses. The project has no state of it yet.
    fn writes(&mut self, path: &str, parts: &[Of<'_>]) -> String {
        let (.., document, old) = self.at(path).clone();
        let (bytes, places) = (self.bytes(&old), self.addresses(&old));
        let mut starts = vec![0];
        starts.extend(bytes.iter().enumerate().filter(|(_, byte)| **byte == b'\n').map(|(at, _)| at + 1));
        if starts.last() != Some(&bytes.len()) {
            starts.push(bytes.len());
        }
        let (mut ispans, mut pieces, mut new) = (Vec::new(), Vec::<Result<usize, &[u8]>>::new(), None);
        let mut windows: Vec<(Address, u64)> = Vec::new();
        for part in parts {
            match part {
                New(text) => {
                    let staged = mint(self.rig.board, &self.rig.bare, ACCOUNT, false);
                    self.rig.type_in(&staged, None, text);
                    ispans.push(frames::shot_ispan(&staged, &format!("{staged}.0.1.1"), text.len() as u64));
                    pieces.push(Err(text.as_bytes()));
                    assert!(new.replace((staged, *text)).is_none(), "one draft a version");
                }
                Lines(from, to) => {
                    let (mut at, end) = (starts[*from as usize - 1], starts[*to as usize]);
                    while at < end {
                        let (chain, first) = places[at].rsplit_once('.').unwrap();
                        let first: u64 = first.parse().unwrap();
                        let count = (at..end).take_while(|k| places[*k] == format!("{chain}.{}", first + (*k - at) as u64)).count();
                        let origin = skep_client::address::document_of(&places[at]).unwrap();
                        ispans.push(frames::shot_ispan(&origin, &places[at], count as u64));
                        // The document's own words are signed by their values.
                        if origin == document {
                            pieces.push(Err(&bytes[at..at + count]));
                        } else {
                            pieces.push(Ok(windows.len()));
                            windows.push((addr(&places[at]), count as u64));
                        }
                        at += count;
                    }
                }
            }
        }
        let values: Vec<Vec<u8>> = new.iter().flat_map(|(_, text)| text.bytes().map(|byte| vec![byte])).collect();
        let singles: Vec<Vec<&[u8]>> = pieces.iter().map(|piece| piece.as_ref().err().map(|text| text.chunks(1).collect()).unwrap_or_default()).collect();
        let shot = pieces.iter().zip(&singles).flat_map(|(piece, single)| match piece {
            Ok(k) => vec![ShotSegmentPiece::Window { start: &windows[*k].0, width: std::num::NonZeroU64::new(windows[*k].1).unwrap() }],
            Err(_) => single.iter().map(|value| ShotSegmentPiece::Value(value)).collect(),
        });
        let member = addr(&old);
        let body = entry_body_publish(shot, Some(ShotBase { member: &member, extent: bytes.len() as u64 }));
        let new_words = || values.iter().map(Vec::as_slice);
        let judged = look(Matter::of_values("a version", new_words(), &NO_KEYS)).expect("no secret").over_values(new_words(), ispans).expect("looked through");
        let members = frames::PublishMembers { doc: Some(&document), base: Some((&old, bytes.len() as u64)), draft: new.as_ref().map(|(draft, _)| draft.as_str()), ..frames::PublishMembers::default() };
        let frame = frames::publication(&frames::PublishFrame { judged: &judged, members, attest: None, id: None });
        let version = address_of(&self.rig.signed(frame, &document, &body));
        self.at(path).3 = version.clone();
        version
    }

    /// The same, and the state that has it.
    fn lands(&mut self, path: &str, parts: &[Of<'_>]) -> String {
        self.writes(path, parts);
        self.state(statement::ACT_COMMIT, &[])
    }

    fn kept(&self) -> Kept {
        read_change(&self.reader(), &self.change).expect("the change")
    }

    fn file(&self, path: &str) -> File {
        let kept = self.kept();
        let mut reader = self.reader();
        let found = reader.at_address(&kept.document().state).expect("its state");
        let Some(Entry::File(file)) = found.state.names().at(path) else { panic!("{path}") };
        file.clone()
    }

    /// Edits a file in the change, by exact words.
    fn edits(&self, path: &str, old: &str, new: &str) {
        let (file, kept) = (self.file(path), self.kept());
        let target = Target { change: &self.change, state: &kept.document().state, file: &file.document, version: file.version.as_deref().unwrap() };
        put(self.rig.board, &self.rig.token, &self.reader(), target, &[Pair { old, new }]).expect("the edit");
    }

    fn draft(&self, path: &str) -> String {
        let file = self.file(path).document;
        self.kept().document().files.iter().find(|own| own.file == file).expect("edited").draft.clone()
    }

    fn head(&self) -> u64 {
        self.rig.board.health().expect("it answers").log_position()
    }

    fn update(&self) -> Result<Came, NotMoved> {
        update(self.rig.board, &self.rig.token, &self.change)
    }

    #[track_caller]
    fn moves(&self) -> Moved {
        match self.update() {
            Ok(Came::Moved(moved)) => *moved,
            other => panic!("{other:?}"),
        }
    }

    /// What stops the move, the board standing where it was.
    #[track_caller]
    fn stops(&self) -> Vec<Cause> {
        let (before, kept) = (self.head(), self.kept());
        let Err(NotMoved { why: Why::Stops { causes, .. }, wrote: false }) = self.update() else { panic!("it was moved") };
        assert_eq!((self.head(), self.kept()), (before, kept));
        causes
    }

    /// The places that are not settled, as they are shown again.
    fn again(&self) -> Vec<Again> {
        again(self.rig.board, &self.rig.token, &mut self.reader(), &self.kept(), None).expect("the places")
    }

    /// Holds what is shown again to what the move showed, while nothing was edited since.
    #[track_caller]
    fn shows_again(&self, moved: &[Shown]) {
        let again = self.again();
        assert_eq!(again.len(), moved.len());
        for (again, moved) in again.iter().zip(moved) {
            assert_eq!((again.shown.as_ref(), &again.since, says(&again.now)), (Ok(moved), &Since::AsLeft, says(&moved.project)));
        }
    }

    /// Writes over all that `draft` holds.
    fn writes_over(&self, draft: &str) {
        let count = self.rig.metadata(draft)["own_count"].as_str().unwrap().parse().unwrap();
        self.rig.plain(&frames::edit(draft, &[frames::minted(1, count, "gone")], self.head(), None));
    }

    /// The words at the addresses that the change's document keeps.
    fn at_addresses(&self, spans: &[StoredIspan]) -> String {
        spans.iter().map(|span| {
            let answer = read(self.rig.board, Some(&self.rig.token), &frames::retrieve_i(&[(&format!("{}.{}", span.chain, span.first), span.width)]));
            answer["items"].as_array().unwrap().iter().map(|item| item["value"]["content"].as_str().unwrap_or_else(|| panic!("{answer}")).to_string()).collect::<String>()
        }).collect()
    }
}

fn says(rows: &[Row]) -> String {
    rows.iter().map(|row| String::from_utf8(row.words.clone()).unwrap()).collect()
}

/// Edits that meet nothing go along, wherever the project's side put the lines around them,
/// and every word keeps the address that it had: the maker's own, and each other the
/// project's. A file that nobody else touched keeps its draft.
#[test]
fn what_met_nothing_goes_along_word_by_word() {
    let mut bench = Bench::new(&[("a", TEXT), ("alone", "red\nblue\n"), ("ends", "first\nmid\nlast"), ("crlf", "1\r\n2\r\n3\r\n4\r\n5\r\n"), ("gone", "x\ny\n"), ("moved", TEXT)]);
    bench.edits("a", "two\n", "2 and a bit\n");
    bench.edits("a", "four\n", "");
    bench.edits("a", "one\n", "nought\none\n");
    bench.edits("a", "seven\n", "seven\neight\n");
    bench.edits("alone", "red", "green");
    bench.edits("ends", "first\n", "1st\n");
    bench.edits("crlf", "4\r\n", "four\r\n");
    bench.edits("gone", "x\ny\n", "");
    bench.edits("moved", "two", "TWO");
    let older: BTreeMap<&str, (String, Vec<String>)> = ["a", "alone", "ends", "crlf", "gone", "moved"].into_iter().map(|path| (path, (bench.draft(path), bench.addresses(&bench.draft(path))))).collect();
    let was = bench.kept();
    bench.writes("a", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    bench.writes("ends", &[Lines(1, 3), New("\n")]);
    bench.writes("crlf", &[New("one\r\n"), Lines(2, 5)]);
    bench.writes("moved", &[Lines(5, 7), Lines(1, 4)]);
    let state = bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    assert_eq!((moved.kept.clone(), moved.kept.document().state.as_str(), moved.from.as_str()), (bench.kept(), state.as_str(), was.document().state.as_str()));
    assert!(moved.places.is_empty() && moved.strays.is_empty() && !moved.kept.has_left_out(), "{:?}", moved.places);
    for (path, now) in [
        ("a", "nought\none\n2 and a bit\nthree\nfive\nSIX\nseven\neight\n"),
        ("alone", "green\nblue\n"),
        ("ends", "1st\nmid\nlast\n"),
        ("crlf", "one\r\n2\r\n3\r\nfour\r\n5\r\n"),
        ("gone", ""),
        ("moved", "five\nsix\nseven\none\nTWO\nthree\nfour\n"),
    ] {
        assert_eq!(bench.text(&bench.draft(path)), now, "{path}");
        let version = bench.file(path).version.unwrap();
        let (own, newest) = (&older[path].1, bench.addresses(&version));
        let strange: Vec<String> = bench.addresses(&bench.draft(path)).into_iter().filter(|word| !own.contains(word) && !newest.contains(word)).collect();
        assert!(strange.is_empty(), "{path}: {strange:?}");
        // Whatever the project still has there is the project's.
        let kept = |text: &str| bench.text(&version).find(text).map(|at| newest[at..at + text.len()].to_vec());
        if path == "a" {
            let at = bench.text(&bench.draft(path)).find("SIX").unwrap();
            assert_eq!(Some(bench.addresses(&bench.draft(path))[at..at + 3].to_vec()), kept("SIX"));
        }
    }
    for path in ["alone", "gone"] {
        assert_eq!((bench.draft(path), bench.addresses(&bench.draft(path))), older[path], "{path} was altered by nobody else");
    }
    assert_ne!(bench.draft("a"), older["a"].0);
    assert_eq!(bench.addresses(&older["a"].0), older["a"].1, "the older draft stands as it was");
    let of = |path: &str| moved.files.iter().find(|file| file.path == path).map(|file| (file.is_altered, file.along, file.left_out));
    assert_eq!((of("a"), of("alone"), moved.files.len()), (Some((true, 4, 0)), Some((false, 0, 0)), 6));
    // The comparison of a draft by its own address is with the version that it is over now.
    assert_eq!(bench.rig.metadata(&bench.draft("a"))["base"].as_str(), bench.file("a").version.as_deref());

    // It is there; and the way back leads to all that was, by position and by address.
    assert!(matches!(bench.update(), Ok(Came::There(_))));
    let back = way_back(&bench.reader(), &bench.kept()).unwrap().expect("a way back");
    assert_eq!((back.as_of, back.at >= moved.before && back.at < back.as_of, back.state.as_str()), (moved.at.unwrap(), true, was.document().state.as_str()));
    let takes = takes_back(&bench.reader(), &bench.change, back.at).unwrap().expect("a move");
    assert!(takes.doubts.is_empty() && takes.state == was.document().state);
    // An edit closes it.
    bench.edits("alone", "blue", "grey");
    assert_eq!(way_back(&bench.reader(), &bench.kept()).unwrap(), Err(Closed::Edited));
}

/// Each run that met is left out by itself, the other edits of the file with it going
/// along. The file has the project's lines there, and the document tells the place by
/// addresses from which all three texts are read again, with the older draft written over.
#[test]
fn what_met_is_left_out_run_by_run_and_kept_by_addresses() {
    type Case<'c> = (&'c str, (&'c str, &'c str), Vec<Of<'c>>, [&'c str; 3], &'c str);
    let cases: Vec<Case<'_>> = vec![
        ("one line", ("two", "2"), vec![Lines(1, 1), New("TWO\n"), Lines(3, 7)], ["two\n", "2\n", "TWO\n"], "one\nTWO\nthree\nfour\nfive\nSIX\nseven\n"),
        ("side by side", ("two", "2"), vec![Lines(1, 2), New("THREE\n"), Lines(4, 7)], ["two\nthree\n", "2\nthree\n", "two\nTHREE\n"], "one\ntwo\nTHREE\nfour\nfive\nSIX\nseven\n"),
        ("put between", ("two", "2"), vec![Lines(1, 1), New("1.5\n"), Lines(2, 7)], ["two\n", "2\n", "1.5\ntwo\n"], "one\n1.5\ntwo\nthree\nfour\nfive\nSIX\nseven\n"),
        ("a line parted", ("two", "2"), vec![Lines(1, 1), New("t\nwo\n"), Lines(3, 7)], ["two\n", "2\n", "t\nwo\n"], "one\nt\nwo\nthree\nfour\nfive\nSIX\nseven\n"),
        ("two lines joined", ("one\ntwo\n", "one two\n"), vec![New("ONE\n"), Lines(2, 7)], ["one\ntwo\n", "one two\n", "ONE\ntwo\n"], "ONE\ntwo\nthree\nfour\nfive\nSIX\nseven\n"),
        ("typed again", ("two", "2"), vec![Lines(1, 1), New("two\n"), Lines(3, 7)], ["two\n", "2\n", "two\n"], "one\ntwo\nthree\nfour\nfive\nSIX\nseven\n"),
        ("taken out", ("two", "2"), vec![Lines(1, 1), Lines(3, 7)], ["two\n", "2\n", ""], "one\nthree\nfour\nfive\nSIX\nseven\n"),
        ("taken out here", ("two\n", ""), vec![Lines(1, 1), New("TWO\n"), Lines(3, 7)], ["two\n", "", "TWO\n"], "one\nTWO\nthree\nfour\nfive\nSIX\nseven\n"),
        ("alike", ("two", "2"), vec![Lines(1, 1), New("2\n"), Lines(3, 7)], ["two\n", "2\n", "2\n"], "one\n2\nthree\nfour\nfive\nSIX\nseven\n"),
        ("at the start", ("one", "1"), vec![New("nought\n"), Lines(1, 7)], ["one\n", "1\n", "nought\none\n"], "nought\none\ntwo\nthree\nfour\nfive\nSIX\nseven\n"),
    ];
    let paths: Vec<String> = (0..cases.len()).map(|k| format!("{k:02}")).collect();
    let mut bench = Bench::new(&paths.iter().map(|path| (path.as_str(), TEXT)).collect::<Vec<_>>());
    for (path, (_, (old, new), ..)) in paths.iter().zip(&cases) {
        bench.edits(path, old, new);
        bench.edits(path, "six", "SIX");
    }
    let (older, state): (Vec<String>, String) = (paths.iter().map(|path| bench.draft(path)).collect(), bench.kept().document().state.clone());
    for (path, (_, _, parts, ..)) in paths.iter().zip(&cases) {
        bench.writes(path, parts);
    }
    bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    let kept = bench.kept();
    assert_eq!((moved.places.len(), kept.document().places.len(), kept.has_left_out()), (cases.len(), cases.len(), true));
    bench.shows_again(&moved.places);
    // Whatever a draft holds by then: what it held is looked for.
    older.iter().for_each(|draft| bench.writes_over(draft));
    bench.shows_again(&moved.places);
    // And where that is out of reach, the change's lines alone have no number.
    (0..9).for_each(|_| older.iter().for_each(|draft| bench.writes_over(draft)));
    let unnumbered: Vec<Shown> = moved.places.iter().cloned().map(|mut shown| {
        shown.change.iter_mut().for_each(|row| row.number = None);
        shown
    }).collect();
    bench.shows_again(&unnumbered);
    for (k, (what, _, _, [before, change, project], now)) in cases.iter().enumerate() {
        let shown: &Shown = &moved.places[k];
        assert_eq!(shown.path, paths[k]);
        assert_eq!((says(&shown.before).as_str(), says(&shown.change).as_str(), says(&shown.project).as_str()), (*before, *change, *project), "{what}");
        assert_eq!((shown.is_equal, shown.edits, shown.place.kind), (change == project, 1, Kind::Met), "{what}");
        assert_eq!(bench.text(&bench.draft(&paths[k])), *now, "{what}");
        assert!(!now.contains("<<<") && !now.contains(">>>"));
        let place: &Place = &kept.document().places[k];
        assert_eq!(place, &shown.place);
        assert_eq!((place.state.as_str(), place.draft.as_str(), place.file.as_str(), place.copy), (state.as_str(), older[k].as_str(), bench.file(&paths[k]).document.as_str(), (1, 1)));
        assert_eq!([&place.before, &place.change, &place.project].map(|spans| bench.at_addresses(spans)), [before, change, project].map(|text| text.to_string()), "{what}, by the document alone");
        let line = |spans: &Option<Vec<StoredIspan>>| spans.as_ref().map(|spans| bench.at_addresses(spans));
        let above = if TEXT.starts_with(before) { None } else { Some("one\n".to_string()) };
        assert_eq!(line(&place.above), above, "{what}");
        assert!(line(&place.below).is_some_and(|below| TEXT.contains(&format!("{before}{below}"))), "{what}");
        let [act] = &shown.acts[..] else { panic!("{what}: {:?}", shown.acts) };
        assert_eq!((act.act.clone(), act.account.as_str(), act.only_took_out), (Some(Act::Commit), ACCOUNT, project.is_empty()), "{what}");
    }
    // It is not moved once more, nor counted as whole, and an edit leaves each place.
    let places = kept.document().places.clone();
    assert!(matches!(bench.update(), Err(NotMoved { why: Why::NotWhole(_), wrote: false })));
    bench.edits(&paths[0], "five", "5");
    assert_eq!(bench.kept().document().places, places);
    // An edit elsewhere in the file is none of the place, and one there is.
    assert_eq!(bench.again()[0].since, Since::AsLeft);
    bench.edits(&paths[0], "TWO", "2 of them");
    let again = bench.again();
    assert_eq!((&again[0].since, says(&again[0].now).as_str(), again[1..].iter().all(|again| again.since == Since::AsLeft)), (&Since::Edited, "2 of them\n", true));
    bench.edits(&paths[2], "one", "1");
    assert_eq!(bench.again()[2].since, Since::Beside);

    // One word settles the one file, by one write, and says what it was about.
    let (before, file) = (bench.head(), places[0].file.clone());
    let word = |at: u64| settle(bench.rig.board, &bench.rig.token, &bench.reader(), &bench.change, &file, at, How::Keep);
    let settled = word(before).expect("settled").expect("a place");
    assert_eq!((settled.left_out, bench.head(), bench.kept().document().places.as_slice()), (vec![places[0].clone()], settled.at, &places[1..]));
    assert_eq!((word(bench.head()), settled.is), (Ok(None), settled.was));
}

/// Two runs that one insertion joins are one place; a run whose surroundings stand twice in
/// the project's text is told with each place of them; and one of two equal copies is named
/// by its number.
#[test]
fn runs_that_reach_to_the_same_lines_are_one_place_and_copies_are_told() {
    let mut bench = Bench::new(&[("joined", TEXT), ("copied", TEXT), ("twins", TEXT)]);
    // A file that has the same lines twice, before the change is over it.
    bench.writes("twins", &[Lines(1, 4), Lines(1, 4)]);
    bench.state(statement::ACT_COMMIT, &[]);
    assert!(bench.moves().places.is_empty());
    bench.edits("joined", "two", "2");
    bench.edits("joined", "four", "4");
    bench.edits("copied", "two", "2");
    bench.edits("copied", "six", "6");
    bench.edits("twins", "four\none\ntwo\nthree", "four\none\nII\nthree");
    bench.writes("joined", &[Lines(1, 2), New("new\n"), Lines(4, 7)]);
    bench.writes("copied", &[Lines(1, 7), Lines(1, 3)]);
    bench.writes("twins", &[Lines(1, 8), New("more\n")]);
    bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    let [copied, joined, twins] = &moved.places[..] else { panic!("{:?}", moved.places) };
    assert_eq!((joined.edits, says(&joined.before), says(&joined.change), says(&joined.project)), (2, "two\nthree\nfour\n".to_string(), "2\nthree\n4\n".to_string(), "two\nnew\nfour\n".to_string()));
    assert_eq!((copied.place.kind, &copied.stands[..], copied.place.copy), (Kind::Twice, &[(2, 2), (9, 9)][..], (1, 1)));
    assert_eq!((twins.place.kind, &twins.stands[..], twins.place.copy), (Kind::Twice, &[(2, 2), (6, 6)][..], (2, 2)));
    assert_eq!(bench.text(&bench.draft("copied")), "one\ntwo\nthree\nfour\nfive\n6\nseven\none\ntwo\nthree\n");
    bench.shows_again(&moved.places);
    (0..10).for_each(|_| moved.places.iter().for_each(|shown| bench.writes_over(&shown.place.draft)));
    let again: Vec<Shown> = bench.again().into_iter().map(|again| again.shown.expect("shown")).collect();
    let told = |shown: &[Shown]| shown.iter().map(|shown| (shown.edits, says(&shown.before), says(&shown.change), says(&shown.project), shown.stands.clone(), shown.now_at)).collect::<Vec<_>>();
    assert_eq!(told(&again), told(&moved.places));
}

/// Each act since the older state that left other lines at the place is named, in order,
/// with what it was: one that only took lines out, and an undo that put them back. One that
/// altered another place of the file is not.
#[test]
fn each_act_that_altered_the_place_is_named_in_order() {
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    bench.writes("a", &[Lines(1, 1), Lines(3, 7)]);
    let taken_out = bench.state(statement::ACT_LANDING, &[]);
    bench.lands("a", &[Lines(1, 5), New("SEVEN\n")]);
    bench.writes("a", &[Lines(1, 1), New("two\n"), Lines(2, 6)]);
    let put_back = bench.state_of(json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_UNDO, "why": "it was needed"}), &[]);
    let unknown = {
        bench.writes("a", &[Lines(1, 1), New("TWO\n"), Lines(3, 7)]);
        bench.state("a_later_act", &[])
    };
    let moved = bench.moves();
    let [place] = &moved.places[..] else { panic!("{:?}", moved.places) };
    let acts: Vec<_> = place.acts.iter().map(|act| (act.state.as_str(), act.act.clone(), act.only_took_out)).collect();
    assert_eq!(acts, [(taken_out.as_str(), Some(Act::Landing), true), (put_back.as_str(), Some(Act::Undo), false), (unknown.as_str(), Some(Act::Other("a_later_act".to_string())), false)]);
    assert_eq!(says(&place.project), "TWO\n");
    bench.shows_again(&moved.places);
}

/// What this build cannot move it names, all of it at once, and nothing is written: a file
/// that is gone, one that is another at the same path, one that was renamed, and one that is
/// no text by now. A file that this change does not edit stops nothing.
#[test]
fn a_file_that_is_gone_or_renamed_or_no_text_stops_the_move_by_name() {
    let mut bench = Bench::new(&[("gone", "a\n"), ("other", "b\n"), ("named", "c\n"), ("binary", "d\n"), ("kept", TEXT), ("untouched", "e\n")]);
    for (path, old) in [("gone", "a"), ("other", "b"), ("named", "c"), ("binary", "d"), ("kept", "two")] {
        bench.edits(path, old, "new");
    }
    let of = |bench: &Bench, path: &str| bench.file(path).document;
    let documents = ["gone", "other", "named", "binary"].map(|path| of(&bench, path));
    // What the change does not edit is no matter.
    let link = bench.name("untouched-by-another-name", &of(&bench, "untouched"));
    bench.at("untouched").1 = link;
    bench.state(statement::ACT_COMMIT, &[]);
    assert!(bench.moves().places.is_empty());

    bench.files.retain(|(path, ..)| path != "gone" && path != "untouched");
    let (document, version) = bench.rig.file("another\n");
    let link = bench.name("other", &document);
    *bench.at("other") = ("other".to_string(), link, document.clone(), version);
    let link = bench.name("called/so", &documents[2]);
    bench.at("named").1 = link;
    bench.writes("binary", &[New("\0\u{1}\0\u{2}")]);
    bench.state(statement::ACT_COMMIT, &[]);
    let causes = bench.stops();
    let file = |k: usize| documents[k].clone();
    assert_eq!(causes[..3], [
        Cause::Gone { file: file(0), path: "gone".to_string(), another: None },
        Cause::Gone { file: file(1), path: "other".to_string(), another: Some(document) },
        Cause::Renamed { file: file(2), path: "named".to_string(), now: "called/so".to_string() },
    ]);
    assert!(matches!(&causes[3..], [Cause::NotLaid { path, why, .. }] if path == "binary" && why.contains("no text")), "{causes:?}");
}

/// A change of which a seal has landed is stopped, as the newest state and with another
/// made after it; one that another change's seal has landed in goes on. And so is one whose
/// project follows a git branch by now.
#[test]
fn a_change_that_has_landed_is_not_moved() {
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    // Its edition by hand, as a seal enters it: the title published from the staging draft.
    let title = bench.kept().document().title.clone();
    let staging = title.document().unwrap();
    let (edition, seal) = bench.rig.file("a seal\n");
    let (_, others) = bench.rig.file("another change's\n");
    let kept = bench.kept();
    let head = kept.document().values()[0].replace(r#""schema":1"#, r#""schema":2"#).replacen("}}", &format!(r#"}},"edition":"{edition}"}}"#), 1);
    bench.rig.plain(&frames::edit(&bench.change, &[frames::minted_atoms(1, 1, &[head])], bench.head(), None));
    assert_eq!((bench.kept().document().edition.as_deref(), staging.is_empty()), (Some(edition.as_str()), false));

    bench.writes("a", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    bench.state(statement::ACT_LANDING, &[&others]);
    bench.moves();
    bench.writes("a", &[Lines(1, 5), New("VI\n"), Lines(7, 7)]);
    let landed = bench.state(statement::ACT_LANDING, &[&seal]);
    let cause = [Cause::Landed { state: landed, seal }];
    assert_eq!(bench.stops(), cause);
    bench.lands("a", &[Lines(1, 5), New("6\n"), Lines(7, 7)]);
    assert_eq!(bench.stops(), cause);
    bench.state_of(json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_COMMIT, statement::COMMIT: COMMITS[0], statement::REF: "refs/heads/main"}), &[]);
    let causes = bench.stops();
    assert!(causes.len() == 2 && causes.contains(&Cause::Follows { branch: b"refs/heads/main".to_vec() }) && causes.contains(&cause[0]), "{causes:?}");
}

/// The draft that a move replaced, and the one that the way back left, let out nothing by
/// hand, words that were typed into either among it; and an edit there is told to be no part
/// of the change. A draft that somebody staged by hand from the same file goes as before.
#[test]
fn a_draft_that_a_move_left_behind_is_guarded_as_the_changes_own() {
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two\n", "");
    let (rig, board) = (&bench.rig, bench.rig.board);
    let by_hand = address_of(&rig.plain(&frames::stage(bench.file("a").version.as_deref().unwrap(), None)));
    let older = bench.draft("a");
    let links_to = |draft: &str| no_link_to(board, &bench.rig.token, ACCOUNT, &LinkEnds { homes: vec![addr(LISTING)], documents: vec![addr(draft)], places: Vec::new() });
    assert!(links_to(&older).is_err() && links_to(&by_hand).is_ok());
    let before = bench.head();
    let state = {
        bench.writes("a", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
        bench.state(statement::ACT_COMMIT, &[])
    };
    let moved = bench.moves();
    let newer = bench.draft("a");
    let rig = &bench.rig;
    let links_to = |draft: &str| no_link_to(board, &rig.token, ACCOUNT, &LinkEnds { homes: vec![addr(LISTING)], documents: vec![addr(draft)], places: Vec::new() });
    let now_in = |draft: &str| file_of_a_change(board, &rig.token, ACCOUNT, &addr(draft)).expect("known").map(|(of, _)| (of.change, of.now_in));
    let refused = |draft: &str| links_to(draft).unwrap_err().to_string();
    assert!(refused(&older).contains("no part of the change now") && refused(&older).contains(&format!("in {newer}")), "{}", refused(&older));
    assert!(links_to(&by_hand).is_ok() && links_to(&newer).is_err());
    assert_eq!((now_in(&older), now_in(&newer), now_in(&by_hand)), (Some((bench.change.clone(), Some(newer.clone()))), Some((bench.change.clone(), None)), None));
    no_version_by_hand(board, &rig.token, ACCOUNT, &addr(&bench.file("a").document)).expect("a file of the project is no change's page");

    // The way back, as `skep restore` writes it.
    let then = read(board, Some(&rig.token), &frames::doc_metadata(&[&bench.change]))["docs"][0]["own_count"].as_str().unwrap().parse::<u64>().unwrap();
    let past = skep_client::history::past(board, &rig.token, &addr(&bench.change), moved.before).expect("it is kept");
    assert_eq!((then, before < past.as_of), (2, true));
    skep_client::history::restore(board, &rig.token, &past).expect("restored");
    assert_ne!(bench.kept().document().state, state);
    assert_eq!(bench.draft("a"), older);
    assert!(refused(&newer).contains(&format!("in {older}")) && links_to(&by_hand).is_ok(), "{}", refused(&newer));
    assert_eq!((now_in(&newer), now_in(&older)), (Some((bench.change.clone(), Some(older.clone()))), Some((bench.change.clone(), None))));
    // Moved again, all three are known.
    bench.moves();
    for draft in [&older, &newer, &bench.draft("a")] {
        assert!(links_to(draft).is_err(), "{draft}");
    }
    // Where the file is made again from the state, by the maker's word on a draft that was
    // written in, each of them stays guarded.
    let (now, version) = (bench.draft("a"), bench.file("a").version.unwrap());
    rig.plain(&frames::edit(&now, &[frames::minted(1, 0, "x")], bench.head(), None));
    let settled = settle(board, &rig.token, &bench.reader(), &bench.change, &bench.file("a").document, bench.head(), How::Anew { state: &bench.kept().document().state, version: &version }).expect("settled").expect("a file in doubt");
    assert_eq!((bench.draft("a"), bench.text(&bench.draft("a")), bench.addresses(&bench.draft("a"))), (settled.is.draft.clone(), bench.text(&version), bench.addresses(&version)));
    for draft in [&older, &newer, &now] {
        assert!(refused(draft).contains(&format!("in {}", settled.is.draft)), "{draft}");
    }
    assert!(links_to(&by_hand).is_ok());
    // One that a move had only made as it was stopped shows the file as the change has it.
    let stopped = address_of(&rig.plain(&frames::stage(&bench.draft("a"), None)));
    assert!(links_to(&stopped).is_err());
}

/// A change of many files, half of them altered by the project, is moved whole by one write
/// of its document, behind two for each new draft.
#[test]
fn a_change_of_many_files_is_moved_by_one_write() {
    let paths: Vec<String> = (0..24).map(|k| format!("f{k:03}")).collect();
    let mut bench = Bench::new(&paths.iter().map(|path| (path.as_str(), "one\ntwo\nthree\nfour\n")).collect::<Vec<_>>());
    for path in &paths {
        bench.edits(path, "two", "2");
    }
    for path in paths.iter().step_by(2) {
        bench.writes(path, &[Lines(1, 3), New("FOUR\n")]);
    }
    bench.state(statement::ACT_COMMIT, &[]);
    let before = bench.head();
    let moved = bench.moves();
    let query = ChangesQuery { since: before, under: Some(ACCOUNT), drafts: true, limit: None };
    let ChangesAnswer::Page(page) = bench.rig.board.changes(Some(&bench.rig.token), &query).expect("the feed") else { panic!("no page") };
    let of = |op: &str| page.changes.iter().filter(|row| row["op"] == op).count();
    assert_eq!((of("stage"), of("set_arrangement"), of("edit"), page.changes.len()), (12, 12, 1, 25), "{:?}", page.changes);
    assert_eq!((moved.files.len(), moved.places.len()), (24, 0));
    for (k, path) in paths.iter().enumerate() {
        assert_eq!(bench.text(&bench.draft(path)), if k % 2 == 0 { "one\n2\nthree\nFOUR\n" } else { "one\n2\nthree\nfour\n" });
    }
}
