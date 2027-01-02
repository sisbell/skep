//! Landings that the running board takes, read by `skep_client::verify`, and the same
//! over boards that lie.
//!
//! [`Ground`] is a project of a few files, brought in by hand as an import would, and the
//! hand that lands in it. [`Ground::lands`] seals a change as its maker would, composes one
//! landing of it, signs that and sends it. The signed bytes are composed here from the
//! request alone, and never from what stands, so the reader is held to a second program.
//! The statement of each record is spelled here too, by [`Spells`].
//!
//! `whole` has what one landing wrote read by its own address, and the table of boards that
//! lie about it; `line` has files, states and seals held to the records; `cost` counts the
//! requests.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use sha2::{Digest, Sha256};
use skep_client::board::frames::T_SEALED_FOR;
use skep_client::change::sealed;
use skep_client::change::sealed::says::{Counted, Edited, File as SealedFile, Form, Part, Place as At, Says};
use skep_client::tree::read::Reader as Trees;
use skep_client::verify::word::{FileDiffers, Landing as Covered, LandingUnfit, NotDeterminable, RecordFault, WhyUnfit};
use skep_identity::{entry_body_land, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion};

use super::lies::{both, in_answers, link, meta, row, values, Told};
use super::*;

mod cost;
mod line;
mod whole;

const T_READ_WITH: &str = "1.1.0.1.0.1.0.3.71";
const T_FIXES: &str = "1.1.0.1.0.1.0.3.63.1";

/// The files of the project that most tests land in.
const FILES: [(&str, &str, bool); 4] = [("a.txt", "alpha\nbeta\n", false), ("run.sh", "#!/bin/sh\n", true), ("still.txt", "as it was\n", false), ("sub/b.txt", "beneath\n", false)];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sum(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// A file of the project as it stands now.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stands {
    document: String,
    version: String,
    text: String,
    name: String,
    runs: Option<String>,
}

/// What one landing does.
#[derive(Clone, Default)]
struct Change {
    /// Each path that it alters, with the new text; `None` takes the file out.
    files: Vec<(&'static str, Option<&'static str>)>,
    /// What else it does to the new state, and its record does not say: what each path
    /// names there, by the files as they stand.
    unsaid: Option<fn(&mut BTreeMap<String, Stands>)>,
    /// What the record says otherwise than what was done.
    says: Option<fn(&mut Spells)>,
    /// The bytes of the record's statement, in the place of what [`Spells`] gives.
    statement: Option<fn(String) -> String>,
    /// A word of the change's summary, by which two seals of the same files differ.
    summary: &'static str,
    /// A second link to what was sealed: to the seal of an earlier change.
    second_seal: Option<String>,
}

/// The members of a landing's statement, spelled by this test.
#[derive(Debug, Clone)]
struct Spells {
    schema: u64,
    base: String,
    base_statement: Option<String>,
    base_held: &'static str,
    read: String,
    read_at: u64,
    /// Each as its path, whether it may be run with its SHA-256, and `beneath`.
    files: Vec<(String, Option<(bool, String)>, &'static str)>,
}

impl Spells {
    fn text(&self) -> String {
        let files: Vec<String> = self
            .files
            .iter()
            .map(|(path, now, beneath)| match now {
                Some((runs, hash)) => format!(r#"{{"path":"{path}","executable":{runs},"sha256":"{hash}","beneath":"{beneath}"}}"#),
                None => format!(r#"{{"path":"{path}","taken_out":true,"beneath":"{beneath}"}}"#),
            })
            .collect();
        let hash = self.base_statement.as_ref().map_or("null".to_string(), |hash| format!("\"{hash}\""));
        format!(
            r#"{{"type":"snapshot","act":"landing","schema":{},"base":"{}","base_statement_sha256":{hash},"base_held":"{}","read":"{}","read_at":{},"files":[{}],"exclude":[],"per_byte":[],"per_file_cap":1048576,"ran":"nothing","by":"a test"}}"#,
            self.schema,
            self.base,
            self.base_held,
            self.read,
            self.read_at,
            files.join(",")
        )
    }
}

/// A state that stands, with what the next landing goes by.
#[derive(Debug, Clone)]
struct Made {
    state: String,
    at: u64,
    statement: Option<String>,
    files: BTreeMap<String, Stands>,
    /// Everything that the landing wrote, by its own address; none of an import.
    wrote: Vec<String>,
    record: String,
    /// The link to what was sealed, and the seal.
    sealed: Option<(String, String)>,
    /// Where each version's new words come from: its start and how many.
    quoted: BTreeMap<String, (String, u64)>,
}

/// A landing that was composed and not sent.
struct Composed {
    frame: Value,
    body: EntryBody,
    statement: String,
    after: BTreeMap<String, Stands>,
    /// The versions that it makes, each with its document.
    made: BTreeMap<String, String>,
    quoted: BTreeMap<String, (String, u64)>,
    seal: String,
}

struct Ground {
    rig: Rig,
    tree: String,
    /// A document of links that stood before.
    links: String,
    first: Made,
}

/// A name of a link's end, as the request gives it and as it is signed.
#[derive(Debug, Clone)]
enum Names {
    Address(String),
    Record,
    Links,
    Version(String),
    Link(usize),
    /// Words of the record, by their first position and how many.
    Words(u64, u64),
}

struct Writes {
    home: Option<String>,
    from: Vec<Names>,
    to: Vec<Names>,
    ty: &'static str,
    replaces: Option<String>,
}

impl Ground {
    /// A project with `a.txt`, `run.sh` that may be run, `still.txt` and, in a folder of its
    /// own, `sub/b.txt`, whose names stand in two pieces.
    fn new() -> Ground {
        Ground::over(Rig::new())
    }

    fn over(rig: Rig) -> Ground {
        Ground::of_files(rig, &FILES)
    }

    /// A project of `files`, each with its path, its text and whether it may be run.
    fn of_files(rig: Rig, files: &[(&str, &str, bool)]) -> Ground {
        let (tree, links, first) = Ground::brought_in(&rig, files);
        Ground { rig, tree, links, first }
    }

    /// The same hand on the same board, in another project of the same files.
    fn anew(&mut self) {
        (self.tree, self.links, self.first) = Ground::brought_in(&self.rig, &FILES);
    }

    fn brought_in(rig: &Rig, texts: &[(&str, &str, bool)]) -> (String, String, Made) {
        let links = rig.document();
        let tree = rig.document();
        rig.designate(&tree);
        let names: String = texts.iter().map(|(path, ..)| format!("{path}\n")).collect();
        let statement = json!({"type": "snapshot", "act": "first_import", "base": null, "exclude": [], "per_byte": [], "per_file_cap": 1_048_576});
        let said = Said { record: rig.record(&statement, &names), text: names };
        let mut files = BTreeMap::new();
        for &(path, text, runs) in texts {
            let (document, version) = rig.file(text);
            let name = rig.name(meta::path(&tree, &[said.at(path)], &document, None));
            let runs = runs.then(|| rig.name(meta::executable(&tree, &document, None)));
            files.insert(path.to_string(), Stands { document, version, text: text.to_string(), name, runs });
        }
        let named = |within: &dyn Fn(&str) -> bool| -> Vec<String> { files.iter().filter(|(path, _)| within(path)).flat_map(|(_, file): (_, &Stands)| [Some(file.version.clone()), Some(file.name.clone()), file.runs.clone()]).flatten().collect() };
        let inside = named(&|path| path.starts_with("sub/"));
        let inside = rig.names(&tree, &[], &inside.iter().map(String::as_str).collect::<Vec<_>>(), T_PIECE, None);
        let mut top = named(&|path| !path.starts_with("sub/"));
        top.push(inside);
        let piece = rig.names(&tree, &[], &top.iter().map(String::as_str).collect::<Vec<_>>(), T_PIECE, None);
        let state = rig.names(&tree, &[said.whole()], &[&piece], T_SNAPSHOT, None);
        let at = rig.link(&state).at.unwrap();
        let first = Made { state, at, statement: Some(statement.to_string()), files, wrote: Vec::new(), record: said.record, sealed: None, quoted: BTreeMap::new() };
        (tree, links, first)
    }

    /// Hands `change` in over `before`, and returns the seal, where its new words of each
    /// file begin, and its digest.
    fn seals(&self, before: &Made, change: &Change) -> (String, BTreeMap<String, u64>, String) {
        let rig = &self.rig;
        let (title, summary) = ("t", if change.summary.is_empty() { "s" } else { change.summary });
        let mut page = format!("{title}{summary}");
        let mut begin = BTreeMap::new();
        let mut files = Vec::new();
        for (path, text) in &change.files {
            let (stands, Some(text)) = (&before.files[*path], text) else { continue };
            let at = 2 + page.len() as u64;
            page += text;
            begin.insert(path.to_string(), at);
            let parts = if text.is_empty() { Vec::new() } else { vec![Part::New(At { at, width: text.len() as u64 })] };
            files.push(SealedFile::Edited(Edited { sha256: None, path: path.to_string(), file: stands.document.clone(), version: stands.version.clone(), executable: stands.runs.is_some(), lines: Counted { come: 1, go: 1, moved: 0, is_exact: true, moves: Vec::new() }, parts }));
        }
        let says = Says { form: Form::First, exclude: Vec::new(), per_byte: Vec::new(), maker: rig.account.clone(), state: before.state.clone(), read_at: before.at, title: At { at: 2, width: 1 }, summary: At { at: 3, width: summary.len() as u64 }, files, by: "a test".to_string() };
        let edition = rig.document();
        let seal = rig.version(&edition, None, None, &[Run::New { atom: Some(&says.value()), text: &page }]);
        let mut trees = Trees::new(rig.board, None);
        let read = sealed::read(&trees, &seal).expect("the seal").expect("a seal");
        let (_, look) = sealed::look(&mut trees, &read).expect("the files").expect("they lie over the state");
        (seal, begin, look.digest)
    }

    /// What the record of `change` over `before` says, where nobody has it say otherwise.
    fn spells(&self, before: &Made, change: &Change, read: &str) -> Spells {
        let mut files: Vec<_> = change
            .files
            .iter()
            .map(|(path, text)| {
                let runs = before.files[*path].runs.is_some();
                (path.to_string(), text.map(|text| (runs, sum(text.as_bytes()))), "signed")
            })
            .collect();
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Spells { schema: 1, base: before.state.clone(), base_statement: before.statement.as_ref().map(|text| sum(text.as_bytes())), base_held: "kept", read: read.to_string(), read_at: before.at, files }
    }

    /// Hands `change` in and lands it over `before`.
    fn lands(&self, before: &Made, change: &Change) -> Made {
        let sealed = self.seals(before, change);
        self.lands_sealed(before, change, &sealed)
    }

    /// Composes the landing of `change`, which was handed in as `sealed` says, over `before`.
    ///
    /// The first landing of a project makes the lander's document of links too.
    fn composes(&self, before: &Made, change: &Change, (seal, begin, digest): &(String, BTreeMap<String, u64>, String)) -> Composed {
        let rig = &self.rig;
        let mut says = self.spells(before, change, digest);
        if let Some(alter) = change.says {
            alter(&mut says);
        }
        let statement = change.statement.map_or_else(|| says.text(), |alter| alter(says.text()));
        let words = "landed: why";
        let draft = mint(rig.board, &rig.bare, &rig.account, false);
        rig.type_in(&draft, Some(&statement), words);
        let record: Vec<&[u8]> = std::iter::once(statement.as_bytes()).chain(words.as_bytes().chunks(1)).collect();

        // The files as they will stand, each alteration a version whole of new words.
        let edition = skep_client::address::document_of(seal).unwrap();
        let altered: Vec<(&str, &str)> = change.files.iter().filter_map(|(path, text)| Some((*path, (*text)?))).collect();
        let mut after = before.files.clone();
        change.files.iter().filter(|(_, text)| text.is_none()).for_each(|(path, _)| drop(after.remove(*path)));
        let next = |stands: &Stands| {
            let (document, number) = stands.version.rsplit_once('.').unwrap();
            format!("{document}.{}", number.parse::<u64>().unwrap() + 1)
        };
        for (path, text) in &altered {
            let stands = after.get_mut(*path).unwrap();
            (stands.version, stands.text) = (next(stands), text.to_string());
        }
        let made: BTreeMap<String, String> = altered.iter().map(|(path, _)| (after[*path].version.clone(), after[*path].document.clone())).collect();
        if let Some(unsaid) = change.unsaid {
            unsaid(&mut after);
        }

        let makes_links = before.wrote.is_empty();
        let own = |first, width| vec![Names::Words(first, width)];
        let in_links = if makes_links { None } else { Some(self.links.clone()) };
        let link = |home: Option<String>, from: Vec<Names>, to: Vec<Names>, ty: &'static str| Writes { home, from, to, ty, replaces: None };
        let named = after.values().flat_map(|file| {
            let version = match made.get(&file.version) {
                Some(document) => Names::Version(document.clone()),
                None => Names::Address(file.version.clone()),
            };
            [Some(version), Some(Names::Address(file.name.clone())), file.runs.clone().map(Names::Address)].into_iter().flatten()
        });
        let named: Vec<Names> = named.collect();
        let mut writes = Vec::new();
        if makes_links {
            writes.push(link(None, vec![Names::Address(self.tree.clone())], vec![Names::Links], T_READ_WITH));
        }
        let piece = writes.len();
        writes.push(link(Some(self.tree.clone()), Vec::new(), named, T_PIECE));
        writes.push(Writes { replaces: Some(before.state.clone()), ..link(Some(self.tree.clone()), own(1, 1 + words.len() as u64), vec![Names::Link(piece)], T_SNAPSHOT) });
        let snapshot = writes.len() - 1;
        writes.push(link(in_links.clone(), own(1, 1), vec![Names::Address(seal.clone())], T_SEALED_FOR));
        // The last link of the project is named by the last of the links' document, and that
        // one by nothing.
        writes.push(link(Some(self.tree.clone()), own(2, 1), vec![Names::Address(self.links.clone())], T_FIXES));
        let last = writes.len() - 1;
        writes.push(link(in_links, own(2, 6), vec![Names::Record, Names::Link(last)], T_FIXES));
        if let Some(other) = &change.second_seal {
            // No board takes it: whoever serves it has to lie (see `whole`).
            writes.push(link(Some(self.tree.clone()), own(1, 1), vec![Names::Address(other.clone())], T_SEALED_FOR));
        }

        // The request: the record, the document of links, the versions, and the links.
        let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": [frames::shot_ispan(&draft, &format!("{draft}.0.1.1"), record.len() as u64)]})];
        if makes_links {
            parts.push(json!({"make": "links_document"}));
        }
        let (mut places, mut quoted) = (BTreeMap::new(), BTreeMap::new());
        let mut versions = Vec::new();
        for (path, text) in &altered {
            let stands = &before.files[*path];
            let (start, width, extent) = (format!("{edition}.0.1.{}", begin[*path]), text.len() as u64, stands.text.len() as u64);
            places.insert(stands.document.clone(), parts.len());
            quoted.insert(next(stands), (start.clone(), width));
            let (ispans, count) = if text.is_empty() { (Vec::new(), "0") } else { (vec![frames::shot_ispan(&edition, &start, width)], "1") };
            parts.push(json!({"make": "version", "doc": stands.document, "base": stands.version, "base_extent": extent.to_string(), "stretches": [{"start": "1", "width": extent.to_string(), "count": count}], "ispans": ispans}));
            versions.push((addr(&stands.document), addr(&stands.version), extent, addr(&start), width));
        }
        let before_links = parts.len();
        let end = |names: &[Names]| {
            if let [Names::Words(first, width)] = names {
                return json!({"words": {"part": 0, "spans": [{"ordinal": first.to_string(), "width": width.to_string()}]}});
            }
            let one = |name: &Names| match name {
                Names::Address(address) => json!(address),
                Names::Record => json!({"part": 0}),
                Names::Links => json!({"part": 1}),
                Names::Version(document) => json!({"part": places[document]}),
                Names::Link(at) => json!({"part": before_links + at}),
                Names::Words(..) => unreachable!("words stand alone"),
            };
            json!({"addrs": names.iter().map(one).collect::<Vec<_>>()})
        };
        for write in &writes {
            let mut part = json!({"make": "link", "home": write.home.as_ref().map_or(json!({"part": 1}), |home| json!(home)), "from": end(&write.from), "to": end(&write.to), "ty": {"addrs": [write.ty]}});
            if let Some(replaces) = &write.replaces {
                part["replaces"] = json!(replaces);
            }
            parts.push(part);
        }

        // What is signed of it, by the places of its request.
        let home_of = |write: &Writes| write.home.as_ref().map_or(LinkHome::Made(2), |home| LinkHome::Standing(addr(home)));
        let number = |at: usize| writes[..=at].iter().filter(|write| write.home == writes[at].home).count() as u64;
        let spans: Vec<Vec<Span>> = writes.iter().map(|write| write.from.iter().chain(&write.to).map(|name| if let Names::Address(address) = name { unit_span(&addr(address)) } else { unit_span(&addr(&self.tree)) }).chain([unit_span(&addr(write.ty))]).collect()).collect();
        let signed = |at: usize, offset: usize, names: &[Names]| -> Vec<LandedEnd<'_>> {
            let one = |(index, name): (usize, &Names)| match name {
                Names::Address(_) => LandedEnd::Span(&spans[at][offset + index]),
                Names::Record => LandedEnd::FirstVersion(1),
                Names::Links => LandedEnd::Document(2),
                Names::Version(document) => LandedEnd::NextVersion(addr(document)),
                Names::Link(other) => LandedEnd::Link { home: home_of(&writes[*other]), number: number(*other) },
                Names::Words(ordinal, width) => LandedEnd::Words { document: 1, ordinal: *ordinal, width: *width },
            };
            names.iter().enumerate().map(one).collect()
        };
        let tree = addr(&self.tree);
        let mut documents = vec![MadeDocument { first_version: Some(record.iter().map(|value| ShotSegmentPiece::Value(value)).collect()) }];
        if makes_links {
            documents.push(MadeDocument { first_version: None });
        }
        let landing = Landing {
            tree: &tree,
            account: addr(&rig.account),
            documents,
            versions: versions
                .iter()
                .map(|(file, base, extent, start, width)| {
                    let window = NonZeroU64::new(*width).map(|width| ShotSegmentPiece::Window { start, width });
                    NextVersion { file: file.clone(), base: ShotBase { member: base, extent: *extent }, pieces: window.into_iter().chain([ShotSegmentPiece::Stretch { start: 1, width: *extent }]).collect() }
                })
                .collect(),
            links: writes
                .iter()
                .enumerate()
                .map(|(at, write)| LandedLink { home: home_of(write), ty: vec![LandedEnd::Span(spans[at].last().unwrap())], from: signed(at, 0, &write.from), to: signed(at, write.from.len(), &write.to), replaces: write.replaces.as_ref().map(|state| addr(state)) })
                .collect(),
        };
        let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
        assert_eq!(snapshot, piece + 1);
        Composed { frame: json!({"op": "land", "tree": self.tree, "parts": parts}), body, statement, after, made, quoted, seal: seal.clone() }
    }

    /// Lands `change`, which was handed in as `sealed` says, over `before`.
    fn lands_sealed(&self, before: &Made, change: &Change, sealed: &(String, BTreeMap<String, u64>, String)) -> Made {
        let rig = &self.rig;
        let Composed { frame, body, statement, after, made, quoted, seal } = self.composes(before, change, sealed);
        let answer = rig.signed(frame, &self.tree, &body);
        let (state, at) = (address_of(&answer), answer["at"].as_u64().expect("a position"));

        // Where each thing came to stand, as anybody finds it.
        let docs: Vec<String> = sweep::rows(rig.board, None).into_iter().find(|row| row["at"] == at).unwrap()["docs"].as_array().unwrap().iter().map(|one| one.as_str().unwrap().to_string()).collect();
        let is_version = |one: &&String| skep_client::address::document_of(one).as_ref() != Some(one);
        let record = docs.iter().filter(is_version).filter_map(|one| skep_client::address::document_of(one)).find(|document| !before.files.values().any(|file| file.document == *document)).expect("the record");
        let made_links = docs.iter().find(|one| !is_version(one) && rig.metadata(one)["at"] == at && **one != record).cloned();
        let wrote_in = |home: &str| sweep::links_at(rig.board, None, home, at);
        let homes: Vec<String> = [Some(self.tree.clone()), Some(self.links.clone()), made_links.clone()].into_iter().flatten().collect();
        let mut wrote: Vec<String> = homes.iter().flat_map(|home| wrote_in(home)).collect();
        let seal_link = wrote.iter().find(|one| rig.link(one).typed_exactly(T_SEALED_FOR)).unwrap().clone();
        wrote.extend(made.keys().cloned().chain([record.clone(), format!("{record}.1")]).chain(made_links));
        Made { state, at, statement: Some(statement), files: after, wrote, record, sealed: Some((seal_link, seal)), quoted }
    }

    fn guest(&self) -> Reader<'static> {
        Reader::new(self.rig.board, None)
    }
}

/// A change of `files`, each with its new text.
fn of(files: &[(&'static str, Option<&'static str>)]) -> Change {
    Change { files: files.to_vec(), ..Change::default() }
}

#[track_caller]
fn landing_of(judged: &Judged) -> std::sync::Arc<Covered> {
    let Covers::Landing { landing, .. } = &signed(judged).covers else { panic!("{judged:?}") };
    landing.clone()
}

#[track_caller]
fn unfit(judged: &Judged) -> &LandingUnfit {
    let Word::Unsigned(WhatWasThere::OverALanding(unfit)) = &judged.word else { panic!("{judged:?}") };
    unfit
}

#[track_caller]
fn why(told: &Word) -> &Met {
    let Word::NotDeterminable(NotDeterminable { met, .. }) = told else { panic!("{told:?}") };
    met
}

fn no_lie() -> Told {
    Box::new(|_, _, _| {})
}
