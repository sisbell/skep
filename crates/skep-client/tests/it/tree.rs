//! A file tree made by hand on the real daemon, for `skep_client::tree` to
//! read: a claimed permissive board on which raw frames write what an import
//! would, in an import's order — a record with its statement and the words
//! its links name, the files with their first versions, their name links in
//! the forms of `skep_client::meta`, the pieces, and the snapshots, each
//! naming the one before it.
//!
//! The library's own import makes a private tree of one state, and no
//! published one; so what a reader must read beside that, the versions, the
//! chain of states and the links nobody's writer would make, is written here by
//! hand. `import` drives the import itself, and `export` writes both kinds of tree
//! out. [`Rig`] sends one signed write of
//! each kind; [`Project`] is the tree most tests read: three states of one
//! folder, a file renamed and renamed back among them. `reading` reads it back.
//! The test below holds what a reader rests on: that the board stores a name
//! link's ends as the form wrote them, and takes the signature made over the
//! form's body.

use std::io::Cursor;

use serde_json::{json, Value};
use skep_address::{Address, Nat, Span, Tumbler};
use skep_cell::Cell;
use skep_client::address::parse_address;
use skep_client::board::frames::{self, T_PIECE, T_SNAPSHOT, T_TREE_DESIGNATION};
use skep_client::board::{acked_addr, link_value, Answer, Board, LinkValue, Token};
use skep_client::ceremony::handshake::Session;
use skep_client::leak_gate::{look, File, Matter};
use skep_client::media::upload::Sender;
use skep_client::meta::{self, Form};
use skep_client::publication::StoredIspan;
use skep_client::sign::{sig_hex, Signer};
use skep_client::tree::statement;
use skep_identity::{entry_body_empty, entry_body_insert, entry_body_make_link, entry_body_make_link_replacing, entry_body_publish, entry_frame, unit_span, ContentFreeOp, DocTerm, EntryBody, EntrySlot, LinkSlots, ShotBase, ShotSegmentPiece};
use skep_signature::HybridSigner;
use skepd::Skepd;
use tempfile::TempDir;

use crate::common::{claimed_and_signed_in, mint, sole, typed_at, NO_KEYS};

pub(crate) mod by_hand;
mod changing;
mod export;
mod import;
mod judging;
mod reading;
pub(crate) mod signed;
mod updating;

const ACCOUNT: &str = "1.0.1";
const LISTING: &str = "1.0.1.0.1";
/// The commits the three states of a [`Project`] came from.
const COMMITS: [&str; 3] = ["1f0c0a5b9d3e4c7a8b6f2d1e0c9b8a7f6e5d4c3b", "1f0c77a01b2c3d4e5f60718293a4b5c6d7e8f901", "9e8d7c6b5a49382716f5e4d3c2b1a09f8e7d6c5b"];

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// `width` of `document`'s own words from the one minted `first`.
fn words(document: &str, first: u64, width: u64) -> StoredIspan {
    StoredIspan { chain: format!("{document}.0.1"), first, width }
}

/// The span a board stores for `words`.
fn stored(words: &StoredIspan) -> Span {
    let numbers: Vec<Nat> = format!("{}.{}", words.chain, words.first).split('.').map(|n| Nat::from(n.parse::<u64>().unwrap())).collect();
    let width: Vec<Nat> = std::iter::repeat_n(Nat::from(0u32), numbers.len() - 1).chain([Nat::from(words.width)]).collect();
    Span::new(Tumbler::new(numbers).unwrap(), Tumbler::new(width).unwrap()).unwrap()
}

/// The slots of a stored link as addresses and counts, for a comparison.
fn slots(link: &LinkValue) -> [Vec<(String, u64)>; 3] {
    [&link.from, &link.to, &link.ty].map(|slot| slot.iter().map(|span| (span.start.clone(), span.count().expect("one count"))).collect())
}

fn read(board: &Board, token: Option<&Token>, frame: &Value) -> Value {
    let Answer::Document(v) = board.op(token, frame).expect("the read") else { panic!("closed") };
    assert_ne!(v["resp"].as_str(), Some("rejected"), "{v}");
    v
}

/// One run of a version: words newly written through a draft, the first of
/// them one value of many bytes where there is one, or the document's own
/// words placed again.
enum Run<'r> {
    New { atom: Option<&'r str>, text: &'r str },
    Own { first: u64, values: &'r [&'r [u8]] },
}

/// A claimed board and the owner's hand on it. The session closes first, then
/// the daemon stops, and the directory goes last.
struct Rig {
    session: Session<'static>,
    token: Token,
    bare: Token,
    signer: HybridSigner,
    board: &'static Board,
    /// The account that writes: the owner's, or that of one of their agents.
    account: String,
    _daemon: Option<Skepd>,
    dir: TempDir,
}

impl Rig {
    fn new() -> Rig {
        let (dir, daemon, board, signer, session, token, bare) = claimed_and_signed_in(1);
        Rig { session, token, bare, signer, board, account: ACCOUNT.to_string(), _daemon: Some(daemon), dir }
    }

    /// Sends `frame` signed over `body`, a write into the document `doc`.
    fn signed(&self, mut frame: Value, doc: &str, body: &EntryBody) -> Value {
        let term = self.board.board_term().expect("the term").expect("H.1 stands");
        let alg = Signer::public_key(&self.signer).alg();
        let bytes = entry_frame(alg, term, &addr(&self.account), DocTerm::One(&addr(doc)), body);
        frame["attest"] = json!({"alg": alg, "sig": sig_hex(&Signer::sign(&self.signer, &bytes))});
        acked(self.session.op(&frame))
    }

    /// Sends `frame` from the owner's bare session: a write of private things.
    fn plain(&self, frame: &Value) -> Value {
        acked(self.board.op(Some(&self.bare), frame))
    }

    fn metadata(&self, address: &str) -> Value {
        sole(&read(self.board, Some(&self.token), &frames::doc_metadata(&[address])))
    }

    fn link(&self, address: &str) -> LinkValue {
        link_value(&sole(&read(self.board, Some(&self.token), &frames::read_link(&[address])))).flatten().expect("a link")
    }

    /// Publishes a document that holds nothing yet.
    fn document(&self) -> String {
        let frame = json!({"op": "create_new_document", "account": self.account, "published": true});
        address_of(&self.signed(frame, &self.account, &entry_body_empty(ContentFreeOp::CreateNewDocument)))
    }

    /// Publishes a version of `doc`: `runs` its whole arrangement, or, with
    /// `change`, what replaces that many positions of the base from that one.
    fn version(&self, doc: &str, base: Option<(&str, u64)>, change: Option<(u64, u64)>, runs: &[Run<'_>]) -> String {
        self.version_with(doc, base, change, runs, &[])
    }

    /// Publishes a version as [`Rig::version`] does, `files` the stored files
    /// that the new cells among its runs name.
    fn version_with(&self, doc: &str, base: Option<(&str, u64)>, change: Option<(u64, u64)>, runs: &[Run<'_>], files: &[File<'_>]) -> String {
        let (mut ispans, mut values, mut draft): (Vec<Value>, Vec<Vec<u8>>, Option<String>) = Default::default();
        let mut new: Vec<Vec<u8>> = Vec::new();
        for run in runs {
            match run {
                Run::New { atom, text } => {
                    let staged = mint(self.board, &self.bare, &self.account, false);
                    self.type_in(&staged, *atom, text);
                    let count = atom.iter().len() + text.len();
                    let image = read(self.board, Some(&self.bare), &frames::image(&staged, 1, count as u64));
                    ispans.extend(image["ispans"].as_array().unwrap().iter().map(|run| frames::shot_ispan(&staged, run["i_start"].as_str().unwrap(), run["width"].as_str().unwrap().parse().unwrap())));
                    new.extend(atom.iter().map(|atom| atom.as_bytes().to_vec()));
                    new.extend(text.bytes().map(|b| vec![b]));
                    values.extend(new.iter().cloned());
                    assert!(draft.replace(staged).is_none(), "one draft a version");
                }
                Run::Own { first, values: own } => {
                    ispans.push(frames::shot_ispan(doc, &format!("{doc}.0.1.{first}"), own.len() as u64));
                    values.extend(own.iter().map(|value| value.to_vec()));
                }
            }
        }
        let member = base.map(|(member, _)| addr(member));
        let shot_base = member.as_ref().zip(base).map(|(member, (_, extent))| ShotBase { member, extent });
        let change_piece = change.map(|(start, width)| ShotSegmentPiece::Stretch { start, width });
        let body = entry_body_publish(values.iter().map(|value| ShotSegmentPiece::Value(value)).chain(change_piece), shot_base);
        let stretches: Vec<(u64, u64, usize)> = change.iter().map(|(start, width)| (*start, *width, ispans.len())).collect();
        let words = || new.iter().map(Vec::as_slice);
        let answer = look(Matter::of_values("a version", words(), &NO_KEYS).with_files(files)).expect("no secret in it");
        let judged = answer.over_values(words(), ispans).expect("the words looked through");
        let members = frames::PublishMembers { doc: Some(doc), base, stretches: &stretches, draft: draft.as_deref(), ..frames::PublishMembers::default() };
        let frame = frames::publication(&frames::PublishFrame { judged: &judged, members, attest: None, id: None });
        address_of(&self.signed(frame, doc, &body))
    }

    /// Types an atom and then a text at the start of a draft that is empty.
    fn type_in(&self, draft: &str, atom: Option<&str>, text: &str) {
        if let Some(atom) = atom {
            self.plain(&frames::insert_plain_atom(draft, 1, atom, typed_at(self.board, &self.bare, draft), None));
        }
        if !text.is_empty() {
            self.plain(&frames::insert_text(draft, 1 + atom.iter().len() as u64, text, typed_at(self.board, &self.bare, draft), None));
        }
    }

    /// Publishes a file whose first version holds `text`, and returns the
    /// document and the version.
    fn file(&self, text: &str) -> (String, String) {
        let document = self.document();
        let runs = [Run::New { atom: None, text }];
        let version = self.version(&document, None, None, if text.is_empty() { &[] } else { &runs });
        (document, version)
    }

    /// Sends `file` to the board, which keeps it whole, and publishes a file
    /// whose first version is its cell alone. Returns the document, the version
    /// and the cell.
    fn stored(&self, file: &[u8]) -> (String, String, Cell) {
        let cell = Sender::new(self.board, &self.bare).and_then(|sender| sender.send(&mut Cursor::new(file), file.len() as u64)).expect("the file sent");
        let document = self.document();
        let runs = [Run::New { atom: Some(&skep_cell::encode(&cell)), text: "" }];
        let version = self.version_with(&document, None, None, &runs, &[File::of(file)]);
        (document, version, cell)
    }

    /// Publishes a record: its statement at its first position, `text` after.
    fn record(&self, statement: &Value, text: &str) -> String {
        let record = self.document();
        self.version(&record, None, None, &[Run::New { atom: Some(&statement.to_string()), text }]);
        record
    }

    /// Writes a name link of a published tree as its form composed it.
    fn name(&self, form: Result<Form, meta::FormFault>) -> String {
        let form = form.expect("a form");
        let home = form.frame["home"].as_str().unwrap().to_string();
        address_of(&self.signed(form.frame, &home, &form.body))
    }

    /// Writes a link of a published home over addresses, `from` words where
    /// there are any, that `replaces` an earlier one where it names one.
    fn names(&self, home: &str, from: &[StoredIspan], to: &[&str], ty: &str, replaces: Option<&str>) -> String {
        let (from_spans, to_spans, ty_spans): (Vec<Span>, Vec<Span>, [Span; 1]) = (from.iter().map(stored).collect(), to.iter().map(|a| unit_span(&addr(a))).collect(), [unit_span(&addr(ty))]);
        let spans = LinkSlots { from: EntrySlot(&from_spans), to: EntrySlot(&to_spans), ty: EntrySlot(&ty_spans) };
        let body = match replaces {
            Some(replaces) => entry_body_make_link_replacing(spans, &addr(replaces)),
            None => entry_body_make_link(spans),
        };
        address_of(&self.signed(names_frame(home, from, to, ty, replaces), home, &body))
    }

    /// Lists a tree in its owner's doc 1.
    fn designate(&self, tree: &str) {
        let listing = skep_client::address::doc_1_of(&self.account);
        let (from, to, ty) = ([unit_span(&addr(&listing))], [unit_span(&addr(tree))], [unit_span(&addr(T_TREE_DESIGNATION))]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
        self.signed(frames::make_link(&listing, &[&listing], &[tree], T_TREE_DESIGNATION, None), &listing, &body);
    }

    /// Lands one value in the head of a published document, `member` its last
    /// version and `past` the position after the last arranged: a declared
    /// deposit, which mints no version.
    fn deposit(&self, doc: &str, member: &str, past: u64, declared: &str) {
        let frame = json!({"op": "insert", "doc": member, "at": {"subspace": "1", "ordinal": past.to_string()}, "values": ["z"], "deposit": declared, "as_of": typed_at(self.board, &self.token, member)});
        self.signed(frame, doc, &entry_body_insert(Some(&addr(declared)), [b"z".as_slice()]));
    }
}

/// The `make_link` frame of a link over addresses.
fn names_frame(home: &str, from: &[StoredIspan], to: &[&str], ty: &str, replaces: Option<&str>) -> Value {
    let from = match from {
        [] => frames::addrs_end(&[]),
        spans => frames::spans_end(&spans.iter().map(|span| frames::end_span(&format!("{}.{}", span.chain, span.first), span.width)).collect::<Vec<_>>()),
    };
    let mut frame = frames::make_link_ends(home, from, frames::addrs_end(to), ty, None);
    if let Some(replaces) = replaces {
        frame["replaces"] = json!(replaces);
    }
    frame
}

fn acked(answer: Result<Answer, skep_client::Halt>) -> Value {
    match answer.expect("the exchange") {
        Answer::Document(v) => {
            assert!(matches!(v["resp"].as_str(), Some("ack" | "ack_addr")), "the board refused: {v}");
            v
        }
        Answer::Closed => panic!("the session was closed"),
    }
}

fn address_of(ack: &Value) -> String {
    acked_addr(ack).expect("a minted address").to_string()
}

/// A record's words and where each stands: `text` one after another behind
/// the statement, which is the record's first value.
struct Said {
    record: String,
    text: String,
}

impl Said {
    /// Where `text` was written in the record.
    fn at(&self, text: &str) -> StoredIspan {
        let offset = self.text.find(text).expect("the record says so");
        words(&self.record, 2 + offset as u64, text.len() as u64)
    }

    /// Everything the record holds, its statement first.
    fn whole(&self) -> StoredIspan {
        words(&self.record, 1, 1 + self.text.len() as u64)
    }
}

/// Three states of one folder, imported as a state and synced twice.
///
/// The first holds `README.md`, `run.sh` that is run, `docs/empty` that
/// holds nothing, `src/main.rs`, and `latest`, a symlink to it. The second
/// calls the first file `READ.txt` and changes `main.rs`; the third calls it
/// `README.md` again. `src` and `docs` are a piece each, and what did not
/// change is named by the piece that named it before.
struct Project {
    rig: Rig,
    tree: String,
    records: [String; 3],
    snapshots: [String; 3],
    /// `README.md`'s document, its version, and its three path links.
    readme: String,
    readme_1: String,
    readme_names: [String; 3],
    /// `src/main.rs`'s document and its two versions.
    main: String,
    main_versions: [String; 2],
}

impl Project {
    fn new() -> Project {
        let rig = Rig::new();
        let tree = rig.document();
        rig.designate(&tree);
        let said = |statement: Value, text: &str| Said { record: rig.record(&statement, text), text: text.to_string() };
        let of = |act: &str, commit: &str| json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act, statement::COMMIT: commit});
        let mut first = of(statement::ACT_FIRST_IMPORT, COMMITS[0]);
        first[statement::START] = json!({statement::START_STATE: COMMITS[0]});
        let one = said(first, "README.md\nrun.sh\ndocs/empty\nsrc/main.rs\nlatest\n");
        let (readme, readme_1) = rig.file("# hello\n");
        let (run, run_1) = rig.file("#!/bin/sh\nexec true\n");
        let (empty, empty_1) = rig.file("");
        let (main, main_1) = rig.file("fn main() {}\n");
        let path = |said: &Said, text: &str, document: &str| rig.name(meta::path(&tree, &[said.at(text)], document, None));
        let readme_a = path(&one, "README.md", &readme);
        let run_name = path(&one, "run.sh", &run);
        let empty_name = path(&one, "docs/empty", &empty);
        let main_name = path(&one, "src/main.rs", &main);
        let runs = rig.name(meta::executable(&tree, &run, None));
        let latest = rig.name(meta::symlink(&tree, &[one.at("latest")], &[one.at("src/main.rs")], None));
        let docs = rig.names(&tree, &[], &[&empty_1, &empty_name], T_PIECE, None);
        let src = rig.names(&tree, &[], &[&main_1, &main_name], T_PIECE, None);
        let same = [run_1.as_str(), &run_name, &runs, &latest, &docs];
        let state = |said: &Said, changed: [&str; 3], before: Option<&str>| rig.names(&tree, &[said.whole()], &[&same[..], &changed].concat(), T_SNAPSHOT, before);
        let snapshot_1 = state(&one, [&readme_1, &readme_a, &src], None);

        let two = said(of(statement::ACT_COMMIT, COMMITS[1]), "READ.txt\n");
        let main_2 = rig.version(&main, Some((&main_1, 13)), Some((4, 4)), &[Run::New { atom: None, text: "start" }]);
        let readme_b = path(&two, "READ.txt", &readme);
        let src_2 = rig.names(&tree, &[], &[&main_2, &main_name], T_PIECE, None);
        let snapshot_2 = state(&two, [&readme_1, &readme_b, &src_2], Some(&snapshot_1));

        let three = said(of(statement::ACT_COMMIT, COMMITS[2]), "");
        let readme_c = path(&one, "README.md", &readme);
        let snapshot_3 = state(&three, [&readme_1, &readme_c, &src_2], Some(&snapshot_2));
        Project {
            tree,
            records: [one.record, two.record, three.record],
            snapshots: [snapshot_1, snapshot_2, snapshot_3],
            readme,
            readme_1,
            readme_names: [readme_a, readme_b, readme_c],
            main,
            main_versions: [main_1, main_2],
            rig,
        }
    }
}

/// A path link, an executable link and a symlink link, each composed by its
/// form, signed over the body the form gives and written into a published
/// tree, are stored with both ends as the form named them.
///
/// The record the words stand in has a second version, which puts a heading
/// before them, so where the words are arranged is not where they were
/// written: a link that went out over positions would store other words.
#[test]
fn a_name_link_is_stored_with_both_ends_as_its_form_wrote_them() {
    let rig = Rig::new();
    let tree = rig.document();
    let statement = json!({statement::TYPE: statement::TYPE_SNAPSHOT}).to_string();
    let text = "src/main.rs\nlatest\n";
    let record = rig.record(&serde_json::from_str(&statement).unwrap(), text);
    let said = Said { record: record.clone(), text: text.to_string() };
    let own: Vec<&[u8]> = std::iter::once(statement.as_bytes()).chain(text.as_bytes().chunks(1)).collect();
    let count = own.len() as u64;
    let second = rig.version(&record, Some((&format!("{record}.1"), count)), None, &[Run::New { atom: None, text: "Names: " }, Run::Own { first: 1, values: &own }]);
    let image = read(rig.board, Some(&rig.token), &frames::image(&second, 1, count + 7));
    let runs: Vec<(&str, &str)> = image["ispans"].as_array().unwrap().iter().map(|run| (run["i_start"].as_str().unwrap(), run["width"].as_str().unwrap())).collect();
    let (heading, before) = (format!("{record}.0.1.{}", count + 1), format!("{record}.0.1.1"));
    assert_eq!(runs, [(heading.as_str(), "7"), (before.as_str(), count.to_string().as_str())], "the premise: the words stand seven positions past where they were written");

    let (file, _) = rig.file("fn main() {}\n");
    let (path, target) = (said.at("src/main.rs"), said.at("latest"));
    let span = |words: &StoredIspan| vec![(format!("{}.{}", words.chain, words.first), words.width)];
    let one = |address: &str| vec![(address.to_string(), 1)];

    let link = rig.name(meta::path(&tree, std::slice::from_ref(&path), &file, None));
    assert_eq!(slots(&rig.link(&link)), [span(&path), one(&file), one(meta::T_PATH)]);
    let link = rig.name(meta::executable(&tree, &file, None));
    assert_eq!(slots(&rig.link(&link)), [vec![], one(&file), one(meta::T_EXECUTABLE)]);
    let link = rig.name(meta::symlink(&tree, std::slice::from_ref(&target), std::slice::from_ref(&path), None));
    assert_eq!(slots(&rig.link(&link)), [span(&target), span(&path), one(meta::T_SYMLINK)]);

    // The board holds the signature to the link it stores: one made over
    // another body is refused, and nothing is written.
    let form = meta::path(&tree, &[path], &file, None).unwrap();
    let other = meta::executable(&tree, &file, None).unwrap();
    let position = typed_at(rig.board, &rig.token, &tree);
    let term = rig.board.board_term().unwrap().unwrap();
    let alg = Signer::public_key(&rig.signer).alg();
    let mut frame = form.frame;
    frame["attest"] = json!({"alg": alg, "sig": sig_hex(&Signer::sign(&rig.signer, &entry_frame(alg, term, &addr(ACCOUNT), DocTerm::One(&addr(&tree)), &other.body)))});
    let Ok(Answer::Document(refused)) = rig.session.op(&frame) else { panic!("the exchange") };
    assert_eq!(refused["resp"].as_str(), Some("rejected"), "{refused}");
    assert_eq!(typed_at(rig.board, &rig.token, &tree), position, "nothing was written");
}
