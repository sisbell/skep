use serde_json::{json, Value};
use skep_address::Tumbler;
use skep_arrangement::{stage_seat_link, Base, Caller, HasM5};
use skep_engine::{Engine, Record};
use skep_febe::{Codec, Ispan, OperationSurface, PublishDeposits, PublishTarget, Response, SessionId, Shot, ShotIspan};
use skep_kernel::{Attestation, Seq, Snapshot, Staging};
use skep_links::{enc, replaces_type, stage_publication, Link, LinkRec};
use skep_namespace::PrincipalId;
use skep_registry::t_snapshot;

use super::super::classify::{derived_docs, derived_journal};
use super::super::sidecar::JournalTerms;
use super::super::tests::{
    fsync_engine, mint_a_draft, one_walk_at_a_time, open_the_write_path, page_from, served, tear_to, wait_until,
};
use super::super::{set_feed_resident_window, ChangesQuery, Commits, FeedClass, Signed};
use super::*;
use crate::codec::JsonCodec;

/// The lander, who owns the tree, and a stranger with an account of its own.
const LANDER: PrincipalId = PrincipalId(41);
const STRANGER: PrincipalId = PrincipalId(42);

/// Each of a landing's files as the board first holds it, and as it lands.
const WORDS: [(&str, &str); 3] = [("one", "uno"), ("two", "due"), ("six", "sei")];

/// A board that is ready for a landing.
///
/// The documents are made in this order, so that the tree is neither the
/// first by address nor the last of what a landing writes: the document of
/// links, the staging draft, the tree, then the three files, each published
/// once from the draft. The draft holds the words of a landing.
struct Board {
    dir: tempfile::TempDir,
    engine: Engine,
    tree: Address,
    links: Address,
    draft: Address,
    files: Vec<Address>,
    /// Where each file's next words stand in the draft.
    words: Vec<Address>,
}

/// One commit of a landing: its two worlds, its position, what it made.
struct Landed {
    before: Snapshot<World>,
    after: Snapshot<World>,
    at: Seq,
    versions: Vec<Address>,
    /// The document that the commit makes new.
    made: Address,
}

fn exec(febe: &OperationSurface<World>, sid: SessionId, frame: Value) -> Address {
    let req = JsonCodec.parse(frame.to_string().as_bytes()).unwrap_or_else(|e| panic!("{frame}: {:?}", e.detail));
    match febe.execute(sid, req) {
        Response::AckAddr { addr, .. } => addr,
        other => panic!("{frame}: {}", String::from_utf8_lossy(&JsonCodec.marshal(&other))),
    }
}

/// Stages one link in `home` and seats it there, as every link write does.
///
/// The link store lets no other crate build its record, and publishes no
/// step that stages a `replaces`, so the record is read from the form the
/// journal's own encoding gives it.
fn stage_link(stg: &mut Staging<World>, home: &Address, from: &Address, to: &Address, ty: &Address) -> Address {
    let (addr, mint) = stg.working().m3().mint_link(home).expect("the link's address");
    stg.push(mint.into());
    let value = Link::triple(enc([from]), enc([to]), enc([ty]));
    let record: LinkRec =
        serde_json::from_value(json!({"Deposit": {"addr": addr.tumbler(), "value": value}})).expect("a link's record");
    stg.push(Record::from(record));
    let seat = stage_seat_link(stg.working().m5(), home, &addr).expect("the link is seated");
    stg.push(seat.into());
    addr
}

impl Board {
    fn open() -> Board {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = fsync_engine(dir.path());
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let boot = febe.bootstrap_session();
        for (prefix, id) in [("1.0.1", LANDER), ("1.0.2", STRANGER)] {
            exec(&febe, boot, json!({"op": "delegate", "new_prefix": prefix, "new_id": id.0}));
        }
        let (lander, stranger) = (febe.open_session(LANDER), febe.open_session(STRANGER));
        exec(&febe, stranger, json!({"op": "create_new_document", "account": "1.0.2"}));
        let make = |published: bool| {
            exec(&febe, lander, json!({"op": "create_new_document", "account": "1.0.1", "published": published}))
        };
        make(true); // The account's home, its mailbox beside it.
        let (links, draft, tree) = (make(true), make(false), make(true));
        let mut typed = 0;
        let mut words = |text: &str| {
            let at = json!({"subspace": "1", "ordinal": (typed + 1).to_string()});
            typed += text.len();
            let as_of = febe.log_position().0;
            exec(&febe, lander, json!({"op": "insert", "doc": draft.to_string(), "at": at, "values": [text], "as_of": as_of}))
        };
        let files = WORDS.map(|(first, _)| {
            let start = words(first).to_string();
            let file = make(true);
            let ispans = json!([{"origin": draft.to_string(), "i_start": start, "width": "3"}]);
            exec(&febe, lander, json!({"op": "publish", "doc": file.to_string(), "draft": draft.to_string(), "ispans": ispans}));
            file
        });
        let words = WORDS.map(|(_, next)| words(next)).to_vec();
        Board { dir, tree, links, draft, files: files.to_vec(), words, engine }
    }

    /// Commits a landing of the first `n` files, signed with `slot`.
    ///
    /// Its one transaction makes each file's next version by the
    /// publication's own step, then a new document, then the tree's snapshot
    /// with its `replaces` directly behind it, and a link in the document of
    /// links. The files are staged last first, so that no order of the
    /// commit's own is taken for the row's.
    fn land(&self, n: usize, slot: Option<&Attestation>) -> Landed {
        self.land_with(n, false, slot)
    }

    /// Commits a landing as [`Board::land`] does, the new document a file.
    ///
    /// With `new_file` the document made has a first version, of the words
    /// that the last of the three files would else get.
    fn land_with(&self, n: usize, new_file: bool, slot: Option<&Attestation>) -> Landed {
        let caller = Caller::Principal(LANDER);
        let readable = World::visible_to(caller);
        let before = self.engine.kernel().snapshot();
        let ((mut versions, made), at) = self
            .engine
            .kernel()
            .transact_attested(&[], slot, |stg| {
                let publish = |stg: &mut Staging<World>, file: &Address, start: &Address| {
                    let base = stg.working().m3().latest_version(file);
                    let base = base.map(|member| Base { member, extent: Nat::from(3u32) });
                    let ispan = Ispan::new(start.clone(), Nat::from(3u32)).expect("the new words");
                    let shot = Shot {
                        base,
                        draft: Some(self.draft.clone()),
                        also: Vec::new(),
                        keep_base: true,
                        ispans: vec![ShotIspan { origin: self.draft.clone(), ispan }],
                        stretches: Vec::new(),
                    };
                    let target = PublishTarget::Document(file.clone());
                    let deposits = PublishDeposits::default();
                    stage_publication(stg, caller, &target, &shot, &[], &[], &deposits, &readable).map(|(version, _)| version)
                };
                let mut versions = Vec::new();
                let account = parent(&self.tree).expect("the lander's account");
                let (made, mint) = stg.working().m3().mint_document(&account, true).expect("a new document");
                stg.push(mint.into());
                if new_file {
                    versions.push(publish(stg, &made, &self.words[2])?);
                }
                for (file, start) in self.files.iter().zip(&self.words).take(n).rev() {
                    versions.push(publish(stg, file, start)?);
                }
                let snapshot = stage_link(stg, &self.tree, &self.tree, &self.files[0], t_snapshot());
                stage_link(stg, &self.tree, &snapshot, &self.tree, replaces_type());
                stage_link(stg, &self.links, &self.tree, &self.files[0], &self.tree);
                Ok::<_, skep_links::PublicationError>((versions, made))
            })
            .expect("the landing commits");
        versions.reverse();
        Landed { before, after: self.engine.kernel().snapshot(), at, versions, made }
    }

    /// Records the landing's row, as the write path's record step does.
    fn record(&self, wp: &Commits, n: usize, landed: &Landed, slot: Attestation) {
        let (before, after) = (landed.before.world(), landed.after.world());
        let written = [self.draft.clone(), self.links.clone()];
        let docs = landed_docs(before, after, &self.tree, &self.files[..n], &written);
        let signed = Some(Signed::Marker(slot));
        let serial = wp.serial_lock();
        wp.feed.record(&serial, landed.at.0, LAND, docs, "ab".repeat(32), signed, None, after).expect("the row is recorded");
    }

    /// Returns what the row of `landed` names, in its order.
    fn named(&self, landed: &Landed) -> Vec<Address> {
        let mut named = vec![self.tree.clone()];
        named.extend(landed.versions.clone());
        named.extend([self.links.clone(), self.draft.clone(), landed.made.clone()]);
        named
    }

    /// Returns the write path, its feed made whole for what stands.
    fn feed(&self) -> Commits {
        let wp = open_the_write_path(self.dir.path(), &self.engine);
        wait_until("the walk's landing", || !wp.feed_walk_pending());
        wp
    }
}

fn slot() -> Attestation {
    Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob")
}

fn texts(docs: &[Address]) -> Value {
    json!(docs.iter().map(ToString::to_string).collect::<Vec<_>>())
}

/// Returns the row at `at` on the page of `reader` that begins at `since`.
fn row(wp: &Commits, world: &World, reader: Option<PrincipalId>, since: u64, at: Seq) -> Option<Value> {
    served(page_from(wp, &FeedClass::of(world, reader), since)).remove(&at.0)
}

/// Checks a landing's one row, whole and cut, before and after a restart.
///
/// Three files land in one commit. Its row names the tree, the three
/// versions, then the document of links, the draft and the new document
/// (CHANGE-SETS-1179), and none of a version's terms (CHANGE-SETS-1352). A
/// stranger and a guest are given it without the draft and with its
/// signature. Read on from the position before it, a page carries it, and
/// from its own position none does. All of it holds after a reopen, and once
/// later writes have carried the row below the resident window, where a page
/// reads it off the files.
#[test]
fn a_landing_has_one_row_that_keeps_its_signature_where_it_is_cut() {
    let _walks = one_walk_at_a_time();
    let board = Board::open();
    set_feed_resident_window(board.dir.path(), 4);
    let mut wp = board.feed();
    let landed = board.land(3, Some(&slot()));
    board.record(&wp, 3, &landed, slot());
    let world = landed.after.world();
    let since = landed.before.seq().0;
    let whole = board.named(&landed);
    let cut: Vec<Address> = whole.iter().filter(|doc| **doc != board.draft).cloned().collect();
    assert_eq!(landed.versions.len(), 3, "the premise: three versions in one commit");
    for (when, later) in [("at once", 0), ("after a reopen", 0), ("below the window", 4)] {
        if when == "after a reopen" {
            drop(wp);
            wp = board.feed();
        }
        for _ in 0..later {
            mint_a_draft(&wp, &board.engine.stores());
        }
        for (reader, docs) in [(Some(LANDER), &whole), (Some(STRANGER), &cut), (None, &cut)] {
            let page = served(page_from(&wp, &FeedClass::of(world, reader), since));
            assert_eq!(page.keys().copied().collect::<Vec<_>>(), [landed.at.0], "{reader:?}, {when}: one row for the commit");
            let row = &page[&landed.at.0];
            assert_eq!(row["op"], "land", "{reader:?}: {row}");
            assert_eq!(row["docs"], texts(docs), "{reader:?}, {when}");
            assert_eq!(row["attest"]["sig"], "ab".repeat(8), "{reader:?} is given the signature: {row}");
            for term in ["placed", "base_extent", "base", "link", "merge"] {
                assert!(row.get(term).is_none(), "{reader:?}: no `{term}` in the row: {row}");
            }
            let past = served(page_from(&wp, &FeedClass::of(world, reader), landed.at.0));
            assert!(past.is_empty(), "{reader:?}, {when}: nothing of the landing past it");
        }
    }
}

/// Checks that a cut row whose tree is withheld gives no signature.
///
/// The tree here is the private draft: whoever may not read it is given the
/// versions, and no signature, which would confirm a guess at the tree.
#[test]
fn a_landing_in_a_tree_that_its_reader_may_not_read_is_cut_without_its_signature() {
    let _walks = one_walk_at_a_time();
    let board = Board::open();
    let wp = board.feed();
    let landed = board.land(1, Some(&slot()));
    let after = landed.after.world();
    let docs = landed_docs(landed.before.world(), after, &board.draft, &board.files[..1], &[]);
    let serial = wp.serial_lock();
    wp.feed.record(&serial, landed.at.0, LAND, docs, "ab".repeat(32), Some(Signed::Marker(slot())), None, after).expect("recorded");
    drop(serial);
    let guest = row(&wp, after, None, 0, landed.at).expect("the version is public");
    assert_eq!(guest["docs"], texts(&[landed.versions[0].clone(), landed.made.clone()]));
    assert!(guest.get("attest").is_none(), "no signature beside a withheld tree: {guest}");
    let owner = row(&wp, after, Some(LANDER), 0, landed.at).expect("the owner's row");
    assert_eq!(owner["attest"]["sig"], "ab".repeat(8), "the owner is given it: {owner}");
}

/// Checks that a landing that lost its record reads as no publication.
///
/// With one file and with three, since of one version the commit makes the
/// journal reads as a publication's (CHANGE-SETS-1394). The journal answers
/// the documents that the recorded row names, in its order, and no
/// operation and no term. With the record torn off, the row that is made
/// again is served to every reader, names nothing, and is found under each
/// document that its reader may read. A reader follows on from before it
/// and from it.
#[test]
fn a_landing_that_lost_its_record_names_no_operation_and_no_terms() {
    let _walks = one_walk_at_a_time();
    for n in [1, 3] {
        let board = Board::open();
        let wp = board.feed();
        let landed = board.land(n, Some(&slot()));
        board.record(&wp, n, &landed, slot());
        let (before, after) = (landed.before.world(), landed.after.world());
        let named = board.named(&landed);
        assert_eq!(derived_docs(before, after), named, "{n} files: the recorded row's documents");
        assert_eq!(derived_journal(before, after), (named.clone(), JournalTerms::default()), "{n} files");
        drop(wp);

        tear_to(board.dir.path(), landed.before.seq().0);
        let wp = board.feed();
        for reader in [Some(LANDER), Some(STRANGER), None] {
            let class = FeedClass::of(after, reader);
            let bare = row(&wp, after, reader, landed.before.seq().0, landed.at).expect("the row follows");
            for lost in ["op", "docs", "placed", "base_extent", "base", "time"] {
                assert!(bare.get(lost).is_none_or(Value::is_null), "{n} files, {reader:?}: `{lost}` of {bare}");
            }
            assert!(row(&wp, after, reader, landed.at.0, landed.at).is_none(), "{reader:?}: read on from it");
            for doc in &named {
                let under: Option<Tumbler> = Some(doc.tumbler().clone());
                let limit = std::num::NonZeroUsize::new(4096).expect("non-zero");
                let query = ChangesQuery { since: landed.before.seq().0, limit, under, drafts_only: false };
                let found = served(wp.changes(&class, &query)).contains_key(&landed.at.0);
                assert_eq!(found, *doc != board.draft || reader == Some(LANDER), "{n} files, {reader:?}: under {doc}");
            }
        }
    }
}

/// Checks that a new file's first version is named among the versions.
///
/// Two files get a next version, and a third is made with its first. The
/// recorded row and the journal's answer name the three versions together,
/// and the new file's own document behind them.
#[test]
fn a_landing_names_a_new_files_first_version_among_the_versions() {
    let board = Board::open();
    let landed = board.land_with(2, true, None);
    let (before, after) = (landed.before.world(), landed.after.world());
    let named = board.named(&landed);
    assert_eq!(landed.versions.last().map(trunk_of), Some(landed.made.clone()), "the premise: the new file's");
    let written = [board.draft.clone(), board.links.clone()];
    assert_eq!(landed_docs(before, after, &board.tree, &board.files[..2], &written), named);
    assert_eq!(derived_journal(before, after), (named, JournalTerms::default()));
}

/// Checks that a publication with a snapshot among its links stays one.
///
/// Its commit makes a version and writes a link typed as a snapshot into the
/// tree, and has no `replaces`, which no publication may write. So the
/// journal goes on naming it a `publish`, its member first.
#[test]
fn a_publication_that_writes_a_snapshot_is_still_told_as_one() {
    let board = Board::open();
    let febe = OperationSurface::new(Box::new(board.engine.stores()), std::num::NonZeroUsize::MIN);
    let lander = febe.open_session(LANDER);
    let (tree, file) = (board.tree.to_string(), board.files[0].to_string());
    let first = format!("{file}.1");
    let publish = |ty: &Address| {
        json!({"op": "publish", "doc": file, "draft": board.draft.to_string(), "base": first, "base_extent": "3",
               "ispans": [{"origin": board.draft.to_string(), "i_start": board.words[0].to_string(), "width": "3"}],
               "links": [{"home": tree, "from": {"addrs": [tree]}, "to": {"addrs": [file]}, "ty": {"addrs": [ty.to_string()]}}]})
    };
    let refused = JsonCodec.parse(publish(replaces_type()).to_string().as_bytes()).map(|req| febe.execute(lander, req));
    assert!(!matches!(refused, Ok(Response::AckAddr { .. })), "the premise: no publication writes a `replaces`");
    let before = board.engine.kernel().snapshot();
    let member = exec(&febe, lander, publish(t_snapshot()));
    let after = board.engine.kernel().snapshot();
    let (docs, journal) = derived_journal(before.world(), after.world());
    assert_eq!(journal.op.as_deref(), Some("publish"));
    assert!(journal.terms.is_some(), "with its terms");
    assert_eq!(docs, [member, board.draft.clone(), board.tree.clone()], "its member first");
}
