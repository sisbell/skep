//! What the slice costs, measured through a kernel: the bytes a board keeps
//! live and writes — its journal by record kind and its checkpoint by
//! section — what a decode of them reads and asks of the heap, and the time
//! its checkpoint, its open, a full landing, the provenance reads and a walk
//! of a document's ispans take.
//!
//! Every cell here is `#[ignore]`d and asserts no time: a time is a fact of
//! the machine it was taken on, printed and never judged. The cells are run
//! by name, one thread, in the release profile:
//!
//! ```text
//! SKEP_MEASURE_REPEATS=9 cargo test --release -p skep-arrangement --test it \
//!     measure:: -- --ignored --nocapture --test-threads=1
//! ```
//!
//! An ispan that names no repeats takes each figure once, which is what the
//! gate's ispan of the ignored partition does: the cells then only show that
//! they still build their boards and read them. The bytes are the counting
//! allocator's (`heap`), each thread's own, so a cell's figures are its own
//! whatever runs beside it; a time is not, and is taken with nothing else
//! building.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bincode::Options;
use skep_address::{Address, SpanSet};
use skep_arrangement::{Caller, Change, Edit, HasM5, M5State, Placed, Ispan, Shot, VSpec, Vstream};
use skep_content::HasContent;
use skep_kernel::Kernel;
use skep_namespace::{HasM3, PrincipalId};
use tempfile::{tempdir, TempDir};

use crate::common::*;
use crate::heap::{asked, kept, live, most_above};

/// How many ispans the member under every cell holds: one frame's most.
const ISPANS: u32 = 65_536;

/// The principal that owns the fork a cell edits, and the one that versions
/// it.
const EDITOR: PrincipalId = PrincipalId(2);
const KEEPER: PrincipalId = PrincipalId(3);

/// How many times each timed figure is taken: `SKEP_MEASURE_REPEATS`, and
/// once where it is unset.
fn repeats() -> usize {
    std::env::var("SKEP_MEASURE_REPEATS").ok().and_then(|said| said.parse().ok()).filter(|&n| n >= 1).unwrap_or(1)
}

/// The median, the least and the most of `times`.
fn spread_of(mut times: Vec<Duration>) -> (Duration, Duration, Duration) {
    times.sort();
    (times[times.len() / 2], times[0], times[times.len() - 1])
}

/// Runs `f` [`repeats`] times and returns the median, the least and the
/// most of the times it took.
fn timed<T>(mut f: impl FnMut() -> T) -> (Duration, Duration, Duration) {
    let times = (0..repeats())
        .map(|_| {
            let start = Instant::now();
            let value = f();
            let took = start.elapsed();
            drop(value);
            took
        })
        .collect();
    spread_of(times)
}

/// Says one timed figure: its median, its least and most, and the median
/// for each of `per` things where the figure is a walk of them.
fn say(what: &str, (median, least, most): (Duration, Duration, Duration), per: Option<u32>) {
    let each = per.map_or_else(String::new, |per| format!(", {:.1} ns each of {per}", median.as_nanos() as f64 / f64::from(per)));
    eprintln!("measure: {what}: median {median:?} (min {least:?}, max {most:?}; {} taken){each}", repeats());
}

/// A board: a kernel on a directory of its own, the edition's values
/// written, and what the cells make on it.
struct Board {
    dir: TempDir,
    k: Kernel<World>,
}

/// Returns a board whose published edition holds `2 · ISPANS + 8` values, no
/// member minted yet.
fn board() -> Board {
    let dir = tempdir().expect("tempdir");
    let k = Kernel::<World>::open(cfg_fsync(dir.path()), genesis()).expect("open");
    let values = (0..2 * ISPANS + 8).map(|_| val(b"x")).collect();
    Vstream::new(&k).insert(P1, &pdoc(), vp(1, 1), values, declared(), now(&k)).expect("the edition's values");
    Board { dir, k }
}

/// A whole-form shot of `ISPANS` ispans, no two I-adjacent: every second value
/// of the edition from `first` on, over `base` where one is named.
fn whole_form(first: u32, over: Option<&Address>) -> Shot {
    Shot {
        base: over.map(|member| base(member, ISPANS)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: (0..ISPANS).map(|i| shot_ispan(&pdoc(), &pca(first + 2 * i), 1)).collect(),
        stretches: Vec::new(),
    }
}

/// Mints the board's first member: `ISPANS` ispans windowing every second value
/// of the edition.
fn member_of(k: &Kernel<World>) -> Address {
    let birth = whole_form(2, None);
    let (member, _) = Vstream::new(k).publish(P1, &pdoc(), &birth, &readable_by(PrincipalId(1))).expect("the birth shot");
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&member), ISPANS as usize);
    member
}

/// One edit of `changes` changes spread over a list of `ISPANS` positions,
/// each replacing one position with one fresh value.
fn spread(changes: u32) -> Edit {
    let changes = (0..u64::from(changes))
        .map(|j| {
            let at = ((2 * j + 1) * u64::from(ISPANS) / (2 * u64::from(changes))) as u32 + 1;
            Change { at: vp(1, at), width: n(1), placed: Placed::Values(vec![val(b"y")]) }
        })
        .collect();
    Edit { changes, head: None, base: None, merge: None }
}

/// Edits `doc` by `edit` and keeps a version of what the edit left.
fn edit_and_keep(k: &Kernel<World>, doc: &Address, edit: Edit) {
    let vs = Vstream::new(k);
    vs.edit(Caller::Principal(EDITOR), doc, edit, now(k)).expect("the edit lands");
    vs.version(KEEPER, doc, Some(false)).expect("a version of the edited document");
}

/// Forks `member` and edits the fork twenty times, a version kept after
/// each: ten edits of one change, then ten of 256 spread.
fn twenty_rounds(k: &Kernel<World>, member: &Address) -> Address {
    let (fork, _) = Vstream::new(k).version(EDITOR, member, Some(false)).expect("the fork");
    for changes in [1u32, 256] {
        for _ in 0..10 {
            edit_and_keep(k, &fork, spread(changes));
        }
    }
    fork
}

/// The slice's checkpoint form.
fn slice_form(k: &Kernel<World>) -> Vec<u8> {
    bincode::serialize(k.snapshot().world().m5()).expect("the slice serializes")
}

/// A checkpoint through the kernel's own write, the body's decode, and an
/// open from that checkpoint with one round of tail to replay.
///
/// On the board a member of 65,536 ispans, its fork and twenty rounds leave:
/// each of two checkpoints' file size, the time its write took and the most
/// the write held above the live store — the first, which no earlier
/// checkpoint sizes, and a second after one more round; the time the
/// slice's form and the whole world's take to decode; and the time an open
/// from the second checkpoint takes, the round after it replayed, with the
/// bytes the opened board holds beside what it held before its first
/// checkpoint.
#[test]
#[ignore = "a measurement: times and bytes printed, nothing judged"]
fn a_checkpoint_and_an_open_are_measured() {
    let before_the_board = live();
    let Board { dir, k } = board();
    let member = member_of(&k);
    let fork = twenty_rounds(&k, &member);
    let held_before = live() - before_the_board;
    eprintln!("measure: the board holds {held_before} B live, twenty rounds folded and no checkpoint taken");
    for which in ["first", "second"] {
        let start = Instant::now();
        let (at, peak) = most_above(|| k.checkpoint().expect("checkpoint"));
        let took = start.elapsed();
        let header = k.checkpoint_header(at).expect("the checkpoint just written");
        eprintln!(
            "measure: the {which} checkpoint: file {} B, written in {took:?}, its encode {peak} B above the live store",
            header.len
        );
        edit_and_keep(&k, &fork, spread(1));
    }
    let slice = slice_form(&k);
    eprintln!("measure: the slice's checkpoint form is {} B", slice.len());
    say("the slice's form encoded", timed(|| slice_form(&k)), None);
    say("the slice's form decoded", timed(|| bincode::deserialize::<M5State>(&slice).expect("the slice decodes")), None);
    let world = bincode::serialize(k.snapshot().world()).expect("the world serializes");
    eprintln!("measure: the world's form is {} B", world.len());
    say("the world's form decoded", timed(|| bincode::deserialize::<World>(&world).expect("the world decodes")), None);
    drop(k);
    let mut opens = Vec::new();
    let mut held_after = 0;
    for _ in 0..repeats() {
        let start = Instant::now();
        let (reopened, held) = kept(|| Kernel::<World>::open(cfg_fsync(dir.path()), genesis()).expect("reopen"));
        opens.push(start.elapsed());
        held_after = held;
        assert_eq!(reopened.snapshot().world().m5().content_ispan_count(&member), ISPANS as usize);
    }
    say("an open from the second checkpoint, one round replayed", spread_of(opens), None);
    eprintln!("measure: the opened board holds {held_after} B; before its first checkpoint it held {held_before} B");
}

/// A full landing: one whole-form shot of 65,536 ispans through the kernel,
/// at a birth and over a base.
///
/// Each of [`repeats`] fresh boards lands the birth shot and then a second
/// shot of as many ispans over the member the first minted; for each landing
/// the time the publication took and the most it held live above the board
/// as it stood when the request was in hand. The request's own ispans are
/// built before the count is marked, so the peak is what the landing holds
/// beyond them.
#[test]
#[ignore = "a measurement: times and bytes printed, nothing judged"]
fn a_full_landing_is_measured() {
    let (mut births, mut overs) = (Vec::new(), Vec::new());
    let (mut birth_peak, mut over_peak, mut birth_kept, mut over_kept) = (0, 0, 0, 0);
    for _ in 0..repeats() {
        let Board { dir: _dir, k } = board();
        let vs = Vstream::new(&k);
        let readable = readable_by(PrincipalId(1));
        let birth = whole_form(2, None);
        let before = live();
        let start = Instant::now();
        let ((member, _), peak) = most_above(|| vs.publish(P1, &pdoc(), &birth, &readable).expect("the birth shot"));
        births.push(start.elapsed());
        (birth_peak, birth_kept) = (peak, live() - before);
        let over = whole_form(3, Some(&member));
        let before = live();
        let start = Instant::now();
        let ((second, _), peak) = most_above(|| vs.publish(P1, &pdoc(), &over, &readable).expect("the shot over its base"));
        overs.push(start.elapsed());
        (over_peak, over_kept) = (peak, live() - before);
        assert_eq!(k.snapshot().world().m5().content_ispan_count(&second), ISPANS as usize);
    }
    say("a birth landing of 65,536 ispans", spread_of(births), Some(ISPANS));
    eprintln!("measure: the birth landing held {birth_peak} B above the board at its most and left {birth_kept} B");
    say("a landing of 65,536 ispans over a base of as many", spread_of(overs), Some(ISPANS));
    eprintln!("measure: the landing over a base held {over_peak} B above the board at its most and left {over_kept} B");
}

/// The provenance relation's spans: what a document's recorded spans keep
/// live and write, what a placement that records 65,536 of them takes, and
/// what the two reads that walk them take.
///
/// A short document: one ispan copied into a draft, then two more, the
/// draft's content then removed, so what the board has gained is the
/// draft's entries and its three spans. A long one: the member's 65,536
/// ispans copied into another draft in one request — a span recorded an ispan —
/// and removed again, so the gain is the spans. Beside the bytes: the
/// growth of the slice's checkpoint form for the same spans, the time the
/// copy and the removal took, and the times of `deletions` over the long
/// draft and of `docs_ever_containing` asked a coverage no document holds —
/// which walks every recorded span and every ispan of the member — and one
/// the first span holds.
#[test]
#[ignore = "a measurement: times and bytes printed, nothing judged"]
fn the_recorded_spans_are_measured() {
    let Board { dir: _dir, k } = board();
    let member = member_of(&k);
    let vs = Vstream::new(&k);
    let copied = |from: u32, count: u32| [VSpec { source: member.clone(), span: vspan(1, from, count) }];
    // The short document: doc2, one span and then three.
    let form_before = slice_form(&k).len();
    let before = live();
    vs.copy(P1, &doc2(), vp(1, 1), &copied(1, 1), now(&k)).expect("one ispan copied");
    let one = live() - before;
    vs.copy(P1, &doc2(), vp(1, 2), &copied(3, 2), now(&k)).expect("two more ispans copied");
    assert_eq!(k.snapshot().world().m5().recorded_span_count(&doc2()), 3);
    vs.delete(P1, &doc2(), vp(1, 1), n(3), now(&k)).expect("the draft's content removed");
    let three = live() - before;
    eprintln!(
        "measure: a draft's first recorded span and its ispan add {one} B live; three spans, their ispans removed again, {three} B; \
         the slice's form grows {} B",
        slice_form(&k).len() - form_before
    );
    // The long document: doc1, the member's every ispan.
    let form_before = slice_form(&k).len();
    let before = live();
    let start = Instant::now();
    vs.copy(P1, &doc1(), vp(1, 1), &copied(1, ISPANS), now(&k)).expect("the member's ispans copied");
    let copy_took = start.elapsed();
    let with_the_list = live() - before;
    let form_with_the_list = slice_form(&k).len();
    assert_eq!(k.snapshot().world().m5().recorded_span_count(&doc1()), ISPANS as usize);
    let start = Instant::now();
    vs.delete(P1, &doc1(), vp(1, 1), n(ISPANS), now(&k)).expect("the draft's content removed");
    let delete_took = start.elapsed();
    let spans = live() - before;
    let form_spans = slice_form(&k).len() - form_before;
    eprintln!(
        "measure: 65,536 ispans copied into a draft add {with_the_list} B live, list and spans; the list removed, the spans keep \
         {spans} B, {:.1} B a span",
        spans as f64 / f64::from(ISPANS)
    );
    eprintln!(
        "measure: the slice's form grows {} B with list and spans and {form_spans} B for the spans alone, {:.1} B a span",
        form_with_the_list - form_before,
        form_spans as f64 / f64::from(ISPANS)
    );
    eprintln!(
        "measure: the copy of 65,536 ispans took {copy_took:?}, {:.1} ns a placed ispan; the removal {delete_took:?}",
        copy_took.as_nanos() as f64 / f64::from(ISPANS)
    );
    let s = k.snapshot();
    let m5 = s.world().m5();
    say("deletions over 65,536 recorded spans", timed(|| m5.deletions(&doc1())), Some(ISPANS));
    assert_eq!(m5.deletions(&doc1()).len(), ISPANS as usize, "every span was removed and none merges");
    // A coverage no document ever held: the draft's own next content
    // position, never minted. Every recorded span and every ispan of the
    // member is compared.
    let nowhere = SpanSet::singleton(Ispan::new(ca(1), n(1)).expect("an ispan").iextent());
    assert!(m5.docs_ever_containing(&nowhere).is_empty());
    say("docs_ever_containing, nothing held: 65,536 spans and 65,536 ispans walked", timed(|| m5.docs_ever_containing(&nowhere)), Some(2 * ISPANS));
    let held = SpanSet::singleton(Ispan::new(pca(2), n(1)).expect("an ispan").iextent());
    assert_eq!(m5.docs_ever_containing(&held).len(), 4, "the edition that minted it, its member, and the two drafts that copied it");
    say("docs_ever_containing, the first span held", timed(|| m5.docs_ever_containing(&held)), None);
}

/// A walk of a document's 65,536 ispans: forward, backward, two walks
/// compared, and each ispan lifted to its I-extent.
///
/// The member and a second member of the same ispans landed over it — one ispan
/// sequence held as two trees — are walked off one snapshot. Beside each
/// time, the most the walk held above what stood: what a walk asks the
/// allocator for.
#[test]
#[ignore = "a measurement: times and bytes printed, nothing judged"]
fn a_walk_of_the_ispans_is_measured() {
    let Board { dir: _dir, k } = board();
    let member = member_of(&k);
    let (twin, _) =
        Vstream::new(&k).publish(P1, &pdoc(), &whole_form(2, Some(&member)), &readable_by(PrincipalId(1))).expect("the same ispans again");
    let s = k.snapshot();
    let m5 = s.world().m5();
    let forward = || m5.content_ispans(&member).fold(0u64, |bits, ispan| bits + ispan.width().bits());
    let backward = || m5.content_ispans(&member).rev().fold(0u64, |bits, ispan| bits + ispan.width().bits());
    assert_eq!(forward(), u64::from(ISPANS));
    assert_eq!(backward(), u64::from(ISPANS));
    say("a forward walk of 65,536 ispans", timed(forward), Some(ISPANS));
    say("a backward walk of 65,536 ispans", timed(backward), Some(ISPANS));
    let (_, forward_asked) = most_above(forward);
    let (_, backward_asked) = most_above(backward);
    eprintln!("measure: a forward walk holds {forward_asked} B at its most, a backward one {backward_asked} B");
    assert!(m5.content_ispans(&member).eq(m5.content_ispans(&twin)));
    say("two walks of 65,536 ispans compared", timed(|| m5.content_ispans(&member).eq(m5.content_ispans(&twin))), Some(ISPANS));
    say("each of 65,536 ispans lifted to its I-extent", timed(|| m5.content_ispans(&member).map(|ispan| ispan.iextent()).count()), Some(ISPANS));
    let (_, lift_asked) = most_above(|| m5.content_ispans(&member).map(|ispan| ispan.iextent()).count());
    eprintln!("measure: the lift holds {lift_asked} B at its most");
}

/// The bytes of a frame's header: its sync word, its length and its
/// checksum.
const FRAME_HEADER: usize = 12;

/// What a record's frame wraps round the record's own bytes: the payload's
/// kind, the record's position, its transaction and its length.
const RECORD_WRAP: usize = 28;

/// The bytes of a checkpoint's header, ahead of its body.
const CHECKPOINT_HEADER: usize = 88;

/// The codec a checkpoint's body and a journal's records are written under,
/// spelled as the kernel spells it.
fn codec() -> impl Options + Copy {
    bincode::DefaultOptions::new().with_fixint_encoding().with_little_endian().with_no_limit().reject_trailing_bytes()
}

/// The files of `dir` whose names start with `prefix`, in name order.
fn files_named(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with(prefix) && !name.ends_with(".tmp")))
        .collect();
    found.sort();
    found
}

/// What the board writes and what a decode of it reads.
///
/// On the board a member of 65,536 ispans, its fork and twenty rounds leave:
/// the journal as it stands before the first checkpoint, by frame header,
/// commit marker and record kind; that checkpoint's body by section; and
/// what one decode of the body and one decode of every record read and ask
/// of the heap. Every figure is a count.
#[test]
#[ignore = "a measurement: bytes and counts printed, nothing judged"]
fn the_written_forms_are_measured() {
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"));
    let Board { dir, k } = board();
    let member = member_of(&k);
    twenty_rounds(&k, &member);
    // The journal, frame by frame, before any checkpoint.
    let (mut frames, mut journal, mut markers, mut marker_bytes) = (0u64, 0u64, 0u64, 0u64);
    let mut kinds: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    let mut records: Vec<Vec<u8>> = Vec::new();
    for segment in files_named(dir.path(), "seg-") {
        let bytes = std::fs::read(&segment).expect("a segment reads");
        journal += bytes.len() as u64;
        let mut at = 0;
        while at < bytes.len() {
            let payload = word(&bytes[at + 4..]) as usize;
            let (from, to) = (at + FRAME_HEADER, at + FRAME_HEADER + payload);
            frames += 1;
            if word(&bytes[from..]) == 0 {
                let record = &bytes[from + RECORD_WRAP..to];
                let kind = kinds.entry(word(record)).or_insert((0, 0));
                *kind = (kind.0 + 1, kind.1 + payload as u64);
                records.push(record.to_vec());
            } else {
                (markers, marker_bytes) = (markers + 1, marker_bytes + payload as u64);
            }
            at = to;
        }
    }
    let by_kind: Vec<String> = kinds
        .iter()
        .map(|(kind, (count, bytes))| {
            let name = ["Namespace", "Content", "Arrangement", "ContentStretch"].get(*kind as usize).copied().unwrap_or("another");
            format!("{name} {count} records {bytes} B")
        })
        .collect();
    let record_payloads: u64 = kinds.values().map(|(_, bytes)| bytes).sum();
    assert_eq!(frames * FRAME_HEADER as u64 + marker_bytes + record_payloads, journal, "the frames are the journal");
    eprintln!(
        "measure: the journal is {journal} B: frame headers {} B, commit markers {marker_bytes} B over {markers} commits, {}",
        frames * FRAME_HEADER as u64,
        by_kind.join(", ")
    );
    // The first checkpoint, by section: the world's three slices in order.
    k.checkpoint().expect("the first checkpoint");
    let checkpoints = files_named(dir.path(), "checkpoint.");
    assert_eq!(checkpoints.len(), 1, "one checkpoint stands after the first");
    let file = std::fs::read(&checkpoints[0]).expect("the checkpoint reads");
    let body = &file[CHECKPOINT_HEADER..];
    let snapshot = k.snapshot();
    let world = snapshot.world();
    let size = |section: bincode::Result<u64>| section.expect("a section's size");
    let (namespace, content, arrangement) = (
        size(codec().serialized_size(world.m3())),
        size(codec().serialized_size(world.content())),
        size(codec().serialized_size(world.m5())),
    );
    assert_eq!(namespace + content + arrangement, body.len() as u64, "the sections are the body");
    eprintln!(
        "measure: the first checkpoint is {} B, its body {} B: namespace {namespace} B, content {content} B, arrangement {arrangement} B",
        file.len(),
        body.len()
    );
    // One decode of the body, and one of every record.
    let (decoded, requests, bytes) = asked(|| codec().deserialize::<World>(body).expect("the body decodes"));
    eprintln!("measure: a decode of the checkpoint body reads {} B in {requests} heap requests asking {bytes} B", body.len());
    drop(decoded);
    let read: u64 = records.iter().map(|record| record.len() as u64).sum();
    let (count, requests, bytes) = asked(|| {
        records.iter().fold(0usize, |count, record| {
            drop(codec().deserialize::<Rec>(record).expect("a record decodes"));
            count + 1
        })
    });
    eprintln!("measure: a decode of every record reads {read} B over {count} records in {requests} heap requests asking {bytes} B");
}
