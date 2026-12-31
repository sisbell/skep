//! THE FEED OUTLIVES A LOSS OF POWER (OPS-1242: kept whole from genesis;
//! SO-I5 (d)): a landing gives up older checkpoints and the journal below
//! them, and with them what a lost line of the feed could be made from
//! again, so it first waits for the disk to hold the feed's lines and gives
//! up no more than what they hold safely. Judged on the real daemon, its
//! data directory copied and left as a loss of power leaves it
//! ([`after_a_loss_of_power`]), then opened: every row there, every
//! signature, every row whole that a landing had made safe, and none shown
//! to a reader who was not shown it before ([`assert_kept`]).
//!
//! * at a landing that a writer makes before its own write's lines are
//!   written, at the thread's, and after a second loss;
//! * while the feed is rebuilt and landings come meanwhile, and after the
//!   rebuilding, in the same run;
//! * where the rebuilding could not write a file anew, or died;
//! * where a wait failed, whatever later waits answered, before and after a
//!   stop and a start, the hourly line saying so while it stands.
//!
//! And nothing is kept longer than that takes: what a landing held back goes
//! as its reason ends, and by no later landing, which a full volume would
//! never bring.
//!
//! Each landing here follows a closed journal segment, and each board keeps
//! one checkpoint and has two landings behind it, so that every landing has
//! what it would give up: a board whose journal reaches back to genesis loses
//! nothing, and until its second landing every board's does.

use std::fs;
use std::io::ErrorKind;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde_json::Value;
use skep_kernel::Step;
use skepd::{Daemon, Skepd, StartOptions};

use crate::common::{
    atom_frame, changes, commit, copy_files, create_frame, device_key, expect_resp, http,
    next_prefix_under, op, open_session, open_signed_session, open_with_checkpoint_settings,
    owner_draft, spawn_with_checkpoint_settings, standing_lines, tear_commits_log_to, wait_until,
    CLAIMANT_ACCOUNT, CLAIMANT_PRINCIPAL,
};
use crate::feed_walk::{checkpoints_in, hold, release_and_land, PATIENCE};
use crate::head::expect_latest_head;

/// The feed's six files.
const FEED: [&str; 6] = [
    "commits.log",
    "feed-attest.log",
    "feed-index.log",
    "feed-offsets.log",
    "feed-masked.log",
    "feed-streams.log",
];

/// The three of them a landing waits for.
const WAITED_FOR: [&str; 3] = ["commits.log", "feed-attest.log", "feed-index.log"];

/// What failed waits were for, by file, its inode and the bytes.
///
/// No later wait puts such bytes on the disk, whatever it answers: only
/// their being written again does, which a rewrite does to another inode.
type Holes = Vec<(&'static str, u64, Range<u64>)>;

/// A board served, with the hands that write to it.
struct Board {
    sd: Skepd,
    owner: String,
    signed: String,
    draft: String,
}

impl Board {
    /// The board at `dir`, claimed where it is new, one checkpoint kept.
    ///
    /// A new one is grown until its journal reaches back to genesis no more.
    fn open(dir: &Path) -> Board {
        let new = fs::read_dir(dir).expect("the data dir").next().is_none();
        let board = Board::over(spawn_with_checkpoint_settings(dir, one_checkpoint_kept()));
        if new {
            board.land();
            commit(board.sd.port(), &board.owner);
            board.sd.daemon().checkpoint_now();
            assert!(!dir.join("seg-1.wal").exists(), "the second landing gave it up");
            // The head that the landing makes due comes with these.
            commit(board.sd.port(), &board.owner);
            commit(board.sd.port(), &board.owner);
        }
        board
    }

    /// The board at `dir` with the walk its open owes held.
    fn open_with_the_walk_held(dir: &Path) -> Board {
        Daemon::hold_the_feed_walk();
        let board = Board::over(open_with_checkpoint_settings(dir, one_checkpoint_kept()));
        assert!(board.sd.daemon().feed_walk_pending(), "the open left a region to rebuild");
        board
    }

    fn over(sd: Skepd) -> Board {
        let port = sd.port();
        sd.daemon().park_the_cadence();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        let draft = owner_draft(port, &owner);
        Board { sd, owner, signed, draft }
    }

    /// An unsigned private write, a signed public one, an unsigned private one.
    fn write(&self) -> u64 {
        commit(self.sd.port(), &self.owner);
        self.signed_write();
        commit(self.sd.port(), &self.owner)
    }

    /// A signed write: a new edition of the claimant's.
    fn signed_write(&self) -> u64 {
        let frame = create_frame(CLAIMANT_ACCOUNT, Some(true));
        op(self.sd.port(), Some(&self.signed), &frame)["at"].as_u64().expect("acknowledged")
    }

    /// Closes a journal segment: one value past a segment's bound, then a write.
    ///
    /// One value, so that the worlds a walk builds stay small. Answers the
    /// write's position.
    fn close_a_segment(&self) -> u64 {
        let bulk = "z".repeat(1 << 20);
        let v = op(self.sd.port(), Some(&self.owner), &atom_frame(&self.draft, 1, &bulk));
        expect_resp(&v, "ack_addr");
        commit(self.sd.port(), &self.owner)
    }

    /// Closes a journal segment and lands a checkpoint over all of it.
    ///
    /// Answers the last position answered before the landing began.
    fn land(&self) -> u64 {
        let answered = self.close_a_segment();
        self.sd.daemon().checkpoint_now();
        answered
    }

    /// A private write whose thread panics once it has committed.
    ///
    /// The panic is the checkpoint's that the writer makes itself. The write
    /// stands, and its row is bare: `feed-index.log` alone says whose it is.
    fn write_and_panic(&self) {
        self.panic_past(&self.owner, &create_frame(CLAIMANT_ACCOUNT, None));
    }

    /// The write `frame` of `session`, its thread panicking once it committed.
    fn panic_past(&self, session: &str, frame: &str) {
        let daemon = self.sd.daemon();
        daemon.hold_the_checkpoint_thread();
        daemon.set_checkpoint_bytes_bound(1);
        commit(self.sd.port(), &self.owner);
        daemon.panic_at_the_next_kernel_step(Step::CheckpointCreate);
        let (st, _) = http(self.sd.port(), "POST", "/op", Some(session), frame.as_bytes());
        assert_eq!(st, 500, "the write panicked past its commit");
        daemon.park_the_cadence();
    }

    /// The feed whole, as the owner and as a stranger read it.
    fn read(&self) -> Read {
        let rows = |token: Option<&str>| {
            let (st, v) = changes(self.sd.port(), token, "since=0&limit=4096");
            assert_eq!(st, 200, "the feed answers from the board's first write: {v}");
            assert_eq!(v["more"].as_bool(), Some(false), "one page holds the feed");
            v["changes"].as_array().expect("changes").clone()
        };
        Read { owner: rows(Some(&self.owner)), stranger: rows(None) }
    }
}

fn one_checkpoint_kept() -> StartOptions {
    let mut start = StartOptions::default();
    start.retain_checkpoints = NonZeroUsize::MIN;
    start
}

/// A feed as two readers read it.
struct Read {
    owner: Vec<Value>,
    stranger: Vec<Value>,
}

fn at(row: &Value) -> u64 {
    row["at"].as_u64().expect("a row's position")
}

/// How many bytes the last good wait made safe of `name`, the file `inode`.
///
/// It is 0 where that wait was for another file, one since replaced by a
/// rewrite, and where there was none.
fn made_safe(sd: &Skepd, name: &str, inode: u64) -> u64 {
    let safe = sd.daemon().feed_file_made_safe(name);
    safe.filter(|safe| safe.inode == inode).map_or(0, |safe| safe.bytes)
}

/// The board at `dir` as a loss of power now may leave it, in a copy.
///
/// Of each feed file stands what the last good wait made safe of it and no
/// more, and of that not what a failed wait was for. The journal and the
/// checkpoints stand as they are, each waited for before it is counted on.
/// A note beside a file, waited for by nobody, is gone.
fn after_a_loss_of_power(sd: &Skepd, dir: &Path, holes: &Holes) -> tempfile::TempDir {
    let copy = tempfile::tempdir().expect("tempdir");
    copy_files(dir, copy.path());
    for name in FEED {
        let inode = fs::metadata(dir.join(name)).expect(name).ino();
        let mut bytes = fs::read(copy.path().join(name)).expect(name);
        bytes.truncate(made_safe(sd, name, inode) as usize);
        for (_, _, hole) in holes.iter().filter(|(file, of, _)| (*file, *of) == (name, inode)) {
            let end = bytes.len().min(hole.end as usize);
            bytes[end.min(hole.start as usize)..end].fill(0);
        }
        fs::write(copy.path().join(name), bytes).expect(name);
        let _ = fs::remove_file(copy.path().join(format!("{name}.unsafe")));
    }
    copy
}

/// Opens the board at `dir` and checks its feed against `before`.
///
/// Every row is there, with its signature, for the reader who was shown it
/// and for no other; and every row at or below `whole` as it was served.
fn assert_kept(dir: &Path, before: &Read, whole: u64, when: &str) {
    let board = Board::open(dir);
    let now = board.read();
    let last = at(before.owner.last().expect("a row"));
    for (reader, was, is) in
        [("the owner", &before.owner, &now.owner), ("a stranger", &before.stranger, &now.stranger)]
    {
        let is: Vec<&Value> = is.iter().filter(|row| at(row) <= last).collect();
        let positions: Vec<u64> = is.iter().map(|row| at(row)).collect();
        assert_eq!(
            positions,
            was.iter().map(at).collect::<Vec<_>>(),
            "{when}: {reader} is shown every row shown before, and no other"
        );
        for (was, is) in was.iter().zip(is).filter(|(row, _)| at(row) <= whole) {
            assert_eq!(is, was, "{when}: {reader}: a row a landing made safe is as it was");
        }
    }
    for (was, is) in before.owner.iter().zip(&now.owner) {
        assert_eq!(is["attest"], was["attest"], "{when}: position {}'s signature", at(was));
    }
    board.sd.shutdown();
}

/// Checks a loss of power after a landing, wherever the landing came from.
///
/// One is a writer's, made inside its own commit and so before that
/// write's lines are in any file; the next the thread's; the last follows
/// a loss, on the board that came back from it.
#[test]
fn a_loss_of_power_after_a_landing_takes_no_row_and_no_signature() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    let daemon = board.sd.daemon();

    board.write();
    board.close_a_segment();
    daemon.hold_the_checkpoint_thread();
    daemon.set_checkpoint_bytes_bound(1);
    let whole = commit(board.sd.port(), &board.owner);
    // The head that a new checkpoint makes due would land another.
    daemon.refuse_the_next_head_once();
    let landed = board.signed_write();
    daemon.park_the_cadence();
    assert_eq!(daemon.newest_checkpoint().map(|c| c.seq.0), Some(landed), "the writer's own");
    board.write();
    let copy = after_a_loss_of_power(&board.sd, dir.path(), &Holes::new());
    assert_kept(copy.path(), &board.read(), whole, "after a writer's own landing");

    let whole = board.land();
    board.write();
    let copy = after_a_loss_of_power(&board.sd, dir.path(), &Holes::new());
    let before = board.read();
    board.sd.shutdown();
    assert_kept(copy.path(), &before, whole, "after the thread's");

    let board = Board::open(copy.path());
    let whole = board.land();
    board.write();
    let again = after_a_loss_of_power(&board.sd, copy.path(), &Holes::new());
    assert_kept(again.path(), &board.read(), whole, "after a second loss");
    board.sd.shutdown();
}

/// A board with a landing behind it, `commits.log` torn above that.
///
/// Nothing of it need be lost: the journal holds what the torn lines said
/// but for their times, their hands and their documents. Answers the feed as
/// it was served, and the position the file is torn at.
fn a_board_to_rebuild(dir: &Path) -> (Read, u64) {
    let board = Board::open(dir);
    board.write();
    let torn_at = board.land();
    board.write();
    let read = board.read();
    board.sd.shutdown();
    tear_commits_log_to(dir, torn_at);
    (read, torn_at)
}

/// Checks that a rebuilding finds what it reads, whatever lands meanwhile.
///
/// Two landings come while the walk is held. The power gone there leaves a
/// board whose next open rebuilds the rest. Then the walk lands in this run,
/// by files put anew at their names, and the next landing's waits are for
/// those: a loss of power after it takes nothing more than any other does.
#[test]
fn a_rebuilding_loses_no_row_to_the_landings_that_come_meanwhile() {
    let _held = hold();
    let dir = tempfile::tempdir().expect("tempdir");
    let (before, torn_at) = a_board_to_rebuild(dir.path());

    let board = Board::open_with_the_walk_held(dir.path());
    board.land();
    board.land();
    let cut = after_a_loss_of_power(&board.sd, dir.path(), &Holes::new());
    release_and_land(&board.sd);
    assert_kept(cut.path(), &before, torn_at, "the power gone while the feed was rebuilt");

    let whole = board.land();
    board.write();
    let cut = after_a_loss_of_power(&board.sd, dir.path(), &Holes::new());
    assert_kept(cut.path(), &board.read(), whole, "the power gone after the rebuilding");
    board.sd.shutdown();
}

/// How a rebuilding goes wrong at its end.
#[derive(Clone, Copy, Debug)]
enum GoesWrong {
    /// This file's twin cannot be made, its name taken by a directory.
    ///
    /// The rewrite is refused before its rename, and the file takes no line
    /// until a start.
    NotWritten(&'static str),
    /// Every rewrite fails past its rename.
    ///
    /// It is the directory's sync for all the daemon can tell, so the old
    /// files come back at their names with the loss.
    NotNamed,
    /// The walk's thread dies with the region unlanded.
    Dies,
}

/// Checks that a rebuilding that goes wrong at its end loses nothing.
///
/// Landings go on after it. After the operator's act and a start, every row
/// is there, for those who were shown it.
fn goes_wrong_and_loses_nothing(how: GoesWrong) {
    let _held = hold();
    let dir = tempfile::tempdir().expect("tempdir");
    let (before, torn_at) = a_board_to_rebuild(dir.path());
    let twin = |name: &str| dir.path().join(format!("{name}.compact"));

    let board = Board::open_with_the_walk_held(dir.path());
    let daemon = board.sd.daemon();
    let old = tempfile::tempdir().expect("tempdir");
    copy_files(dir.path(), old.path());
    match how {
        GoesWrong::NotWritten(name) => fs::create_dir(twin(name)).expect("take the name"),
        GoesWrong::NotNamed => daemon.fail_the_feeds_next_rewrite_past_rename(),
        GoesWrong::Dies => Daemon::panic_the_feed_walk(),
    }
    if let GoesWrong::Dies = how {
        let ended = |line: &String| line.starts_with("failure: the feed walk ended");
        Daemon::release_the_feed_walk();
        wait_until("the walk's end", PATIENCE, || daemon.lines_said().iter().any(ended));
    } else {
        release_and_land(&board.sd);
        assert!(!daemon.stopped_feed_files().is_empty(), "a file takes no line");
    }
    board.land();
    board.land();
    board.sd.shutdown();
    match how {
        GoesWrong::NotWritten(name) => fs::remove_dir(twin(name)).expect("the operator's act"),
        GoesWrong::NotNamed => {
            for name in ["commits.log", "feed-index.log"] {
                fs::copy(old.path().join(name), dir.path().join(name)).expect("the old file");
            }
        }
        GoesWrong::Dies => {}
    }
    assert_kept(dir.path(), &before, torn_at, &format!("{how:?}"));
}

/// `commits.log` stops: the rebuilt rows and every later one in memory alone.
#[test]
fn a_rebuilding_that_cannot_write_the_log_loses_no_row() {
    goes_wrong_and_loses_nothing(GoesWrong::NotWritten("commits.log"));
}

/// `feed-index.log` stops, which alone says who may see a rebuilt row.
#[test]
fn a_rebuilding_that_cannot_write_the_index_shows_no_row_to_a_stranger() {
    goes_wrong_and_loses_nothing(GoesWrong::NotWritten("feed-index.log"));
}

/// The new files' names go with a loss of power.
#[test]
fn a_rebuilding_whose_names_are_not_safe_loses_no_row() {
    goes_wrong_and_loses_nothing(GoesWrong::NotNamed);
}

/// The walk's thread panics.
#[test]
fn a_rebuilding_that_dies_loses_no_row() {
    goes_wrong_and_loses_nothing(GoesWrong::Dies);
}

/// Checks that what a failed wait was for is safe once written again alone.
///
/// One landing's wait fails for each of the three files, once, and what it
/// was for never reaches the disk though every later wait ends well. The
/// landing after it gives up nothing of that. Neither do a stop and a start
/// make it good, whose open reads the lines whole from the system's memory:
/// that open writes the files anew, and only then does a landing count on
/// them. A bare row stands among them, so that the index is needed too.
#[test]
fn what_a_failed_wait_was_for_is_held_until_it_is_written_anew() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    board.write_and_panic();
    let whole = board.land();
    board.write();
    board.write_and_panic();
    let mut holes = Holes::new();
    for name in WAITED_FOR {
        let file = fs::metadata(dir.path().join(name)).expect(name);
        let safe = made_safe(&board.sd, name, file.ino());
        holes.push((name, file.ino(), safe..file.len()));
        board.sd.daemon().fail_the_feeds_waits(name, false);
    }
    assert!(!holes[0].2.is_empty(), "lines of the log stand since the landing before");
    board.land();
    board.land();
    let cut = after_a_loss_of_power(&board.sd, dir.path(), &holes);
    let before = board.read();
    board.sd.shutdown();
    assert_kept(cut.path(), &before, whole, "the power gone after a failed wait");

    let board = Board::open(dir.path());
    let whole = board.land();
    board.write();
    let cut = after_a_loss_of_power(&board.sd, dir.path(), &holes);
    let when = "the power gone after a failed wait, a stop and a start";
    assert_kept(cut.path(), &board.read(), whole, when);
    board.sd.shutdown();
}

/// Waits until the landing at `newest` is all that stands, no other landing coming.
fn assert_let_go(sd: &Skepd, dir: &Path, newest: u64) {
    wait_until("what was held back to go", PATIENCE, || checkpoints_in(dir) == [newest]);
    let landed = sd.daemon().newest_checkpoint().map(|checkpoint| checkpoint.seq.0);
    assert_eq!(landed, Some(newest), "and by no landing");
}

/// Checks that what the landings held back goes as the rebuilding ends.
///
/// Two landings come while the walk is held, and one checkpoint stands past
/// the count. The walk lands, no write comes, and it goes with the journal
/// above it, which the daemon says once.
#[test]
fn what_was_held_back_goes_as_the_rebuilding_ends() {
    let _held = hold();
    let dir = tempfile::tempdir().expect("tempdir");
    let (before, torn_at) = a_board_to_rebuild(dir.path());
    let board = Board::open_with_the_walk_held(dir.path());
    board.land();
    board.land();
    let standing = checkpoints_in(dir.path());
    assert_eq!(standing.len(), 2, "one past the count: {standing:?}");

    release_and_land(&board.sd);
    assert_let_go(&board.sd, dir.path(), standing[1]);
    let said = || {
        let lines = board.sd.daemon().checkpoint_lines();
        lines.into_iter().filter(|line| line.contains("is given up, nothing needing it now: "))
    };
    wait_until("the line", PATIENCE, || said().count() > 0);
    let lines: Vec<String> = said().collect();
    assert_eq!(lines.len(), 1, "said once: {lines:?}");
    assert!(
        lines[0].starts_with(&format!(
            "landing: what was held back for the change feed is given up, nothing needing it now: \
             checkpoint.{} (",
            standing[0]
        )) && lines[0].contains(" journal bytes; the volume's free space "),
        "{lines:?}"
    );
    let cut = after_a_loss_of_power(&board.sd, dir.path(), &Holes::new());
    board.sd.shutdown();
    assert_kept(cut.path(), &before, torn_at, "the power gone once it was let go");
}

/// Checks that a writer's own landing holds nothing longer than its lines take.
///
/// The writer makes the checkpoint inside its commit, before that write's
/// lines are in any file, so the checkpoint before it stays. The lines are
/// written as the write is answered, and the checkpoint thread lets it go
/// before it says the landing's line, which so calls nothing held.
#[test]
fn a_writers_own_landing_holds_nothing_back_for_good() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    let daemon = board.sd.daemon();
    board.land();
    board.close_a_segment();
    daemon.hold_the_checkpoint_thread();
    daemon.set_checkpoint_bytes_bound(1);
    commit(board.sd.port(), &board.owner);
    daemon.refuse_the_next_head_once();
    let landed = commit(board.sd.port(), &board.owner);
    daemon.park_the_cadence();
    let standing = checkpoints_in(dir.path());
    assert_eq!(standing.len(), 2, "held for the write in hand");
    daemon.release_the_checkpoint_thread();
    assert_let_go(&board.sd, dir.path(), landed);
    // One line says it, of the landing as it stands once settled.
    let of_the_writer = || {
        let lines = daemon.checkpoint_lines();
        lines.into_iter().find(|line| line.contains(" ran inline on a writer "))
    };
    wait_until("the line", PATIENCE, || of_the_writer().is_some());
    let line = of_the_writer().expect("waited for");
    assert!(
        line.contains(&format!("; checkpoint.{} removed (", standing[0]))
            && !line.contains("HELD BACK"),
        "{line}"
    );
    board.sd.shutdown();
}

/// Checks that each landing brings one published head, while one is held back.
///
/// The newer checkpoint makes the room of the next, whose own base then finds
/// none. The older one alone stands, and the head that names the newer one is
/// followed by none that goes back to it: not until the next landing, which
/// brings one.
#[test]
fn a_head_never_goes_back_to_the_checkpoint_that_is_held_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    let (daemon, port) = (board.sd.daemon(), board.sd.port());
    let position = || expect_latest_head(port)["position"].as_u64().expect("a position");
    board.land();
    daemon.fail_the_feeds_waits("commits.log", true);
    board.land();
    commit(port, &board.owner);
    let standing = checkpoints_in(dir.path());
    assert_eq!(standing.len(), 2, "the older one is held back");
    let head = expect_latest_head(port);
    assert_eq!(head["base"]["seq"].as_u64(), Some(standing[1]), "{head}");

    daemon.fail_the_next_checkpoint_step(Step::CheckpointCreate, ErrorKind::StorageFull);
    daemon.service_the_checkpoint_now();
    assert_eq!(checkpoints_in(dir.path()), [standing[0]], "the newer one made room");
    commit(port, &board.owner);
    commit(port, &board.owner);
    assert_eq!(expect_latest_head(port), head, "no landing, and no head");

    daemon.checkpoint_now();
    let at = commit(port, &board.owner);
    commit(port, &board.owner);
    assert_eq!(position(), at, "one head for the landing");
    let landed = checkpoints_in(dir.path())[1];
    assert_eq!(expect_latest_head(port)["base"]["seq"].as_u64(), Some(landed));
    board.sd.shutdown();
}

/// Checks that a bare row of no document holds nothing back.
///
/// A delegation touches none, so `feed-index.log` takes no line for it, and
/// says by its fence instead that it knows the row. A landing right behind it
/// waits on nothing.
#[test]
fn a_bare_row_of_no_document_holds_nothing_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    let boot = open_session(board.sd.port(), 0);
    let prefix = next_prefix_under(board.sd.port(), None, "1");
    board.land();
    board.close_a_segment();
    let frame = format!(r#"{{"op":"delegate","new_prefix":"{prefix}","new_id":77}}"#);
    board.panic_past(&boot, &frame);
    board.sd.daemon().service_the_checkpoint_now();
    assert_eq!(checkpoints_in(dir.path()).len(), 1);
    let line = board.sd.daemon().checkpoint_lines().pop().expect("the landing's line");
    assert!(line.contains(" landed (") && !line.contains("HELD BACK"), "{line}");
    board.sd.shutdown();
}

/// Checks what the hourly line says while a failed wait holds the journal back.
///
/// It names each file, the position it is known safe through and the cause,
/// and the position the journal is held back above, the lowest of them; and
/// after a stop and a start, whose open writes the files anew, it says none
/// of it.
#[test]
fn the_hourly_line_says_what_a_failed_wait_holds_back_until_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = Board::open(dir.path());
    board.write_and_panic();
    board.land();
    let landed = board.sd.daemon().newest_checkpoint().expect("it landed").seq.0;
    board.write_and_panic();
    for name in WAITED_FOR {
        board.sd.daemon().fail_the_feeds_waits(name, false);
    }
    board.land();
    board.land();
    board.sd.daemon().set_standing_interval_millis(50);
    board.sd.daemon().release_the_checkpoint_thread();
    wait_until("the hourly line", PATIENCE, || !standing_lines(&board.sd).is_empty());
    let line = standing_lines(&board.sd).remove(0);
    let position_after = |words: &str| -> u64 {
        let rest = line.split(words).nth(1).unwrap_or_else(|| panic!("{words}: {line}"));
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().expect("a position")
    };
    let safe = WAITED_FOR.map(|name| {
        assert_eq!(line.matches(&format!("{name} may lack")).count(), 1, "{line}");
        position_after(&format!("{name} may lack on the disk what it holds above position "))
    });
    assert!(safe[0] >= landed, "commits.log, through a landing whose wait ended well: {line}");
    assert_eq!(line.matches(" (test seam: the wait refused); ").count(), 3, "{line}");
    let held = position_after("; the journal is held back above position ");
    assert_eq!(Some(&held), safe.iter().min(), "{line}");
    assert!(line.contains(&format!(" above position {held} until a restart; ")), "{line}");
    board.sd.shutdown();

    let board = Board::open(dir.path());
    board.land();
    board.sd.daemon().set_standing_interval_millis(50);
    wait_until("the hourly line", PATIENCE, || !standing_lines(&board.sd).is_empty());
    let line = standing_lines(&board.sd).remove(0);
    assert!(!line.contains("may lack") && !line.contains("held back"), "{line}");
    board.sd.shutdown();
}
