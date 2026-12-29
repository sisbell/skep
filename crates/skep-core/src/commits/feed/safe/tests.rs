use super::*;
use skep_util::file::Appender;

/// Returns the feed as a landing reads it, each file made in `dir`.
///
/// Every file holds its lines through `through`; `bare` is the last bare
/// position, which alone needs the index.
fn feed(dir: &Path, through: [u64; 3], bare: Option<u64>) -> FeedNow {
    let needed = [Some(u64::MAX), Some(u64::MAX), bare];
    let mut place = 0;
    let files = WAITED_FOR.map(|name| {
        let file = FileNow {
            handle: Appender::open(&dir.join(name), 0o600).and_then(|a| a.sync_handle()),
            holds_through: through[place],
            needed_through: needed[place],
            stopped: None,
        };
        place += 1;
        file
    });
    FeedNow { files, rebuilding: None }
}

/// Returns the notes that stand beside the files in `dir`.
fn notes(dir: &Path) -> Vec<&'static str> {
    WAITED_FOR.into_iter().filter(|name| dir.join(format!("{name}.unsafe")).exists()).collect()
}

/// Checks the answer over files that are whole, behind, stopped or rebuilt.
///
/// The answer is the lowest position a file it needs is safe through, and why
/// it lies below the landing is told by the file's own state. The index is
/// waited for and counted only through the last bare position. No note is
/// left behind a wait that ended well.
#[test]
fn the_answer_is_what_every_needed_file_holds_safely_and_says_what_it_waits_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let safety = Safety::new(dir.path(), &Lines::new());

    // The index is behind, and no bare position rests on it.
    assert_eq!(safety.needed_above(feed(dir.path(), [9, 9, 4], None), 9), 9);
    assert_eq!(safety.held_for(), []);
    assert_eq!(safety.made_safe(INDEX_FILE), None, "nor is it waited for");
    assert!(safety.made_safe(SIDECAR_FILE).is_some() && safety.made_safe(ATTEST_FILE).is_some());
    assert_eq!(notes(dir.path()), [] as [&str; 0]);

    // A landing of a write whose lines are not written yet.
    assert_eq!(safety.needed_above(feed(dir.path(), [9, 9, 9], None), 12), 9);
    assert_eq!(safety.held_for(), [HeldFor::InHand], "said once for the two files");

    // A bare position at 11: the index counts through it, and no further.
    let mut now = feed(dir.path(), [14, 14, 10], Some(11));
    now.files[2].stopped = Some(11);
    assert_eq!(safety.needed_above(now, 14), 10);
    let stopped = StoppedFile { name: INDEX_FILE, since: 11 };
    assert_eq!(safety.held_for(), [HeldFor::Stopped(stopped)]);
    assert_eq!(safety.needed_above(feed(dir.path(), [14, 14, 11], Some(11)), 14), 14);

    // The feed being rebuilt above 14.
    let pending = FeedPending { region: Some((14, 20)), unsorted: None };
    let mut now = feed(dir.path(), [14, 25, 11], Some(11));
    now.rebuilding = Some(pending);
    assert_eq!(safety.needed_above(now, 25), 14);
    assert_eq!(safety.held_for(), [HeldFor::Rebuilding(pending)]);
}

/// Checks that a failed wait is made good by no later one, nor by an open.
///
/// Each file's wait fails once: the answer stays at what was safe before,
/// though the file goes on growing and no later wait is refused, the failure
/// is said once and the note stays. The next open finds the note and writes
/// the file anew, after which the note is gone and the file counts again;
/// where that rewrite fails the file is in doubt from the start and the note
/// stays for the open after.
#[test]
fn a_failed_wait_holds_until_the_file_is_written_anew() {
    for (place, name) in WAITED_FOR.into_iter().enumerate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lines = Lines::new();
        let safety = Safety::new(dir.path(), &lines);
        assert_eq!(safety.needed_above(feed(dir.path(), [5; 3], Some(5)), 5), 5);
        safety.fail_waits(name, false);
        for landed in [8, 11, 14] {
            assert_eq!(
                safety.needed_above(feed(dir.path(), [landed; 3], Some(landed)), landed),
                5,
                "{name} at {landed}"
            );
        }
        let cause = "test seam: the wait refused".to_string();
        let doubt = FileInDoubt { name, safe_through: 5, cause };
        assert_eq!(safety.held_for(), [HeldFor::InDoubt(doubt.clone())]);
        assert_eq!(safety.in_doubt(), [doubt]);
        assert_eq!(notes(dir.path()), [name], "the note stands, and no other");
        let said = lines.said().lock().clone();
        assert_eq!(said.len(), 1, "once for the file, whatever landings follow: {said:?}");
        assert!(said[0].starts_with(&format!("failure: {name}: the wait for the disk at the ")));

        // The next open, refused its rewrite, and the one after it.
        let lines = Lines::new();
        let safety = Safety::new(dir.path(), &lines);
        let refused = || Ok(Err(io::Error::from(io::ErrorKind::StorageFull)));
        safety.write_anew(name, refused).expect("the board opens all the same");
        assert_eq!(safety.needed_above(feed(dir.path(), [20; 3], Some(20)), 20), 0, "{name}");
        assert_eq!(notes(dir.path()), [name]);
        let safety = Safety::new(dir.path(), &lines);
        safety.write_anew(name, || Ok(Ok(64))).expect("written anew");
        assert_eq!(notes(dir.path()), [] as [&str; 0]);
        assert_eq!(safety.needed_above(feed(dir.path(), [20; 3], Some(20)), 20), 20, "{name}");
        let rewrite = || panic!("no note stands, so {name} is not written again");
        safety.write_anew(WAITED_FOR[place], rewrite).expect("nothing to do");
    }
}

/// Checks that a file whose note cannot be made is not waited for at all.
///
/// A wait that could fail with nothing left to say so would be forgotten by
/// the next open, so the landing holds the file back and the next one tries
/// again, the failure said once until a landing could.
#[test]
fn a_wait_whose_failure_could_not_be_noted_is_not_made() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lines = Lines::new();
    let safety = Safety::new(dir.path(), &lines);
    let obstacle = dir.path().join("commits.log.unsafe");
    std::fs::create_dir(&obstacle).expect("the note's name taken");
    for landed in [5, 8] {
        assert_eq!(safety.needed_above(feed(dir.path(), [landed; 3], None), landed), 0);
        assert!(matches!(
            safety.held_for().as_slice(),
            [HeldFor::NotWaited { name: SIDECAR_FILE, .. }]
        ));
    }
    assert_eq!(safety.made_safe(SIDECAR_FILE), None);
    assert_eq!(lines.said().lock().len(), 1);
    std::fs::remove_dir(&obstacle).expect("the obstacle gone");
    assert_eq!(safety.needed_above(feed(dir.path(), [8; 3], None), 8), 8, "and the next one waits");
}

/// Checks the words of the waits' lines and of the landing's reasons.
#[test]
fn the_waits_lines_say_what_is_in_doubt_and_what_to_do() {
    let full = io::Error::new(io::ErrorKind::StorageFull, "no room");
    let other = io::Error::other("Input/output error (os error 5)");
    let failed = WaitFailedLine { name: ATTEST_FILE, landed: 90, safe_through: 60, error: &other };
    assert_eq!(
        failed.to_string(),
        "feed-attest.log: the wait for the disk at the landing at position 90 failed: \
         Input/output error (os error 5); what the file holds above position 60 may not be on the \
         disk, whatever a later wait answers; no write is refused for it, and the journal it can \
         be made from again is held back and grows until a restart, whose open writes \
         the file anew — restart soon; check the volume, its device and the board user's quota \
         before that restart: its open writes this file"
    );
    assert_eq!(
        NotWaitedLine { name: SIDECAR_FILE, landed: 90, error: &full }.to_string(),
        "commits.log: the landing at position 90 could not wait for the disk: the volume is full \
         (no room); it gave up nothing the file's lines could still be made from, and the next \
         landing tries again"
    );
    assert_eq!(
        WrittenAnewLine { name: SIDECAR_FILE, bytes: 4_096, elapsed_ms: 7 }.to_string(),
        "commits.log: a wait for the disk failed or was cut short before this start, so the file \
         was written anew: 4096 bytes, safe on the disk, in 7 ms"
    );
    assert_eq!(
        NotWrittenAnewLine { name: INDEX_FILE, error: &full }.to_string(),
        "feed-index.log: a wait for the disk failed or was cut short before this start, and the \
         file could not be written anew: the volume is full (no room); what it holds may not be \
         on the disk; no write is refused for it, and the journal it can be made from again is \
         held back and grows until a start that can write it — restart soon; free room \
         before that restart: its open writes this file"
    );
    let pending = FeedPending { region: Some((14, 20)), unsorted: None };
    for (why, words) in [
        (
            HeldFor::InHand,
            "the newest write's own lines are not written yet, and what is held goes once they \
             are",
        ),
        (
            HeldFor::Rebuilding(pending),
            "the change feed is still being rebuilt over positions (14, 20], and what is held \
             goes as that ends",
        ),
        (
            HeldFor::RebuildingEnded(pending),
            "the change feed's rebuilding ended short of positions (14, 20], and a restart takes \
             it up again — restart soon",
        ),
        (
            HeldFor::Stopped(StoppedFile { name: SIDECAR_FILE, since: 31 }),
            "commits.log takes no line since position 31, and a restart makes it whole — clear \
             its cause, then restart soon",
        ),
        (
            HeldFor::InDoubt(FileInDoubt {
                name: ATTEST_FILE,
                safe_through: 60,
                cause: "Input/output error (os error 5)".into(),
            }),
            "feed-attest.log may lack on the disk what it holds above position 60 (Input/output \
             error (os error 5)), and a restart writes it anew — clear the cause, then restart \
             soon",
        ),
        (
            HeldFor::NotWaited { name: SIDECAR_FILE, cause: "no room".into() },
            "commits.log could not be waited for (no room), and the next landing tries again",
        ),
    ] {
        assert_eq!(why.to_string(), words);
    }
}
