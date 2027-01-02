//! THE LINE, BETWEEN TWO MACHINES: a line made, answered and let in through the
//! library's public surface alone, no daemon and no board. The person types what
//! the other machine printed and is never told what is expected, so two machines
//! that made different signs would fail here (CLIENT-3091). And the memory: where
//! a process may not have it, that is an answer, and nothing was made.

use std::time::{Duration, SystemTime};

use skep_client::ceremony::line::{Act, AnswerRefused, Kind, Line, Memory};
use skep_client::origin::Origin;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::person::{Abandoned, Consent, Person, SignsAsked};
use skep_client::sheet::Label;
use skep_client::sign::signer_from_seed;
use skep_identity::{canonical_record, Enrollment};

/// Set in the child that [`too_little_memory_is_an_answer`] starts.
#[cfg(target_os = "linux")]
const IN_THE_CHILD: &str = "SKEP_TEST_LINE_WITHOUT_MEMORY";

fn record(keys: &[(u8, bool)]) -> String {
    let keys: Vec<Enrollment> = keys.iter().map(|(seed, anchor)| Enrollment::new(signer_from_seed(&[*seed; 32]).public_key().clone(), *anchor, Some("Zoé's \"laptop\" ".into())).unwrap()).collect();
    canonical_record(&keys[..], None)
}

fn made(act: Act) -> Line {
    let until = SystemTime::now() + Duration::from_secs(30 * 60);
    Line::make(act, &Origin::parse("https://board.example:8443").unwrap(), "1.0.12.1.31", 4_294_967_301, until).unwrap()
}

/// Puts the question for the signs to a person who types `typed`.
fn asked(typed: &str) -> String {
    let mut person = Scripted::new(vec![Script::Typed(typed.into())]);
    let typed = person.signs_typed(Consent(SignsAsked { text: "the signs on the other screen?".into() })).unwrap();
    assert_eq!(person.transcript, ["CONSENT signs: the signs on the other screen?"]);
    typed
}

#[test]
fn a_key_is_let_in_by_the_signs_that_each_machine_prints_for_the_other() {
    let acts = [
        (Act::Join, record(&[(1, false)])),
        (Act::Replace, record(&[(1, false)])),
        (Act::Handoff, record(&[(2, true), (1, false), (3, true)])),
        (Act::Hire(Label::new("Zoé's \"laptop\" ").unwrap()), record(&[(1, false)])),
        (Act::Officer, record(&[(2, true)])),
    ];
    for (act, record) in acts {
        let old = made(act.clone());
        // What goes between the two machines is text and nothing else.
        let line = format!("\r\n  {}  \r\n", old.text().as_str());

        let memory = Memory::take().unwrap();
        let new = Line::read(line.as_bytes()).unwrap();
        assert_eq!((new.act(), new.origin().as_str(), new.account(), new.principal(), new.until()), (&act, "https://board.example:8443", "1.0.12.1.31", 4_294_967_301, old.until()));
        let answer = new.answer(record.as_bytes(), memory).unwrap();
        let on_the_new_screen = answer.signs().to_string();
        assert_eq!(on_the_new_screen.replace(' ', "").len(), if new.kind() == Kind::Officer { 32 } else { 12 });

        let memory = Memory::take().unwrap();
        // An answer that lost a row is brought again, and the memory is still held.
        let cut: String = answer.text().split_inclusive('\n').skip(3).collect();
        assert_eq!(old.fit(cut.as_bytes(), &memory).unwrap_err(), AnswerRefused::NotWhole);
        let arrived = old.fit(answer.text().replace('\n', "\r\n").as_bytes(), &memory).unwrap().arrived(memory);
        assert!(arrived.signs_typed(&asked("no")).is_none());
        let let_in = arrived.signs_typed(&asked(&on_the_new_screen)).expect("both machines made the same signs");
        assert_eq!(let_in.record, record);

        let on_the_old_screen = let_in.four.to_string();
        assert!(answer.four_typed(&asked(&on_the_old_screen)), "both machines made the same four");
        assert!(!answer.four_typed(&asked(&on_the_new_screen)));
    }
}

/// The scripted person cannot answer with what is expected: nobody told them.
#[test]
#[should_panic(expected = "the script answered the question for the signs with Confirm(true)")]
fn the_scripted_person_has_no_signs_of_their_own() {
    let _ = Scripted::new(vec![Script::Confirm(true)]).signs_typed(Consent(SignsAsked { text: "?".into() }));
}

#[test]
fn a_person_who_leaves_or_says_no_types_no_signs() {
    let ask = |script| Scripted::new(script).signs_typed(Consent(SignsAsked { text: "?".into() }));
    assert_eq!(ask(vec![Script::Abandon]), Err(Abandoned));
    assert_eq!(ask(vec![Script::Confirm(false)]), Ok("no".into()));
}

/// Four threads that each take the memory and work the signs out go one behind
/// another and come to the same: none takes what another just gave back.
#[test]
fn machines_at_work_at_one_time_do_not_take_each_others_memory() {
    let line = made(Act::Join);
    let text = line.text();
    let answer = line.answer(record(&[(1, false)]).as_bytes(), Memory::take().unwrap()).unwrap();
    std::thread::scope(|threads| {
        for _ in 0..3 {
            threads.spawn(|| {
                let memory = Memory::take().unwrap();
                let old = Line::read(text.as_str().as_bytes()).unwrap();
                let arrived = old.fit(answer.text().as_bytes(), &memory).unwrap().arrived(memory);
                assert!(arrived.signs_typed(&answer.signs().to_string()).is_some());
            });
        }
    });
}

/// CLIENT-3088: a process that may not have 128 MB is told so and goes on. It is
/// a child of this one, since the limit is a process's own. A Mac holds no
/// process to such a limit.
#[cfg(target_os = "linux")]
#[test]
fn too_little_memory_is_an_answer() {
    if std::env::var_os(IN_THE_CHILD).is_some() {
        assert!(Memory::take().is_err());
        println!("told, and going on");
        return;
    }
    // In KiB, and less than the signs take alone.
    let run = std::process::Command::new("sh")
        .args(["-c", "ulimit -v 120000 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "line::too_little_memory_is_an_answer", "--nocapture", "--test-threads=1"])
        .env(IN_THE_CHILD, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success() && said.contains("told, and going on"), "{run:?}");
}
