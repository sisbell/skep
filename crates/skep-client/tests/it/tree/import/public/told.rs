//! What a line is told of a project that an earlier run left: whichever check ends it,
//! beside a look of the same commit, and of the files that were sent and that nothing
//! names yet.

use super::parts::{in_parts, yes_to};
use super::*;

/// Asks that `answer` is a refusal that sent nothing, and says how far the words of the
/// stopped project are public.
fn refused_and_told(bench: &Bench, wanted: &Wanted, judge: Judge, since: u64, what: &str) -> Ended {
    let (answer, went) = bench.made_as(wanted, judge, &mut owner(bench));
    let what = format!("{what}, {:?}", wanted.act);
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{what}: {:?}", answer.said);
    sent_nothing(&answer, &went);
    tells_what_is_public(bench, &answer, since, &what);
    assert!(answer.document()["public"]["positions"].as_u64().is_some_and(|words| words > 0), "{what}: {}", answer.document()["public"]);
    answer
}

/// WHICHEVER CHECK ENDS THE LINE, it says what an earlier run made public: under another
/// option, in a clone that lacks a file, at a board that takes less at a time by now, and
/// over a record that this build cannot go by or read.
#[test]
fn a_line_that_a_check_ends_tells_how_far_an_earlier_run_came() {
    alone_of(module_path!(), "a_line_that_a_check_ends_tells_how_far_an_earlier_run_came", || {
        let bench = Bench::new();
        let (folder, commit) = little_project(&bench, "made");
        let since = head(&bench);
        let wanted = publishes(&folder, "main");
        agreed(&bench, &wanted, ended_after(WORDS + 2));
        let on = going_on(&publishes(&folder, &commit));

        for (what, wanted) in [("another name", Wanted { name: Some(b"other".to_vec()), ..on.clone() }), ("another pattern", excluding(&on, &["/d/"]))] {
            refused_and_told(&bench, &wanted, passes(), since, what);
        }
        let bounded = || -> Judge { Box::new(|_, frame| if frame["op"] == "publish_cost" { Fate::Respelled("\"position_budget\":1048576", "\"position_budget\":1000000") } else { Fate::Passes }) };
        let said = refused_and_told(&bench, &on, bounded(), since, "a lower bound").said.join("\n");
        assert!(said.contains("cannot go on now"), "{said}");
        let respelled = |with: &'static str| -> Judge { Box::new(move |line, _| if line.starts_with("POST /op") { Fate::Respelled("\\\"exclude\\\":[]", with) } else { Fate::Passes }) };
        for (what, with) in [("a member of a newer build", "\\\"exclude\\\":[],\\\"folded\\\":true"), ("a member that does not read", "\\\"exclude\\\":7")] {
            for wanted in [&wanted, &on] {
                refused_and_told(&bench, wanted, respelled(with), since, what);
            }
        }

        // A clone of which one file's words are not here: how far they go is told all
        // the same, and not which files they are.
        let clone = bench.dir.path().join("clone");
        git(&folder, &["clone", "-q", "--no-hardlinks", ".", clone.to_str().expect("text")]);
        let blob = git(&folder, &["rev-parse", "main:d/run.sh"]);
        fs::remove_file(clone.join(".git/objects").join(&blob[..2]).join(&blob[2..])).expect("the words of a file");
        for wanted in [publishes(&clone, &commit), going_on(&publishes(&clone, &commit))] {
            let said = refused_and_told(&bench, &wanted, passes(), since, "a clone that lacks a file").said.join("\n");
            assert!(said.contains("the names of its files first, and then their words, as far as they had gone out"), "{said}");
        }

        // By its address alone, from no clone.
        let tree = listed(&bench)[0].tree.address.clone();
        let (asked, _) = given_up(&bench, &Stopped::Tree(tree), "by its address");
        let said = asked.said.join("\n");
        assert!(said.contains("Which files' words are among them is not known from here") && said.contains("as long as the import is not given up. Afterwards no line does."), "{said}");
    });
}

/// A LOOK AND A PROJECT OF ONE COMMIT are two things: a line for the one, met by the
/// other where that stopped, says of each what it is. A look is called public by none,
/// and a project that stands is named beside it.
#[test]
fn a_look_that_stopped_is_called_public_by_no_line() {
    alone_of(module_path!(), "a_look_that_stopped_is_called_public_by_no_line", || {
        for a_project_stands in [false, true] {
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let wanted = publishes(&folder, "main");
            let project = a_project_stands.then(|| published(&bench, &wanted).0.tree.expect("a tree"));
            let look = Wanted { published: false, ..wanted.clone() };
            let (stopped, _) = bench.made_as(&look, ended_after(6), &mut owner(&bench));
            let tree = stopped.tree.clone().expect("a look");
            assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);

            for wanted in [&wanted, &dry(&wanted)] {
                let (answer, went) = bench.made_as(wanted, passes(), &mut owner(&bench));
                assert_eq!((answer.ending, answer.exit_code(), answer.tree.as_ref()), (Ending::Refused, 3, Some(&tree)), "{:?}", answer.said);
                sent_nothing(&answer, &went);
                let said = answer.said.join("\n");
                for part in ["empty page", "public for good", "Public for good", "listed as a project"] {
                    assert!(!said.contains(part), "`{part}` of a look: {said}");
                }
                assert!(answer.document()["public"].is_null(), "{}", answer.document());
                let beside = project.as_ref().map(|project| format!("A published project of this commit stands too, and is whole: {project}."));
                assert_eq!(said.contains("A published project of this commit"), a_project_stands, "{said}");
                assert!(beside.is_none_or(|beside| said.contains(&beside)), "{said}");
            }
            // The two ways on are the look's.
            let on = Wanted { published: false, ..going_on(&wanted) };
            let (whole, _) = bench.made_as(&on, passes(), &mut owner(&bench));
            assert_eq!((whole.ending, whole.tree.as_ref()), (Ending::Landed, Some(&tree)), "{:?}", whole.said);
        }

        // The other way round: a line for a look, over a project that stopped.
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let (since, wanted) = (head(&bench), publishes(&folder, "main"));
        agreed(&bench, &wanted, ended_after(WORDS + 2));
        refused_and_told(&bench, &Wanted { published: false, ..wanted }, passes(), since, "a line for a look");
    });
}

/// WHAT WAS SENT AND STANDS IN NO WORDS YET is named after a run that ended with no
/// answer, each with until when: by the line typed again and by the continue's plan,
/// which sends it no second time. One that the draft holds is no more among them.
#[test]
fn a_file_that_was_sent_and_that_nothing_names_is_told_by_the_next_line() {
    alone_of(module_path!(), "a_file_that_was_sent_and_that_nothing_names_is_told_by_the_next_line", || {
        let bench = Bench::new();
        let folder = bench.folder("made", &[("a.txt", "x".repeat(130).as_bytes()), ("b.txt", b"some\n"), ("z.png", &binary(300, 3))]);
        committed(&folder);
        let since = head(&bench);
        let wanted = publishes(&folder, "main");
        // Its first part is out, and the picture's cell comes with the last.
        let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(ended_after(5)), &mut owner(&bench));
        assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
        const TELLS: &str = "Sent and not yet placed, each counted against the account until the board lets it go: z.png until ";
        assert_eq!(stopped.said.join("\n").matches(TELLS).count(), 1, "{:?}", stopped.said);

        let (again, _) = bench.made_as(&wanted, in_parts(passes()), &mut owner(&bench));
        assert_eq!((again.ending, again.said.join("\n").matches(TELLS).count()), (Ending::Refused, 1), "{:?}", again.said);
        tells_what_is_public(&bench, &again, since, "the line again");
        let on = going_on(&wanted);
        let (asked, _) = bench.made_as(&on, in_parts(passes()), &mut owner(&bench));
        let plan = asked.plan.as_ref().expect("a plan").said().join("\n");
        assert_eq!((asked.ending, plan.matches(TELLS).count(), asked.said.join("\n").matches(TELLS).count()), (Ending::Refused, 1, 0), "once: {plan} {:?}", asked.said);
        assert_eq!(asked.document()["said"].to_string().matches(TELLS).count(), 1, "{}", asked.document()["said"]);

        // Its cell stands in the draft from the last insert on, and names it there.
        let (stopped, went) = bench.made_as(&yes_to(&bench, &on), in_parts(ended_after(5)), &mut owner(&bench));
        assert_eq!((stopped.ending, writes(&went).len()), (Ending::Stopped, 5), "{:?}", stopped.said);
        let (again, _) = bench.made_as(&wanted, in_parts(passes()), &mut owner(&bench));
        assert!(!again.said.join("\n").contains("Sent and not yet placed"), "{:?}", again.said);
        tells_what_is_public(&bench, &again, since, "the line once more");
        let (whole, went) = bench.made_as(&yes_to(&bench, &on), in_parts(passes()), &mut owner(&bench));
        assert_eq!(whole.ending, Ending::Landed, "{:?}", whole.said);
        assert_eq!(begun(&went), 0, "it is sent no second time");
    });
}

/// A GIVING UP BY ANOTHER HAND at any request ahead of a continue's yes leaves an answer
/// that knows of the words, where the run had found them: they are public still, the
/// project is called listed no more, and no way on with it is named.
#[test]
fn a_continue_whose_project_is_given_up_meanwhile_tells_what_is_public() {
    alone_of(module_path!(), "a_continue_whose_project_is_given_up_meanwhile_tells_what_is_public", || {
        let cases = each(|n| {
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let (since, wanted) = (head(&bench), publishes(&folder, "main"));
            agreed(&bench, &wanted, ended_after(WORDS + 2));
            let (mut count, mut gives_up) = (0, Some(giving_up(&bench, &listed(&bench)[0].tree.address)));
            let judge: Judge = Box::new(move |_, _| {
                count += 1;
                if count == n {
                    gives_up.take().into_iter().for_each(|gives_up| gives_up());
                }
                Fate::Passes
            });
            let (answer, went) = bench.made_as(&going_on(&wanted), judge, &mut owner(&bench));
            if went.len() < n {
                return false;
            }
            let what = format!("given up at request {n}, {}", went[n - 1].line);
            sent_nothing(&answer, &went);
            assert!(matches!(answer.ending, Ending::Refused | Ending::Stopped), "{what}: {:?}", answer.said);
            if answer.plan.is_none() || !answer.answers_its_plan() {
                tells_what_is_public(&bench, &answer, since, &what);
                let said = answer.said.join("\n");
                assert!(!said.contains("--continue") && !said.contains("--abandon"), "{what}: {said}");
                // Told by its number, but where it was on no list by the first look.
                assert!(!answer.document()["public"]["positions"].is_null() || answer.said[0].contains("was given up, and no import goes on with it. What it had published by then stays public for good."), "{what}: {said}");
            }
            true
        });
        assert!(cases > 20, "{cases}");
    });
}

/// Returns the giving up of `tree`, by its owner in sessions of their own.
fn giving_up(bench: &Bench, tree: &str) -> impl FnOnce() + Send + use<> {
    let (board, device, signer, which) = (bench.board(), bench.device_again(), Arc::new(bench.device_again()), Stopped::Tree(tree.to_string()));
    move || {
        let mut hand = Hand { signer: Some(signer), ..Hand::holding(&device, 1) };
        let yes = abandon(&board, &which, None, &Settings::default(), &mut hand.at(&board)).digest.expect("a digest");
        let done = abandon(&board, &which, Some(&yes), &Settings::default(), &mut hand.at(&board));
        assert_eq!(done.ending, Ending::Done, "{:?}", done.said);
    }
}

/// A CONTINUE WHOSE SESSION ENDED while a person read its plan keeps their yes, also
/// where a file of the run before lies on the board with nothing to name it.
#[test]
fn a_continue_keeps_its_yes_over_a_session_that_ended() {
    alone_of(module_path!(), "a_continue_keeps_its_yes_over_a_session_that_ended", || {
        let bench = Bench::new();
        let folder = bench.folder("made", &[("a.txt", "x".repeat(130).as_bytes()), ("z.png", &binary(300, 3))]);
        committed(&folder);
        let wanted = publishes(&folder, "main");
        let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(ended_after(5)), &mut owner(&bench));
        assert!(stopped.said.join("\n").contains("Sent and not yet placed"), "{:?}", stopped.said);

        let shown = Arc::new(Mutex::new(0));
        let (seen, mut sessions, mut ended_with) = (shown.clone(), 0, None);
        let judge: Judge = Box::new(move |line, _| {
            sessions += usize::from(line.starts_with("POST /session"));
            if *seen.lock().unwrap() == 1 && ended_with.is_none() {
                ended_with = Some(sessions);
            }
            if ended_with == Some(sessions) && line.starts_with("POST /op") { Fate::Ended } else { Fate::Passes }
        });
        let mut hand = person(&bench, &[true, true]);
        hand.at_the_plan = Some(Box::new(move || *shown.lock().unwrap() += 1));
        let (whole, _) = bench.made_as(&going_on(&wanted), in_parts(judge), &mut hand);
        assert_eq!((whole.ending, hand.words.len()), (Ending::Landed, 1), "{:?}", whole.said);
    });
}
