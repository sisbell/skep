//! What an import tells of what it did not make, did not ask or did not see
//! hold still: pages of the account's that a link leads to, one reading that
//! came otherwise, a folder that is another than the look by now, a file that
//! comes between the plan and the first write, and a dry run that lost a read.

use super::*;

/// A page that a link leads to is not called left over: not the tree of another
/// look that was made since the stop, nor a file of it that holds nothing. An
/// empty page of the person's own, which nothing names, is.
#[test]
fn a_page_that_a_link_leads_to_is_not_called_left_over() {
    let bench = Bench::new();
    let (folder, other) = (little(&bench, "stopped", 1), bench.folder("other", &[("pkg/__init__.py", b""), ("pkg/a.py", b"a = 1\n")]));
    let (stopped, _) = bench.made_as(&look_at(&folder), ended_after(TITLED + 5), &mut Hand::of(&bench));
    assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
    let (whole, _) = bench.landed(&look_at(&other));
    let (answer, _) = bench.made(&going_on(&look_at(&folder)));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    assert!(!answer.said.join(" ").contains("left over"), "{:?}", answer.said);
    assert_eq!(bench.holds(whole.tree.as_deref().expect("a tree")).len(), 2);

    let folder = little(&bench, "stopped again", 2);
    bench.made_as(&look_at(&folder), ended_after(TITLED + 5), &mut Hand::of(&bench));
    bench.landed(&look_at(&bench.folder("a third", &[("empty", b"")])));
    let own = mint(&bench.board(), &bench.bare, ACCOUNT, false);
    let (answer, _) = bench.made(&going_on(&look_at(&folder)));
    let told: Vec<&String> = answer.said.iter().filter(|line| line.contains("left over")).collect();
    assert!(matches!(&told[..], [line] if line.contains(&format!("named by nothing: {own}. It may be left over"))), "{:?}", answer.said);
}

/// ONE READING THAT CAME OTHERWISE gives the look no state, at a first run and
/// at a continue, and is told for what it is: read once more it does not come
/// so again, so what is next is the going on, which lands the look, and never
/// the giving up.
#[test]
fn one_reading_that_came_otherwise_hands_on_no_giving_up() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", b"alpha\n"), ("b.txt", b"beta\n")]);
    for wanted in [look_at(&folder), going_on(&look_at(&folder))] {
        let judge: Judge = Box::new(|line, _| if line.starts_with("POST /op retrieve") { Fate::Garbled("alpha", "alphX") } else { Fate::Passes });
        let (answer, went) = bench.made_as(&wanted, judge, &mut Hand::of(&bench));
        assert_eq!((answer.ending, answer.exit_code(), answer.next.as_ref()), (Ending::Mismatched, 3, Some(&Next::Continue)), "{:?}", answer.said);
        assert!(answer.said.join(" ").contains("Read once more, it did not come so again") && answer.differing_files == ["a.txt"], "{:?}", answer.said);
        assert!(!went.iter().any(|went| went.op() == "make_link" && went.frame.to_string().contains(T_SNAPSHOT)), "no state was made");
    }
    assert_eq!(bench.made(&going_on(&look_at(&folder))).0.ending, Ending::Landed);
}

/// WHAT A CONTINUE TELLS IS OF THE LOOK: its document gives the commit that the
/// record names, and not how the folder stands to git by now, and lists nothing
/// as left out, which no list of the first start says. One that finds the
/// import finished says nothing of the folder at all, a secret among it.
#[test]
fn a_continue_tells_of_the_look_and_not_of_the_folder_by_now() {
    away_from_the_machine("told::a_continue_tells_of_the_look_and_not_of_the_folder_by_now", || {
        let bench = Bench::new();
        let folder = bench.folder("made", &[("a.txt", b"one\n"), ("b.txt", b"two\n"), (".gitignore", b"*.log\n"), ("x.log", b"l\n")]);
        git(&folder, &["init", "-q", "-b", "main"]);
        git(&folder, &["add", "-A"]);
        git(&folder, &["commit", "-q", "-m", "one"]);
        let first = git(&folder, &["rev-parse", "HEAD"]);
        let (stopped, _) = bench.made_as(&look_at(&folder), ended_after(TITLED + 5), &mut Hand::of(&bench));
        assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
        put(&folder.join("a.txt"), b"another\n");
        git(&folder, &["commit", "-q", "-am", "two"]);
        put(&folder.join("b.txt"), b"an edit\n");
        put(&folder.join("new.txt"), b"new\n");
        let mut hand = Hand::of(&bench);
        let (answer, _) = bench.made_as(&going_on(&look_at(&folder)), passes(), &mut hand);
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        let document = answer.document();
        assert_eq!((&document["git"], &document["statement"]["commit"], &document["left_out_paths"]), (&json!({"commit": first}), &json!(first), &Value::Null));
        assert!(document["statement"]["left_out"] == json!(["ignore"]) && !document["sentence"].as_str().expect("it opens").contains("leave"), "{document}");
        let before = hand.plans[0].before_the_act().join("\n");
        assert!(before.contains(&format!("which was at commit {first}")) && !before.contains(&git(&folder, &["rev-parse", "HEAD"])), "{before}");
        // What the screen says ahead of the act the document has too.
        assert_eq!(document["said_before"].as_array().map(Vec::len), Some(before.lines().count()));

        put(&folder.join("new.txt"), a_token().as_bytes());
        let (again, _) = bench.made(&going_on(&look_at(&folder)));
        assert_eq!((again.ending, again.exit_code()), (Ending::Unchanged, 0), "{:?}", again.said);
        let document = again.document();
        assert!(["files", "matches", "git", "left_out_paths"].iter().all(|member| document.get(member).is_none()) && !again.said.join(" ").contains("secret"), "{document}");
        assert_eq!(document["uploads"], json!({"sent": []}));
    });
}

/// WHAT COMES BETWEEN THE PLAN AND THE FIRST WRITE has the plan made and shown
/// again as a file that changed does: a new file, one that is gone, and a new
/// ignore file, whose line keeps out what it was written for. What is left out
/// may come and go. At a continue a line that has come stops it.
#[test]
fn what_comes_before_the_first_write_has_the_plan_made_again() {
    let bench = Bench::new();
    let files: [(&str, &[u8]); 3] = [("a.txt", b"one\n"), ("diary.txt", b"mine\n"), (".gitignore", b"*.log\n")];
    type Moves = fn(&Path);
    let cases: [(&str, Moves, &[&str], usize); 5] = [
        ("a new ignore file", |at| put(&at.join(".skepignore"), b"diary.txt\n"), &[".gitignore", ".skepignore", "a.txt"], 2),
        ("one beneath", |at| put(&at.join("d/.skepignore"), b"x\n"), &[".gitignore", "a.txt", "d/.skepignore", "diary.txt"], 2),
        ("a new file", |at| put(&at.join("new.txt"), b"new\n"), &[".gitignore", "a.txt", "diary.txt", "new.txt"], 2),
        ("a file that is gone", |at| fs::remove_file(at.join("diary.txt")).expect("it goes"), &[".gitignore", "a.txt"], 2),
        ("a log that is left out", |at| put(&at.join("x.log"), b"l\n"), &[".gitignore", "a.txt", "diary.txt"], 1),
    ];
    for (k, (what, moves, holds, plans)) in cases.into_iter().enumerate() {
        let folder = bench.folder(&format!("made-{k}"), &files);
        let mut hand = Hand::of(&bench);
        let (at, mut once) = (folder.clone(), false);
        hand.at_the_plan = Some(Box::new(move || {
            if !std::mem::replace(&mut once, true) {
                moves(&at);
            }
        }));
        let (answer, _) = bench.made_as(&look_at(&folder), passes(), &mut hand);
        assert_eq!((answer.ending, hand.plans.len()), (Ending::Landed, plans), "{what}: {:?}", answer.said);
        assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")).keys().map(String::as_str).collect::<Vec<_>>(), holds, "{what}");
        assert_eq!(answer.document()["said_before"].to_string().contains("Since the plan was shown this has moved: "), plans == 2, "{what}");
    }

    let folder = little(&bench, "stopped", 1);
    bench.made_as(&look_at(&folder), ended_after(TITLED + 5), &mut Hand::of(&bench));
    let mut hand = Hand::of(&bench);
    let at = folder.clone();
    hand.at_the_plan = Some(Box::new(move || put(&at.join(".skepignore"), b"empty\n")));
    let (answer, went) = bench.made_as(&going_on(&look_at(&folder)), passes(), &mut hand);
    assert_eq!((answer.ending, answer.next.as_ref()), (Ending::Refused, None), "{:?}", answer.said);
    assert!(answer.differing_files == ["empty"] && writes(&went).is_empty(), "{:?}", answer.said);
}

/// A DRY RUN THAT LOST A READ DOES NOT SAY HOW THE ACT WOULD END, whichever
/// read it was, the bound that a look needs none of and the owner's own lines
/// among them; its plan is shown all the same. With the first one lost the
/// board is out of reach.
#[test]
fn a_dry_run_that_lost_any_read_ends_unknown() {
    let bench = Bench::new();
    let folder = bench.folder("made", &[("a.txt", format!("one\n{}\n", a_token()).as_bytes()), ("logo.png", &binary(300, 1))]);
    let (whole, went) = bench.made(&Wanted { act: Act::Plan, ..look_at(&folder) });
    assert_eq!((whole.ending, whole.exit_code()), (Ending::Done, 0), "{:?}", whole.said);
    let asked = went.iter().filter(|went| !went.line.contains("/session/close")).count();
    for n in 0..asked {
        let mut count = 0;
        let judge: Judge = Box::new(move |line, _| {
            let hit = count == n && !line.contains("/session/close");
            count += 1;
            if hit { Fate::Instead { status: 504, name: None, taken: false } } else { Fate::Passes }
        });
        let (answer, _) = bench.made_as(&Wanted { act: Act::Plan, ..look_at(&folder) }, judge, &mut Hand::of(&bench));
        let what = format!("{}: {:?}", went[n].line, answer.said);
        let ends = if n == 0 { (Ending::Stopped, 4) } else { (Ending::Unknown, 3) };
        assert_eq!((answer.ending, answer.exit_code(), &answer.next, answer.plan.is_some()), (ends.0, ends.1, &Some(Next::Same), true), "{what}");
        assert!(!answer.said.join(" ").contains("the board refused") && answer.said.join(" ").contains("504 that is not its own"), "{what}");
    }
}

/// A FILE THAT ANOTHER TREE OF THE ACCOUNT HOLDS is there for good, and no stop calls it
/// sent and not yet placed, though the board lists it while its lease lasts: that it may
/// be named by another tree is said of it, and the one beside it, which this run sent
/// and nothing names, is told as such. So it is where the board refuses the next write,
/// and where no answer comes to it.
#[test]
fn a_file_that_another_tree_holds_is_not_called_unplaced() {
    for refuses in [true, false] {
        let bench = Bench::new();
        bench.landed(&look_at(&bench.folder("first", &[("logo.png", &binary(300, 7))])));
        let folder = bench.folder("second", &[("a.txt", b"one\n"), ("logo.png", &binary(300, 7)), ("other.png", &binary(200, 9))]);
        let judge: Judge = Box::new(move |_, frame| match (is_a_write(frame), refuses) {
            (true, true) => Fate::Instead { status: 503, name: Some("write_busy"), taken: false },
            (true, false) => Fate::NotSent,
            _ => Fate::Passes,
        });
        let (answer, _) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        assert_eq!(answer.ending, Ending::Stopped, "{:?}", answer.said);
        let sent: Vec<(&str, Lies)> = answer.sent.iter().map(|sent| (sent.path.as_str(), sent.lies)).collect();
        assert_eq!(sent, [("logo.png", Lies::PerhapsAnothers), ("other.png", Lies::Unplaced)], "the board refuses {refuses}: {:?}", answer.said);
        let told = answer.said.iter().find(|line| line.starts_with("Sent and not yet placed")).unwrap_or_else(|| panic!("{:?}", answer.said));
        assert!(told.contains("other.png until 20") && !told.contains("logo.png"), "{told}");
        assert!(answer.said.iter().any(|line| line.starts_with("Sent, and named by nothing of this import: logo.png until 20") && line.contains("was not looked at")), "{:?}", answer.said);
    }
}
