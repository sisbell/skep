//! What a project is told apart by from the others of its account, which branch it
//! follows, and what its owner can publish by hand beside it.

use skep_client::publication::{enumerate, Fault, Inputs, Ispan, Publisher};
use skep_client::address::parse_address;

use super::*;

/// What the record of a project says of the branch that it follows.
fn follows(answer: &Ended) -> Value {
    answer.plan.as_ref().expect("a plan").document()["statement"]["ref"].clone()
}

/// THE BRANCH IS THE ONE THAT THE REVISION GOES THROUGH, by its full name, or the one
/// that `--ref` names. A commit that is named by its id, a tag, an expression or a
/// HEAD on no branch gives none, also where a branch stands at it. A name that no sync
/// could ever follow is refused with a way past, and nothing is sent.
#[test]
fn a_project_follows_the_branch_that_named_its_commit_and_no_other() {
    alone_of(module_path!(), "a_project_follows_the_branch_that_named_its_commit_and_no_other", || {
        let bench = Bench::new();
        let (folder, first) = little_project(&bench, "made");
        git(&folder, &["tag", "v1"]);
        git(&folder, &["checkout", "-q", "-b", "side"]);
        put(&folder.join("empty"), b"aside\n");
        commits(&folder);
        git(&folder, &["checkout", "-q", "main"]);
        put(&folder.join("empty"), b"later\n");
        let second = commits(&folder);
        let clone = bench.dir.path().join("clone");
        git(&folder, &["clone", "-q", ".", clone.to_str().expect("text")]);
        let clone = fs::canonicalize(clone).expect("it stands");
        let with_ref = |wanted: Wanted, reference: &str| Wanted { reference: Some(reference.to_string()), ..wanted };
        let plan = |wanted: &Wanted| bench.made_as(&dry(wanted), passes(), &mut owner(&bench));

        let main = json!("refs/heads/main");
        for (what, wanted, is) in [
            ("a branch", publishes(&folder, "main"), main.clone()),
            ("its full name", publishes(&folder, "refs/heads/main"), main.clone()),
            ("HEAD on it", publishes(&folder, "HEAD"), main.clone()),
            ("an id at which it stands", publishes(&folder, &second), Value::Null),
            ("a tag", publishes(&folder, "v1"), Value::Null),
            ("an expression", publishes(&folder, "main~1"), Value::Null),
            ("an id with the branch", with_ref(publishes(&folder, &first), "main"), main.clone()),
            ("a tag with the branch", with_ref(publishes(&folder, "v1"), "refs/heads/main"), main),
            ("a remote's branch", publishes(&clone, "origin/main"), json!("refs/remotes/origin/main")),
            ("an id with a remote's", with_ref(publishes(&clone, &second), "refs/remotes/origin/main"), json!("refs/remotes/origin/main")),
        ] {
            let (answer, went) = plan(&wanted);
            assert_eq!((answer.ending, follows(&answer)), (Ending::Done, is), "{what}: {:?}", answer.said);
            sent_nothing(&answer, &went);
        }
        git(&folder, &["checkout", "-q", "--detach"]);
        assert_eq!(follows(&plan(&publishes(&folder, "HEAD")).0), Value::Null, "HEAD on no branch");
        git(&folder, &["checkout", "-q", "main"]);

        // Rewritten since: the branch holds the commit no more.
        git(&folder, &["branch", "rewritten", "side"]);
        git(&folder, &["branch", "-f", "rewritten", "main~1"]);
        let aside = git(&folder, &["rev-parse", "side"]);
        for (what, wanted) in [
            ("a tag", with_ref(publishes(&folder, "main"), "v1")),
            ("a tag's full name", with_ref(publishes(&folder, "main"), "refs/tags/v1")),
            ("a name of nothing", with_ref(publishes(&folder, "main"), "nothing")),
            ("a branch that never held it", with_ref(publishes(&folder, "main"), "side")),
            ("one that was rewritten since", with_ref(publishes(&folder, &aside), "rewritten")),
        ] {
            for wanted in [dry(&wanted), wanted] {
                let since = head(&bench);
                let (answer, went) = bench.made_as(&wanted, passes(), &mut owner(&bench));
                assert_eq!((answer.ending, answer.exit_code(), went.len(), head(&bench)), (Ending::Refused, 3, 0, since), "{what}: {:?}", answer.said);
                assert!(answer.said[0].contains("Nothing was sent or written"), "{what}: {:?}", answer.said);
            }
        }
    });
}

/// NOBODY PUBLISHES THE SAME PROJECT A SECOND TIME UNSEEN. The commit that is
/// published already, under the same options, writes nothing and says so; under
/// others it is refused, and each that differs is named. At another commit, under
/// another branch's line, and from a second clone, the plan names the project that
/// stands.
#[test]
fn a_commit_that_is_published_is_not_published_again_unseen() {
    alone_of(module_path!(), "a_commit_that_is_published_is_not_published_again_unseen", || {
        let bench = Bench::new();
        let (folder, commit) = little_project(&bench, "made");
        let by_id = publishes(&folder, &commit);
        let old = digest(&bench, &by_id);
        let (first, _) = published(&bench, &by_id);
        let tree = first.tree.clone().expect("a tree");
        let since = head(&bench);
        let (again, went) = bench.made_as(&with_yes(&by_id, &old), passes(), &mut owner(&bench));
        assert_eq!((again.ending, again.exit_code(), again.tree.as_ref()), (Ending::Unchanged, 0, Some(&tree)), "{:?}", again.said);
        sent_nothing(&again, &went);

        for (what, wanted, named) in [
            ("a pattern", excluding(&by_id, &["empty"]), vec!["--exclude"]),
            ("its branch", Wanted { reference: Some("main".to_string()), ..by_id.clone() }, vec!["--ref", "`skep sync "]),
            ("all of them", Wanted { name: Some(b"other".to_vec()), reference: Some("main".to_string()), ..excluding(&by_id, &["empty"]) }, vec!["--exclude", "--ref", "--name", "`skep relabel "]),
        ] {
            let (answer, went) = bench.made_as(&wanted, passes(), &mut owner(&bench));
            assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Refused, 3, &None), "{what}: {:?}", answer.said);
            sent_nothing(&answer, &went);
            let said = answer.said.join("\n");
            assert!(said.contains(&tree) && named.iter().all(|option| said.contains(option)), "{what}: {said}");
        }

        // Which branch the revision goes through is what git says, and no option.
        let (through, went) = bench.made_as(&publishes(&folder, "main"), passes(), &mut owner(&bench));
        assert_eq!((through.ending, through.tree.as_ref()), (Ending::Unchanged, Some(&tree)), "{:?}", through.said);
        sent_nothing(&through, &went);
        let said = through.said.join("\n");
        assert!(said.contains("It follows no branch.") && said.contains("This line named the commit through refs/heads/main."), "{said}");

        // From a second clone, at another commit.
        let clone = bench.dir.path().join("clone");
        git(&folder, &["clone", "-q", ".", clone.to_str().expect("text")]);
        put(&clone.join("empty"), b"later\n");
        commits(&clone);
        let clone = fs::canonicalize(clone).expect("it stands");
        let (answer, went) = bench.made_as(&publishes(&clone, "main"), passes(), &mut owner(&bench));
        sent_nothing(&answer, &went);
        let plan = answer.plan.as_ref().expect("a plan");
        assert!(plan.said().iter().any(|line| line.contains(&format!("made ({tree}) already holds commit {commit} of this repository"))), "{:#?}", plan.said());
        assert_eq!(head(&bench), since, "nothing was written by any of them");
    });
}

/// A FINISHED PROJECT THAT ITS OWNER TOOK OFF THE LIST answers for no line: the commit
/// comes in as a new project, by a plan that names the old one. A digest from before
/// it was taken off fits no more.
#[test]
fn a_project_that_was_taken_off_the_list_answers_for_no_line() {
    alone_of(module_path!(), "a_project_that_was_taken_off_the_list_answers_for_no_line", || {
        let bench = Bench::new();
        let (folder, commit) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let before = digest(&bench, &wanted);
        let (first, went) = published(&bench, &wanted);
        let tree = first.tree.clone().expect("a tree");
        // By hand, as any program of the owner's can.
        let listing = writes(&went).into_iter().find(|went| went.frame["home"] == LISTING).and_then(|went| went.made()).expect("its listing");
        let board = bench.board();
        let device = bench.device_again();
        let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
        crate::common::wire_nullify(&board, session.token(), &device, ACCOUNT, LISTING, listing).expect("taken off");
        assert!(listed(&bench).is_empty());

        let (restated, went) = bench.made_as(&with_yes(&wanted, &before), passes(), &mut owner(&bench));
        assert_eq!(restated.ending, Ending::Restated, "{:?}", restated.said);
        sent_nothing(&restated, &went);
        let said = restated.plan.as_ref().expect("a plan").said().join("\n");
        assert!(said.contains(&format!("made ({tree}), of commit {commit} of this repository, is whole, and you took it off your list")), "{said}");
        let (second, _) = published(&bench, &wanted);
        assert_ne!(second.tree.as_ref(), Some(&tree));
        session.close().expect("it closes");
    });
}

/// A PROJECT THAT COMES BETWEEN THE YES AND THE FIRST PUBLIC WRITE states the act again
/// over the words that are gathered by then, and nothing of it is public.
#[test]
fn a_project_that_came_since_the_yes_states_the_act_again() {
    alone_of(module_path!(), "a_project_that_came_since_the_yes_states_the_act_again", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let yes = digest(&bench, &wanted);
        let other = |bench: &Bench| published(bench, &excluding(&wanted, &["logo.png"])).0.tree.expect("a tree");
        let stood = Mutex::new(None);
        let (answer, went) = std::thread::scope(|scope| {
            let ((at_it, reached), (goes, let_go)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
            let let_go = Mutex::new(let_go);
            let live = scope.spawn(|| {
                let mut held = false;
                let judge: Judge = Box::new(move |_, frame| {
                    if frame["op"] == "insert" && !held {
                        held = true;
                        at_it.send(()).expect("it waits");
                        let _ = let_go.lock().unwrap().recv();
                    }
                    Fate::Passes
                });
                bench.made_as(&with_yes(&wanted, &yes), judge, &mut owner(&bench))
            });
            reached.recv().expect("its first words");
            *stood.lock().unwrap() = Some(other(&bench));
            goes.send(()).expect("it goes on");
            live.join().expect("it ends")
        });
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Restated, 3), "{:?}", answer.said);
        assert!(writes(&went).iter().all(|went| went.frame["published"] != true && went.op() != "publish"), "nothing of it is public");
        let said = [answer.said.join("\n"), answer.plan.as_ref().expect("a plan").said().join("\n")].join("\n");
        assert!(said.contains("This run published nothing, and made no project") && said.contains("stays on this board for good, private") && said.contains(&stood.lock().unwrap().clone().expect("the other")[..]), "{said}");
        assert_eq!(listed(&bench).len(), 1);
    });
}

// ── BY HAND ───────────────────────────────────────────────────────────────

/// What the opening of a publication of `draft` comes to, into `doc` or a document of
/// its own.
fn opens(bench: &Bench, draft: &str, doc: Option<&str>, readable: &[&str], merge_landing: bool) -> Result<(), Fault> {
    let board = bench.board();
    let session = handshake(&board, Scope::Content, &bench.device, 1, Site::Session).expect("a session");
    let publisher = Publisher::new(&board, session.token(), session.account(), &bench.device, &crate::common::NO_KEYS);
    let addr = |text: &str| parse_address(text).expect("an address");
    // The first word that it shows, whosever that is.
    let shows = read(&board, Some(&bench.bare), &frames::image(draft, 1, 1))["ispans"][0].clone();
    let at = shows["i_start"].as_str().expect("a word");
    let (origin, first) = at.split_once(".0.1.").map(|_| at.rsplit_once(".0.1.").expect("a word's address")).expect("a word's address");
    let first = Ispan::new(addr(origin), first.parse().expect("a position"), 1);
    let inputs = Inputs {
        doc: doc.map(addr),
        mint: doc.is_none().then(|| addr(ACCOUNT)),
        claim: true,
        base: None,
        draft: addr(draft),
        also: Vec::new(),
        selection: vec![first],
        notes: Vec::new(),
        readable_drafts: [draft].iter().chain(readable).map(|one| addr(one)).collect(),
        published: Vec::new(),
        supersede: Vec::new(),
        merge_landing,
    };
    let answer = enumerate(&publisher, &inputs).map(drop);
    session.close().expect("it closes");
    answer
}

/// THE DRAFT THAT AN IMPORT GATHERS ITS WORDS IN IS PUBLISHED BY NOBODY, by itself or
/// as a merge lands it, from its first word on: after each write of a run, and once
/// the project is given up.
#[test]
fn the_draft_of_a_published_record_is_published_by_no_hand_at_any_moment() {
    alone_of(module_path!(), "the_draft_of_a_published_record_is_published_by_no_hand_at_any_moment", || {
        let cases = each(|n| {
            // From the write that puts the first word there.
            let n = n + 1;
            if n > WRITES.len() {
                return false;
            }
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let (stopped, went) = agreed(&bench, &publishes(&folder, "main"), ended_after(n));
            let draft = went.iter().find(|went| went.op() == "create_new_document").and_then(|went| went.made()).expect("the draft").to_string();
            let refuses = |when: &str| {
                for merge in [false, true] {
                    match opens(&bench, &draft, None, &[], merge) {
                        Err(Fault::TreeRecord { draft: named, .. }) => assert_eq!(named.to_string(), draft),
                        other => panic!("after {n} writes{when}, a merge {merge}: {other:?}"),
                    }
                }
            };
            refuses("");
            if (LISTED..WRITES.len()).contains(&n) {
                given_up(&bench, &Stopped::Tree(stopped.tree.expect("a tree")), "by hand");
                refuses(", given up");
            }
            true
        });
        assert_eq!(cases, WRITES.len() - 1);
    });
}

/// A FILE OF A PROJECT GOES OUT WITH THE PROJECT ALONE: a version of its page is
/// refused by the name of the file and of the project, with what comes first, once the
/// project stands and while its import can still be finished. A draft that quotes a
/// project's words is published as before, and so is a page that a given up import
/// left.
#[test]
fn a_file_of_a_project_is_published_by_no_hand_and_a_draft_that_quotes_it_is() {
    alone_of(module_path!(), "a_file_of_a_project_is_published_by_no_hand_and_a_draft_that_quotes_it_is", || {
        // The last of them stopped with its pieces made, and its state alone to come.
        for (revision, stop) in [("main", None), ("HEAD~0", None), ("main", Some(WORDS + 1)), ("main", Some(WRITES.len() - 1))] {
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let wanted = publishes(&folder, revision);
            let (answer, went) = agreed(&bench, &wanted, stop.map_or_else(passes, ended_after));
            let tree = answer.tree.clone().expect("a tree");
            let page = writes(&went).into_iter().filter(|went| went.op() == "publish" && !went.frame["draft"].is_string()).find_map(|went| went.made()).and_then(skep_client::address::document_of).expect("a page");
            let board = bench.board();
            let staged = read(&board, Some(&bench.bare), &frames::stage(&page, None))["addr"].as_str().expect("a draft of it").to_string();
            crate::common::insert_text(&board, &bench.bare, &staged, 1, "# an edit\n");
            let refused = opens(&bench, &staged, Some(&page), &[], false).expect_err("a file of a project");
            let said = refused.to_string();
            assert!(said.contains(&page) && said.contains(&tree), "{said}");
            let Fault::FileOfAProject { document, project, follows } = refused else { panic!("{said}") };
            assert_eq!((document.to_string(), project.to_string(), follows.is_some()), (page.clone(), tree.clone(), revision == "main"), "{said}");
            assert!(if revision == "main" { said.contains("refs/heads/main") && said.contains("a commit") } else { said.contains("a change of the project") }, "{said}");

            // It quotes the page, and is a document of its own.
            let quoting = mint(&board, &bench.bare, ACCOUNT, false);
            crate::common::insert_text(&board, &bench.bare, &quoting, 1, "see: ");
            let record = answer.record.as_deref().expect("a record");
            let v = read(&board, Some(&bench.bare), &json!({"op": "reinstate", "doc": quoting, "at": {"subspace": "1", "ordinal": "6"}, "ispans": [{"origin": record, "i_start": format!("{record}.0.1.2"), "width": "3"}], "as_of": typed_at(&board, &bench.bare, &quoting)}));
            assert!(v["resp"] == "ack", "{v}");
            opens(&bench, &quoting, None, &[], false).unwrap_or_else(|fault| panic!("a draft that quotes it: {fault}"));
            if stop.is_some() {
                given_up(&bench, &Stopped::Tree(tree), "a page of it");
                opens(&bench, &staged, Some(&page), &[], false).unwrap_or_else(|fault| panic!("a page of what was given up: {fault}"));
            }
        }
    });
}
