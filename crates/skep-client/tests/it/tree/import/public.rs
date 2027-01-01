//! A git commit published as a project on the running board, and read as a stranger
//! reads it: the act whole, the yes that it waits for, each stop of it finished and
//! given up, and what is public by then.

use super::beside::each;
use super::*;

mod answers;
mod checks;
mod folder;
mod gate;
mod judges;
mod knows;
mod parts;
mod rests;
mod stands;
mod told;

/// The claims of the test of this name, in a child whose git goes by no settings of
/// the machine's.
fn alone(name: &str, claims: impl FnOnce()) {
    alone_of(module_path!(), name, claims);
}

/// The same, for a test of `module`.
fn alone_of(module: &str, name: &str, claims: impl FnOnce()) {
    away_from_the_machine_in(module, name, claims);
}

/// Makes a repository of the folder at `at`, with one commit on `main`: its id.
pub(super) fn committed(at: &Path) -> String {
    git(at, &["init", "-q", "-b", "main"]);
    commits(at)
}

/// Commits what stands in the folder at `at`.
fn commits(at: &Path) -> String {
    git(at, &["add", "-A"]);
    git(at, &["commit", "-q", "--allow-empty", "-m", "a step"]);
    git(at, &["rev-parse", "HEAD"])
}

/// The import that publishes `revision` of the repository at `at`.
pub(super) fn publishes(at: &Path, revision: &str) -> Wanted {
    Wanted { source: SourceAt::Commit { folder: at.to_path_buf(), revision: revision.to_string() }, published: true, ..look_at(at) }
}

fn with_yes(wanted: &Wanted, digest: &str) -> Wanted {
    Wanted { yes: Some(digest.to_string()), ..wanted.clone() }
}

fn dry(wanted: &Wanted) -> Wanted {
    Wanted { act: Act::Plan, ..wanted.clone() }
}

/// The owner at the board, with the key that signs: a program, which nobody can
/// ask.
pub(super) fn owner(bench: &Bench) -> Hand<'_> {
    Hand { signer: Some(Arc::new(bench.device_again())), ..Hand::of(bench) }
}

/// The owner at a terminal, who answers so each time they are asked for a yes.
fn person<'b>(bench: &'b Bench, says: &[bool]) -> Hand<'b> {
    Hand { says: Some(says.iter().copied().collect()), ..owner(bench) }
}

/// The digest that the plan of `wanted` gives, by a run that has no yes: such a run
/// sends nothing.
fn digest(bench: &Bench, wanted: &Wanted) -> String {
    let (answer, went) = bench.made_as(wanted, passes(), &mut owner(bench));
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
    sent_nothing(&answer, &went);
    let digest = answer.plan.as_ref().expect("a plan").digest().expect("a digest");
    assert!(answer.said.join("\n").contains(&format!("`--yes={digest}`")), "{:?}", answer.said);
    // Of a continue it is this run that did nothing: words are public by then.
    assert!(answer.said[0].starts_with(if wanted.act == Act::Continue { "This run sent and wrote nothing: " } else { "Nothing was sent or written: " }), "{:?}", answer.said);
    assert!(answer.next_line().is_none_or(|line| !line.contains("--yes")), "no next command gives the yes: {:?}", answer.next_line());
    digest
}

/// Makes `wanted` under the yes to its own plan, over a wire that `judge` judges.
fn agreed(bench: &Bench, wanted: &Wanted, judge: Judge) -> (Ended, Vec<Went>) {
    let yes = digest(bench, wanted);
    bench.made_as(&with_yes(wanted, &yes), judge, &mut owner(bench))
}

/// The same, which is to land.
fn published(bench: &Bench, wanted: &Wanted) -> (Ended, Vec<Went>) {
    let (answer, went) = agreed(bench, wanted, passes());
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Landed, 0), "{:?}", answer.said);
    (answer, went)
}

/// What somebody with no account reads of the state of `tree`.
fn a_stranger_reads(bench: &Bench, tree: &str) -> BTreeMap<String, (String, Vec<u8>)> {
    held_by(&bench.board(), None, tree)
}

/// Each document but the owner's first page that a write past `since` is told of to
/// a stranger, with how many positions they read there of its own.
fn public_words(bench: &Bench, since: u64) -> BTreeMap<String, u64> {
    let board = bench.board();
    let mut of = BTreeMap::new();
    for went in feed(bench, since, None) {
        for doc in went["docs"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let doc = skep_client::address::document_of(doc).unwrap_or_else(|| doc.to_string());
            if doc == LISTING {
                continue;
            }
            let image = read(&board, None, &frames::image(&doc, 1, 1 << 24));
            let own = image["ispans"].as_array().into_iter().flatten().filter(|ispan| ispan["i_start"].as_str().is_some_and(|at| at.starts_with(&format!("{doc}.0.1."))));
            let width = |ispan: &Value| ispan["width"].as_str().and_then(|width| width.parse::<u64>().ok()).expect("a width");
            let own = own.map(width).sum();
            of.insert(doc, own);
        }
    }
    of
}

/// The rows of the feed past `since` that `token`'s bearer reads.
fn feed(bench: &Bench, since: u64, token: Option<&Token>) -> Vec<Value> {
    let query = skep_client::board::ChangesQuery { since, under: Some(ACCOUNT), limit: Some(4096), ..Default::default() };
    match bench.board().changes(token, &query).expect("the feed") {
        skep_client::board::ChangesAnswer::Page(page) => page.changes.iter().map(|row| json!({"at": row["at"], "op": row["op"], "docs": row["docs"]})).collect(),
        _ => panic!("no page"),
    }
}

/// The project that most tests publish, [`little`] by a commit: a text that runs, a
/// file that holds nothing, one that goes by the upload, and a symlink.
fn little_project(bench: &Bench, name: &str) -> (PathBuf, String) {
    let at = little(bench, name, 1);
    let commit = committed(&at);
    (at, commit)
}

/// The writes of the import of [`little_project`] by its branch, in their order.
const WRITES: [&str; 13] =
    ["the draft's mint", "the words, gathered", "the project's page", "its listing", "the record", "the page of d/run.sh", "the page of empty", "latest", "the page of logo.png", "the files of d", "the names of d", "the names of the root", "the snapshot"];

/// How many of them have landed once the project is listed.
const LISTED: usize = 4;

/// How many once its words are public.
const WORDS: usize = 5;

/// What is public after the first `n` of them: the pages of files, by how many.
fn pages_after(n: usize) -> u64 {
    [6, 7, 9].iter().filter(|page| n >= **page).count() as u64
}

// ── THE ACT ───────────────────────────────────────────────────────────────

/// A COMMIT IS PUBLISHED WHOLE, and somebody with no account reads each file of it
/// as git holds it. Every public write is signed; the one private document is the
/// draft that the words were gathered in; and each word is public once, in the
/// record, which the page of each file shows its own stretch of. The project is
/// listed from its owner's first page, and each other link of it is at home in it.
/// The folder that the line names is left as it was.
#[test]
fn a_commit_is_published_whole_and_a_stranger_reads_it() {
    alone("a_commit_is_published_whole_and_a_stranger_reads_it", || {
        let bench = Bench::new();
        let folder = project(&bench);
        let commit = committed(&folder);
        let (stood, since) = (all_of(&folder), head(&bench));
        let wanted = publishes(&folder, "main");
        let (yes, mut hand) = (digest(&bench, &wanted), owner(&bench));
        let (answer, went) = bench.made_as(&with_yes(&wanted, &yes), passes(), &mut hand);
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Landed, 0), "{:?}", answer.said);
        let (tree, record) = (answer.tree.clone().expect("a tree"), answer.record.clone().expect("a record"));
        assert_eq!(a_stranger_reads(&bench, &tree), of_the_project());
        assert!(all_of(&folder) == stood && !folder.join(".skep-folder").exists(), "nothing of the folder moved");

        let wrote = writes(&went);
        let draft = wrote.iter().find(|went| went.op() == "create_new_document" && went.frame["published"] != true).and_then(|went| went.made()).expect("the draft").to_string();
        for went in &wrote {
            let into_the_draft = went.op() == "insert" || went.op() == "create_new_document" && went.frame["published"] != true;
            assert_eq!(went.frame.get("attest").is_some(), !into_the_draft, "{} is signed where it is public", went.frame);
            let home = went.frame["home"].as_str().unwrap_or(&tree);
            assert!(home == tree || home == LISTING && went.frame["ty"].to_string().contains(frames::T_TREE_DESIGNATION), "{}", went.frame);
        }

        let words = public_words(&bench, since);
        let with_their_own: Vec<&String> = words.iter().filter(|(_, own)| **own > 0).map(|(doc, _)| doc).collect();
        assert_eq!(with_their_own, [&record], "of {words:?}");
        assert_eq!(words[&record], answer.plan.as_ref().expect("a plan").words.positions);
        assert!(!words.contains_key(&draft) && words.len() == 2 + 5, "the project, its record and five pages: {words:?}");

        // What its record says, as any reader of JSON reads it.
        let statement = read(&bench.board(), None, &frames::retrieve_i(&[(&format!("{record}.0.1.1"), 1)])).to_string();
        for part in [format!("\\\"commit\\\":\\\"{commit}\\\""), "\\\"ref\\\":\\\"refs/heads/main\\\"".to_string(), "\\\"published\\\":true".to_string(), "\\\"source\\\":\\\"git\\\"".to_string()] {
            assert!(statement.contains(&part), "{part} of {statement}");
        }
        for private in [folder.to_str().expect("text"), bench.dir.path().to_str().expect("text")] {
            assert!(!statement.contains(private), "{private} of {statement}");
        }

        // Whoever waits is told what it is at, and from when on every word is public.
        let at = |part: &str| hand.doing.iter().position(|doing| doing.words.contains(part)).unwrap_or_else(|| panic!("{part} of {:#?}", hand.doing));
        assert!(at("The plan is being made") < at("None of this run's is public yet") && at("going out, part by part") < at("being read back") && at("being read back") < at("into a folder of its own"), "{:#?}", hand.doing);
        assert!(hand.doing[at("being read back")..].iter().all(|doing| doing.words.starts_with("Every word is public by now.")) && hand.doing[at("being read back")].at_once, "{:#?}", hand.doing);

        // What a reader needs stands together at the end: the project, who can read it,
        // that this takes neither, and a line that names the board and nothing else.
        let ends = &answer.said[answer.said.len() - 3..];
        let board = bench.board().dialed().to_string();
        assert!(ends[0].starts_with(&format!("Your project: project, {tree}, on the board {board}.")) && ends[0].contains("this device alone"), "{ends:#?}");
        assert!(ends[1].contains("no key and no account") && ends[1].contains(&format!("`skep export {tree} --board {board}`")), "{ends:#?}");
        assert_eq!(answer.document()["taken_by"], json!({"command": format!("skep export {tree} --board {board}"), "key": false, "account": false}));

        // The answer says what stands and how one goes on, and gives no line of the
        // person's folder as the public's.
        let said = answer.said.join("\n");
        for part in [&tree[..], &commit, "is published", "read back as a stranger reads it", "It follows refs/heads/main", "can change nothing of this project once it stands", "make that useless where it was issued", "stays readable", "Nobody ran this project's own tests"] {
            assert!(said.contains(part), "{part} of {said}");
        }
        assert!(answer.repeat_line().expect("a line").contains(&format!("--git {commit} --published --name project --ref refs/heads/main")), "{:?}", answer.repeat_line());

        // Typed again it is found whole, and nothing is sent; and by the digest too.
        for wanted in [publishes(&folder, "main"), with_yes(&publishes(&folder, "HEAD"), &"ab".repeat(32))] {
            let (again, went) = bench.made_as(&wanted, passes(), &mut owner(&bench));
            assert_eq!((again.ending, again.exit_code(), again.tree.as_ref()), (Ending::Unchanged, 0, Some(&tree)), "{:?}", again.said);
            sent_nothing(&again, &went);
        }
    });
}

/// NOTHING IS PUBLISHED BUT WHAT THE YES WAS GIVEN TO. With no yes the answer is the
/// plan with its digest, which a dry run gives too; the digest of another plan ends
/// `restated`, and so does one whose branch moved since; and none of them sends or
/// writes anything.
#[test]
fn a_program_publishes_by_the_digest_of_exactly_the_plan_it_was_shown() {
    alone("a_program_publishes_by_the_digest_of_exactly_the_plan_it_was_shown", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let first = digest(&bench, &wanted);
        let (planned, went) = bench.made_as(&dry(&wanted), passes(), &mut owner(&bench));
        sent_nothing(&planned, &went);
        assert_eq!((planned.ending, planned.plan.as_ref().expect("a plan").digest()), (Ending::Done, Ok(first.clone())), "{:?}", planned.said);

        let refused = |wanted: &Wanted, yes: &str| {
            let since = head(&bench);
            let (answer, went) = bench.made_as(&with_yes(wanted, yes), passes(), &mut owner(&bench));
            assert_eq!((answer.ending, answer.exit_code(), head(&bench)), (Ending::Restated, 3, since), "{:?}", answer.said);
            sent_nothing(&answer, &went);
            assert_eq!(answer.said.iter().filter(|line| line.contains("Nothing was") || line.contains("Nothing of it was")).count(), 1, "once: {:?}", answer.said);
            answer.plan.as_ref().expect("the plan again").digest().expect("a digest")
        };
        assert_eq!(refused(&wanted, &"ab".repeat(32)), first);
        assert_ne!(refused(&publishes(&folder, "HEAD~0"), &first), first, "one that follows no branch");
        put(&folder.join("d/run.sh"), b"#!/bin/sj\n");
        let moved = commits(&folder);
        let second = refused(&wanted, &first);
        assert_ne!(second, first);
        let (answer, _) = bench.made_as(&with_yes(&wanted, &second), passes(), &mut owner(&bench));
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        assert!(answer.said[0].contains(&moved), "{:?}", answer.said);
    });
}

/// A PERSON IS SHOWN THE PLAN AND TYPES A WORD. A no ends it with nothing sent. What
/// moves while they read is said, the new plan shown, and the yes asked again.
#[test]
fn a_person_is_asked_again_where_the_plan_moved_while_they_read_it() {
    alone("a_person_is_asked_again_where_the_plan_moved_while_they_read_it", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let mut hand = person(&bench, &[false]);
        let (answer, went) = bench.made_as(&wanted, passes(), &mut hand);
        assert_eq!((answer.ending, answer.exit_code(), hand.plans.len(), &hand.words[..]), (Ending::Refused, 3, 1, &[Word::Publishes][..]), "{:?}", answer.said);
        sent_nothing(&answer, &went);

        // Whole, and stopped once its first words are public.
        for stops in [false, true] {
            let bench = Bench::new();
            let (folder, first) = little_project(&bench, "made");
            let wanted = publishes(&folder, "HEAD");
            let (at, mut shown) = (folder.clone(), 0);
            let mut hand = person(&bench, &[true, true]);
            hand.at_the_plan = Some(Box::new(move || {
                shown += 1;
                if shown == 1 {
                    git(&at, &["checkout", "-q", "-b", "moved"]);
                    put(&at.join("empty"), b"no more\n");
                    commits(&at);
                }
            }));
            let (answer, _) = bench.made_as(&wanted, if stops { ended_after(WORDS) } else { passes() }, &mut hand);
            assert_eq!((answer.ending, hand.plans.len(), hand.words.len()), (if stops { Ending::Stopped } else { Ending::Landed }, 2, 2), "{:?}", answer.said);
            assert!(hand.told.iter().any(|line| line.starts_with("Since the plan was shown this has moved: empty changed")), "{:?}", hand.told);
            // Every line that is handed on names the commit that went out, and its branch.
            let commit = git(&folder, &["rev-parse", "HEAD"]);
            let lines = [answer.repeat_line().or(answer.next_line()).expect("a line"), answer.said.join("\n"), hand.plans[1].said().join("\n")];
            assert!(lines.iter().all(|line| line.contains(&commit)) && !lines.concat().contains(&first), "{commit}, and not {first}: {lines:#?}");
            assert!(stops || lines[0].contains("--ref refs/heads/moved"), "{lines:#?}");
            let tree = answer.tree.clone().expect("a tree");
            if stops {
                let on = going_on(&publishes(&folder, &commit));
                assert_eq!(published(&bench, &on).0.tree.as_ref(), Some(&tree));
            }
            assert_eq!(a_stranger_reads(&bench, &tree)["empty"].1, b"no more\n");
        }
    });
}

// ── WHERE IT STOPS ────────────────────────────────────────────────────────

/// Asks that an answer says of what is public what a stranger finds: nothing, one
/// empty page, or how many positions of the record and how many pages; and of what
/// stays private how many positions of its own the draft holds.
///
/// What a write with no verdict was to make may stand beside it, where the answer says
/// that this is not known. What was not read is none in the document, and is said to be
/// not read: never to be nothing.
fn tells_what_is_public(bench: &Bench, answer: &Ended, since: u64, what: &str) {
    let words = public_words(bench, since);
    let said = answer.said.join("\n");
    let own: u64 = words.values().sum();
    let told = answer.document()["public"].clone();
    let what = format!("{what}: {told} beside {words:?} of {said}");
    // A stored file is told as not yet placed as long as the board counts it so.
    if said.contains("Sent and not yet placed") {
        assert!(bench.deposits().pending > 0, "{what}");
    }
    // One thing is told once.
    let mut once = answer.said.clone();
    once.sort();
    once.dedup();
    assert!(once.len() == answer.said.len() && said.matches("Nothing was ").count() <= 1, "{what}");
    let lost = answer.ending == Ending::Unknown && said.contains("is not known");
    let nothing = said.contains("Nothing was published") || said.contains("Nothing was sent or written");
    let this_run = said.contains("This run published nothing");
    assert!(!nothing || words.is_empty(), "{what}");
    assert!(!said.contains("No word of the project is public") || own == 0, "{what}");
    assert!(!said.replace("Whether it is listed", "").contains("is listed as a project of yours") || listed(bench).iter().any(|listed| listed.tree.published), "{what}");
    if said.contains("is whole, and is public for good") {
        assert!(listed(bench).iter().any(|listed| listed.tree.published && listed.came.snapshot().is_some()), "{what}");
        return;
    }
    let Some(positions) = told["positions"].as_u64() else {
        assert!(told["positions"].is_null() && (this_run || said.contains("was not read")), "{what}");
        return;
    };
    assert!(positions == own || lost && said.contains("public too is not known") && positions < own, "{what}");
    if own > 0 && positions == own {
        assert!(said.contains(&format!("That is {own} of ")) || said.contains(&format!("That is {own} positions")), "{what}");
    }
    if !lost {
        assert!(nothing || this_run || !words.is_empty(), "{what}");
        assert!(words.is_empty() || own > 0 || said.contains("An empty page is public") && said.contains("No word of the project is public"), "{what}");
        assert!(own == 0 || told["pages"].is_null() && said.contains("was not read") || told["pages"] == json!(words.len() as u64 - 2), "the project, its record and the pages: {what}");
    }
    let (Some(draft), Some(staged)) = (told["draft"].as_str(), told["staged"].as_u64()) else { return };
    let holds = its_own(bench, draft);
    assert!(staged == holds || lost, "the draft holds {holds}: {what}");
    assert_eq!(said.contains(&format!("it holds {staged} positions")), staged > 0, "{what}");
}

/// Returns how many positions of its own the owner's draft `draft` holds: what was
/// published of it stands there by another document's addresses.
fn its_own(bench: &Bench, draft: &str) -> u64 {
    let image = read(&bench.board(), Some(&bench.bare), &frames::image(draft, 1, 1 << 24));
    let own = image["ispans"].as_array().into_iter().flatten().filter(|ispan| ispan["i_start"].as_str().is_some_and(|at| at.starts_with(&format!("{draft}.0.1."))));
    own.map(|ispan| ispan["width"].as_str().and_then(|width| width.parse::<u64>().ok()).expect("a width")).sum()
}

/// AN IMPORT THAT STOPPED IS FINISHED OR GIVEN UP WHEREVER IT STOPPED. Before its
/// first word is public there is nothing to finish: the same line begins anew, and
/// its plan names the empty page that was listed. From then on the same line sends
/// nothing, says what is public and names both ways on; and the continue, under a
/// yes of its own, ends with the project as the first yes saw it, one of each thing,
/// with no word sent a second time.
#[test]
fn a_published_import_is_finished_wherever_it_stopped_and_no_word_goes_out_twice() {
    alone("a_published_import_is_finished_wherever_it_stopped_and_no_word_goes_out_twice", || {
        let cases = each(|n| {
            // The first case is of no write at all.
            let n = n - 1;
            if n >= WRITES.len() {
                return false;
            }
            let bench = Bench::new();
            let (folder, commit) = little_project(&bench, "made");
            let since = head(&bench);
            let what = format!("after {n} writes, the last {:?}", n.checked_sub(1).map(|n| WRITES[n]));
            let wanted = publishes(&folder, "main");
            let (stopped, went) = agreed(&bench, &wanted, ended_after(n));
            assert_eq!((stopped.ending, stopped.exit_code(), writes(&went).len()), (Ending::Stopped, if n == 0 { 4 } else { 3 }, n), "{what}: {:?}", stopped.said);
            // The fourth thing of the project is a symlink, which has no page.
            assert!(n < WORDS || stopped.document()["public"]["of_pages"] == json!(3) && stopped.document()["public"]["of_files"] == json!(4), "{what}: {}", stopped.document()["public"]);
            tells_what_is_public(&bench, &stopped, since, &what);
            let next = match &stopped.tree {
                Some(tree) if (LISTED..WORDS).contains(&n) => Next::Abandon { tree: tree.clone() },
                _ if n < WORDS => Next::Same,
                _ => Next::Continue,
            };
            assert_eq!(stopped.next, Some(next), "{what}: {:?}", stopped.said);
            assert!(stopped.next_line().is_none_or(|line| !line.contains("--yes")), "{what}: {:?}", stopped.next_line());

            if n < WORDS {
                // Neither way on finds it by its source, and both name the page it left.
                let (none, went) = bench.made_as(&going_on(&publishes(&folder, "main")), passes(), &mut owner(&bench));
                sent_nothing(&none, &went);
                let board = bench.board();
                let neither = abandon(&board, &Stopped::Of(wanted.source.clone()), None, &Settings::default(), &mut owner(&bench).at(&board));
                for (answer, says) in [(&none, "there is none to go on with"), (&neither, "there is none to give up")] {
                    assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Refused, 3, &None), "{what}: {:?}", answer.said);
                    assert!(answer.said[0].contains(says), "{what}: {:?}", answer.said);
                    let page = stopped.tree.as_ref().filter(|_| n == LISTED).map(|tree| format!("An empty page is public, {tree}, and is listed as a project of yours: an earlier run of this import may have left it."));
                    assert!(page.is_none_or(|page| answer.said.contains(&page)), "{what}: {:?}", answer.said);
                }
                let mut hand = person(&bench, &[true]);
                let (again, _) = bench.made_as(&wanted, passes(), &mut hand);
                assert_eq!(again.ending, Ending::Landed, "{what}: {:?}", again.said);
                let named = hand.plans[0].said().iter().any(|line| line.contains("An empty page of yours") && stopped.tree.as_ref().is_some_and(|tree| line.contains(&format!("`skep import --abandon --tree {tree}`"))));
                assert_eq!(named, n == LISTED, "{what}: {:?}", hand.plans[0].said());
                return true;
            }

            let tree = stopped.tree.clone().expect("a tree");
            let of = public_words(&bench, since);
            for wanted in [wanted.clone(), publishes(&folder, &commit), excluding(&wanted, &["empty"])] {
                let (again, went) = bench.made_as(&wanted, passes(), &mut owner(&bench));
                sent_nothing(&again, &went);
                assert_eq!((again.ending, again.exit_code(), &again.tree, &again.next), (Ending::Refused, 3, &stopped.tree, &None), "{what}: {:?}", again.said);
                let said = again.said.join("\n");
                for part in [&format!("--git {commit} --continue`")[..], &format!("`skep import --abandon --tree {tree}`"), "Its newest write is at position", "Public for good, of the project"] {
                    assert_eq!(said.matches(part).count(), 1, "{what}, {part}, once: {said}");
                }
                tells_what_is_public(&bench, &again, since, &what);
            }

            // By the board alone: from another clone, once the branch has moved.
            let clone = bench.dir.path().join("clone");
            git(&folder, &["clone", "-q", ".", clone.to_str().expect("text")]);
            put(&clone.join("empty"), b"later\n");
            commits(&clone);
            let on = going_on(&publishes(&clone, &commit));
            let shown = digest(&bench, &on);
            let (whole, went) = bench.made_as(&with_yes(&on, &shown), passes(), &mut owner(&bench));
            assert_eq!((whole.ending, whole.exit_code(), &whole.tree, &whole.record), (Ending::Landed, 0, &stopped.tree, &stopped.record), "{what}: {:?}", whole.said);
            assert_eq!(a_stranger_reads(&bench, &tree), of_the_little(1), "{what}");
            assert_eq!(writes(&went).len(), WRITES.len() - n, "{what}: no more than what was missing");
            let now = public_words(&bench, since);
            assert_eq!((now.len(), now.values().sum::<u64>()), (5, of.values().sum()), "{what}: one page of each, and no word more: {now:?}");
            assert_eq!(listed(&bench).len(), 1, "{what}");
            assert!(whole.said.join("\n").contains(&format!("the project, its record as far as it was public and {} pages", pages_after(n))), "{what}: {:?}", whole.said);
            true
        });
        assert_eq!(cases, WRITES.len());
    });
}

/// Gives up `which` under the yes to what the giving up said: that answer, and the
/// one it ended with.
fn given_up(bench: &Bench, which: &Stopped, what: &str) -> (Ended, Ended) {
    let board = bench.board();
    let since = head(bench);
    let asked = abandon(&board, which, None, &Settings::default(), &mut owner(bench).at(&board));
    assert_eq!((asked.ending, asked.exit_code(), head(bench)), (Ending::Refused, 3, since), "{what}: {:?}", asked.said);
    let yes = asked.digest.clone().expect("a digest");
    let another = abandon(&board, which, Some(&"ab".repeat(32)), &Settings::default(), &mut owner(bench).at(&board));
    assert_eq!((another.ending, another.exit_code(), head(bench), &another.digest), (Ending::Restated, 3, since, &asked.digest), "{what}: {:?}", another.said);
    let done = abandon(&board, which, Some(&yes), &Settings::default(), &mut owner(bench).at(&board));
    assert_eq!((done.ending, done.exit_code()), (Ending::Done, 0), "{what}: {:?}", done.said);
    (asked, done)
}

/// AN IMPORT THAT STOPPED IS GIVEN UP WHEREVER IT STOPPED once it is listed, under a
/// yes of its own. What it published stays readable, no import goes on with it, and
/// the next one names it and publishes every word again. Nobody publishes its draft
/// by hand, before or after.
#[test]
fn a_published_import_is_given_up_wherever_it_stopped() {
    alone("a_published_import_is_given_up_wherever_it_stopped", || {
        let cases = each(|case| {
            let n = LISTED + case - 1;
            if n >= WRITES.len() {
                return false;
            }
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let since = head(&bench);
            let what = format!("after {}", WRITES[n - 1]);
            let wanted = publishes(&folder, "main");
            let (stopped, _) = agreed(&bench, &wanted, ended_after(n));
            let tree = stopped.tree.clone().expect("a tree");
            let of = public_words(&bench, since);
            let old = digest(&bench, &if n < WORDS { wanted.clone() } else { going_on(&wanted) });
            // By the commit too, once its record says which that is.
            let which = if n >= WORDS && n % 2 == 0 { Stopped::Of(publishes(&folder, "main").source) } else { Stopped::Tree(tree.clone()) };
            let (asked, done) = given_up(&bench, &which, &what);
            assert_eq!((done.tree.as_ref(), listed(&bench).len()), (Some(&tree), 0), "{what}");
            assert_eq!(public_words(&bench, since), of, "{what}: what was public is");
            // Nor is a stop's own way on told once it is gone.
            assert!(!done.said.join("\n").contains("--continue"), "{what}: {:?}", done.said);
            for said in [&asked.said, &done.said] {
                let once = |part: &str| assert_eq!(said.join("\n").matches(part).count(), 1, "{what}, {part}: {said:#?}");
                ["o import goes on with", " in all, ", "one publication more", if n < WORDS { "Nothing leads from the tree" } else { "Public for good" }].into_iter().for_each(once);
                assert!(n < WORDS || said.join("\n").contains(&format!("{} positions", of.values().sum::<u64>())) || said.join("\n").contains(&format!("That is {} of ", of.values().sum::<u64>())), "{what}: {said:#?}");
            }

            let (gone, went) = bench.made_as(&going_on(&wanted), passes(), &mut owner(&bench));
            assert_eq!(gone.ending, Ending::Refused, "{what}: {:?}", gone.said);
            sent_nothing(&gone, &went);
            let of_it = gone.said.join("\n");
            assert!(!of_it.contains("Nothing was published"), "its words are public still: {what}: {of_it}");
            // By its commit it is found once its record says which that is.
            let known = ["was given up, and no import goes on with it", "What it had published by then stays public for good", "publish every word again"];
            assert!(if n < WORDS { of_it.contains("This run published nothing.") } else { known.iter().all(|part| of_it.contains(part)) }, "{what}: {of_it}");
            // What was not counted is no zero, and by its address every reader is told.
            if n >= WORDS {
                let public = &gone.document()["public"];
                assert!(["positions", "pages", "staged"].iter().all(|count| public[count].is_null()), "{what}: {public}");
            }
            let told = |token: Option<&Token>| match Reader::new(&bench.board(), token).current(&tree) {
                Err(refusal @ Refusal::GivenUp { .. }) => refusal.to_string(),
                other => panic!("{what}: {other:?}"),
            };
            assert_eq!(told(None), told(Some(&bench.bare)), "{what}: a stranger and its owner are told the same");
            // The digest from before it was given up is of another plan.
            let (restated, went) = bench.made_as(&with_yes(&wanted, &old), passes(), &mut owner(&bench));
            assert_eq!(restated.ending, Ending::Restated, "{what}: {:?}", restated.said);
            sent_nothing(&restated, &went);
            let plan = restated.plan.as_ref().expect("a plan").said().join("\n");
            assert!(plan.contains(if n < WORDS { "was given up before it had a name" } else { "You gave up the import of made" }), "{what}: {plan}");
            let (new, _) = published(&bench, &wanted);
            assert_ne!(new.tree.as_ref(), Some(&tree), "{what}");
            assert_eq!(a_stranger_reads(&bench, new.tree.as_deref().expect("a tree")), of_the_little(1), "{what}");
            true
        });
        assert_eq!(cases, WRITES.len() - LISTED);
    });
}
