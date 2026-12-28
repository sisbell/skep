//! What refuses a publication before anything is sent, with a way past that works;
//! the folder that the project is proven in; and what a person's yes outlives.

use super::*;
use skep_client::derive::principal_of;

/// Asks that a published import is refused with nothing sent, at a dry run and at the
/// act, and returns what the act said.
fn refused(bench: &Bench, wanted: &Wanted, hand: impl Fn() -> Hand<'static>, what: &str) -> String {
    let mut said = String::new();
    for wanted in [dry(wanted), wanted.clone()] {
        let (answer, went) = bench.made_as(&wanted, passes(), &mut hand());
        assert_eq!((answer.ending, answer.plan.as_ref().and_then(|plan| plan.digest().ok())), (Ending::Refused, None), "{what}: {:?}", answer.said);
        assert_ne!(answer.exit_code(), 0, "{what}");
        sent_nothing(&answer, &went);
        said = answer.said.join("\n");
    }
    said
}

/// The owner's key, for as long as the test runs.
fn owners(bench: &Bench) -> impl Fn() -> Hand<'static> + use<> {
    let device: &'static HybridSigner = Box::leak(Box::new(bench.device_again()));
    let signer: Arc<dyn Signer> = Arc::new(bench.device_again());
    move || Hand { signer: Some(signer.clone()), ..Hand::holding(device, 1) }
}

/// A SOURCE THAT CANNOT BE PUBLISHED IS REFUSED BEFORE ANYTHING IS SENT: one from which
/// no file comes in; one with a file for the upload, at a board that takes none, which
/// comes in by the line that the refusal names; and one into an account with no home
/// page, since the project would become that page.
#[test]
fn what_cannot_be_published_is_refused_before_anything_is_sent() {
    alone_of(module_path!(), "what_cannot_be_published_is_refused_before_anything_is_sent", || {
        let bench = Bench::taking(no_uploads());
        let (folder, commit) = little_project(&bench, "made");
        let hand = owners(&bench);
        let said = refused(&bench, &excluding(&publishes(&folder, "main"), &["*"]), &hand, "no file");
        assert!(said.contains("No file comes in"), "{said}");
        let said = refused(&bench, &publishes(&folder, "main"), &hand, "an upload");
        assert!(said.contains("takes no uploads") && said.contains("logo.png"), "{said}");
        let (landed, _) = published(&bench, &excluding(&publishes(&folder, "main"), &["/logo.png"]));
        assert_eq!(a_stranger_reads(&bench, landed.tree.as_deref().expect("a tree")).len(), 3);

        let (homeless, homed) = (bench.another(2, false), bench.another(3, true));
        let theirs = |of: &Another| {
            let device: &'static HybridSigner = Box::leak(Box::new(signer_from_seed(&[(50 + of.principal - 700) as u8; 32])));
            let signer: Arc<dyn Signer> = Arc::new(signer_from_seed(&[(50 + of.principal - 700) as u8; 32]));
            let principal = of.principal;
            move || Hand { signer: Some(signer.clone()), ..Hand::holding(device, principal) }
        };
        let wanted = excluding(&publishes(&folder, &commit), &["/logo.png"]);
        let said = refused(&bench, &wanted, theirs(&homeless), "no home");
        assert!(said.contains("has no home page yet") && said.contains("`skep bind`"), "{said}");
        // That act takes the principal off its line alone.
        let (told, _) = bench.made_as(&wanted, passes(), &mut theirs(&homeless)());
        assert_eq!(told.next, Some(Next::Bind { account: homeless.account.clone(), principal: Some(homeless.principal) }));
        // One that has its home publishes under its own name.
        let hand = theirs(&homed);
        let (asked, _) = bench.made_as(&wanted, passes(), &mut hand());
        let yes = asked.plan.as_ref().expect("a plan").digest().expect("a digest");
        let (answer, _) = bench.made_as(&with_yes(&wanted, &yes), passes(), &mut hand());
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        assert!(answer.tree.as_deref().expect("a tree").starts_with(&format!("{}.0.", homed.account)));
    });
}

/// THE FOLDER THAT THE PROJECT IS PROVEN IN stands where the line says, and is gone at
/// the end, well or not; a place that is none is refused before anything is sent.
#[test]
fn the_folder_of_the_proof_is_tried_first_and_taken_away_at_the_end() {
    alone_of(module_path!(), "the_folder_of_the_proof_is_tried_first_and_taken_away_at_the_end", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let proof = bench.folder("proof", &[("a note of mine", b"kept\n")]);
        let holds = || fs::read_dir(&proof).expect("it lists").count();
        let wanted = |at: &Path| Wanted { proof: Some(at.to_path_buf()), ..publishes(&folder, "main") };

        let missing = wanted(&bench.dir.path().join("none"));
        let yes = digest(&bench, &missing);
        let (answer, went) = bench.made_as(&with_yes(&missing, &yes), passes(), &mut owner(&bench));
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
        sent_nothing(&answer, &went);

        // While it reads back, the folder stands with the files in it; and a stop
        // there leaves nothing of it either.
        let (seen, at, mut wrote) = (Arc::new(Mutex::new(0)), proof.clone(), 0);
        let most = seen.clone();
        let judge: Judge = Box::new(move |_, frame| {
            wrote += usize::from(is_a_write(frame));
            let mut seen = most.lock().unwrap();
            *seen = (*seen).max(fs::read_dir(&at).expect("it lists").count());
            if wrote >= WRITES.len() { Fate::NotSent } else { Fate::Passes }
        });
        let (stopped, _) = agreed(&bench, &wanted(&proof), judge);
        assert_eq!((stopped.ending, holds(), *seen.lock().unwrap()), (Ending::Stopped, 1, 2), "{:?}", stopped.said);
        assert!(stopped.next_line().expect("a line").contains("--continue"));
        let (whole, _) = published(&bench, &Wanted { proof: Some(proof.clone()), ..going_on(&publishes(&folder, "main")) });
        assert_eq!((whole.ending, holds()), (Ending::Landed, 1));
        assert_eq!(fs::read(proof.join("a note of mine")).expect("it stands"), b"kept\n");
    });
}

/// TWO NAMES THAT THE DISK TAKES FOR ONE are met before anything is sent, on a disk that
/// does; and the way that the refusal names brings the project in.
#[test]
fn two_names_that_the_disk_takes_for_one_are_refused_before_anything_is_sent() {
    alone_of(module_path!(), "two_names_that_the_disk_takes_for_one_are_refused_before_anything_is_sent", || {
        let bench = Bench::new();
        let folder = bench.folder("made", &[("a.txt", b"one\n")]);
        committed(&folder);
        for (name, text) in [("Makefile", "all:\n"), ("makefile", "none:\n")] {
            put(&bench.dir.path().join("blob"), text.as_bytes());
            let blob = git(&folder, &["hash-object", "-w", bench.dir.path().join("blob").to_str().expect("text")]);
            git(&folder, &["update-index", "--add", "--cacheinfo", &format!("100644,{blob},{name}")]);
        }
        git(&folder, &["commit", "-q", "-m", "two"]);
        put(&bench.dir.path().join("Case"), b"");
        let folds = bench.dir.path().join("case").exists();
        let wanted = Wanted { proof: Some(bench.dir.path().to_path_buf()), ..publishes(&folder, "main") };
        let (answer, went) = agreed(&bench, &wanted, passes());
        let (tree, files) = if folds {
            sent_nothing(&answer, &went);
            assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
            let said = answer.said.join("\n");
            assert!(said.contains("Makefile") && said.contains("makefile") && said.contains("`--proof <folder>`") && said.contains("`--exclude`"), "{said}");
            (published(&bench, &excluding(&wanted, &["/makefile"])).0.tree, 2)
        } else {
            (answer.tree.clone(), 3)
        };
        assert_eq!(a_stranger_reads(&bench, tree.as_deref().expect("a tree")).len(), files);
    });
}

/// A SESSION THAT ENDED WHILE A PERSON READ THE PLAN keeps their yes: another is opened,
/// the plan is made anew under it, and the word counts for the same plan alone.
#[test]
fn a_session_that_ended_at_the_yes_is_opened_anew_and_the_yes_holds() {
    alone_of(module_path!(), "a_session_that_ended_at_the_yes_is_opened_anew_and_the_yes_holds", || {
        for moves in [false, true] {
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let wanted = publishes(&folder, "main");
            // Behind the first plan each request is answered so, till another opens.
            let (mut sessions, mut opened) = (0, 0);
            let shown = Arc::new(Mutex::new(0));
            let (seen, at) = (shown.clone(), folder.clone());
            let judge: Judge = Box::new(move |line, _| {
                sessions += usize::from(line.starts_with("POST /session"));
                if *seen.lock().unwrap() == 1 && opened == 0 && line.starts_with("POST /op") {
                    opened = sessions;
                    if moves {
                        put(&at.join("empty"), b"no more\n");
                        commits(&at);
                    }
                }
                if opened > 0 && sessions == opened && line.starts_with("POST /op") {
                    return Fate::Ended;
                }
                Fate::Passes
            });
            let mut hand = person(&bench, &[true, true]);
            let count = shown.clone();
            hand.at_the_plan = Some(Box::new(move || *count.lock().unwrap() += 1));
            let (answer, _) = bench.made_as(&wanted, judge, &mut hand);
            let (plans, words) = (hand.plans.len(), hand.words.len());
            drop(hand);
            assert_eq!(answer.ending, Ending::Landed, "it moves {moves}: {:?}", answer.said);
            assert_eq!(words, 1 + usize::from(moves), "the yes is asked again where the plan is another alone: {plans} plans");
            assert_eq!(a_stranger_reads(&bench, answer.tree.as_deref().expect("a tree"))["empty"].1.is_empty(), !moves);
        }
    });
}

/// A CONTINUE STOPS AT A MEMBER OF THE RECORD THAT THIS BUILD DOES NOT KNOW: it could not
/// go by what that says, so nothing is sent.
#[test]
fn a_continue_stops_at_a_member_that_it_does_not_know() {
    alone_of(module_path!(), "a_continue_stops_at_a_member_that_it_does_not_know", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let (stopped, _) = agreed(&bench, &wanted, ended_after(WORDS));
        assert_eq!(stopped.next, Some(Next::Continue), "{:?}", stopped.said);
        let odd = || -> Judge {
            Box::new(|line, _| if line.starts_with("POST /op") { Fate::Respelled("\\\"act\\\":\\\"first_import\\\"", "\\\"act\\\":\\\"first_import\\\",\\\"folded\\\":true") } else { Fate::Passes })
        };
        let (answer, went) = bench.made_as(&going_on(&wanted), odd(), &mut owner(&bench));
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
        sent_nothing(&answer, &went);
        assert!(answer.said.join("\n").contains("`folded`"), "{:?}", answer.said);
    });
}

/// A LOOK OF THE PERSON'S is told beside the plan of a publication, with what is not as
/// in it: of this commit each path, of another one its id; and it stays as it is.
#[test]
fn a_look_of_the_commit_stands_beside_the_plan_and_stays() {
    alone_of(module_path!(), "a_look_of_the_commit_stands_beside_the_plan_and_stays", || {
        let bench = Bench::new();
        let (folder, commit) = little_project(&bench, "made");
        let look = bench.landed(&Wanted { published: false, ..excluding(&publishes(&folder, "main"), &["empty"]) }).0.tree.expect("a look");
        let said = |wanted: &Wanted| bench.made_as(wanted, passes(), &mut owner(&bench)).0.plan.expect("a plan").said().join("\n");
        let same = said(&publishes(&folder, "main"));
        assert!(same.contains(&format!("{look}, is of this commit. Since then have come: empty.")), "{same}");
        // One whose record this build cannot go by is named all the same, with why.
        let odd: Judge = Box::new(|line, _| if line.starts_with("POST /op") { Fate::Respelled("\\\"act\\\":\\\"first_import\\\"", "\\\"act\\\":\\\"first_import\\\",\\\"folded\\\":true") } else { Fate::Passes });
        let (odd, _) = bench.made_as(&publishes(&folder, "main"), odd, &mut owner(&bench));
        let (plan, plain) = (odd.plan.expect("a plan"), bench.made_as(&publishes(&folder, "main"), passes(), &mut owner(&bench)).0.plan.expect("a plan"));
        let told = plan.said().join("\n");
        assert!(told.contains(&format!("{look}, is of this commit. What has come, changed or gone since is not known: its record holds a member that this build does not know, `folded`.")), "{told}");
        assert_ne!(plan.digest().expect("a digest"), plain.digest().expect("a digest"), "what is said of it is agreed to");
        put(&folder.join("empty"), b"later\n");
        commits(&folder);
        let later = said(&publishes(&folder, "main"));
        assert!(later.contains(&format!("{look}, is of another commit, {commit}.")) && later.contains("the links made on it stay on it"), "{later}");
        published(&bench, &publishes(&folder, "main"));
        assert_eq!(bench.holds(&look).len(), 3, "the look stays as it is");
    });
}

/// WITH NO KEY TO SIGN BY nothing public is written, and the refusal speaks of this run
/// alone: at a continue words of an earlier one are public. A dry run needs none.
#[test]
fn a_session_with_no_key_to_sign_by_publishes_nothing() {
    alone_of(module_path!(), "a_session_with_no_key_to_sign_by_publishes_nothing", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        assert_eq!(bench.made(&dry(&wanted)).0.ending, Ending::Done);
        agreed(&bench, &wanted, ended_after(WORDS));
        for wanted in [wanted.clone(), going_on(&wanted)] {
            let (answer, went) = bench.made(&wanted);
            assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
            sent_nothing(&answer, &went);
            let said = answer.said.join("\n");
            assert!(said.contains("no key to sign by") && said.contains("by this run") && !said.contains("Nothing was published"), "{said}");
        }
    });
}

/// THE DISK THAT THE PROJECT IS PROVEN ON IS ASKED BEFORE ANYTHING IS SENT: one that keeps
/// no mode bit, and one that exchanges no two files, refuse the import with no upload and no
/// write, and nothing of the proof is left there.
#[test]
fn a_disk_that_cannot_hold_the_proof_refuses_it_before_anything_is_sent() {
    /// A disk that gives every file one mode.
    struct NoModes;
    impl Filesystem for NoModes {
        fn mode(&self, _: &Path, seen: u32) -> u32 {
            seen & !0o111
        }
    }
    alone_of(module_path!(), "a_disk_that_cannot_hold_the_proof_refuses_it_before_anything_is_sent", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let proof = bench.folder("proof", &[]);
        let wanted = Wanted { proof: Some(proof.clone()), ..publishes(&folder, "main") };
        let yes = with_yes(&wanted, &digest(&bench, &wanted));
        let odd: [(&dyn Filesystem, &str); 2] = [(&NoModes, "d/run.sh"), (&Odd { exchanges: false, apart: None }, "exchange two files in one step")];
        for (disk, says) in odd {
            let (board, went) = bench.wired(passes());
            let mut hand = owner(&bench);
            let answer = import(Some(&board), &yes, &mut hand.at(&board), disk);
            let said = answer.said.join("\n");
            assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{said}");
            assert!(said.contains(says) && said.contains(proof.to_str().expect("text")), "{said}");
            sent_nothing(&answer, &went.lock().unwrap());
            assert_eq!(fs::read_dir(&proof).expect("it lists").count(), 0, "{said}");
        }
    });
}

/// AN ACCOUNT THAT IS NOBODY'S OWN IS TOLD FOR WHAT IT IS: the space that an account keeps
/// for its agents, as which its owner's key signs in too. The plan of a project and of a
/// look says whose space it is and how to write as its owner, and that of the owner's own
/// account says neither.
#[test]
fn an_import_into_the_space_of_ones_agents_says_whose_it_is() {
    let bench = Bench::new();
    let (board, (folder, commit)) = (bench.board(), little_project(&bench, "made"));
    let space = principal_of(&board, "1.0.1.1").expect("the read").expect("the claim makes one");
    for wanted in [publishes(&folder, &commit), look_at(&folder)] {
        for (principal, is_a_space) in [(1, false), (space, true)] {
            let (shown, _) = bench.made_as(&dry(&wanted), passes(), &mut Hand { principal, ..owner(&bench) });
            let said = shown.plan.as_ref().expect("a plan").rows().join("\n");
            assert_eq!(said.contains("as 1.0.1.1, which is no account of a person's own: it is the space that 1.0.1 keeps for its agents"), is_a_space, "principal {principal}: {said}");
            assert_eq!(said.contains("give the principal of 1.0.1 by `--principal`"), is_a_space, "principal {principal}: {said}");
        }
    }
}
