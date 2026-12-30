//! The folder that a person's keys stand in, which no import takes, on the running
//! board: named by itself, from above and from within, by whatever path, whosever the
//! keys are.

use std::os::unix::fs::symlink;

use super::public::{committed, owner, publishes};
use super::*;
use skep_client::tree::plan::Plan;

/// Makes a key store at `at`, with a key in it that is nobody's.
fn a_store(at: &Path) {
    put(&at.join("lock"), b"");
    put(&at.join("bindings"), b"enrollment http://127.0.0.1:9 1 ab\n");
    put(&at.join("keys/ab.key"), b"not to be touched");
}

/// Whoever imports, with their keys at `stores`.
fn hand<'b>(bench: &'b Bench, stores: &[PathBuf]) -> Hand<'b> {
    Hand { key_stores: stores.to_vec(), ..owner(bench) }
}

/// Asks that no kind of import takes the folder at `named`, for these words, that none of
/// them asks the board for anything, and that nothing beneath `around` is another by then.
fn is_refused(bench: &Bench, what: &str, named: &Path, stores: &[PathBuf], around: &Path, words: &[&str], not: &[&str]) {
    let before = all_of(around);
    let look = look_at(named);
    let published = Wanted { published: true, ..look.clone() };
    let mut answers = Vec::new();
    for wanted in [look.clone(), published.clone(), Wanted { act: Act::Plan, ..look.clone() }, Wanted { act: Act::Plan, ..published }, going_on(&look), excluding(&look, &["*"])] {
        answers.push(bench.made_as(&wanted, passes(), &mut hand(bench, stores)));
    }
    let (board, went) = bench.wired(passes());
    let mut seat = hand(bench, stores);
    let answer = without_a_kind(Some(&board), &look.source, false, &Settings::default(), &mut seat.at(&board), &System);
    answers.push((answer, std::mem::take(&mut *went.lock().expect("the log"))));
    for (answer, went) in answers {
        let said = answer.said.join("\n");
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{what}: {said}");
        assert!(went.is_empty(), "{what}: the board was asked for {:?}", went.iter().map(|went| &went.line).collect::<Vec<_>>());
        assert!(words.iter().all(|word| said.contains(word)) && !not.iter().any(|word| said.contains(word)), "{what}: {said}");
    }
    assert!(all_of(around) == before, "{what}: something of it is another");
}

const BENEATH: &str = "A folder beneath this one can be imported";
const THAT_CASE: &str = "That is for this case alone.";

/// NO IMPORT TAKES THE FOLDER THAT ONE'S OWN KEYS STAND IN, private or published, planned
/// or gone on with, with a kind or with none, whatever pattern it is given: the home
/// folder, one above it, the key store and what lies in it; by a path through a symlink;
/// where the store is a symlink, the folder that it stands in and the one that it leads
/// to; and where the store is called otherwise and lies deeper. A folder beneath is
/// named as a way on where there is one, and a way for whoever has this one as their
/// project.
#[test]
fn no_import_takes_a_folder_that_ones_own_keys_stand_in() {
    let bench = Bench::new();
    let top = bench.folder("top", &[("home/diary.txt", b"my words\n"), ("home/proj/a.txt", b"one\n"), ("far/note.txt", b"far\n"), ("proj/a.txt", b"one\n")]);
    let (home, far, proj) = (top.join("home"), top.join("far"), top.join("proj"));
    let store = home.join(".skep");
    a_store(&store);
    symlink(&home, top.join("to-home")).expect("a symlink");
    let own = std::slice::from_ref(&store);
    let stands = format!("in your key store {}", store.display());
    for (what, named) in [("the home folder", home.clone()), ("by a symlink", top.join("to-home")), ("by a path with .. in it", home.join("proj/..")), ("the folder above it", top.clone())] {
        is_refused(&bench, what, &named, own, &top, &["Your keys stand in", &stands, BENEATH, "as in a container whose home folder it is", "`--dir`", THAT_CASE], &[]);
    }
    is_refused(&bench, "the store", &store, own, &top, &["is your key store itself, the folder that your keys stand in", "`--dir`", THAT_CASE], &[BENEATH]);
    is_refused(&bench, "its keys", &store.join("keys"), own, &top, &["lies in", "your key store, the folder that your keys stand in", THAT_CASE], &[BENEATH]);

    // Another store that the line names keeps nobody's home folder from counting.
    let named = proj.join("deep/mykeys");
    a_store(&named);
    let both = [named.clone(), store.clone()];
    is_refused(&bench, "a project that holds the store", &proj, &both, &top, &["Your keys stand in", &named.display().to_string(), BENEATH], &[]);
    is_refused(&bench, "a store by another name", &named, &both, &top, &["is your key store itself"], &[BENEATH]);
    is_refused(&bench, "the home folder beside it", &home, &both, &top, &[&stands, BENEATH], &[]);

    // One that is a symlink stands in both places, and does where its disk is away.
    fs::rename(&store, far.join("store")).expect("the test's own");
    symlink(far.join("store"), &store).expect("a symlink");
    is_refused(&bench, "a store that is a symlink", &home, own, &top, &[&stands, BENEATH], &[]);
    is_refused(&bench, "where it leads", &far, own, &top, &[&format!("in your key store {}", far.join("store").display()), BENEATH], &[]);
    is_refused(&bench, "the store there", &far.join("store"), own, &top, &["is your key store itself"], &[BENEATH]);
    fs::rename(&far, top.join("away")).expect("the test's own");
    is_refused(&bench, "a store whose disk is away", &home, own, &top, &["Your key store stands in", &store.display().to_string(), "does not open now", BENEATH], &["Your keys stand in"]);

    // One with no key in it is one's key store all the same, and is said to have none.
    fs::remove_file(&store).expect("the test's own");
    put(&store.join("bindings"), b"");
    is_refused(&bench, "a store with no key", &home, own, &top, &["Your key store stands in", "no key stands in it now", BENEATH], &["Your keys stand in"]);

    // What lies beneath the home folder, beside the store, comes in as ever.
    bench.made_as(&look_at(&home.join("proj")), passes(), &mut hand(&bench, own));
    assert!(matches!(record::look(&home.join("proj")), Ok(record::Standing::Record(_))));
}

/// SOMEBODY ELSE'S KEYS ARE KEPT OUT TOO, of whom nothing is known but the name of the
/// folder that they stand in: a folder with a `.skep` at its top that holds a key, or that
/// does not open, is refused. One that holds none stops nothing, and so does one that
/// lies deeper: each stays as it is, and nothing of it comes in.
#[test]
fn a_folder_with_somebodys_keys_at_its_top_is_refused_and_one_with_none_is_not() {
    let bench = Bench::new();
    let theirs = bench.folder("theirs", &[("a.txt", b"one\n")]);
    a_store(&theirs.join(".skep"));
    is_refused(&bench, "another person's home", &theirs, &[], &theirs, &["A person's keys stand in", "in its `.skep`", BENEATH, "move that `.skep` to a place outside it", THAT_CASE], &["Your keys"]);
    is_refused(&bench, "their store", &theirs.join(".skep"), &[], &theirs, &["is a folder called `.skep`", "A person's keys stand in this one"], &[BENEATH]);
    // One that lets nobody in says nothing of what it holds.
    let closed = |mode: u32| fs::set_permissions(theirs.join(".skep"), fs::Permissions::from_mode(mode)).expect("its mode");
    closed(0);
    let (answer, went) = bench.made_as(&look_at(&theirs), passes(), &mut hand(&bench, &[]));
    closed(0o700);
    let said = answer.said.join("\n");
    assert!(answer.exit_code() == 3 && went.is_empty() && said.contains("The `.skep` in") && said.contains("does not open") && said.contains(BENEATH) && said.contains(THAT_CASE), "{said}");

    let project = bench.folder("project", &[("a.txt", b"one\n"), (".skep/config", b"an old one\n"), (".skep/keys/readme", b"no key\n")]);
    a_store(&project.join("tests/home/.skep"));
    let before = all_of(&project);
    let (plan, _) = bench.made_as(&Wanted { act: Act::Plan, ..look_at(&project) }, passes(), &mut hand(&bench, &[]));
    let rows = plan.plan.as_deref().map(Plan::rows).expect("a plan").join("\n");
    assert!(rows.contains("left out  path     .skep/  ") && rows.contains("left out  path     tests/home/.skep/  "), "{rows}");
    assert!(plan.said[0].contains("leave out 2 paths"), "{:?}", plan.said);
    // The record says that something stayed out, by the arm of a name, and an export of the
    // look says of which kind.
    let statement: Value = serde_json::from_str(&plan.plan.as_deref().expect("a plan").statement).expect("a statement");
    assert_eq!(statement["options"]["left_out"].as_array().or(statement["left_out"].as_array()), Some(&vec![json!("path")]), "{statement}");
    let (landed, _) = bench.made_as(&look_at(&project), passes(), &mut hand(&bench, &[]));
    assert_eq!(landed.ending, Ending::Landed, "{:?}", landed.said);
    assert_eq!(bench.holds(landed.tree.as_deref().expect("a tree")).into_keys().collect::<Vec<_>>(), ["a.txt"]);
    assert!(all_of(&project) == before, "neither is another by then");
    let wanted = ExportWanted { tree: landed.tree.clone(), at: State::Current, change: None, into: Where::Folder(bench.dir.path().join("out")), settings: Settings::default() };
    let out = export(&bench.board(), Some(&Reads { token: bench.bare.clone(), principal: 1, account: ACCOUNT.to_string() }), &wanted, &mut Unattended, &System);
    assert!(out.said.iter().any(|line| line.contains("This state leaves files out") && line.contains("what stood under a folder called `.skep`")), "{:?}", out.said);
}

/// NOTHING UNDER A FOLDER THAT IS CALLED AS SKEP'S OR AS A KEY STORE COMES IN, also where
/// that folder, or one in it, is what the line names.
#[test]
fn what_lies_in_a_folder_of_either_name_is_refused_by_its_name() {
    let bench = Bench::new();
    let top = bench.folder("top", &[(".skep-folder/aside/1/a.txt", b"kept\n"), ("x/.skep/deep/b.txt", b"b\n")]);
    for (named, says) in [
        (".skep-folder", "is a folder called `.skep-folder`"),
        (".skep-folder/aside/1", "lies in a folder called `.skep-folder`"),
        ("x/.skep", "is a folder called `.skep`"),
        ("x/.skep/deep", "lies in a folder called `.skep`"),
    ] {
        is_refused(&bench, named, &top.join(named), &[], &top, &[says, "nothing under such a name comes in", THAT_CASE], &[BENEATH, "keys stand in this one"]);
    }
}

/// A COMMIT OF A REPOSITORY WHOSE ROOT IS THE HOME FOLDER COMES IN, with nothing of its
/// `.skep`. One that holds a file of a key store called otherwise is refused, and the next
/// line leaves that folder out; and so is one of a repository that is a key store.
#[test]
fn a_commit_of_a_home_folder_comes_in_and_no_key_with_it() {
    away_from_the_machine_in(module_path!(), "a_commit_of_a_home_folder_comes_in_and_no_key_with_it", || {
        let bench = Bench::new();
        let home = bench.folder("home", &[(".profile", b"mine\n")]);
        let stores = [home.join("my keys"), home.join(".skep")];
        stores.iter().for_each(|store| a_store(store));
        committed(&home);
        let of_head = |published: bool| Wanted { act: Act::Plan, published, ..publishes(&home, "HEAD") };
        for published in [false, true] {
            let (answer, _) = bench.made_as(&of_head(published), passes(), &mut hand(&bench, &stores));
            let said = answer.said.join("\n");
            assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{said}");
            assert!(said.contains("holds files of your key store") && said.contains("my keys/keys/ab.key") && !said.contains(".skep/"), "{said}");
            let next = answer.next_line().expect("a line");
            assert!(next.contains("--exclude '/my keys/'"), "{next}");
        }
        let without = |wanted: &Wanted| excluding(wanted, &["/my keys/"]);
        let (landed, _) = bench.made_as(&Wanted { act: Act::Make, ..without(&of_head(false)) }, passes(), &mut hand(&bench, &stores));
        assert_eq!(landed.ending, Ending::Landed, "{:?}", landed.said);
        assert_eq!(bench.holds(landed.tree.as_deref().expect("a tree")).into_keys().collect::<Vec<_>>(), [".profile"]);

        committed(&stores[0]);
        let (answer, went) = bench.made_as(&publishes(&stores[0], "HEAD"), passes(), &mut hand(&bench, &stores));
        assert!(answer.exit_code() == 3 && went.is_empty() && answer.said[0].contains("is your key store itself"), "{:?}", answer.said);
    });
}
