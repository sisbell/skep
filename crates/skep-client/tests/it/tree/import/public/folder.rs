//! A folder published as it stands: whole, or not at all; what of it anybody can learn;
//! what a change in it does at each moment; and what the folder is from then on.
//!
//! The import is told a small bound of one part of a record, so that a small folder's
//! goes out in several.

use super::parts::{in_parts, parts_of, yes_to};
use super::*;

/// The import that publishes the folder at `at`.
fn publishes_folder(at: &Path) -> Wanted {
    Wanted { published: true, ..look_at(at) }
}

/// A folder of no repository whose record goes out in several parts: a text in each, a
/// file that goes by the upload, one that holds nothing, one that may run and a symlink.
fn a_folder(bench: &Bench, name: &str) -> PathBuf {
    let at = bench.folder(name, &[("a.txt", &b"a line and another\n".repeat(3)), ("d/run.sh", b"#!/bin/sh\n"), ("empty", b""), ("m.txt", &b"words of the middle\n".repeat(4)), ("pic.png", &binary(300, 3)), ("z.txt", &b"the last words\n".repeat(4))]);
    may_run(&at.join("d/run.sh"));
    std::os::unix::fs::symlink("a.txt", at.join("link")).expect("a symlink");
    at
}

/// The files of the folder at `at` as a project holds them.
fn files_of(at: &Path) -> BTreeMap<String, (String, Vec<u8>)> {
    let mut files = BTreeMap::new();
    for path in all_of(at).into_keys() {
        let path = path.strip_prefix(at).expect("it stands in there").to_str().expect("text").to_string();
        if path == ".git" || path.starts_with(".git/") {
            continue;
        }
        let whole = at.join(&path);
        let seen = fs::symlink_metadata(&whole).expect("it stands");
        if seen.is_symlink() {
            files.insert(path, ("120000".to_string(), fs::read_link(&whole).expect("a target").into_os_string().into_encoded_bytes()));
        } else if seen.is_file() {
            let runs = std::os::unix::fs::PermissionsExt::mode(&seen.permissions()) & 0o100 != 0;
            files.insert(path, (if runs { "100755" } else { "100644" }.to_string(), fs::read(&whole).expect("it reads")));
        }
    }
    files
}

/// How many positions of the project's record are public, over every document.
fn public_positions(bench: &Bench, since: u64) -> u64 {
    public_words(bench, since).into_values().sum()
}

/// A FOLDER IS PUBLISHED WHOLE, AND NO WORD OF IT IS PUBLIC BEFORE ALL ARE GATHERED. What
/// anybody reads is what stood there. Of the folder itself the public record says that it
/// was one; its name and the fingerprint of its path stand in the private draft alone, at
/// the head of the list of what was taken, and the path in neither (TREE-RECORD-1771,
/// TREE-RECORD-1867). The folder gets its record and nothing else in it moves.
#[test]
fn a_folder_is_published_whole_and_nothing_public_says_which_it_was() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "which-one");
    let (stood, files, since) = (all_of(&folder), files_of(&folder), head(&bench));
    let wanted = Wanted { name: Some(b"called".to_vec()), ..publishes_folder(&folder) };
    let yes = yes_to(&bench, &wanted);
    let mut hand = owner(&bench);
    let (answer, went) = bench.made_as(&yes, in_parts(passes()), &mut hand);
    assert_eq!((answer.ending, answer.exit_code()), (Ending::Landed, 0), "{:?}", answer.said);
    let (tree, record) = (answer.tree.clone().expect("a tree"), answer.record.clone().expect("a record"));
    assert_eq!(a_stranger_reads(&bench, &tree), files);

    // Every insert is ahead of the first public write.
    let wrote = writes(&went);
    let last_gathered = wrote.iter().rposition(|went| went.op() == "insert").expect("words are gathered");
    let first_public = wrote.iter().position(|went| went.frame["published"] == true || went.op() == "publish").expect("a public write");
    assert!(last_gathered < first_public && parts_of(&went).len() > 1, "{last_gathered} before {first_public}");
    assert!(hand.doing.iter().any(|doing| doing.words.contains("none of this run's is public before the last of them is there")), "{:?}", hand.doing);

    let real = fs::canonicalize(&folder).expect("its own path");
    let fingerprint = skep_client::tree::source::folder::Key::of(real.as_os_str().as_encoded_bytes()).path_sha256;
    let board = bench.board();
    let public = [feed(&bench, since, None), answer_of_the_record(&board, &record)].concat();
    let public = serde_json::to_string(&public).expect("text");
    for private in ["which-one", real.to_str().expect("text"), &fingerprint, "source_took", "folder_name"] {
        assert!(!public.contains(private), "{private} of {public}");
    }
    assert!(public.contains("\\\"source\\\":\\\"folder\\\""), "{public}");
    let draft = answer.public.draft.clone().expect("the draft");
    let first = read(&board, Some(&bench.bare), &frames::retrieve_i(&[(&format!("{draft}.0.1.1"), 1)])).to_string();
    assert!(first.contains("source_took") && first.contains("which-one") && first.contains(&fingerprint) && first.contains("m.txt") && !first.contains(real.to_str().expect("text")), "{first}");
    let Answer::Document(others) = board.op(None, &frames::retrieve_i(&[(&format!("{draft}.0.1.1"), 1)])).expect("the read") else { panic!("closed") };
    assert_eq!((others["resp"].as_str(), others["code"].as_str()), (Some("rejected"), Some("withheld")), "nobody else is shown it: {others}");

    // The folder: its record, and nothing else of it moved.
    let after: BTreeMap<_, _> = all_of(&folder).into_iter().filter(|(path, _)| !path.starts_with(".skep-folder")).collect();
    assert_eq!(after, stood);
    let kept = recorded(&folder);
    assert_eq!((kept.config.tree.as_str(), &kept.config.base, kept.config.made_by), (tree.as_str(), &answer.snapshot, record::MadeBy::Import));
    let entries = kept.files.expect("a list");
    assert_eq!(entries.iter().map(|entry| entry.path.as_str()).collect::<Vec<_>>(), files.keys().map(String::as_str).collect::<Vec<_>>());
    assert!(entries.iter().all(|entry| entry.stat.is_none() && entry.version.is_some() == (entry.path != "link")), "no size and no times: {entries:?}");
    let said = answer.said.join("\n");
    for part in ["skep leaves a folder of its own, `.skep-folder`", "the files there are skep's to write", "yours alone again once `.skep-folder` is taken out", "It follows no branch", "takes no key and no account"] {
        assert!(said.contains(part), "{part} of {said}");
    }

    // Any line there finds it, writes nothing, and makes no look.
    let (board, mut hand) = (bench.board(), owner(&bench));
    let none = without_a_kind(Some(&board), &wanted.source, false, &Settings::default(), &mut hand.at(&board), &System);
    let (again, went) = bench.made_as(&yes, passes(), &mut owner(&bench));
    sent_nothing(&again, &went);
    for found in [none, again] {
        assert_eq!((found.ending, found.exit_code(), found.tree.as_ref()), (Ending::Unchanged, 0, Some(&tree)), "{:?}", found.said);
    }
    assert!(said.contains("To make this import again: `") && said.contains("It finds the project that stands, and makes no second one, as long as `.skep-folder` stands in the folder, or"), "{said}");
    let (look, went) = bench.made_as(&look_at(&folder), passes(), &mut owner(&bench));
    assert_eq!((look.ending, look.exit_code(), look.tree.as_ref(), look.next.as_ref()), (Ending::Refused, 3, Some(&tree), None), "{:?}", look.said);
    sent_nothing(&look, &went);
}

/// What a stranger reads of a record's statement and of its words.
fn answer_of_the_record(board: &Board, record: &str) -> Vec<Value> {
    vec![read(board, None, &frames::retrieve_i(&[(&format!("{record}.0.1.1"), 1)])), read(board, None, &frames::retrieve_i(&[(&format!("{record}.0.1.2"), 1)]))]
}

/// A FILE THAT CHANGES WHILE ITS FOLDER IS PUBLISHED NEVER GOES OUT HALF. Whatever request
/// it is saved at, the project is what the yes was given to, or nothing at all is public.
/// Until the first write another plan ends `restated`; while words are gathered, a file
/// whose own are still to come stops the import, which names it and what stays of it, and
/// whose next line is the one that began it; and one that changes later alters nothing.
///
/// The endings met, of `path` changed by `change` at the request `first` and at each
/// `apart` requests on from there.
fn changed_at_requests(path: &str, change: fn(&Path), first: usize, apart: usize) -> Vec<&'static str> {
    let seen = Mutex::new(std::collections::BTreeSet::new());
    let cases = each(|case| {
        let n = first + (case - 1) * apart;
        let bench = Bench::new();
        let folder = a_folder(&bench, "made");
        let files = files_of(&folder);
        let yes = yes_to(&bench, &publishes_folder(&folder));
        let since = head(&bench);
        let (at, mut asked) = (folder.clone(), 0);
        let judge: Judge = Box::new(move |_, _| {
            if asked == n {
                change(&at);
            }
            asked += 1;
            Fate::Passes
        });
        let (answer, went) = bench.made_as(&yes, in_parts(judge), &mut owner(&bench));
        let what = format!("{path} at request {n}: {:?} {:?}", answer.ending, answer.said);
        if answer.ending == Ending::Landed {
            assert_eq!(a_stranger_reads(&bench, answer.tree.as_deref().expect("a tree")), files, "{what}");
        } else {
            assert_eq!((public_positions(&bench, since), listed(&bench).len()), (0, 0), "{what}");
            assert!(!folder.join(".skep-folder").exists(), "the folder is as it was: {what}");
        }
        match answer.ending {
            Ending::Landed | Ending::Restated => {}
            Ending::Stopped => {
                let said = answer.said.join("\n");
                assert!(said.contains(path) && said.contains("no word of it is public") && said.contains("stays on this board for good, private"), "{what}");
                assert_eq!((&answer.next, answer.next_line().is_some_and(|line| line.contains("--published") && !line.contains("--yes"))), (&Some(Next::Begin), true), "{what}");
            }
            _ => panic!("{what}"),
        }
        seen.lock().unwrap().insert(answer.ending.word());
        n + apart < went.len()
    });
    assert!(cases * apart > 15, "{path}: {cases}");
    seen.into_inner().unwrap().into_iter().collect()
}

/// A text saved again at every request, the odd ones and the even ones a test each.
#[test]
fn a_file_saved_at_any_even_request_goes_out_as_the_yes_had_it_or_nothing_does() {
    let ended = changed_at_requests("z.txt", |at| put(&at.join("z.txt"), b"saved meanwhile\n"), 0, 2);
    assert_eq!(ended, ["landed", "restated", "stopped"]);
}

#[test]
fn a_file_saved_at_any_odd_request_goes_out_as_the_yes_had_it_or_nothing_does() {
    let ended = changed_at_requests("z.txt", |at| put(&at.join("z.txt"), b"saved meanwhile\n"), 1, 2);
    assert_eq!(ended, ["landed", "restated", "stopped"]);
}

/// One taken away, and one that comes, at every third.
#[test]
fn a_file_taken_away_at_any_moment_goes_out_as_the_yes_had_it_or_nothing_does() {
    let ended = changed_at_requests("m.txt", |at| fs::remove_file(at.join("m.txt")).expect("the test's own"), 0, 3);
    assert_eq!(ended, ["landed", "restated", "stopped"]);
}

#[test]
fn a_file_that_comes_at_any_moment_goes_out_with_no_yes() {
    let ended = changed_at_requests("new.txt", |at| put(&at.join("new.txt"), b"new\n"), 0, 3);
    assert_eq!(ended, ["landed", "restated"]);
}

/// WHEREVER THE IMPORT OF A FOLDER STOPS, one project stands in the end, no word of it
/// goes out twice nor stands in its draft twice, and the folder has its record: before the
/// first word is public by the same line, and from then on by the continue.
#[test]
fn a_folders_import_is_finished_wherever_it_stopped() {
    let ways = Mutex::new(std::collections::BTreeSet::new());
    let cases = each(|n| {
        let bench = Bench::new();
        let folder = a_folder(&bench, "made");
        let files = files_of(&folder);
        let (wanted, since) = (publishes_folder(&folder), head(&bench));
        let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(ended_after(n)), &mut owner(&bench));
        if stopped.ending == Ending::Landed {
            return false;
        }
        let what = format!("after {n} writes: {:?}", stopped.said);
        let words = public_positions(&bench, since);
        let (whole, way) = if words > 0 {
            let (met, _) = bench.made_as(&wanted, in_parts(passes()), &mut owner(&bench));
            let met = met.said.join("\n");
            assert!(met.contains("No run on this machine holds this folder now") && met.contains("another machine") && !met.contains("next:"), "{what}: {met}");
            (bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench)).0, "gone on with")
        } else {
            (bench.made_as(&yes_to(&bench, &wanted), in_parts(passes()), &mut owner(&bench)).0, "begun anew")
        };
        assert_eq!(whole.exit_code(), 0, "{what}, {way}: {:?}", whole.said);
        let tree = whole.tree.clone().expect("a tree");
        assert_eq!(a_stranger_reads(&bench, &tree), files, "{what}");
        assert_eq!(recorded(&folder).config.tree, tree, "{what}");
        let own: Vec<u64> = public_words(&bench, since).into_values().filter(|own| *own > 0).collect();
        assert_eq!(own.len(), 1, "each word once, in one record: {what}, {own:?}");
        if way == "gone on with" {
            // The list alone is left of what was gathered.
            assert_eq!(its_own(&bench, stopped.public.draft.as_deref().expect("a draft")), 1, "{what}");
        }
        ways.lock().unwrap().insert(way);
        true
    });
    assert!(cases > 15, "{cases}");
    assert_eq!(ways.into_inner().unwrap(), ["begun anew", "gone on with"].into_iter().collect());
}

/// A CONTINUE NEEDS THE FILES WHOSE WORDS ARE NOT PUBLIC YET AS THEY WERE, and no others
/// (TREE-RECORD-1024, TREE-RECORD-1421, TREE-RECORD-1855). One of those that changed or is
/// gone refuses it, and so does any that a line leaves out by now, public or not; each is
/// named, and nothing is written. One that changed since its words are public, and a new
/// one, are named with what brings them in, and stop nothing.
#[test]
fn a_continue_goes_by_what_the_first_start_took_of_the_folder() {
    type Change = (&'static str, fn(&Path), bool, &'static str);
    let changes: [Change; 7] = [
        ("needed, saved", |at| put(&at.join("z.txt"), b"other\n"), true, "z.txt (changed)"),
        ("needed, gone", |at| fs::remove_file(at.join("z.txt")).expect("the test's own"), true, "z.txt (gone)"),
        ("public, saved", |at| put(&at.join("a.txt"), b"other\n"), false, "a.txt (changed)"),
        ("public, gone", |at| fs::remove_file(at.join("a.txt")).expect("the test's own"), false, "a.txt (gone)"),
        ("public, left out", |at| put(&at.join(".skepignore"), b"a.txt\n"), true, "a.txt (.skepignore:1: a.txt)"),
        ("needed, left out", |at| put(&at.join(".skepignore"), b"z.*\n"), true, "z.txt (.skepignore:1: z.*)"),
        ("new", |at| put(&at.join("new.txt"), b"new\n"), false, "new.txt"),
    ];
    each(|n| {
        let Some((what, change, refuses, named)) = changes.get(n - 1) else { return false };
        let bench = Bench::new();
        let folder = a_folder(&bench, "made");
        let (files, wanted) = (files_of(&folder), publishes_folder(&folder));
        let mut parts = 0;
        // It ends once `a.txt` is public, and `z.txt` in part.
        let judge: Judge = Box::new(move |_, frame| {
            let is_a_part = frame["op"] == "publish" && frame["draft"].is_string();
            if is_a_write(frame) && parts == 4 {
                return Fate::NotSent;
            }
            parts += u64::from(is_a_part);
            Fate::Passes
        });
        let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(judge), &mut owner(&bench));
        let said = stopped.said.join("\n");
        assert!(said.contains("the words of each up to and with pic.png, in the order of their paths, and a part of z.txt"), "the premise: {said}");
        change(&folder);
        let before = head(&bench);
        let go_on = going_on(&wanted);
        let (planned, _) = bench.made_as(&go_on, in_parts(passes()), &mut owner(&bench));
        let said = planned.said.join("\n") + &planned.plan.as_ref().map(|plan| plan.said().join("\n")).unwrap_or_default();
        assert!(said.contains(named), "{what}: {said}");
        assert_eq!(head(&bench), before, "{what}: nothing is written");
        if *refuses {
            assert_eq!((planned.ending, planned.next.as_ref()), (Ending::Refused, None), "{what}: {said}");
            assert!(planned.said[0].contains("put back as it was"), "{what}: {said}");
            return true;
        }
        let (whole, _) = bench.made_as(&yes_to(&bench, &go_on), in_parts(passes()), &mut owner(&bench));
        let said = whole.said.join("\n");
        assert_eq!(whole.ending, Ending::Landed, "{what}: {said}");
        assert!(said.contains(named) && said.contains("in afterwards is"), "{what}: {said}");
        assert_eq!(a_stranger_reads(&bench, whole.tree.as_deref().expect("a tree")), files, "{what}: as the first start took it");
        true
    });
}

/// THE FOLDER'S RECORD IS WRITTEN AGAIN, WITH NOTHING ON THE BOARD, where a run was killed
/// before it or somebody took it away: by the line that made the project and by the one
/// with no kind, each saying that an earlier run made it and that it may be another
/// machine's (TREE-RECORD-1624 to 1628, TREE-RECORD-1840). A plan writes none. An edit is
/// named, and the record stands; where so much differs that it is most likely another
/// folder, none is written.
#[test]
fn a_lost_record_is_written_as_the_import_would_have_left_it() {
    let bench = Bench::new();
    let many: Vec<(String, Vec<u8>)> = (0..12).map(|n| (format!("f{n:02}.txt"), format!("{n}\n").into_bytes())).collect();
    let folder = bench.folder("made", &many.iter().map(|(path, bytes)| (path.as_str(), &bytes[..])).collect::<Vec<_>>());
    let wanted = publishes_folder(&folder);
    let (landed, _) = published(&bench, &wanted);
    let (first, tree, at) = (recorded(&folder), landed.tree.clone().expect("a tree"), head(&bench));
    let lost = || fs::remove_dir_all(folder.join(".skep-folder")).expect("the test's own");
    let no_kind = |plans: bool| {
        let (board, mut hand) = (bench.board(), owner(&bench));
        let answer = without_a_kind(Some(&board), &wanted.source, plans, &Settings::default(), &mut hand.at(&board), &System);
        answer
    };
    let with_its_kind = |act: Act| bench.made_as(&Wanted { act, ..wanted.clone() }, passes(), &mut owner(&bench)).0;
    let ways: [(&str, &dyn Fn() -> Ended); 2] = [("with its kind", &|| with_its_kind(Act::Make)), ("with none", &|| no_kind(false))];
    for (way, run) in ways {
        lost();
        let answer = run();
        let said = answer.said.join("\n");
        assert_eq!((answer.ending, answer.tree.as_ref()), (Ending::Unchanged, Some(&tree)), "{way}: {said}");
        assert!(said.contains("An earlier run made it") && said.contains("another machine") && said.contains("skep's to write"), "{way}: {said}");
        assert_eq!(recorded(&folder), first, "{way}");
    }
    lost();
    for plan in [with_its_kind(Act::Plan), no_kind(true)] {
        assert!(plan.ending == Ending::Unchanged && plan.said.join("\n").contains("this plan wrote nothing") && !folder.join(".skep-folder").exists(), "{:?}", plan.said);
    }
    // A look names the project, and the line that writes the record.
    let look = bench.made_as(&look_at(&folder), passes(), &mut owner(&bench)).0;
    assert!(look.ending == Ending::Refused && look.said.join("\n").contains(&tree) && look.said.join("\n").contains("another machine") && !folder.join(".skep-folder").exists(), "{:?}", look.said);
    assert!(look.said.join("\n").contains("Where it is this folder's, and most of its files are as the project took them, `skep import "), "{:?}", look.said);

    put(&folder.join("f00.txt"), b"mine\n");
    put(&folder.join("new.txt"), b"new\n");
    let edited = with_its_kind(Act::Make);
    assert_eq!((edited.ending, &edited.differing_files[..]), (Ending::Refused, &["f00.txt".to_string(), "new.txt".to_string()][..]), "{:?}", edited.said);
    assert_eq!(recorded(&folder), first, "the edit counts as one");
    assert_eq!(fs::read(folder.join("f00.txt")).expect("it reads"), b"mine\n");

    lost();
    many.iter().for_each(|(path, _)| put(&folder.join(path), b"another\n"));
    let another = with_its_kind(Act::Make);
    assert!(another.ending == Ending::Refused && another.said.join("\n").contains("most likely another folder") && !folder.join(".skep-folder").exists(), "{:?}", another.said);
    assert_eq!(head(&bench), at, "nothing of all this is written on the board");
}

/// A LOOK'S RECORD GIVES WAY TO THE PROJECT'S, and the copies that an export set aside
/// there stay and are named (SOURCE-CLIENT-1111, SOURCE-CLIENT-1663). A project that its
/// owner took off the list bars no new one, but where the folder's own record names it
/// (TREE-RECORD-1968): the refusal then says how the folder is freed, what goes with that,
/// and the line that comes then, with the board on it.
#[test]
fn a_looks_record_gives_way_and_one_off_the_list_bars_its_own_folder_alone() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    bench.landed(&look_at(&folder));
    put(&folder.join(".skep-folder/aside/1/a.txt"), b"kept\n");
    let wanted = publishes_folder(&folder);
    let (first, went) = published(&bench, &wanted);
    let tree = first.tree.clone().expect("a tree");
    let listing = writes(&went).into_iter().find(|went| went.frame["home"] == LISTING).and_then(|went| went.made()).expect("its listing");
    assert_eq!((copies(&first), recorded(&folder).config.tree), (vec![".skep-folder/aside/1/a.txt".to_string()], tree.clone()), "{:?}", first.said);

    let (board, device) = (bench.board(), bench.device_again());
    let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
    crate::common::wire_nullify(&board, session.token(), &device, ACCOUNT, LISTING, listing).expect("taken off");
    session.close().expect("it closes");
    let (barred, went) = bench.made_as(&wanted, passes(), &mut owner(&bench));
    let said = barred.said.join("\n");
    assert_eq!((barred.ending, barred.next.as_ref()), (Ending::Refused, None), "{said}");
    assert!(said.contains("you took off your list") && said.contains("The file set aside in it, named below, goes with it") && said.contains(".skep-folder/aside/1/a.txt") && said.contains(&format!("--published --board {} --principal 1`", bench.origin())), "{said}");
    sent_nothing(&barred, &went);
    is_public_still(&barred, &tree);
    fs::remove_dir_all(folder.join(".skep-folder")).expect("the test's own");
    let (second, _) = published(&bench, &wanted);
    assert_ne!(second.tree, first.tree);
    let shown = second.plan.as_ref().expect("a plan").said().join("\n");
    assert!(shown.contains(&tree) && shown.contains("you took it off your list"), "{shown}");
}

/// ANOTHER HAND'S WORDS IN THE DRAFT are passed over, wherever they stand: ahead of the
/// list of what was taken, or of the words that are still to go. The continue takes up
/// its own from there, sends none of them again, and signs none of the other's.
#[test]
fn words_that_another_hand_put_in_the_draft_are_passed_over() {
    each(|n| {
        let Some(at) = [1u64, 2].get(n - 1) else { return false };
        let bench = Bench::new();
        let folder = a_folder(&bench, "made");
        let (files, wanted) = (files_of(&folder), publishes_folder(&folder));
        let mut public = false;
        let judge: Judge = Box::new(move |_, frame| {
            if public && is_a_write(frame) {
                return Fate::NotSent;
            }
            public |= frame["op"] == "publish" && frame["draft"].is_string();
            Fate::Passes
        });
        let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(judge), &mut owner(&bench));
        let draft = stopped.public.draft.clone().expect("a draft");
        let own = its_own(&bench, &draft);
        // The list is the first position, what is public stands behind it, and the words
        // that are still to go behind that.
        let words = stopped.public.words.expect("how far it is public");
        crate::common::insert_text(&bench.board(), &bench.bare, &draft, *at + words * u64::from(*at == 2), "a hand's words");
        let (whole, went) = bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench));
        assert_eq!(whole.ending, Ending::Landed, "{:?}", whole.said);
        assert_eq!(a_stranger_reads(&bench, whole.tree.as_deref().expect("a tree")), files);
        assert!(!writes(&went).iter().any(|went| went.op() == "insert"), "nothing is gathered again, at {at}: {own} stood there");
        assert_eq!(its_own(&bench, &draft), 1 + "a hand's words".len() as u64, "at {at}");
        true
    });
}

/// THE LIST OF WHAT WAS TAKEN IS WHAT WAS SENT: a later line goes by it. Where a byte of it
/// is altered on its way into the private draft, that draft is left, another holds the
/// right list, and the project is whole.
#[test]
fn a_list_that_was_altered_on_its_way_is_gone_by_nowhere() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    let (files, wanted) = (files_of(&folder), publishes_folder(&folder));
    let yes = yes_to(&bench, &wanted);
    let mut altered = false;
    let judge: Judge = Box::new(move |_, frame| {
        let text = frame.to_string();
        if altered || frame["op"] != "insert" || !text.contains("source_took") || !text.contains("m.txt") {
            return Fate::Passes;
        }
        altered = true;
        Fate::Becomes(serde_json::from_str(&text.replacen("m.txt", "n.txt", 1)).expect("a frame"))
    });
    let (answer, went) = bench.made_as(&yes, in_parts(judge), &mut owner(&bench));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let list = |draft: &str| read(&bench.board(), Some(&bench.bare), &frames::retrieve_i(&[(&format!("{draft}.0.1.1"), 1)])).to_string();
    let lists: Vec<String> = went.iter().filter(|went| went.op() == "create_new_document" && went.frame["published"] != true).filter_map(Went::made).map(&list).filter(|list| list.contains("source_took")).collect();
    assert_eq!(lists.iter().map(|list| (list.contains("m.txt"), list.contains("n.txt"))).collect::<Vec<_>>(), [(false, true), (true, false)], "the premise, and the draft that is gone by: {lists:?}");
    assert!(list(answer.public.draft.as_deref().expect("a draft")).contains("m.txt"));
    assert_eq!(a_stranger_reads(&bench, answer.tree.as_deref().expect("a tree")), files);
}

/// A RUN THAT ENDS RIGHT BEHIND THE LIST NAMES THE DRAFT THAT KEEPS IT: with nothing public
/// and no word gathered yet, the answer says that the list stays on the board, and where.
#[test]
fn a_run_that_ends_behind_its_list_names_the_draft_that_keeps_it() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    let yes = yes_to(&bench, &publishes_folder(&folder));
    let mut listed = false;
    let judge: Judge = Box::new(move |_, frame| {
        if listed {
            return Fate::NotSent;
        }
        listed = frame["op"] == "insert";
        Fate::Passes
    });
    let (stopped, went) = bench.made_as(&yes, in_parts(judge), &mut owner(&bench));
    let draft = went.iter().rev().find(|went| went.op() == "insert").expect("the list went in").frame["doc"].as_str().expect("a draft").to_string();
    let said = stopped.said.join("\n");
    assert_eq!((stopped.ending, stopped.public.draft.as_deref()), (Ending::Stopped, Some(&draft[..])), "{said}");
    assert!(said.contains("Nothing was published") && said.contains(&format!("The draft {draft} stays on this board for good, private: it holds the list of the folder's files")), "{said}");
}

/// WHAT KEEPS SKEP FROM FINISHING THERE REFUSES IT BEFORE ANYTHING IS SENT: a disk that
/// cannot exchange two files, a file on another one, and a folder of somebody's keys. A
/// plan says that the exchange was not tried.
#[test]
fn a_folder_that_could_hold_no_working_folder_is_refused_before_anything_is_sent() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    let wanted = publishes_folder(&folder);
    let yes = with_yes(&wanted, &digest(&bench, &wanted));
    for (odd, says) in [(Odd { exchanges: false, apart: None }, "cannot exchange two files in one step"), (Odd { exchanges: true, apart: Some(folder.join("d")) }, "on another filesystem than the folder itself")] {
        let (board, went) = bench.wired(passes());
        let mut hand = owner(&bench);
        let answer = import(Some(&board), &yes, &mut hand.at(&board), &odd);
        assert!(answer.ending == Ending::Refused && answer.said[0].to_lowercase().contains(says), "{:?}", answer.said);
        sent_nothing(&answer, &went.lock().unwrap());
        assert!(!folder.join(".skep-folder").exists());
    }
    let (planned, _) = bench.made_as(&dry(&wanted), passes(), &mut owner(&bench));
    assert!(planned.said.join("\n").contains("was not tried"), "{:?}", planned.said);
    put(&folder.join(".skep/keys/a.key"), b"{}");
    let (answer, went) = bench.made_as(&yes, passes(), &mut owner(&bench));
    assert!(answer.ending == Ending::Refused && answer.said[0].contains("a person's keys"), "{:?}", answer.said);
    sent_nothing(&answer, &went);
}

/// A CLEAN CHECKOUT IS PUBLISHED AS ITS COMMIT, whose branch the project follows. Git goes
/// on writing its files: the folder's record names the project alone. The line that makes
/// it again names the commit and the branch, and makes another project, with no working
/// folder, as it is told to; the same line without the two finds the one that stands. A
/// continue after the folder changed leaves the same record.
#[test]
fn a_clean_checkout_follows_its_branch_and_git_goes_on_writing_its_files() {
    alone_of(module_path!(), "a_clean_checkout_follows_its_branch_and_git_goes_on_writing_its_files", || {
        for stops in [false, true] {
            let bench = Bench::new();
            let folder = a_folder(&bench, "made");
            let commit = committed(&folder);
            let (files, wanted) = (files_of(&folder), publishes_folder(&folder));
            let answer = if stops {
                let mut parts = 0;
                let judge: Judge = Box::new(move |_, frame| {
                    if is_a_write(frame) && parts == 4 {
                        return Fate::NotSent;
                    }
                    parts += u64::from(frame["op"] == "publish" && frame["draft"].is_string());
                    Fate::Passes
                });
                bench.made_as(&yes_to(&bench, &wanted), in_parts(judge), &mut owner(&bench));
                put(&folder.join("a.txt"), b"edited since\n");
                commits(&folder);
                bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench)).0
            } else {
                published(&bench, &wanted).0
            };
            let said = answer.said.join("\n");
            assert_eq!(answer.ending, Ending::Landed, "{said}");
            let tree = answer.tree.clone().expect("a tree");
            assert_eq!(a_stranger_reads(&bench, &tree), files);
            let kept = recorded(&folder);
            assert_eq!((kept.config.tree.as_str(), kept.config.base, kept.files), (tree.as_str(), None, None), "git writes them: {said}");
            assert!(said.contains(&commit) && said.contains("It follows refs/heads/main") && said.contains("stay git's to write") && !said.contains("skep's to write"), "{said}");
            let repeat = answer.repeat_line().expect("a line");
            assert!(repeat.contains(&format!("--git {commit} --published")) && repeat.contains("--ref refs/heads/main") && said.contains("has no working folder"), "{repeat} of {said}");
            assert!(said.contains("It makes another project beside this one, on this board too") && !said.contains("makes no second one"), "{said}");
            let (another, _) = bench.made_as(&Wanted { reference: Some("refs/heads/main".to_string()), ..publishes(&folder, &commit) }, passes(), &mut owner(&bench));
            assert!(another.ending == Ending::Refused && another.plan.is_some_and(|plan| plan.digest().is_ok() && plan.said()[0].contains(&tree)), "{:?}", another.said);
            let (found, _) = bench.made_as(&publishes_folder(&folder), passes(), &mut owner(&bench));
            assert_eq!((found.ending, found.tree.as_ref()), (if stops { Ending::Refused } else { Ending::Unchanged }, Some(&tree)), "an edit is named: {:?}", found.said);
            // An import of a commit of the same repository names the project.
            put(&folder.join("more.txt"), b"more\n");
            commits(&folder);
            let plan = bench.made_as(&dry(&publishes(&folder, "HEAD")), passes(), &mut owner(&bench)).0.plan.expect("a plan");
            assert!(plan.said()[0].contains(&tree), "{:?}", plan.said());
        }
    });
}

/// A FOLDER OF NO COMMIT IS KNOWN BY ITS OWN KEY to an import of the repository that it is
/// the root of, though its public record names neither.
#[test]
fn a_commits_plan_names_the_project_that_was_made_of_the_same_folder() {
    alone_of(module_path!(), "a_commits_plan_names_the_project_that_was_made_of_the_same_folder", || {
        let bench = Bench::new();
        let folder = a_folder(&bench, "made");
        committed(&folder);
        put(&folder.join("a.txt"), b"in no commit\n");
        let dirty = publishes_folder(&folder);
        let (refused, went) = bench.made_as(&dirty, passes(), &mut owner(&bench));
        assert!(refused.ending == Ending::Refused && refused.next.is_none() && refused.said[0].starts_with("Nothing was published: this folder holds what commit"), "{:?}", refused.said);
        sent_nothing(&refused, &went);
        let (landed, _) = published(&bench, &Wanted { allow_dirty: true, name: Some(b"another name".to_vec()), ..dirty });
        let tree = landed.tree.expect("a tree");
        for at in [folder.clone(), folder.join("d")] {
            let plan = bench.made_as(&dry(&publishes(&at, "HEAD")), passes(), &mut owner(&bench)).0.plan.expect("a plan");
            let first = plan.said()[0].clone();
            assert!(first.contains(&tree) && first.contains("is of the folder") && first.contains("on another machine"), "{first}");
        }
    });
}

/// A RUN THAT WAITED FOR THE FOLDER PLANS AGAIN, and a yes that was given to another plan
/// ends `restated` (TREE-RECORD-1865): here a look is at work there, and a file comes
/// meanwhile.
#[test]
fn a_yes_given_before_a_wait_answers_no_other_plan() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    let wanted = publishes_folder(&folder);
    let yes = with_yes(&wanted, &digest(&bench, &wanted));
    let held = record::take(&folder, &mut || {}).expect("the lock");
    let since = head(&bench);
    // The file comes, and the folder is let go, once the run says that it waits.
    let meanwhile = || {
        put(&folder.join("new.txt"), b"new\n");
        held.leave();
    };
    let (board, went) = bench.wired(passes());
    let mut waited = Waits { hand: owner(&bench), go_on: None, went: went.clone(), then: 0, meanwhile: Some(Box::new(meanwhile)) };
    let answer = import(Some(&board), &yes, &mut WaitsAt { waits: &mut waited, board: &board, session: None }, &System);
    assert!(waited.then > 0, "it waits: {:?}", answer.said);
    assert_eq!((answer.ending, answer.exit_code(), head(&bench)), (Ending::Restated, 3, since), "{:?}", answer.said);
    sent_nothing(&answer, &went.lock().unwrap());
    assert!(answer.plan.as_ref().expect("the plan again").source.entries.iter().any(|entry| entry.path == "new.txt"));
}

/// A RUN THAT WAITED FOR THE FOLDER TAKES ITSELF FOR NO OTHER RUN. The one that it waited
/// for ends with a part of the project public: this one, which has the folder by then,
/// sends nothing, names both ways on, and says that no other run holds the folder.
#[test]
fn a_run_that_waited_does_not_name_itself_as_the_one_at_work() {
    let bench = Bench::new();
    let yes = yes_to(&bench, &publishes_folder(&a_folder(&bench, "made")));
    let ((at_work_tx, at_work_rx), (go_on_tx, go_on_rx)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
    let (mut held, mut parts) = (false, 0);
    let ends_after_a_part: Judge = Box::new(move |_, frame| {
        if frame["op"] == "insert" && !std::mem::replace(&mut held, true) {
            at_work_tx.send(()).expect("the test listens");
            let _ = go_on_rx.recv();
        }
        if is_a_write(frame) && parts == 1 {
            return Fate::NotSent;
        }
        parts += usize::from(frame["op"] == "publish" && frame["draft"].is_string());
        Fate::Passes
    });
    std::thread::scope(|scope| {
        let (bench, yes) = (&bench, &yes);
        let first = scope.spawn(move || bench.made_as(yes, in_parts(ends_after_a_part), &mut owner(bench)).0);
        at_work_rx.recv().expect("the first run writes");
        let (board, went) = bench.wired(in_parts(passes()));
        let mut waited = Waits { hand: owner(bench), go_on: Some(go_on_tx), went: went.clone(), then: 0, meanwhile: None };
        let second = import(Some(&board), yes, &mut WaitsAt { waits: &mut waited, board: &board, session: None }, &System);
        drop(waited.go_on.take());
        let first = first.join().expect("the first run");
        assert!(first.public.words.is_some_and(|words| words > 0) && waited.then > 0, "the premise: {:?}, then {:?}", first.said, second.said);
        let said = second.said.join("\n");
        assert_eq!((second.ending, second.tree.as_ref()), (Ending::Refused, first.tree.as_ref()), "{said}");
        assert!(said.contains("No other run on this machine holds this folder now") && !said.contains("still at work here"), "{said}");
        sent_nothing(&second, &went.lock().unwrap());
    });
}

/// Asks that `answer`, over a folder whose own project `tree` stands whole, says nothing of
/// an empty page, says that the project is public, and gives no count that it did not read.
fn is_public_still(answer: &Ended, tree: &str) {
    let (said, public) = (answer.said.join("\n"), answer.document()["public"].clone());
    assert!(!said.contains("empty page") && !said.contains("No word of the project is public") && !said.contains("Nothing was published"), "{said}");
    assert!(said.contains(&format!("The project {tree}")) || said.contains(&format!("({tree}), which is published")), "{said}");
    for count in ["positions", "pages"] {
        assert!(public[count].is_null(), "{count} of {public}: {said}");
    }
}

/// A PUBLISHED FOLDER THAT IS RENAMED IS THE PROJECT'S STILL, by the record in it: each
/// line there names the project, says that it is public and whose the files are to write,
/// and makes neither a second project nor a look. No export is named that would be
/// refused. An edit is named as in the folder's own place. An import of a commit of the
/// renamed repository names the project too.
#[test]
fn a_published_folder_that_was_renamed_is_known_by_its_record() {
    alone_of(module_path!(), "a_published_folder_that_was_renamed_is_known_by_its_record", || {
        for git in [false, true] {
            let bench = Bench::new();
            let folder = a_folder(&bench, "made");
            if git {
                committed(&folder);
                put(&folder.join("new.txt"), b"new\n");
            }
            let (first, _) = published(&bench, &Wanted { allow_dirty: git, ..publishes_folder(&folder) });
            let (tree, moved, since) = (first.tree.clone().expect("a tree"), folder.with_file_name("renamed"), head(&bench));
            fs::rename(&folder, &moved).expect("the test's own");
            let wanted = publishes_folder(&moved);
            let no_kind = || {
                let (board, mut hand) = (bench.board(), owner(&bench));
                let answer = without_a_kind(Some(&board), &wanted.source, false, &Settings::default(), &mut hand.at(&board), &System);
                answer
            };
            for (what, answer) in [("--published", bench.made_as(&wanted, passes(), &mut owner(&bench)).0), ("no kind", no_kind())] {
                let said = answer.said.join("\n");
                assert_eq!((answer.ending, answer.tree.as_ref()), (Ending::Unchanged, Some(&tree)), "{what}, git {git}: {said}");
                assert!(said.contains("was called otherwise, or stood elsewhere, when the project was made of it") && said.contains("skep's to write"), "{what}: {said}");
                is_public_still(&answer, &tree);
            }
            let (look, _) = bench.made_as(&look_at(&moved), passes(), &mut owner(&bench));
            assert!(look.ending == Ending::Refused && look.said[0].contains(&tree) && look.said[0].contains("so no look at it was made"), "{:?}", look.said);
            put(&moved.join("a.txt"), b"mine\n");
            let (edited, _) = bench.made_as(&wanted, passes(), &mut owner(&bench));
            assert_eq!((edited.ending, &edited.differing_files[..]), (Ending::Refused, &["a.txt".to_string()][..]), "{:?}", edited.said);
            is_public_still(&edited, &tree);
            if git {
                let (planned, _) = bench.made_as(&dry(&publishes(&moved, "HEAD")), passes(), &mut owner(&bench));
                let said = planned.plan.as_ref().expect("a plan").said().join("\n");
                assert!(said.contains(&format!("({tree}) is of the folder {}", moved.display())) && said.contains("or of one that this is a copy of, as the `.skep-folder` in it says"), "{said}");
            }
            assert_eq!((head(&bench), listed(&bench).len()), (since, 1));

            // Once its record is taken out nothing leads from it to the project.
            assert!(edited.said.join("\n").contains("No line typed in this folder after that finds the project"), "{:?}", edited.said);
            fs::remove_dir_all(moved.join(".skep-folder")).expect("the test's own");
            let (another, _) = bench.made_as(&Wanted { allow_dirty: git, ..wanted.clone() }, passes(), &mut owner(&bench));
            assert!(another.ending == Ending::Refused && another.plan.is_some_and(|plan| plan.digest().is_ok()), "{:?}", another.said);
        }
    });
}

/// AN IMPORT OF A FOLDER THAT STOPPED IS FOUND WHERE THE FOLDER STANDS AS IT DID: a
/// continue in one that was renamed since says so, and names the list of those that
/// stopped. Under its own name again it is gone on with.
#[test]
fn a_continue_in_a_renamed_folder_says_how_the_import_is_found() {
    let bench = Bench::new();
    let folder = a_folder(&bench, "made");
    let (wanted, mut public) = (publishes_folder(&folder), false);
    let judge: Judge = Box::new(move |_, frame| {
        if public && is_a_write(frame) {
            return Fate::NotSent;
        }
        public |= frame["op"] == "publish" && frame["draft"].is_string();
        Fate::Passes
    });
    let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(judge), &mut owner(&bench));
    let moved = folder.with_file_name("renamed");
    fs::rename(&folder, &moved).expect("the test's own");
    let (nothing, went) = bench.made_as(&going_on(&publishes_folder(&moved)), passes(), &mut owner(&bench));
    let said = nothing.said.join("\n");
    assert!(nothing.ending == Ending::Refused && said.contains("is gone on with where the folder is called as it was, and stands at the same path") && said.contains("skep trees"), "{said}");
    sent_nothing(&nothing, &went);
    fs::rename(&moved, &folder).expect("the test's own");
    let (whole, _) = bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench));
    assert_eq!((whole.ending, whole.tree), (Ending::Landed, stopped.tree), "{:?}", whole.said);
}

/// NOTHING IS SAID TO BE AN EMPTY PAGE THAT THIS RUN DID NOT MAKE: in a folder that an
/// export of the project made, where the project is public all the same, and in the
/// project's own folder where the line names another board. Nothing is written on either
/// board, and no count is told that was not read.
#[test]
fn a_folder_of_another_tree_is_told_with_what_is_public_of_it() {
    let (bench, other) = (Bench::new(), Bench::of_its_own());
    let folder = a_folder(&bench, "made");
    let (first, _) = published(&bench, &publishes_folder(&folder));
    let (tree, out) = (first.tree.clone().expect("a tree"), bench.dir.path().join("written-out"));
    let wanted = ExportWanted { tree: Some(tree.clone()), at: State::Current, change: None, into: Where::Folder(out.clone()), settings: Settings::default() };
    let made = export(&bench.board(), Some(&Reads { token: bench.bare.clone(), principal: 1, account: ACCOUNT.to_string() }), &wanted, &mut Unattended, &System);
    assert!(out.join(".skep-folder").is_dir(), "{:?}", made.said);

    let heads = (head(&bench), head(&other));
    let (there, _) = bench.made_as(&publishes_folder(&out), passes(), &mut owner(&bench));
    assert_eq!((there.ending, there.next.as_ref()), (Ending::Refused, None), "{:?}", there.said);
    is_public_still(&there, &tree);

    for wanted in [publishes_folder(&folder), look_at(&folder)] {
        let (elsewhere, _) = other.made_as(&wanted, passes(), &mut owner(&other));
        let said = elsewhere.said.join("\n");
        assert_eq!(elsewhere.ending, Ending::Refused, "{said}");
        assert!(!said.contains("empty page") && !said.contains("No word of the project is public"), "{said}");
        let public = elsewhere.document()["public"].clone();
        assert!(["positions", "pages"].iter().all(|count| public[count].is_null()), "{public}: {said}");
    }
    assert_eq!((head(&bench), head(&other)), heads);
}

// ── a project that has come to a later state ──────────────────────────────

/// Lands the state of the project `tree` behind `before` that names `holds`; its record says
/// that it is a landing's, and nothing of a source.
fn lands(rig: &Rig, tree: &str, before: &str, holds: &[&str]) -> String {
    let says = json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING, statement::BASE: before});
    rig.names(tree, &[words(&rig.record(&says, ""), 1, 1)], holds, T_SNAPSHOT, Some(before))
}

/// A little folder that was published, and then a landing that put other words into
/// `a.txt`, took `gone.txt` out, brought `come.txt` in and let `run.sh` be run no more.
fn moved_on(bench: &Bench) -> (PathBuf, String, String) {
    let folder = bench.folder("made", &[("a.txt", b"old\n"), ("gone.txt", b"gone\n"), ("run.sh", b"#!/bin/sh\n"), ("same.txt", b"same\n")]);
    may_run(&folder.join("run.sh"));
    let (landed, _) = published(bench, &publishes_folder(&folder));
    let (tree, first) = (landed.tree.expect("a tree"), landed.snapshot.expect("a state").snapshot);
    let rig = super::knows::hand_on(bench.board(), bench);
    let mut reader = Reader::new(rig.board, None);
    let found = reader.at_address(&first).expect("its state");
    let file = |path: &str| if let Some(Entry::File(file)) = found.state.names().at(path) { file.clone() } else { panic!("{path}") };
    let (a, run, same) = (file("a.txt"), file("run.sh"), file("same.txt"));
    let version = rig.version(&a.document, a.version.as_deref().map(|version| (version, 4)), None, &[Run::New { atom: None, text: "newer\n" }]);
    let come = super::knows::brings_in(&rig, &tree, "come.txt");
    let of = |file: &skep_client::tree::names::File| file.version.clone().expect("a version");
    let state = lands(&rig, &tree, &first, &[&version, &of(&run), &of(&same), &come[0], &a.link, &run.link, &same.link, &come[1]]);
    (folder, tree, state)
}

fn lost(folder: &Path) {
    let _ = fs::remove_dir_all(folder.join(".skep-folder"));
}

fn behind(answer: &Ended) -> Vec<(&str, &str)> {
    answer.behind_files.iter().map(|behind| (behind.path.as_str(), behind.is.word())).collect()
}

/// WHATEVER LANDED IN THE PROJECT SINCE, a folder whose record is gone is its folder still
/// (TREE-RECORD-1837), and is behind it at each file that was changed there, brought in or
/// taken out, and at one whose mode is another. The record begins at the import's own state,
/// and a file that is as it landed stands in it at that state's version (TREE-RECORD-1626).
#[test]
fn a_folder_whose_record_is_lost_is_behind_what_landed_in_its_project() {
    let bench = Bench::new();
    let (folder, tree, state) = moved_on(&bench);
    let (wanted, first, at) = (publishes_folder(&folder), recorded(&folder), head(&bench));
    let runs = || bench.made_as(&wanted, passes(), &mut owner(&bench)).0;
    let all = [("a.txt", "newer"), ("come.txt", "new"), ("gone.txt", "taken_out"), ("run.sh", "newer")];
    for with_its_record in [true, false] {
        if !with_its_record {
            lost(&folder);
        }
        let answer = runs();
        assert_eq!((answer.ending, answer.tree.as_ref(), answer.snapshot.as_ref().map(|base| &base.snapshot)), (Ending::Unchanged, Some(&tree), Some(&state)), "{:?}", answer.said);
        assert_eq!((behind(&answer), &answer.differing_files[..], &answer.since), (all.to_vec(), &[][..], &None), "{:?}", answer.said);
        assert_eq!(recorded(&folder), first, "the record is as the import left it");
    }

    // As it landed, file by file: nothing is behind, and each is entered as it is there.
    lost(&folder);
    put(&folder.join("a.txt"), b"newer\n");
    put(&folder.join("come.txt"), b"new\n");
    fs::remove_file(folder.join("gone.txt")).expect("the test's own");
    fs::set_permissions(folder.join("run.sh"), std::os::unix::fs::PermissionsExt::from_mode(0o644)).expect("a mode");
    let answer = runs();
    assert_eq!((answer.ending, behind(&answer)), (Ending::Unchanged, Vec::new()), "{:?}", answer.said);
    assert!(answer.said.contains(&"Every file here is as the project has it.".to_string()), "{:?}", answer.said);
    let kept = recorded(&folder);
    assert_eq!(kept.config, first.config, "its base is the import's state");
    let versions = |path: &str| {
        let of = |files: &Option<Vec<record::File>>| files.iter().flatten().find(|file| file.path == path).and_then(|file| file.version.clone());
        (of(&first.files), of(&kept.files))
    };
    let (was, is) = versions("a.txt");
    assert!(was != is && is.is_some() && versions("come.txt").1.is_some(), "{kept:?}");
    let (was, is) = versions("same.txt");
    assert!(was == is && is.is_some(), "{kept:?}");

    // One that is neither, at a path that somebody brought in, and one that is gone there and
    // edited here, are told as what differs.
    lost(&folder);
    put(&folder.join("come.txt"), b"mine\n");
    put(&folder.join("gone.txt"), b"edited\n");
    let answer = runs();
    assert_eq!((answer.ending, &answer.differing_files[..]), (Ending::Refused, &["come.txt".to_string(), "gone.txt".to_string()][..]), "{:?}", answer.said);
    assert!(answer.said.iter().any(|line| line.ends_with("as the project has them now: come.txt (changed), gone.txt (changed).")), "{:?}", answer.said);
    assert_eq!(head(&bench), at, "nothing of all this is written on the board");
}

/// WHICHEVER READ GETS NO ANSWER, the line that imported the folder plans no second project,
/// writes no record and calls no file as the project has it (SP-14).
#[test]
fn no_read_that_fails_behind_a_landing_plans_a_second_project() {
    let bench = Bench::new();
    let (folder, ..) = moved_on(&bench);
    lost(&folder);
    let (wanted, at) = (publishes_folder(&folder), head(&bench));
    let (mut asked, mut answered) = (0, 0);
    for n in 1.. {
        let (mut count, met) = (0, Arc::new(Mutex::new(None)));
        let kept = met.clone();
        let judge: Judge = Box::new(move |line, frame| {
            if !super::super::beside::is_of_the_act(line) {
                return Fate::Passes;
            }
            count += 1;
            if count == n {
                *kept.lock().unwrap() = Some(format!("{line} {frame}"));
                return Fate::NotSent;
            }
            Fate::Passes
        });
        let (answer, _) = bench.made_as(&wanted, judge, &mut owner(&bench));
        let Some(which) = met.lock().unwrap().clone() else {
            assert_eq!((answer.ending, behind(&answer).len()), (Ending::Unchanged, 4), "with every answer: {:?}", answer.said);
            break;
        };
        asked = n;
        assert!(answer.plan.is_none() && (answer.ending != Ending::Unchanged || behind(&answer).len() == 4), "request {n}, {which}: {:?}", answer.said);
        // Who wrote the state is a read that the answer goes without.
        answered += usize::from(answer.ending == Ending::Unchanged);
        assert!(answer.ending != Ending::Landed && (!folder.join(".skep-folder/config").exists() || answer.ending == Ending::Unchanged), "request {n}, {which}: {:?}", answer.said);
        lost(&folder);
    }
    assert!(asked > 12 && answered <= 1, "{asked}, {answered}");
    assert_eq!(head(&bench), at);
}
