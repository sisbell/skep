//! What the check for secrets keeps from going out with a published project, where
//! it is met and what is said of it; and that what stands is the source, byte for
//! byte, or no state is made.

use super::parts::{in_parts, parts_of, yes_to};
use super::*;
use crate::allow::{draft_of, let_pass, line_of, stopped_by};

/// Asks that nothing that was told of an import holds `secret`, whole or by its
/// hash.
fn spells_none(answer: &Ended, hand: &Hand<'_>, secret: &str, what: &str) {
    let all = [answer.said.join("\n"), answer.document().to_string(), hand.told.join("\n"), hand.plans.iter().map(|plan| plan.rows().join("\n") + &plan.document().to_string()).collect::<String>()].join("\n");
    let hash = blake3::hash(secret.as_bytes()).to_hex().to_string();
    for part in [secret, &secret[8..], &hash, &hash[..16]] {
        assert!(!all.contains(part), "{what}: {part} is told");
    }
    assert!(!all.contains("there are no secrets"), "{what}");
}

/// A SECRET ANYWHERE IN WHAT WOULD GO OUT STOPS IT BEFORE ANYTHING IS SENT: in a
/// file, a path, what a symlink points to, the project's name, the branch's and a
/// pattern. It is told by its kind and its place and spelled nowhere, no digest is
/// given, and a dry run ends as the act does.
#[test]
fn a_secret_anywhere_in_what_would_go_out_stops_it_before_anything_is_sent() {
    alone_of(module_path!(), "a_secret_anywhere_in_what_would_go_out_stops_it_before_anything_is_sent", || {
        let (bench, token) = (Bench::new(), a_token());
        let made = |name: &str, path: &str, text: &str| {
            let at = bench.folder(name, &[("z.txt", b"one\n"), (path, text.as_bytes())]);
            committed(&at);
            at
        };
        let pointing = made("target", "a.txt", "one\n");
        symlink(format!("../{token}"), pointing.join("to")).expect("a symlink");
        commits(&pointing);
        let branch = made("branch", "a.txt", "one\n");
        git(&branch, &["checkout", "-q", "-b", &token]);
        let plain = made("plain", "a.txt", "one\n");
        let cases = [
            ("a file", publishes(&made("file", "a.txt", &format!("one\nkey {token}\n")), "main"), "a.txt, line 2"),
            ("a path", publishes(&made("path", &format!("d/{token}"), "one\n"), "main"), "the path"),
            ("a symlink's target", publishes(&pointing, "main"), "the target of the symlink to"),
            ("the project's name", Wanted { name: Some(token.clone().into_bytes()), ..publishes(&plain, "main") }, "name"),
            ("the branch's", publishes(&branch, "HEAD"), "branch"),
            ("a pattern", excluding(&publishes(&plain, "main"), &[&token]), "pattern"),
        ];
        for (what, wanted, place) in cases {
            for wanted in [dry(&wanted), wanted.clone(), with_yes(&wanted, &"ab".repeat(32))] {
                let mut hand = owner(&bench);
                let (answer, went) = bench.made_as(&wanted, passes(), &mut hand);
                assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Refused, 3, &None), "{what}: {:?}", answer.said);
                sent_nothing(&answer, &went);
                spells_none(&answer, &hand, &token, what);
                let all = answer.document();
                let told = [answer.said.join("\n"), all.to_string()].concat();
                assert!(told.contains("a token of GitHub's") && told.contains(place), "{what}: {told}");
                assert!(all["digest"].is_null() && !told.contains("--yes="), "{what}: {told}");
                assert!(told.contains("An agent first reports this to the person who answers for it"), "{what}: {told}");
            }
        }
        // Of a commit that is named, to leave the file out is not told as enough.
        let (answer, _) = bench.made_as(&publishes(&bench.dir.path().join("file"), "main"), passes(), &mut owner(&bench));
        let told = answer.said.join("\n");
        assert!(told.contains("The import then goes on without it. For a secret that still works this is not enough: the record tells every reader the pattern, and names commit"), "{told}");
        assert!(told.find("make the secret useless") < told.find("leave that file out"), "{told}");
    });
}

/// THE LINE THAT LEAVES A SECRET OUT IS ENOUGH AS IT IS PRINTED: it takes every file
/// that holds one, a path, a symlink and what two files make between them among those,
/// spells none, and comes to a plan with a digest. Where the secret stands in no file
/// there is no such line, and what gives the thing otherwise is said in words.
#[test]
fn the_line_that_leaves_a_secret_out_comes_to_a_plan_that_can_be_agreed_to() {
    alone_of(module_path!(), "the_line_that_leaves_a_secret_out_comes_to_a_plan_that_can_be_agreed_to", || {
        let (bench, token) = (Bench::new(), a_token());
        let (one, other) = token.split_at(20);
        let named = format!("d [x]/in-{token} .txt");
        let texts = [format!("key {token}\n"), format!("ahead\n {one}"), format!("{other} \n")];
        let folder = bench.folder("held", &[("a b.txt", texts[0].as_bytes()), ("m1.txt", texts[1].as_bytes()), ("m2.txt", texts[2].as_bytes()), (&named, b"one\n"), ("sub/#c.env", texts[0].as_bytes()), ("z.txt", b"last\n")]);
        symlink(format!("../{token}"), folder.join("to")).expect("a symlink");
        committed(&folder);
        let wanted = publishes(&folder, "main");
        let mut hand = owner(&bench);
        let (answer, _) = bench.made_as(&wanted, passes(), &mut hand);
        spells_none(&answer, &hand, &token, "all of them");
        let line = answer.said.iter().find_map(|line| line.split('`').nth(1).filter(|line| line.contains(" --exclude "))).unwrap_or_else(|| panic!("the line: {:#?}", answer.said));
        // As a shell reads it.
        let words = std::process::Command::new("sh").args(["-c", &format!("printf '%s\\0' {}", line.strip_prefix("skep ").expect("skep's"))]).output().expect("a shell").stdout;
        let words: Vec<String> = words.split(|byte| *byte == 0).filter(|word| !word.is_empty()).map(|word| String::from_utf8(word.to_vec()).expect("text")).collect();
        let patterns: Vec<&str> = words.windows(2).filter(|two| two[0] == "--exclude").map(|two| two[1].as_str()).collect();
        assert_eq!(patterns.len(), 5, "one for each of them: {line}");
        assert!(words.contains(&"--published".to_string()) && line.contains("--ref refs/heads/main"), "{line}");
        let (again, went) = bench.made_as(&excluding(&wanted, &patterns), passes(), &mut owner(&bench));
        sent_nothing(&again, &went);
        let plan = again.plan.as_ref().expect("a plan");
        assert!(plan.digest().is_ok() && !plan.stops(), "{line}: {:?}", again.said);
        assert_eq!(plan.source.entries.iter().map(|entry| entry.path.as_str()).collect::<Vec<_>>(), ["m1.txt", "z.txt"], "{line}");

        // One that goes on through a whole file into a third: by a byte that would fit, where
        // the file in the middle is enough; and by so much that the outer two hold one
        // without it, where it is the last, or both, by what stands behind.
        let long = format!("{token}{}", &token[4..]);
        for (name, parts, enough) in [
            ("a-byte", [one, other, "a third\n"], &["/p2.txt"][..]),
            ("a-scrap", [&long[..30], &long[30..33], &format!("{}\n", &long[33..])], &["/p3.txt"]),
            ("a-scrap-more", [&long[..38], &long[38..41], &format!("{}\n", &long[41..])], &["/p2.txt", "/p3.txt"]),
        ] {
            let through = bench.folder(name, &[("p1.txt", format!("ahead {}", parts[0]).as_bytes()), ("p2.txt", parts[1].as_bytes()), ("p3.txt", parts[2].as_bytes()), ("z.txt", b"- last\n")]);
            let wanted = Wanted { published: true, ..look_at(&through) };
            let (answer, _) = bench.made_as(&wanted, passes(), &mut owner(&bench));
            let said = answer.said.join("\n");
            let patterns: String = enough.iter().map(|path| format!(" --exclude {path}")).collect();
            assert!(said.contains("from the end of p1.txt to the beginning of p3.txt") && said.contains(&format!("--published{patterns}`")), "{name}: {said}");
            let (again, _) = bench.made_as(&excluding(&wanted, enough), passes(), &mut owner(&bench));
            assert!(again.plan.as_ref().is_some_and(|plan| plan.digest().is_ok() && !plan.stops()), "{name}: {:?}", again.said);
        }

        // In no file of it.
        let (plain, _) = little_project(&bench, "plain");
        let (answer, _) = bench.made_as(&Wanted { name: Some(token.clone().into_bytes()), ..publishes(&plain, "main") }, passes(), &mut owner(&bench));
        let said = answer.said.join("\n");
        assert!(!said.contains(" --exclude ") && said.contains("`--name` calls the project otherwise"), "{said}");
    });
}

/// ONE LINE FOR EACH SECRET, however many files hold it: the line that lets a value pass
/// lets it pass wherever it stands, so for the same token in many files one is given, and
/// for two tokens two.
#[test]
fn a_token_in_many_files_is_let_pass_by_one_line() {
    let bench = Bench::new();
    let tokens = [a_token(), ["gh", "p_", &"z9Y8x7".repeat(6)].concat()];
    for (name, held) in [("one", &tokens[..1]), ("two", &tokens[..])] {
        let texts: Vec<(String, String)> = (0..12).map(|n| (format!("f{n:02}.txt"), format!("key {}\n", held[n % held.len()]))).collect();
        let files: Vec<(&str, &[u8])> = texts.iter().map(|(path, text)| (path.as_str(), text.as_bytes())).collect();
        let folder = bench.folder(name, &files);
        committed(&folder);
        let mut hand = owner(&bench);
        let (answer, _) = bench.made_as(&publishes(&folder, "main"), passes(), &mut hand);
        held.iter().for_each(|token| spells_none(&answer, &hand, token, name));
        let allowing: Vec<&String> = answer.said.iter().filter(|line| line.contains("let that exact value pass")).collect();
        assert_eq!((allowing.len(), allowing.iter().map(|line| line.matches("skep allow ").count()).sum::<usize>()), (1, held.len()), "{:#?}", answer.said);
    }
}

/// A FOLDER'S OWN NAME STOPS ITS PUBLISHING WHERE IT WOULD GO OUT, and nowhere else: where
/// the project is called otherwise that name stands in the private draft alone. A token in
/// it is told by its kind then, and spelled in nothing that is said or that a stranger
/// reads. With no other name for the project it stops it, as ever.
#[test]
fn a_secret_in_the_name_of_a_folder_that_is_called_otherwise_stops_nothing() {
    let (bench, token) = (Bench::new(), a_token());
    let folder = bench.folder(&format!("in-{token}"), &[("a.txt", b"one\n")]);
    let wanted = Wanted { published: true, ..look_at(&folder) };
    let mut hand = owner(&bench);
    let (stopped, went) = bench.made_as(&wanted, passes(), &mut hand);
    assert_eq!((stopped.ending, stopped.exit_code()), (Ending::Refused, 3), "{:?}", stopped.said);
    spells_none(&stopped, &hand, &token, "called by it");
    sent_nothing(&stopped, &went);
    let (since, named) = (head(&bench), Wanted { name: Some(b"plain".to_vec()), ..wanted });
    let yes = with_yes(&named, &digest(&bench, &named));
    let mut hand = owner(&bench);
    let (answer, _) = bench.made_as(&yes, passes(), &mut hand);
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    spells_none(&answer, &hand, &token, "called otherwise");
    let plan = answer.plan.as_ref().expect("a plan").rows().join("\n");
    assert!(plan.contains("The folder's own name holds a token of GitHub's, and stands in that draft and in no public word."), "{plan}");
    let public = serde_json::Value::from(feed(&bench, since, None)).to_string();
    assert!(!public.contains(&token), "{public}");
    for (_, bytes) in a_stranger_reads(&bench, answer.tree.as_deref().expect("a tree")).into_values() {
        assert!(!String::from_utf8_lossy(&bytes).contains(&token));
    }
}

/// A secret in the name of the folder that was typed, which is no name of the
/// commit's, stands in none of the lines that are given to be typed: neither for a
/// look nor for a project.
#[test]
fn a_secret_in_the_typed_folders_name_is_spelled_in_no_line() {
    alone_of(module_path!(), "a_secret_in_the_typed_folders_name_is_spelled_in_no_line", || {
        let (bench, token) = (Bench::new(), a_token());
        let (folder, _) = little_project(&bench, "made");
        let beneath = folder.join(format!("in-{token}"));
        fs::create_dir(&beneath).expect("a folder that git does not track");
        for wanted in [publishes(&beneath, "main"), Wanted { published: false, ..publishes(&beneath, "main") }] {
            for wanted in [dry(&wanted), wanted.clone()] {
                let mut hand = owner(&bench);
                let (answer, _) = bench.made_as(&wanted, passes(), &mut hand);
                assert_ne!(answer.ending, Ending::Stopped, "{:?}", answer.said);
                spells_none(&answer, &hand, &token, &format!("published {}, {:?}", wanted.published, wanted.act));
            }
        }
    });
}

/// WHAT TWO NEIGHBOURING FILES MAKE BETWEEN THEM IS MET once the words are gathered,
/// also over the place where the record is cut: nothing is public, both files are
/// named, and the answer says that the words stay in the private draft.
#[test]
fn a_secret_that_two_files_make_between_them_publishes_nothing() {
    alone_of(module_path!(), "a_secret_that_two_files_make_between_them_publishes_nothing", || {
        for (parts, ahead) in [(false, 3), (true, 3), (true, 24), (true, 40)] {
            let (bench, token) = (Bench::new(), a_token());
            let (one, other) = token.split_at(20);
            let folder = bench.folder("met", &[("a.txt", format!("{}\n {one}", "x".repeat(ahead)).as_bytes()), ("b.txt", format!("{other} \n").as_bytes())]);
            committed(&folder);
            let since = head(&bench);
            let judge = || if parts { in_parts(passes()) } else { passes() };
            let wanted = publishes(&folder, "main");
            let (shown, _) = bench.made_as(&wanted, judge(), &mut owner(&bench));
            let what = format!("in parts: {parts}, {ahead} bytes ahead: {:?}", shown.said);
            let mut hand = owner(&bench);
            let answer = match shown.plan.as_ref().expect("a plan").digest() {
                Ok(yes) => bench.made_as(&with_yes(&wanted, &yes), judge(), &mut hand).0,
                // The plan may meet it already.
                Err(_) => shown,
            };
            assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Refused, 3, &None), "{what}: {:?}", answer.said);
            assert!(public_words(&bench, since).is_empty(), "{what}");
            spells_none(&answer, &hand, &token, &what);
            let told = answer.document().to_string();
            assert!(told.contains("a.txt") && told.contains("b.txt") && told.contains("a token of GitHub's"), "{what}: {told}");
            // `skep allow` finds it in neither file, so no line of it is offered.
            assert!(!told.contains("or let that exact value pass"), "{what}: {told}");
            if answer.wrote {
                let said = answer.said.join("\n");
                assert!(said.contains("Nothing was published") && said.contains("stays on this board for good, private"), "{what}: {said}");
            }
        }
    });
}

/// WHAT THE OWNER LET PASS GOES OUT, IS TOLD, AND IS ASKED FOR AGAIN before each part
/// that gives it out: once they took their line back the run stops there and says
/// what is public. The continue then meets it again in what is still to go; and where
/// it stands in words that are public already, it is told and stops nothing.
#[test]
fn a_line_that_is_taken_back_stops_the_import_where_it_stands() {
    alone_of(module_path!(), "a_line_that_is_taken_back_stops_the_import_where_it_stands", || {
        // The first part holds the names, and the second all of `a.txt`.
        for (path, behind, in_what_is_out) in [("z.txt", 1, false), ("a.txt", 2, true)] {
            let (bench, token) = (Bench::new(), a_token());
            let long = "y".repeat(100);
            let folder = bench.folder("allowed", &[("m.txt", long.as_bytes()), (path, format!("key {token} \n").as_bytes())]);
            committed(&folder);
            let since = head(&bench);
            let (board, device) = (bench.board(), bench.device_again());
            let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
            let draft = draft_of(&board, &bench.bare, &format!("a page {token} \n"));
            let line = line_of(let_pass(&board, &session, &device, &draft, 0).unwrap_or_else(|fault| panic!("{fault}")));
            let wanted = publishes(&folder, "main");
            let yes = yes_to(&bench, &wanted);
            let told = |answer: &Ended| assert!(answer.document()["let_pass"].to_string().contains(&line.to_string()), "it is told, by the line: {:?}", answer.said);

            // The owner takes it back once that many are out.
            let (mut out, mut takes) = (0, Some(taking_back(&bench, &line)));
            let judge: Judge = Box::new(move |_, frame| {
                if out == behind {
                    takes.take().into_iter().for_each(|takes| takes());
                }
                out += usize::from(frame["op"] == "publish" && frame["draft"].is_string());
                Fate::Passes
            });
            let mut hand = owner(&bench);
            let (stopped, went) = bench.made_as(&yes, in_parts(judge), &mut hand);
            spells_none(&stopped, &hand, &token, path);
            if in_what_is_out {
                told(&stopped);
                assert_eq!(stopped.ending, Ending::Landed, "{path}: it was out by then: {:?}", stopped.said);
                continue;
            }
            assert_eq!((stopped.ending, stopped.exit_code(), parts_of(&went).len()), (Ending::Stopped, 3, 1), "{path}: {:?}", stopped.said);
            tells_what_is_public(&bench, &stopped, since, path);
            let (again, went) = bench.made_as(&going_on(&wanted), in_parts(passes()), &mut owner(&bench));
            assert_eq!((again.ending, again.exit_code()), (Ending::Refused, 3), "{path}: {:?}", again.said);
            assert!(again.said[0].contains("This run sent and wrote nothing") && !again.said.join("\n").contains("Nothing was"), "words are public: {:?}", again.said);
            sent_nothing(&again, &went);
            session.close().expect("it closes");
        }
    });
}

/// WHERE THE CHECK STOPS IT ONCE ITS PAGE IS LISTED, and before a word is out, the
/// answer is a stop, and the giving up of that page comes next.
#[test]
fn a_line_that_is_taken_back_before_the_first_words_leaves_a_page_to_give_up() {
    alone_of(module_path!(), "a_line_that_is_taken_back_before_the_first_words_leaves_a_page_to_give_up", || {
        let (bench, token) = (Bench::new(), a_token());
        let folder = bench.folder("allowed", &[("a.txt", format!("key {token} \n").as_bytes())]);
        committed(&folder);
        let since = head(&bench);
        let (board, device) = (bench.board(), bench.device_again());
        let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
        let draft = draft_of(&board, &bench.bare, &format!("a page {token} \n"));
        let line = line_of(let_pass(&board, &session, &device, &draft, 0).unwrap_or_else(|fault| panic!("{fault}")));
        let mut takes = Some(taking_back(&bench, &line));
        let (mut wrote, wanted) = (0, publishes(&folder, "main"));
        let judge: Judge = Box::new(move |_, frame| {
            wrote += usize::from(is_a_write(frame));
            // Right behind the listing.
            if wrote == LISTED && !is_a_write(frame) {
                takes.take().into_iter().for_each(|takes| takes());
            }
            Fate::Passes
        });
        let (stopped, _) = agreed(&bench, &wanted, judge);
        let tree = stopped.tree.clone().expect("a page");
        assert_eq!((stopped.ending, stopped.exit_code(), &stopped.next), (Ending::Stopped, 3, &Some(Next::Abandon { tree: tree.clone() })), "{:?}", stopped.said);
        assert!(stopped.said[0].contains("The check for secrets stops this import"), "{:?}", stopped.said);
        tells_what_is_public(&bench, &stopped, since, "stopped behind the listing");
        given_up(&bench, &Stopped::Tree(tree), "the page");
        session.close().expect("it closes");
    });
}

/// Returns the taking back of `line`, by the owner in a session of their own.
fn taking_back(bench: &Bench, line: &skep_address::Address) -> impl FnOnce() + Send + use<> {
    let (board, device, line) = (bench.board(), bench.device_again(), line.clone());
    move || {
        let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
        stopped_by(&board, &session, &device, &line).unwrap_or_else(|fault| panic!("{fault}"));
        session.close().expect("it closes");
    }
}

/// A MATCH IN WORDS THAT ARE PUBLIC ALREADY is told at a continue and stops nothing:
/// the project is finished, and the run ends 3.
#[test]
fn a_match_in_words_that_are_public_already_is_told_and_stops_no_continue() {
    alone_of(module_path!(), "a_match_in_words_that_are_public_already_is_told_and_stops_no_continue", || {
        let (bench, token) = (Bench::new(), a_token());
        let folder = bench.folder("out", &[("a.txt", format!("key {token} \n").as_bytes()), ("m.txt", "y".repeat(100).as_bytes())]);
        committed(&folder);
        let (board, device) = (bench.board(), bench.device_again());
        let session = handshake(&board, Scope::Content, &device, 1, Site::Session).expect("a session");
        let draft = draft_of(&board, &bench.bare, &format!("a page {token} \n"));
        let line = line_of(let_pass(&board, &session, &device, &draft, 0).unwrap_or_else(|fault| panic!("{fault}")));
        let wanted = publishes(&folder, "main");
        // Its two first parts are out, and with them all of `a.txt`.
        let (stopped, went) = bench.made_as(&yes_to(&bench, &wanted), in_parts(ended_after(8)), &mut owner(&bench));
        assert_eq!((stopped.ending, parts_of(&went).len() >= 2), (Ending::Stopped, true), "{:?}", stopped.said);
        stopped_by(&board, &session, &device, &line).unwrap_or_else(|fault| panic!("{fault}"));
        let mut hand = owner(&bench);
        let (whole, _) = bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut hand);
        assert_eq!((whole.ending, whole.exit_code()), (Ending::Landed, 3), "{:?}", whole.said);
        let told = whole.document().to_string();
        assert!(told.contains("which is public already") && told.contains("a.txt, line 1"), "{told}");
        spells_none(&whole, &hand, &token, "the continue");
        session.close().expect("it closes");
    });
}

/// A key file of this machine's that does not read stops it, since what would go out
/// was not compared with what it may hold.
#[test]
fn a_key_file_that_does_not_read_stops_a_published_import() {
    alone_of(module_path!(), "a_key_file_that_does_not_read_stops_a_published_import", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let store = bench.dir.path().join("store");
        let hand = || Hand { store: Some(FileStore::open(store.clone())), ..owner(&bench) };
        let wanted = publishes(&folder, "main");
        let (answer, _) = bench.made_as(&wanted, passes(), &mut hand());
        let yes = answer.plan.as_ref().expect("a plan").digest().expect("each key file reads");
        fs::write(store.join("keys/old.key"), "{\"type\":").expect("a key file cut short");
        let (answer, went) = bench.made_as(&with_yes(&wanted, &yes), passes(), &mut hand());
        assert_eq!((answer.ending, answer.exit_code()), (Ending::Refused, 3), "{:?}", answer.said);
        sent_nothing(&answer, &went);
        assert!(answer.document().to_string().contains("not judged"), "{:?}", answer.said);
    });
}

// ── WHAT STANDS IS THE SOURCE ─────────────────────────────────────────────

/// ONE BYTE ALTERED ON ITS WAY to the board, at each write that carries words or
/// names, gives the project no state: the board takes no public write that is not
/// what was signed, and what it holds otherwise is met before the state is made.
#[test]
fn a_byte_altered_on_its_way_makes_no_state() {
    alone_of(module_path!(), "a_byte_altered_on_its_way_makes_no_state", || {
        let cases = each(|n| {
            let bench = Bench::new();
            let folder = bench.folder("made", &[("alpha.txt", b"alpha\n"), ("beta.txt", b"beta\n")]);
            committed(&folder);
            let since = head(&bench);
            let (mut wrote, met) = (0, Arc::new(Mutex::new(None)));
            let kept = met.clone();
            let judge: Judge = Box::new(move |_, frame| {
                // All but the last one, which makes the state.
                if !is_a_write(frame) || frame.to_string().contains(T_SNAPSHOT) {
                    return Fate::Passes;
                }
                wrote += 1;
                let text = frame.to_string();
                let altered = [("alpha", "alphX"), ("\"width\":\"6\"", "\"width\":\"5\""), ("\"width\":\"9\"", "\"width\":\"8\"")].into_iter().find(|(one, _)| text.contains(one)).map(|(one, other)| text.replacen(one, other, 1));
                let (true, Some(altered)) = (wrote == n, altered) else { return Fate::Passes };
                *kept.lock().unwrap() = Some(frame["op"].clone());
                Fate::Becomes(serde_json::from_str(&altered).expect("a frame"))
            });
            let (answer, went) = agreed(&bench, &publishes(&folder, "main"), judge);
            if n > writes(&went).len() + 1 {
                return false;
            }
            let Some(op) = met.lock().unwrap().clone() else { return true };
            let what = format!("write {n}, {op}: {:?} {:?}", answer.ending, answer.said);
            assert!(!matches!(answer.ending, Ending::Landed | Ending::Unchanged) && answer.exit_code() != 0, "{what}");
            assert!(listed(&bench).iter().all(|listed| listed.came.snapshot().is_none()), "no state: {what}");
            tells_what_is_public(&bench, &answer, since, &what);
            true
        });
        assert!(cases > 4, "{cases}");
    });
}

/// ONE READING THAT COMES OTHERWISE gives it no state either, and names the file. The
/// going on reads all of it anew, and finishes it.
#[test]
fn a_byte_altered_on_its_way_back_makes_no_state_and_names_the_file() {
    alone_of(module_path!(), "a_byte_altered_on_its_way_back_makes_no_state_and_names_the_file", || {
        let bench = Bench::new();
        let folder = bench.folder("made", &[("a.txt", b"alpha\n"), ("b.txt", b"beta\n")]);
        committed(&folder);
        let wanted = publishes(&folder, "main");
        let judge: Judge = Box::new(|line, _| if line.starts_with("POST /op retrieve") { Fate::Garbled("alpha", "alphX") } else { Fate::Passes });
        let (answer, went) = agreed(&bench, &wanted, judge);
        assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Mismatched, 3, &Some(Next::Continue)), "{:?}", answer.said);
        assert_eq!(answer.differing_files, ["a.txt"], "{:?}", answer.said);
        assert!(!went.iter().any(|went| went.op() == "make_link" && went.frame.to_string().contains(T_SNAPSHOT)), "no state was made");
        let (whole, _) = published(&bench, &going_on(&wanted));
        assert_eq!(a_stranger_reads(&bench, whole.tree.as_deref().expect("a tree"))["a.txt"].1, b"alpha\n");
    });
}
