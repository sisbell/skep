//! A list of judges, or a file of the change, that stands in the state and that the board
//! hides: in whatever way, and however the state is divided into pieces, it is never told that
//! nothing stands there. Nor is it of an older state, by which it is told how the list came.

use skep_client::change::sealed::says;
use skep_client::tree::known::sha256;

use super::lies::{gone, letters, snapshots, unsigned};
use super::*;

/// Numbers by chance, the same for the same seed.
struct Chance(u64);

impl Chance {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

fn piece(files: &mut Files, names: Vec<String>) -> String {
    let link = files.rig.names(&files.tree, &[], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_PIECE, None);
    files.pieces.push((link.clone(), names));
    link
}

fn snapshot(files: &mut Files, names: Vec<String>) -> String {
    let state = files.rig.names(&files.tree, &[words(&files.record, 1, 1)], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_SNAPSHOT, files.last.as_deref());
    files.pieces.push((state.clone(), names));
    files.last = Some(state.clone());
    state
}

/// Makes the next state of what the project holds, its versions and its names divided into
/// pieces by chance: mixed in one piece, in any order, in pieces beneath pieces.
fn cut_by_chance(files: &mut Files, chance: &mut Chance) -> String {
    files.pieces.clear();
    let mut left: Vec<String> = files.held.values().flat_map(|held| [Some(held.version.clone()), Some(held.path.clone()), held.runs.clone()]).flatten().collect();
    for _ in 0..1 + chance.below(3) {
        for at in (1..left.len()).rev() {
            left.swap(at, chance.below(at + 1));
        }
        let mut next = Vec::new();
        while !left.is_empty() {
            let some: Vec<String> = left.split_off(left.len().saturating_sub(1 + chance.below(4)));
            if chance.below(3) == 0 { next.extend(some) } else { next.push(piece(files, some)) }
        }
        left = next;
    }
    snapshot(files, left)
}

/// The same for a landing of `seal`, or an act that names none.
fn lands_by_chance(files: &mut Files, chance: &mut Chance, seal: &str) -> String {
    files.record = files.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING}), "");
    files.rig.names(&files.tree, &[words(&files.record, 1, 1)], &[seal], frames::T_SEALED_FOR, None);
    cut_by_chance(files, chance)
}

/// A piece, or a snapshot, served without `lacks`.
fn without(pieces: &[(String, Vec<String>)], piece: &str, lacks: &[&str]) -> Told {
    let names = &pieces.iter().find(|(own, _)| own == piece).unwrap().1;
    let left: Vec<Value> = names.iter().filter(|name| !lacks.contains(&name.as_str())).flat_map(|name| frames::unit_span(name).as_array().unwrap().clone()).collect();
    snapshots(piece, move |one| one["link"]["slots"][1] = json!(left))
}

/// Each way in which a board can hide the file at `path` in the last state of `files`.
fn ways(files: &Files, path: &str) -> Vec<(String, Told)> {
    let (held, other) = (files.held[path].clone(), files.held.iter().find(|(own, _)| *own != path).unwrap().1.file.clone());
    let (link_at, to) = (held.path.as_str(), frames::unit_span(&other));
    let shorter = |one: &mut Value| {
        let span = &mut one["link"]["slots"][0][0];
        for (field, by) in [("start", 1i64), ("width", -1)] {
            let (front, last) = span[field].as_str().unwrap().rsplit_once('.').unwrap();
            let next = format!("{front}.{}", last.parse::<i64>().unwrap() + by);
            span[field] = json!(next);
        }
    };
    let (letters_of, changed): (&'static str, &'static str) = if path == PATH { (".skep-judges.json", ".skep-judged.json") } else { ("docs/b.txt", "docs/x.txt") };
    let mut all: Vec<(String, Told)> = vec![
        ("other words".to_string(), letters(&files.paths, letters_of, changed)),
        ("its name one word less".to_string(), link(link_at, shorter)),
        ("its name leads to another file".to_string(), link(link_at, move |one| one["link"]["slots"][1] = to.clone())),
        ("its name is another thing".to_string(), link(link_at, |one| one["link"]["slots"][0] = json!([]))),
        ("its name has another type".to_string(), link(link_at, |one| one["link"]["slots"][2] = frames::unit_span("1.1.0.1.0.1.0.3.13"))),
        ("its name is not served".to_string(), gone(link_at)),
    ];
    // No signature shows at which address a link stood: another name that the owner signed, in
    // the place of this one, with its signature.
    let twin = files.held.iter().find(|(own, _)| *own != path).unwrap().1.path.clone();
    let [here, there] = [link_at, &twin].map(|one| files.rig.word(one).act.unwrap().position);
    let slots = read(files.rig.board, None, &frames::read_link(&[&twin]))["links"][0]["link"].clone();
    let attest = sweep::rows(files.rig.board, None).into_iter().find(|row| row["at"] == there).unwrap()["attest"].clone();
    all.push(("another name of the owner's in its place".to_string(), both(vec![link(link_at, move |one| one["link"] = slots.clone()), row(here, move |one| one["attest"] = attest.clone())])));
    // So that what is left reads as a state.
    let above = |leaf: &String| files.pieces.iter().find(|(_, names)| names.contains(leaf)).unwrap().0.clone();
    let both_gone = [&held.path, &held.version].map(|leaf| without(&files.pieces, &above(leaf), &[&held.path, &held.version, held.runs.as_ref().unwrap_or(&held.path)]));
    all.push(("neither its name nor its version is in its piece".to_string(), both(both_gone.into())));
    // And at each piece that leads to its name, and to its version, up to the snapshot.
    for (what, leaf) in [("name", &held.path), ("version", &held.version)] {
        let mut below = leaf.clone();
        while let Some((above, _)) = files.pieces.iter().find(|(_, names)| names.contains(&below)) {
            all.push((format!("the {what} left out of {above}"), without(&files.pieces, above, &[&below])));
            if *above != *files.now() {
                all.push((format!("{above}, which leads to the {what}, is another thing"), link(above, |one| one["link"]["slots"][2] = frames::unit_span("1.1.0.1.0.1.0.3.13"))));
                all.push((format!("{above}, which leads to the {what}, is not served"), gone(above)));
            }
            below = above.clone();
        }
    }
    all
}

/// What a landing of a change of `path` over the last state would rest on.
fn over(files: &Files, board: &Board, seal: &str) -> Rests {
    Asks::new(board, None).about(seal, files.now()).unwrap()
}

/// A change of `README.md` over the last state.
fn changes_readme(files: &Files) -> String {
    files.rig.seals(None, files.now(), &[files.changes("README.md", vec![Part::New("x\n")])])
}

/// Holds an answer to what has to be said where the list is hidden.
#[track_caller]
fn is_not_told(rests: &Rests, what: &str) {
    let whose = rests.whose.as_ref().unwrap();
    assert!(!matches!(whose.none, NoRecord::Signed | NoRecord::AsServed), "{what}: told as none");
    let Err(nobody) = whose.judges() else { panic!("{what}: somebody counts") };
    assert!(nobody.is_not_known(), "{what}: {nobody}");
    assert!(!rests.is_signed() && rests.amiss().next().is_some(), "{what}: {nobody}");
    if let Nobody::NotTold(thing) = &nobody {
        assert!(!thing.holds() && rests.amiss().any(|amiss| amiss.address == thing.address) && nobody.to_string().contains(&thing.address), "{what}: {nobody}");
    }
    assert!(rests.voices.iter().all(|voice| voice.is != skep_client::change::whose::Is::AJudges), "{what}");
}

const FILES: [(&str, &str, bool); 5] = [("README.md", "a\n", false), ("docs/b.txt", "b\n", false), ("docs/deep/c.txt", "c\n", false), ("src/run.sh", "d\n", true), (PATH, "{}\n", false)];

/// The cuts of a project of four files in which the old reader told the list as none, skep's own
/// beside them: in each the list is hidden in every way.
#[test]
fn a_hidden_list_is_never_told_as_none() {
    let mut files = Files::new(Rig::new(), &FILES);
    let held = files.held.clone();
    let [a, b, c, run, list] = ["README.md", "docs/b.txt", "docs/deep/c.txt", "src/run.sh", PATH].map(|path| held[path].clone());
    let versions = [&b, &c, &run, &list].map(|held| held.version.clone()).to_vec();
    for cut in 0..3 {
        match cut {
            0 => {}
            // The list's name in a piece that the shown file of the top folder does not lead to.
            1 => {
                files.pieces.clear();
                let all = [vec![a.path.clone()], vec![list.path.clone()], versions.clone(), vec![b.path.clone(), c.path.clone()], vec![run.path.clone(), run.runs.clone().unwrap()]].map(|names| piece(&mut files, names));
                snapshot(&mut files, [&[a.version.clone()][..], &all].concat());
            }
            // The list's name behind a name of another folder, in one piece.
            _ => {
                files.pieces.clear();
                let all = [[&[a.version.clone()][..], &versions].concat(), vec![a.path.clone()], vec![b.path.clone(), list.path.clone()], vec![c.path.clone(), run.path.clone(), run.runs.clone().unwrap()]].map(|names| piece(&mut files, names));
                snapshot(&mut files, all.to_vec());
            }
        }
        let seal = changes_readme(&files);
        let honest = over(&files, files.rig.board, &seal);
        assert!(honest.is_signed() && honest.whose.unwrap().none == NoRecord::HasOne, "{cut}");
        for (what, lie) in ways(&files, PATH) {
            is_not_told(&over(&files, &files.rig.lying(lie), &seal), &format!("{cut}: {what}"));
        }
    }
}

/// How many cuts are made by chance in each of the tests of them; `SKEP_CUTS` says another
/// number, for whoever looks longer.
fn cuts() -> u64 {
    std::env::var("SKEP_CUTS").ok().and_then(|count| count.parse().ok()).unwrap_or(5)
}

/// However a state is divided: where the list stands and is shown it is found, where there is
/// none and all is shown that is said, and where it is hidden neither.
fn cut_by_chance_from(seed: u64) {
    let mut chance = Chance(0x9e37_79b9_7f4a_7c15 ^ (seed + 1));
    let mut files = Files::new(Rig::new(), &FILES);
    for cut in 0..cuts() {
        let what = format!("seed {seed}, cut {cut}");
        cut_by_chance(&mut files, &mut chance);
        let seal = changes_readme(&files);
        let honest = over(&files, files.rig.board, &seal);
        assert!(honest.is_signed() && honest.whose.as_ref().unwrap().none == NoRecord::HasOne, "{what}: {:?}", wrong(&honest));
        let mut ways = ways(&files, PATH);
        for _ in 0..3 {
            let (way, lie) = ways.swap_remove(chance.below(ways.len()));
            is_not_told(&over(&files, &files.rig.lying(lie), &seal), &format!("{what}: {way}; {:?}", files.pieces));
        }

        let list = files.held.remove(PATH).unwrap();
        cut_by_chance(&mut files, &mut chance);
        let seal = changes_readme(&files);
        let rests = over(&files, files.rig.board, &seal);
        assert!(rests.is_signed() && rests.whose.as_ref().unwrap().judges() == Err(Nobody::NoRecord), "{what}, no list: {:?}", wrong(&rests));
        assert_eq!(rests.whose.unwrap().none, NoRecord::Signed, "{what}");
        files.held.insert(PATH.to_string(), list);
    }
}

#[test]
fn a_hidden_list_is_not_told_as_none_in_cuts_made_by_chance_1() {
    cut_by_chance_from(1);
}

#[test]
fn a_hidden_list_is_not_told_as_none_in_cuts_made_by_chance_2() {
    cut_by_chance_from(2);
}

#[test]
fn a_hidden_list_is_not_told_as_none_in_cuts_made_by_chance_3() {
    cut_by_chance_from(3);
}

#[test]
fn a_hidden_list_is_not_told_as_none_in_cuts_made_by_chance_4() {
    cut_by_chance_from(4);
}

/// A name anywhere in a project without a list could have been the list's: where one is not
/// signed it is not known, and that one is named. It is so of an older state too, where the
/// list came in later.
#[test]
fn a_name_that_is_not_signed_could_have_been_the_lists() {
    let mut files = Files::new(Rig::new(), &FILES[..4]);
    let name = files.held["docs/deep/c.txt"].path.clone();
    let at = files.rig.word(&name).act.unwrap().position;
    let seal = changes_readme(&files);
    let rests = over(&files, &files.rig.lying(unsigned(at)), &seal);
    is_not_told(&rests, "no list");
    assert!(matches!(&rests.whose.as_ref().unwrap().none, NoRecord::NotTold(thing) if thing.address == name), "{:?}", rests.whose);

    // A landing puts a list in.
    let text = naming(&[]);
    let (file, version) = files.rig.file(&text);
    let words_at = files.rig.record(&json!({statement::TYPE: "words"}), PATH);
    let path = files.rig.name(meta::path(&files.tree, &[words(&words_at, 2, PATH.len() as u64)], &file, None));
    files.held.insert(PATH.to_string(), crate::tree::by_hand::Held { file, version, text, path, runs: None });
    let first = files.now().to_string();
    files.state(statement::ACT_LANDING, &[&seal]);
    let seal = changes_readme(&files);
    let honest = over(&files, files.rig.board, &seal);
    assert!(honest.is_signed(), "{:?}", wrong(&honest));
    let rests = over(&files, &files.rig.lying(unsigned(at)), &seal);
    let Err(Nobody::NotBrought(brought)) = rests.whose.as_ref().unwrap().judges() else { panic!("{:?}", rests.whose) };
    assert!(brought.is_not_known() && matches!(&brought, Brought::Otherwise { snapshot, what: Otherwise::NotSigned(why) } if *snapshot == first && why.contains(&name)), "{brought:?}");
    assert!(rests.is_signed(), "what stands in the way of no file keeps nothing out: {:?}", wrong(&rests));
}

/// A list that names two judges lands; then another file, on which the person says nothing; then
/// a list that takes one of the two out; then another file; and an undo puts the older list
/// back. Hidden in any of those states, or in several, the older list makes nobody a judge.
#[test]
fn a_judge_who_was_taken_out_counts_in_no_hidden_history() {
    let (mut case, mut chance) = (Case::new(), Chance(77));
    let (old, home) = (case.files.held[PATH].clone(), case.homes[0].clone());
    let mut states = vec![(case.files.now().to_string(), case.files.pieces.clone(), old.clone())];
    for (path, text) in [("README.md", "# b\n".to_string()), (PATH, naming(&[&case.other.account])), ("README.md", "# c\n".to_string())] {
        let seal = case.maker.seals(None, case.files.now(), &[case.files.changes(path, vec![Part::New(&text)])]);
        if path == PATH {
            case.files.rig.judges(&home, &seal, Verdict::Accepted, &[]);
        }
        case.files.puts(path, &text);
        let state = lands_by_chance(&mut case.files, &mut chance, &seal);
        states.push((state, case.files.pieces.clone(), case.files.held[PATH].clone()));
    }
    case.seal = case.seals(None);
    assert_eq!(case.honest().whose.unwrap().judges().map(|says| says.judges.clone()), Ok(vec![case.other.account.clone()]));
    case.files.held.insert(PATH.to_string(), old);
    case.files.state(statement::ACT_UNDO, &[]);
    case.seal = case.seals(None);
    let honest = case.honest();
    assert!(honest.is_signed() && matches!(honest.whose.as_ref().unwrap().judges(), Err(Nobody::NotBrought(Brought::Replaced { .. }))), "{:?}", honest.whose);

    let hides = |(state, pieces, held): &(String, Vec<(String, Vec<String>)>, crate::tree::by_hand::Held), way: usize| -> Told {
        let leaves: Vec<&String> = [&held.path, &held.version].into_iter().enumerate().filter(|(at, _)| way == 2 || way == *at).map(|(_, leaf)| leaf).collect();
        let all = leaves.iter().map(|leaf| {
            let piece = &pieces.iter().find(|(_, names)| names.contains(*leaf)).unwrap_or_else(|| panic!("{state} lacks {leaf}")).0;
            let lacks: Vec<&str> = leaves.iter().map(|leaf| leaf.as_str()).collect();
            without(pieces, piece, &lacks)
        });
        both(all.collect())
    };
    for many in 1..=states.len() {
        for from in 0..=states.len() - many {
            for way in 0..3 {
                let rests = case.over(&case.lying(both(states[from..from + many].iter().map(|state| hides(state, way)).collect())), &case.seal);
                let what = format!("hidden in {many} from the state {from} on, in the way {way}");
                let Err(nobody) = rests.whose.as_ref().unwrap().judges() else { panic!("{what}: a judge counts") };
                // The first of them is not looked at once the landing that took one out was met.
                if from + many > 1 {
                    assert!(nobody.is_not_known() && states[from..from + many].iter().any(|(state, ..)| nobody.to_string().contains(state.as_str())), "{what}: {nobody}");
                }
            }
        }
    }
}

/// Hands in, by the form that has room for it, a change that does `file` and nothing else; what
/// it brings in is the one line `x`.
fn sealed_of(files: &Files, file: says::File) -> String {
    let place = |at, width| says::Place { at, width };
    let statement = says::Says { form: says::Form::Second, exclude: Vec::new(), per_byte: Vec::new(), maker: files.rig.account.clone(), state: files.now().to_string(), read_at: 1, title: place(2, 1), summary: place(3, 1), files: vec![file], by: "a test".to_string() }.value();
    files.rig.version(&files.rig.document(), None, None, &[Run::New { atom: Some(&statement), text: "tsx\n" }])
}

/// A file that the change touches, as the list: an old one that is hidden, one that the change
/// takes out, and a new one over a path where the state has another file, in either form of a
/// seal. Where nothing stands there that is known.
#[test]
fn a_hidden_file_of_the_change_is_named_and_nothing_lands_over_it() {
    let mut files = Files::new(Rig::new(), &FILES);
    cut_by_chance(&mut files, &mut Chance(5));
    let (file, version) = files.rig.file("new\n");
    let brings = |path: &'static str| crate::tree::by_hand::Changes { path, file: file.clone(), version: version.clone(), executable: false, parts: vec![Part::New("x\n")], moves: Vec::new() };
    let old = files.rig.seals(None, files.now(), &[files.changes("docs/b.txt", vec![Part::New("x\n")])]);
    let [new, free] = ["docs/b.txt", "docs/free.txt"].map(|path| files.rig.seals(None, files.now(), &[brings(path)]));
    let sum = |text: &str| sha256(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let [brought, brought_free] = ["docs/b.txt", "docs/free.txt"].map(|path| sealed_of(&files, says::File::New(says::New { path: path.to_string(), executable: false, sha256: sum("x\n"), parts: vec![says::Part::New(says::Place { at: 4, width: 2 })] })));
    let held = &files.held["docs/b.txt"];
    let goes = sealed_of(&files, says::File::Gone(says::Gone { path: "docs/b.txt".to_string(), file: held.file.clone(), version: held.version.clone(), sha256: sum("b\n") }));
    for seal in [&brought, &brought_free, &goes] {
        assert!(over(&files, files.rig.board, seal).sealed.is_some_and(|sealed| !sealed.says.paths().is_empty()), "it reads as a seal");
    }
    for (seal, is_signed) in [(&old, true), (&new, false), (&free, false), (&brought, false), (&brought_free, false), (&goes, false)] {
        let honest = over(&files, files.rig.board, seal);
        assert!(honest.not_told.is_empty() && wrong(&honest).is_empty() && honest.is_signed() == is_signed, "{:?}", wrong(&honest));
    }
    for (what, lie) in ways(&files, "docs/b.txt") {
        let board = files.rig.lying(lie);
        for seal in [&old, &new, &brought, &goes] {
            let rests = over(&files, &board, seal);
            assert!(rests.not_told == ["docs/b.txt"] && rests.amiss().next().is_some() && !rests.is_signed(), "{what}: {:?} {:?}", rests.not_told, wrong(&rests));
        }
    }
}

/// A change of the list alone waits for the person, whose yes does not let it in where the list
/// is hidden; nor does a judge's another change.
#[test]
fn no_yes_is_enough_where_the_list_is_hidden() {
    let mut case = Case::new();
    let seal = case.files.now().to_string();
    lands_by_chance(&mut case.files, &mut Chance(11), &seal);
    case.seal = case.seals(None);
    case.judge.judges(&case.homes[1], &case.seal, Verdict::Accepted, &[]);
    case.files.rig.judges(&case.homes[0], &case.seal, Verdict::Accepted, &[]);
    let list = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, vec![Part::New("{}\n")])]);
    case.files.rig.judges(&case.homes[0], &list, Verdict::Accepted, &[]);
    for (what, lie) in ways(&case.files, PATH) {
        let board = case.lying(lie);
        let rests = case.over(&board, &case.seal);
        is_not_told(&rests, &what);
        let rests = case.over(&board, &list);
        is_not_told(&rests, &what);
        assert_eq!(rests.not_told, [PATH], "{what}");
    }
}

/// A state that a landing in one commit made, whose one signature covers its pieces and its new
/// version, is looked through as any other.
#[test]
fn a_state_that_one_commit_made_hides_no_list_either() {
    let mut case = Case::new();
    let text = naming(&[&case.other.account]);
    let seal = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, vec![Part::New(&text)])]);
    case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
    case.lands_at_once(&super::at_once::AtOnce::of(&seal, PATH, &text));
    let (file, version) = case.files.rig.file("new\n");
    let brings = crate::tree::by_hand::Changes { path: "free.txt", file, version, executable: false, parts: vec![Part::New("x\n")], moves: Vec::new() };
    let free = case.maker.seals(None, case.files.now(), &[brings]);
    let honest = case.honest_of(&free);
    assert!(honest.not_told.is_empty() && wrong(&honest).is_empty(), "{:?}", wrong(&honest));
    assert_eq!(honest.whose.unwrap().judges().map(|says| says.judges.clone()), Ok(vec![case.other.account.clone()]));
    let held = case.files.held[PATH].clone();
    let rests = case.over(&case.lying(gone(&held.path)), &free);
    is_not_told(&rests, "its name is not served");
    assert_eq!(rests.not_told, ["free.txt"]);
}

/// A request that fails gives no answer, neither that there is none nor that it is not known,
/// whichever it is; and the next question is answered as if it had been the first.
#[test]
fn a_request_that_fails_says_neither() {
    let mut files = Files::new(Rig::new(), &FILES);
    cut_by_chance(&mut files, &mut Chance(3));
    let seal = changes_readme(&files);
    let hides = || gone(&files.held[PATH].path);
    let step = if std::env::var("SKEP_CUTS").is_ok() { 1 } else { 5 };
    let each = |files: &Files, seal: &str, lie: &dyn Fn() -> Told| {
        let (board, sent) = files.rig.door(None, lie());
        let whole = over(files, &board, seal);
        for cut in (0..sent.load(Ordering::SeqCst)).step_by(step) {
            let board = files.rig.door(Some(cut), lie()).0;
            let asks = Asks::new(&board, None);
            assert!(asks.about(seal, files.now()).is_err(), "cut at {cut}");
            assert!(asks.about(seal, files.now()).unwrap() == whole, "after the cut at {cut}");
        }
        whole.whose.unwrap().none
    };
    assert!(matches!(each(&files, &seal, &hides), NoRecord::NotTold(_)));
    files.held.remove(PATH);
    cut_by_chance(&mut files, &mut Chance(3));
    let seal = changes_readme(&files);
    assert_eq!(each(&files, &seal, &|| Box::new(|_, _, _| {})), NoRecord::Signed);
}
