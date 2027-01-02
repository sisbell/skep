//! What a landing of a sealed change would rest on, by `skep_client::change::rests`: a
//! project, a change, its judges and the record that names them, all written by hand as
//! skep's programs write them (`by_hand`), and the same over boards that lie.

use skep_client::address::{account_of, document_of};
use skep_client::board::frames::{T_ACCEPTED, T_DECLINED};
use skep_client::change::judged::Verdict;
use skep_client::change::judges::{Judges, PATH};
use skep_client::change::rests::said::{Judged as Given, Lacks, Now};
use skep_client::change::rests::thing::{Amiss, Side, Thing, What};
use skep_client::change::rests::{Against, Asks, Landed, NoDigest, Rests, Stretch, Voice, KEPT_BACK, UNLOOKED};
use skep_client::change::sealed::says::Moved;
use skep_client::change::whose::{Brought, NoRecord, Nobody, Otherwise, WhyNot};
use std::collections::BTreeMap;
use skep_client::tree::read::Act;
use skep_client::verify::word::{Before, Retired, RESTS_ON};

use super::keys::{enrols, nth_agent_of};
use super::lies::{both, in_the_place_of, link, meta, row, values, Told};
use super::*;
use crate::common::wire_retire;
use crate::tree::by_hand::{type_of, Files, Part};

mod at_once;
mod behind;
mod cut;
mod hidden;
mod judges;
mod lies;
mod planned;
mod words;

const MAIN: &str = "src/main.rs";
const SCRIPT: &str = "src/run.sh";

/// A project of a person's whose record of the judges has landed on their yes, and a change
/// of it by an agent of theirs, which two others judge.
struct Case {
    files: Files,
    maker: Rig,
    judge: Rig,
    other: Rig,
    /// The documents of links of the person, of the judge and of the other one.
    homes: [String; 3],
    /// What the change quotes: a page of the other judge's with a version before it.
    quoted: String,
    /// The seal, the yes and the state of the landing that named the judges.
    record: (String, String, String),
    seal: String,
}

fn naming(judges: &[&str]) -> String {
    Judges { judges: judges.iter().map(|judge| judge.to_string()).collect(), ..Judges::default() }.text()
}

/// What `src/main.rs` holds: its first two lines went out with its first version.
const WAS: [&str; 2] = ["aa\nbb\n", "cccccc\ndd\n"];

impl Case {
    fn new() -> Case {
        let person = Rig::new();
        let [maker, judge, other] = [1, 2, 3].map(|n| nth_agent_of(&person, 1, n, 790 + n, 90 + n as u8));
        let homes = [&person, &judge, &other].map(Rig::document);
        let mut files = Files::new(person, &[("README.md", "# a\n", false), (MAIN, WAS[0], false), (SCRIPT, "#!/bin/sh\n", true), ("docs/a.md", "a\n", false), ("docs/b.md", "b\n", false), (PATH, &naming(&[]), false)]);
        let held = files.held[MAIN].clone();
        let version = files.rig.publishes(&Publishes { doc: Some(&held.file), base: Some((&held.version, 6)), runs: vec![Placed::Own(format!("{}.0.1.1", held.file), WAS[0].as_bytes()), Placed::New(None, WAS[1])], ..Publishes::default() });
        files.held.insert(MAIN.to_string(), crate::tree::by_hand::Held { version, text: WAS.concat(), ..held });
        files.state(statement::ACT_COMMIT, &[]);
        let person_home = homes[0].clone();
        // The lander is the person, so the judge that they name stands beneath them alone.
        let record = {
            let text = naming(&[&judge.account, &other.account]);
            let seal = files.rig.seals(None, files.now(), &[files.changes(PATH, vec![Part::New(&text)])]);
            let yes = files.rig.judges(&person_home, &seal, Verdict::Accepted, &[]);
            files.puts(PATH, &text);
            let state = files.state(statement::ACT_LANDING, &[&seal]);
            (seal, yes, state)
        };
        let (quoted, first) = other.file("an older text\n");
        other.version(&quoted, Some((&first, 14)), None, &[Run::New { atom: None, text: "quoted words\n" }]);
        let mut case = Case { files, maker, judge, other, homes, quoted, record, seal: String::new() };
        case.seal = case.seals(None);
        case
    }

    /// Hands the change in: a line put in, one moved within the file and one quoted.
    fn seals(&self, prior: crate::tree::by_hand::Prior<'_>) -> String {
        let parts = vec![Part::Kept(1, 3), Part::New("new\n"), Part::Kept(7, 7), Part::Kept(4, 3), Part::Quoted(format!("{}.0.1.15", self.quoted), 13), Part::Kept(14, 3)];
        let change = crate::tree::by_hand::Changes { moves: vec![Moved { from: 2, to: 4, count: 1 }], ..self.files.changes(MAIN, parts) };
        self.maker.seals(prior, self.files.now(), &[change])
    }

    /// Hands in a change that puts one line into the script: each row of a table has its own.
    fn another(&self, text: &str) -> String {
        self.maker.seals(None, self.files.now(), &[self.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New(text)])])
    }

    fn honest(&self) -> Rests {
        self.over(self.files.rig.board, &self.seal)
    }

    #[track_caller]
    fn over(&self, board: &Board, seal: &str) -> Rests {
        Asks::new(board, None).about(seal, self.files.now()).expect("an answer")
    }

    fn lying(&self, lie: Told) -> Board {
        self.files.rig.lying(lie)
    }

    fn at(&self, address: &str) -> u64 {
        self.files.rig.word(address).act.expect("an act").position
    }
}

/// Changes each text, and each value of several bytes, that the board gives where `document`
/// is read, by its places or by its addresses.
fn told_otherwise(document: &str, change: impl Fn(&str) -> String + Send + Sync + 'static) -> Told {
    let document = document.to_string();
    Box::new(move |_, asked, told| {
        if !["retrieve_i", "retrieve_v"].iter().any(|op| asked["op"] == *op) || !asked.to_string().contains(&document) {
            return;
        }
        for item in told["items"].as_array_mut().into_iter().flatten() {
            let value = if item.get("value").is_some() { &mut item["value"] } else { item };
            for form in ["content", "atom"] {
                if let Some(text) = value[form].as_str() {
                    value[form] = json!(change(text));
                }
            }
        }
    })
}

/// The link from the record of a landing to `seal`, which was sealed for it.
fn sealed_for(case: &Case, seal: &str) -> String {
    let found = read(case.files.rig.board, None, &frames::find_links_ftt(frames::T_SEALED_FOR, seal));
    found["addrs"][0].as_str().expect("one").to_string()
}

/// Gives `link` alone to whoever asks for the links to what was sealed that lead from or to
/// `about`.
fn listed(about: &str, link: &str) -> Told {
    let (about, link) = (format!("\"{about}\""), link.to_string());
    Box::new(move |_, asked, told| {
        if asked["op"] == "window_ftt" && asked["q"].to_string().contains(&about) && asked["q"].to_string().contains(frames::T_SEALED_FOR) {
            told["window"] = json!({"batch": [link], "exhausted": true, "next": null});
        }
    })
}

#[track_caller]
fn voice<'r>(rests: &'r Rests, account: &str) -> &'r Voice {
    rests.voices.iter().find(|voice| voice.account == account).unwrap_or_else(|| panic!("no word of {account}: {:?}", rests.whose))
}

fn wrong(rests: &Rests) -> Vec<String> {
    rests.amiss().map(ToString::to_string).collect()
}

/// A change with a line put in, one moved and one quoted gets its yes, for somebody with no
/// account as for the owner; and what is handed back is what an honest board serves.
#[test]
fn an_honest_change_rests_on_what_was_signed_and_all_of_it_is_handed_back() {
    let case = Case::new();
    let rig = &case.files.rig;
    let yes = case.judge.judges(&case.homes[1], &case.seal, Verdict::Accepted, &[]);
    let before = rig.board.health().unwrap().log_position();
    let asks = Asks::new(rig.board, None);
    assert_eq!(asks.rests_on(), None, "nothing was said yet");
    let rests = asks.about(&case.seal, case.files.now()).unwrap();
    assert_eq!(wrong(&rests), Vec::<String>::new());
    assert!(rests.is_signed(), "{:?}", rests.digest);
    assert_eq!((asks.rests_on(), asks.rests_on()), (Some([RESTS_ON, KEPT_BACK]), None), "once a run");
    assert_eq!(rests.unlooked, UNLOOKED);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing was written");

    // By each who reads, and once more: it is the same.
    for token in [None, Some(&rig.token), Some(&case.maker.token)] {
        assert!(Asks::new(rig.board, token).about(&case.seal, case.files.now()).unwrap() == rests);
    }

    // The digest and the file.
    assert_eq!(rests.digest, Ok(rig.digest_of(&case.seal)));
    let [file] = &rests.files[..] else { panic!("{:?}", rests.files) };
    assert_eq!((file.path.as_str(), &file.file, &file.version), (MAIN, &case.files.held[MAIN].file, &case.files.held[MAIN].version));
    assert_eq!((file.before.bytes.as_slice(), file.after.bytes.as_slice(), file.before.executable, file.after.executable), (WAS.concat().as_bytes(), &b"aa\nnew\ncccccc\nbb\nquoted words\ndd\n"[..], false, false));
    let (own, edition) = (words(&file.file, 4, 3), document_of(&case.seal).unwrap());
    let [Stretch::Stays(_), Stretch::New { words: new }, Stretch::Stays(_), Stretch::Moved { words: moved, .. }, Stretch::Quoted { words: taken }, Stretch::Stays(_)] = &file.parts[..] else { panic!("{:?}", file.parts) };
    assert_eq!((moved.as_slice(), taken), (&[own][..], &words(&case.quoted, 15, 13)));
    assert_eq!(new.as_slice(), &[words(&edition, 13, 4)], "behind the statement, the title and the summary");

    // Each piece on the way, and no other, byte for byte.
    let held = &case.files.held;
    let on_the_way: Vec<&str> = [&held[MAIN].version, &held[MAIN].path, &held[PATH].version, &held[PATH].path].map(|name| case.files.piece_of(name)).to_vec();
    for piece in &rests.pieces {
        assert!(on_the_way.contains(&piece.address.as_str()), "{}", piece.address);
        let served = rig.link(&piece.address);
        assert_eq!(piece.names, served.to.iter().map(|span| span.start.clone()).collect::<Vec<_>>());
        for link in &piece.links {
            let served = rig.link(&link.address);
            assert_eq!((&link.from, &link.to, &link.ty), (&served.from, &served.to, &served.ty));
        }
    }
    assert!(on_the_way.iter().all(|piece| rests.pieces.iter().any(|own| own.address == *piece)));
    let links: Vec<&String> = rests.pieces.iter().flat_map(|piece| &piece.links).map(|link| &link.address).collect();
    assert!(links.contains(&held[SCRIPT].runs.as_ref().unwrap()) && links.contains(&&held["README.md"].path) && !links.contains(&&held["docs/a.md"].path));

    // What the record says, as it is stored.
    let record = rests.record.as_ref().expect("a record");
    assert_eq!(record.address, format!("{}.0.1.1", case.files.record));
    assert_eq!(record.statement, json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING}).to_string().into_bytes());
    assert_eq!(record.says.as_ref().unwrap().act, Some(Act::Landing));

    // Whose word counts, and what was said.
    let whose = rests.whose.as_ref().unwrap();
    assert_eq!(whose.judges().map(|says| says.judges.clone()), Ok(vec![case.judge.account.clone(), case.other.account.clone()]));
    assert_eq!(rests.voices.iter().map(|voice| (voice.account.as_str(), voice.yes().is_some(), voice.against().is_some())).collect::<Vec<_>>(), [(ACCOUNT, false, false), (&case.judge.account, true, false), (&case.other.account, false, false)]);
    let counted = voice(&rests, &case.judge.account).yes().unwrap();
    assert_eq!((&counted.judgment.link, counted.retired(), &counted.accepts), (&yes, Retired::No, &Some(Ok(()))));
    assert_eq!(rests.takes_from, []);

    // What the reader of signatures leaves open and this answer looked at.
    let of = |what: What| rests.things.iter().filter(move |thing| thing.what == what).collect::<Vec<&Thing>>();
    assert_eq!((of(What::EarlierSeal).len(), of(What::BeforeTheWords).len(), of(What::WordsMoved).len()), (0, 1, 1));
    let skep_client::change::rests::thing::Reads::Signed { beside, .. } = &of(What::WordsBroughtIn)[0].reads else { panic!() };
    assert_eq!(beside.before, Before::EachSigned);
    assert!(rests.things.iter().all(|thing| thing.of == if thing.what == What::Seal { case.maker.account.clone() } else { account_of(&thing.address).unwrap() }));

    // A further seal stands over the first, which is judged too.
    let next = case.seals(Some((&case.seal, case.maker.places(&case.seal))));
    let rests = case.over(rig.board, &next);
    assert!(rests.is_signed(), "{:?}", wrong(&rests));
    assert!(rests.things.iter().any(|thing| thing.what == What::EarlierSeal && thing.address == case.seal));
    let skep_client::change::rests::thing::Reads::Signed { beside, .. } = &rests.things[0].reads else { panic!() };
    assert_eq!((beside.before, beside.quoted, beside.kept), (Before::EachSigned, None, None));
}

/// Holds the answer on the change of `case`, a yes to the whole, to one request for each thing.
#[track_caller]
fn nothing_is_sent_twice(case: &Case) {
    let sent: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log = sent.clone();
    let board = case.lying(Box::new(move |path, asked, _| log.lock().unwrap().push(format!("{path} {asked}"))));
    assert!(case.over(&board, &case.seal).is_signed());
    let sent = sent.lock().unwrap().clone();
    println!("one change of one file, over the state {}: {} requests", case.files.now(), sent.len());
    let mut counts: BTreeMap<&String, usize> = BTreeMap::new();
    sent.iter().for_each(|one| *counts.entry(one).or_default() += 1);
    let twice: Vec<(&String, usize)> = counts.into_iter().filter(|(_, count)| *count > 1).collect();
    assert!(twice.is_empty(), "of {}: {twice:#?}", sent.len());
}

/// No request is sent twice for one answer, whatever rests on what it gives; and what is no
/// address, no seal or no state is told and ends the look.
#[test]
fn nothing_is_asked_for_twice_and_what_is_nothing_is_told() {
    let case = Case::new();
    case.judge.judges(&case.homes[1], &case.seal, Verdict::Accepted, &[]);
    nothing_is_sent_twice(&case);

    let (board, state) = (case.files.rig.board, case.files.now());
    let asks = Asks::new(board, None);
    for (seal, state) in [("", ""), ("nobody", state), (case.quoted.as_str(), state), (&format!("{}.1", case.quoted), state), (&case.seal, "nobody"), (ACCOUNT, ACCOUNT), (state, &case.seal), (&format!("{}.9", document_of(&case.seal).unwrap()), state)] {
        let rests = asks.about(seal, state).unwrap();
        assert!(!rests.is_signed() && (rests.digest.is_err() || rests.another_state.is_some()), "{seal:?} over {state:?}: {:?}", rests.digest);
    }
}

/// The maker can be an agent of an agent, and what they say of themselves is theirs alone.
#[test]
fn a_change_by_an_agent_of_an_agent_gets_its_yes() {
    let case = Case::new();
    let deeper = nth_agent_of(&case.maker, 791, 1, 800, 99);
    assert_eq!(deeper.account, "1.0.1.1.1.1.1");
    let seal = deeper.seals(None, case.files.now(), &[case.files.changes(MAIN, vec![Part::Kept(1, 16), Part::New("ee\n")])]);
    case.judge.judges(&case.homes[1], &seal, Verdict::Accepted, &[]);
    let rests = case.honest_of(&seal);
    assert!(rests.is_signed() && rests.maker == deeper.account, "{:?}", wrong(&rests));
    assert!(voice(&rests, &case.judge.account).yes().is_some());
}

/// Asked about a state that the change was not made over the answer says so, and gives no yes
/// to the whole.
#[test]
fn over_another_state_there_is_no_yes() {
    let case = Case::new();
    let first = case.files.now().to_string();
    let rests = Asks::new(case.files.rig.board, None).about(&case.seal, &case.record.2).unwrap();
    assert!(rests.is_signed() && first == case.record.2);
    let mut case = case;
    let later = case.files.state(statement::ACT_COMMIT, &[]);
    let rests = Asks::new(case.files.rig.board, None).about(&case.seal, &later).unwrap();
    assert_eq!((rests.is_signed(), &rests.state, &rests.another_state, wrong(&rests).len()), (false, &first, &Some(later), 0));
}

/// A request that fails gives no answer, at whatever moment, and the next question is
/// answered as if it had been the first.
#[test]
fn a_request_that_fails_is_no_word_against_anybody() {
    let case = Case::new();
    case.judge.judges(&case.homes[1], &case.seal, Verdict::Accepted, &[]);
    each_cut_is_no_answer(&case);
}

/// Cuts the first request of an answer on the change of `case`, the last, and some between.
fn each_cut_is_no_answer(case: &Case) {
    let (board, sent) = case.files.rig.door(None, |_, _, _| {});
    let honest = case.over(&board, &case.seal);
    let count = sent.load(Ordering::SeqCst);
    println!("one change of one file of six: {count} requests");
    for cut in [0, 1, count / 7, count / 3, count / 2, count - count / 5, count - 1] {
        let (board, _) = case.files.rig.door(Some(cut), |_, _, _| {});
        let asks = Asks::new(&board, None);
        assert!(asks.about(&case.seal, case.files.now()).is_err(), "cut at {cut} of {count}");
        assert_eq!(asks.rests_on(), None);
        assert!(asks.about(&case.seal, case.files.now()).unwrap() == honest, "after the cut at {cut}");
    }
}

/// How many requests an answer takes where the act that wrote one file's name link wrote
/// `beside` other links with it.
fn of_an_act_with(beside: usize) -> usize {
    const OTHER: &str = "1.1.0.1.0.1.0.3.13";
    let mut files = Files::new(Rig::new(), &[("README.md", "# a\n", false), (MAIN, "aa\n", false)]);
    let (tree, readme, held) = (files.tree.clone(), files.held["README.md"].file.clone(), files.held[MAIN].clone());
    let last = files.rig.names(&tree, &[], &[&readme], OTHER, None);
    let (own, number) = (files.rig.link(&held.path), last.rsplit_once('.').unwrap().1.parse::<u64>().unwrap());
    let (chain, first) = own.from[0].start.rsplit_once('.').unwrap();
    let path = [StoredIspan { chain: chain.to_string(), first: first.parse().unwrap(), width: MAIN.len() as u64 }];
    let (file, other, ty) = ([held.file.as_str()], [readme.as_str()], own.ty[0].start.clone());
    let mut links = vec![Out { home: &tree, from: At::Words(&path), to: At::Addresses(&file), ty: &ty }];
    links.extend((0..beside).map(|_| Out { home: &tree, from: At::Addresses(&[]), to: At::Addresses(&other), ty: OTHER }));
    files.rig.publishes(&Publishes { runs: vec![Placed::New(None, "a page\n")], links, ..Publishes::default() });
    files.held.get_mut(MAIN).unwrap().path = format!("{tree}.0.2.{}", number + 1);
    files.state(statement::ACT_COMMIT, &[]);
    let seal = files.rig.seals(None, files.now(), &[files.changes(MAIN, vec![Part::Kept(1, 3), Part::New("new\n")])]);
    let (board, sent) = files.rig.door(None, |_, _, _| {});
    let rests = Asks::new(&board, None).about(&seal, files.now()).unwrap();
    assert!(rests.is_signed(), "{:?}", wrong(&rests));
    sent.load(Ordering::SeqCst)
}

/// However many links one act wrote, the answer takes some few requests more: where that act
/// gave a file its name, and where it gave a judge's yes.
#[test]
fn the_links_that_one_act_wrote_cost_next_to_nothing() {
    let [alone, many] = [0, 240].map(of_an_act_with);
    println!("a name link alone in its act: {alone} requests; with 240 others: {many}");
    assert!(many <= alone + 20, "{alone} and {many}");

    let case = Case::new();
    let [alone, many] = [("one\n", 0), ("two\n", 240)].map(|(text, beside)| {
        let seal = case.another(text);
        let says = Rig::statement_of(&seal, Verdict::Accepted, &case.files.rig.digest_of(&seal));
        let (own, to) = ([seal.as_str()], [case.quoted.as_str()]);
        let out = |to, ty| Out { home: &case.homes[2], from: At::Places(&[(2, 5)]), to: At::Addresses(to), ty };
        let links = std::iter::once(out(&own, T_ACCEPTED)).chain((0..beside).map(|_| out(&to, "1.1.0.1.0.1.0.3.13"))).collect();
        case.other.publishes(&Publishes { runs: vec![Placed::New(Some(&says), "Good.")], links, ..Publishes::default() });
        let (board, sent) = case.files.rig.door(None, |_, _, _| {});
        assert!(voice(&case.over(&board, &seal), &case.other.account).yes().is_some());
        sent.load(Ordering::SeqCst)
    });
    println!("a yes alone in its act: {alone} requests; with 240 other links: {many}");
    assert!(many <= alone + 20, "{alone} and {many}");
}
