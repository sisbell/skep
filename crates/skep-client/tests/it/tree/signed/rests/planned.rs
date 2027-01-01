//! What the landing of a change would write, by `skep_client::landing`: the very request that
//! it composes is signed and landed, and what comes out is what was sealed; each thing that
//! keeps a change out, made one by one; a change of the list of judges, which goes first; and
//! a plan that asks for nothing twice and writes nothing.

use sha2::{Digest, Sha256};
use skep_client::board::frames::T_TESTS;
use skep_client::change::judges::PersonFile;
use skep_client::change::judging::{weigh, Asked as ToJudge, NotJudged};
use skep_client::change::sealed::At;
use skep_client::change::sealing::By;
use skep_client::change::standing::{Cause, Turn};
use skep_client::landing::composed::{LinkIs, Names};
use skep_client::landing::{plan, Asked, HeldTo, KeepsOut, NoPlan, Planned};
use skep_client::leak_gate::OwnSecrets;
use skep_client::tree::known::{Kept, Known, Text, Verdict as Shown};
use skep_client::tree::landed::{BaseHeld, Beneath, Landed as Record};
use skep_client::tree::read::Reader as Trees;
use skep_client::verify::line::{Compared, Held};
use skep_identity::{entry_body_land, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion};

use super::at_once::AtOnce;
use super::lies::unsigned;
use super::*;

mod acts;

/// A file whose version the snapshot itself names.
const README: &str = "README.md";

fn sum(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// What keeps a change out, each by its name.
fn why(planned: &Planned) -> Vec<String> {
    let name = |text: String| text.split(['(', ' ', '{']).next().unwrap().to_string();
    planned.keeps_out.iter().map(|one| if let KeepsOut::Cause(cause) = one { name(format!("{cause:?}")) } else { name(format!("{one:?}")) }).collect()
}

/// A case whose list of judges came in by a landing in one commit and names the other judge
/// alone, with a folder in which the owner's machine keeps what it knows.
struct Bench {
    case: Case,
    store: TempDir,
}

impl Bench {
    /// The project leads to the person's document of links, as skep's own first link there
    /// makes it.
    fn new() -> Bench {
        let bench = Bench::with(&|other| naming(&[other]));
        let (rig, tree, home) = (&bench.case.files.rig, bench.case.files.tree.as_str(), bench.case.homes[0].as_str());
        let [from, to, ty] = [tree, home, frames::T_READ_WITH].map(|one| [unit_span(&addr(one))]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
        rig.signed(frames::make_link(home, &[tree], &[home], frames::T_READ_WITH, None), home, &body);
        bench
    }

    /// The same, the list as `list` has it of the other judge's account.
    fn with(list: &dyn Fn(&str) -> String) -> Bench {
        let mut case = Case::new();
        let text = list(&case.other.account);
        let seal = case.whole_file(&case.files.rig, PATH, &text);
        case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
        case.lands_at_once(&AtOnce::of(&seal, PATH, &text));
        case.seal = case.seals(None);
        Bench { case, store: TempDir::new().unwrap() }
    }

    fn position(&self) -> u64 {
        self.case.files.rig.board.health().unwrap().log_position()
    }

    fn known(&self) -> Known {
        Known::in_store(&self.store.path().join("store"))
    }

    fn asks<'a>(&'a self, board: &'a Board, seal: &'a str, own: &'a OwnSecrets, known: &'a Known) -> Asked<'a> {
        let rig = &self.case.files.rig;
        Asked { board, token: Some(&rig.token), account: Some(&rig.account), seal, own, known, commit: None }
    }

    /// The plan for `seal` by the owner, over `board`: nothing is written by it.
    #[track_caller]
    fn over(&self, board: &Board, seal: &str) -> Planned {
        let here = || std::fs::read_dir(self.store.path().join("store")).map_or(0, Iterator::count);
        let (stood, kept) = (self.position(), here());
        let planned = plan(&self.asks(board, seal, &OwnSecrets::none(), &self.known())).unwrap_or_else(|no| panic!("{no:?}"));
        assert_eq!(self.position(), stood, "nothing is written");
        assert_eq!(here(), kept, "nor on this machine");
        planned
    }

    #[track_caller]
    fn plan(&self, seal: &str) -> Planned {
        let planned = self.over(self.case.files.rig.board, seal);
        assert_eq!(planned.lands(), planned.keeps_out.is_empty() && planned.is_in_since().is_none());
        planned
    }

    fn says_yes(&self, seal: &str) -> String {
        self.case.other.judges(&self.case.homes[2], seal, Verdict::Accepted, &[])
    }

    /// Weighs a judge's yes to `seal`: nothing is written by that.
    fn weighs(&self, seal: &str) -> Result<skep_client::change::judging::Weighed, NotJudged> {
        let (board, by, own) = (self.case.files.rig.board, &self.case.other, OwnSecrets::none());
        let reads = [self.case.files.rig.digest_of(seal)];
        let asked = ToJudge { by: By { board, token: &by.token, account: &by.account, signer: &by.signer }, seal, verdict: Verdict::Accepted, reason: "Good.", reads: &reads, own: &own, commit: None };
        weigh(&asked, &mut Trees::new(board, Some(&by.token)))
    }

    fn person_says(&self, seal: &str, verdict: Verdict, corrects: &[&str]) -> String {
        self.case.files.rig.judges(&self.case.homes[0], seal, verdict, corrects)
    }

    /// Lands what `planned` composed, and nothing else, signed as a lander signs it; and
    /// returns the new state.
    #[track_caller]
    fn lands(&mut self, planned: &Planned) -> String {
        let landing = planned.landing.as_ref().unwrap_or_else(|| panic!("{:?}", why(planned)));
        let rig = &self.case.files.rig;
        let draft = mint(rig.board, &rig.bare, &rig.account, false);
        rig.plain(&frames::insert_plain_atom(&draft, 1, std::str::from_utf8(&landing.statement).unwrap(), typed_at(rig.board, &rig.bare, &draft), None));
        let parts = landing.parts(&draft, &format!("{draft}.0.1.1"));
        let told = read(rig.board, Some(&rig.token), &json!({"op": "land_preview", "tree": landing.tree, "parts": parts}));
        assert_eq!(told["resp"], "land_preview", "{told}");
        let versions: Vec<(&str, &str, u64)> = told["versions"].as_array().unwrap().iter().map(|one| (one["doc"].as_str().unwrap(), one["base"].as_str().unwrap(), one["extent"].as_str().unwrap().parse().unwrap())).collect();
        let sealed = |file: &str| planned.standing.rests.files.iter().find(|one| one.file == file).unwrap().after.bytes.len() as u64;
        assert_eq!(versions, landing.versions.iter().map(|one| (one.file.as_str(), one.base.as_str(), sealed(&one.file))).collect::<Vec<_>>());

        // What is signed of it, by the places of its parts.
        let tree = addr(&landing.tree);
        let home = |link: &skep_client::landing::composed::Link| link.home.as_ref().map_or(LinkHome::Made(2), |home| LinkHome::Standing(addr(home)));
        let number = |at: usize| landing.links[..=at].iter().filter(|link| link.home == landing.links[at].home).count() as u64;
        let of = |address: &str| unit_span(&addr(address));
        let types: Vec<Span> = landing.links.iter().map(|link| of(match link.is {
            LinkIs::LeadsToLinks => frames::T_READ_WITH,
            LinkIs::Piece(_) => T_PIECE,
            LinkIs::State => T_SNAPSHOT,
            LinkIs::SealedFor => frames::T_SEALED_FOR,
        })).collect();
        let spans: Vec<Vec<Span>> = landing.links.iter().map(|link| link.to.iter().map(|name| of(if let Names::Address(address) = name { address } else { &landing.tree })).collect()).collect();
        let own = unit_span(&tree);
        let end = |at: usize, index: usize, name: &Names| match name {
            Names::Address(_) => LandedEnd::Span(&spans[at][index]),
            Names::Version(version) => LandedEnd::NextVersion(addr(&landing.versions[*version].file)),
            Names::Link(other) => LandedEnd::Link { home: home(&landing.links[*other]), number: number(*other) },
            Names::Links => LandedEnd::Document(2),
        };
        let links = landing.links.iter().enumerate().map(|(at, link)| LandedLink {
            home: home(link),
            ty: vec![LandedEnd::Span(&types[at])],
            from: match link.is {
                LinkIs::LeadsToLinks => vec![LandedEnd::Span(&own)],
                LinkIs::Piece(_) => Vec::new(),
                _ => vec![LandedEnd::Words { document: 1, ordinal: 1, width: 1 }],
            },
            to: link.to.iter().enumerate().map(|(index, name)| end(at, index, name)).collect(),
            replaces: (link.is == LinkIs::State).then(|| addr(&landing.base)),
        });
        let bases: Vec<_> = landing.versions.iter().map(|one| addr(&one.base)).collect();
        let starts: Vec<Vec<_>> = landing.versions.iter().map(|one| one.pieces.iter().map(|run| addr(&format!("{}.{}", run.chain, run.first))).collect()).collect();
        let versions = landing.versions.iter().enumerate().map(|(at, one)| {
            let mut next = 0;
            let mut pieces = Vec::new();
            let file = planned.standing.rests.files.iter().find(|file| file.file == one.file).unwrap();
            // Words that were first written in this very file are signed by their values.
            let own = |run: &StoredIspan| -> Vec<&[u8]> {
                let (mut from, mut all) = (0, Vec::new());
                for stood in file.stood.iter().flatten() {
                    all.extend((0..stood.width).filter(|into| stood.chain == run.chain && (run.first..run.reach()).contains(&(stood.first + into))).map(|into| &file.before.bytes[from + into as usize..][..1]));
                    from += stood.width as usize;
                }
                all
            };
            for cut in &one.stretches {
                for (run, start) in one.pieces.iter().zip(&starts[at]).skip(next).take(cut.count) {
                    if run.document().as_ref() == Some(&one.file) {
                        pieces.extend(own(run).into_iter().map(ShotSegmentPiece::Value));
                    } else {
                        pieces.push(ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(run.width).unwrap() });
                    }
                }
                next += cut.count;
                pieces.push(ShotSegmentPiece::Stretch { start: cut.start, width: cut.width });
            }
            NextVersion { file: addr(&one.file), base: ShotBase { member: &bases[at], extent: one.extent }, pieces }
        });
        let mut documents = vec![MadeDocument { first_version: Some(vec![ShotSegmentPiece::Value(&landing.statement)]) }];
        documents.extend(landing.document_of_links.is_none().then_some(MadeDocument { first_version: None }));
        let signed = Landing { tree: &tree, account: addr(&landing.owner), documents, versions: versions.collect(), links: links.collect() };
        let body = entry_body_land(&signed, usize::MAX).expect("the signed body");
        let made = address_of(&rig.signed(json!({"op": "land", "tree": landing.tree, "parts": parts}), &landing.tree, &body));

        // What the project holds now, for whatever comes next.
        let found = Trees::new(rig.board, None).current(&landing.tree).unwrap();
        assert_eq!(found.acted.snapshot, made);
        for file in &planned.standing.rests.files {
            let Some(skep_client::tree::names::Entry::File(now)) = found.state.names().at(&file.path) else { panic!("{}", file.path) };
            let held = self.case.files.held.get_mut(&file.path).unwrap();
            (held.version, held.text) = (now.version.clone().unwrap(), String::from_utf8(file.after.bytes.clone()).unwrap());
        }
        self.case.files.pieces.push((made.clone(), found.state.namers()[&made].clone()));
        self.case.files.last = Some(made.clone());
        made
    }

    /// Holds the state `made` to what `planned` said of it, as anybody reads both.
    #[track_caller]
    fn holds(&self, planned: &Planned, made: &str) {
        let (board, tree) = (self.case.files.rig.board, self.case.files.tree.as_str());
        let mut trees = Trees::new(board, None);
        let found = trees.at_address(made).unwrap();
        for (path, held) in &self.case.files.held {
            assert_eq!(trees.bytes(&found, path, 1 << 20).unwrap().bytes, held.text.as_bytes(), "{path}");
        }
        let signatures = Reader::new(board, None);
        let mut project = signatures.project(tree).unwrap();
        let paths: Vec<&str> = planned.standing.rests.files.iter().map(|file| file.path.as_str()).collect();
        for file in project.files(None, &paths).unwrap().files {
            assert!(matches!((&file.word, &file.held), (Word::Signed(_), Held::ByRecord(by)) if by.state == made), "{file:?}");
        }
        assert_eq!(project.whole(None).unwrap().answer, Compared::NothingUnsaid);
        assert!(matches!(project.seal(None).unwrap().answer, skep_client::verify::line::Seal::TheSame { seal, .. } if seal == planned.sealed.version));
    }
}

/// A change with a line put in, one moved and one quoted waits for its judge, and with their
/// yes would land. What is composed lands on the board as it is, makes the files that were
/// sealed and no other, and reads signed for anybody by the record that was told; and the next
/// change of the same file is held to that record.
#[test]
fn what_is_planned_lands_and_makes_what_was_sealed() {
    let mut bench = Bench::new();
    let seal = bench.case.seal.clone();
    let waits = bench.plan(&seal);
    assert_eq!(why(&waits), ["NoYes"]);
    assert!(waits.is_not_yet() && matches!(&waits.keeps_out[..], [KeepsOut::Cause(Cause::NoYes(who))] if *who == [bench.case.other.account.clone()]));
    assert!(waits.landing.is_some(), "what it would write is worked out all the same");

    bench.says_yes(&seal);
    let planned = bench.plan(&seal);
    assert_eq!(why(&planned), Vec::<String>::new());
    let landing = planned.landing.as_ref().unwrap();
    let (rests, record) = (&planned.standing.rests, &landing.record);
    assert_eq!(Record::of(&landing.statement).as_ref(), Ok(record), "the one reader takes it");
    let beneath = rests.record.as_ref().unwrap();
    assert_eq!((&record.base, record.base_statement, record.base_held), (&bench.case.files.now().to_string(), Some(sum(&beneath.statement)), BaseHeld::NothingKept));
    assert_eq!(record.read.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), bench.case.files.rig.digest_of(&seal));
    let file = &rests.files[0];
    assert_eq!(record.files.len(), 1);
    assert_eq!((&record.files[0].path[..], record.files[0].now.unwrap().sha256, record.files[0].now.unwrap().executable, record.files[0].beneath), (MAIN, sum(&file.after.bytes), false, Some(Beneath::NotLookedAt)));
    assert!(record.read_at <= bench.position() && record.per_file_cap == Some(1_048_576));
    assert!(landing.document_of_links.is_some() && landing.links.iter().all(|link| link.is != LinkIs::LeadsToLinks), "the person's own stands already");
    let version = &landing.versions[0];
    assert!(version.stretches.len() > 1 && version.stretches.iter().all(|cut| cut.width < version.extent), "as its change alone: {version:?}");

    let made = bench.lands(&planned);
    bench.holds(&planned, &made);
    let again = bench.plan(&seal);
    assert!(again.is_in_since().is_some_and(|since| since.state == made) && why(&again).is_empty() && !again.lands(), "{:?}", why(&again));

    let next = bench.case.whole_file(&bench.case.maker, MAIN, "all of it anew\n");
    bench.says_yes(&next);
    let planned = bench.plan(&next);
    assert_eq!(planned.landing.as_ref().unwrap().record.files[0].beneath, Some(Beneath::Recorded), "{:?}", why(&planned));
    let version = planned.landing.as_ref().unwrap().versions[0].clone();
    assert_eq!((version.stretches.len(), version.stretches[0].width), (1, version.extent), "one stretch over all of it, and no whole form");
    let made = bench.lands(&planned);
    bench.holds(&planned, &made);
}

/// What stands at an edge lands too: a file that is emptied and one that is filled from
/// nothing, words that only change places, two files in two folders at once, one of them in a
/// folder so wide that its names and its versions take several pieces each.
#[test]
fn what_stands_at_an_edge_lands_as_it_was_sealed() {
    let wide: Vec<String> = (0..70).map(|n| format!("wide/{n:02}.txt")).collect();
    let person = Rig::new();
    let [maker, judge] = [1, 2].map(|n| nth_agent_of(&person, 1, n, 790 + n, 90 + n as u8));
    let homes = [person.document(), judge.document(), judge.document()];
    let list = naming(&[&judge.account]);
    let mut all: Vec<(&str, &str, bool)> = vec![("docs/a.md", "one\ntwo\nthree\n", false), (PATH, "{}", false), (README, "", false)];
    all.extend(wide.iter().map(|path| (path.as_str(), "a\nb\n", false)));
    let files = Files::new(person, &all);
    let nobody = nth_agent_of(&files.rig, 1, 3, 793, 93);
    let case = Case { files, maker, judge: nobody, other: judge, homes, quoted: String::new(), record: Default::default(), seal: String::new() };
    let mut bench = Bench { case, store: TempDir::new().unwrap() };
    let seal = bench.case.whole_file(&bench.case.files.rig, PATH, &list);
    bench.person_says(&seal, Verdict::Accepted, &[]);
    bench.case.lands_at_once(&AtOnce::of(&seal, PATH, &list));

    let changes: [Vec<(&str, Vec<Part<'_>>)>; 4] = [
        vec![("docs/a.md", vec![Part::Kept(5, 4), Part::Kept(9, 6), Part::Kept(1, 4)]), ("wide/37.txt", vec![Part::New("x\n"), Part::Kept(3, 2)])],
        vec![("docs/a.md", vec![])],
        vec![(README, vec![Part::New("no longer empty")]), ("docs/a.md", vec![Part::New("back\n")])],
        vec![("wide/00.txt", vec![Part::Kept(1, 4), Part::Kept(1, 4)]), ("wide/69.txt", vec![Part::Kept(3, 2)])],
    ];
    for change in changes {
        let named: Vec<_> = change.iter().map(|(path, parts)| bench.case.files.changes(path, parts.clone())).collect();
        let seal = bench.case.maker.seals(None, bench.case.files.now(), &named);
        bench.says_yes(&seal);
        let planned = bench.plan(&seal);
        assert_eq!(why(&planned), Vec::<String>::new());
        let landing = planned.landing.as_ref().unwrap();
        let pieces = landing.links.iter().filter(|link| matches!(link.is, LinkIs::Piece(_))).count();
        println!("{} files: {pieces} pieces written again, of {}", landing.versions.len(), planned.standing.rests.pieces.len());
        let made = bench.lands(&planned);
        bench.holds(&planned, &made);
    }
}

/// One file lands again and again, each time as its change alone, past the number of versions
/// at which skep's own publications send a file whole: the 64th in a row and those behind it.
#[test]
fn a_file_lands_past_its_sixty_fourth_version_in_a_row() {
    let mut bench = Bench::new();
    for n in 0..62 {
        let text = format!("the {n}th text\n");
        let seal = bench.case.whole_file(&bench.case.maker, README, &text);
        bench.case.lands_at_once(&AtOnce::of(&seal, README, &text));
    }
    for n in 62..66 {
        let held = bench.case.files.held[README].text.len() as u64;
        let parts = if n % 2 == 0 { vec![Part::New("anew\n")] } else { vec![Part::Kept(1, held), Part::New("more\n")] };
        let seal = bench.case.maker.seals(None, bench.case.files.now(), &[bench.case.files.changes(README, parts)]);
        bench.says_yes(&seal);
        let planned = bench.plan(&seal);
        assert_eq!(why(&planned), Vec::<String>::new(), "{n}");
        let made = bench.lands(&planned);
        if n == 65 {
            bench.holds(&planned, &made);
        }
    }
    let version = &bench.case.files.held[README].version;
    assert!(version.rsplit_once('.').unwrap().1.parse::<u64>().unwrap() > 65, "{version}");
}

/// A no, an asking, a yes that nobody signed, one that was given to something else, and a list
/// that names nobody: "not yet", and whose word is awaited.
#[test]
fn not_yet_says_whose_word_is_awaited() {
    let bench = Bench::new();
    let (seal, home) = (bench.case.seal.clone(), bench.case.homes[2].clone());
    let yes = bench.says_yes(&seal);
    let other = bench.case.other.account.clone();
    let names = |planned: &Planned, expected: &[&str]| {
        assert_eq!(why(planned), expected);
        assert!(planned.is_not_yet() && !planned.lands());
    };
    let unsigned_yes = bench.over(&bench.case.lying(unsigned(bench.case.at(&yes))), &seal);
    names(&unsigned_yes, &["NoYes", "YesLacks"]);
    assert!(matches!(&unsigned_yes.keeps_out[1], KeepsOut::Cause(Cause::YesLacks { by, link, why }) if *by == other && *link == yes && why.contains("does not read signed")));
    assert_eq!(unsigned_yes.standing.turn, Turn::Judges(vec![other.clone()]));

    let asks = bench.case.other.judges(&home, &seal, Verdict::Asked, &[&yes]);
    names(&bench.plan(&seal), &["Asked", "NoYes"]);
    let no = bench.case.other.judges(&home, &seal, Verdict::Declined, &[&asks]);
    let declined = bench.plan(&seal);
    names(&declined, &["Declined", "NoYes"]);
    assert_eq!(declined.standing.turn, Turn::WhoDeclined(other.clone()));
    // A yes that nobody signed takes no no back.
    let again = bench.case.other.judges(&home, &seal, Verdict::Accepted, &[&no]);
    names(&bench.over(&bench.case.lying(unsigned(bench.case.at(&again))), &seal), &["Declined", "NoYes", "YesLacks"]);
    assert!(bench.plan(&seal).lands());
    // The person's no holds whoever said yes.
    let theirs = bench.person_says(&seal, Verdict::Declined, &[]);
    names(&bench.plan(&seal), &["Declined"]);
    bench.person_says(&seal, Verdict::Accepted, &[&theirs]);
    assert!(bench.plan(&seal).lands(), "their own yes takes that back, and is no judge's");

    // A yes to another seal's digest.
    let wrong = bench.case.another("a line\n");
    let why_words = bench.case.other.says_why(Some(&Rig::statement_of(&wrong, Verdict::Accepted, &"0".repeat(64))), "Good.");
    bench.case.other.names(&home, &[why_words], &[&wrong], type_of(Verdict::Accepted), None);
    names(&bench.plan(&wrong), &["NoYes", "YesLacks"]);
}

/// A project that nobody lands a list of judges in names nobody.
#[test]
fn a_list_that_no_landing_brought_lets_nobody_in() {
    let rig = Rig::new();
    let judge = nth_agent_of(&rig, 1, 1, 792, 92);
    let (home, text) = (judge.document(), naming(&[&judge.account]));
    let files = Files::new(rig, &[(MAIN, "aa\n", false), (PATH, &text, false)]);
    let seal = files.rig.seals(None, files.now(), &[files.changes(MAIN, vec![Part::New("bb\n")])]);
    judge.judges(&home, &seal, Verdict::Accepted, &[]);
    let (own, store) = (OwnSecrets::none(), TempDir::new().unwrap());
    let known = Known::in_store(store.path());
    let asked = Asked { board: files.rig.board, token: Some(&files.rig.token), account: Some(ACCOUNT), seal: &seal, own: &own, known: &known, commit: None };
    let planned = plan(&asked).unwrap();
    assert_eq!(why(&planned), ["NoJudge"]);
    assert!(planned.is_not_yet() && planned.standing.turn == Turn::Person(ACCOUNT.to_string()));
    // Another account is told whose act it is, and so is somebody with none.
    for (token, account) in [(Some(&judge.token), Some(judge.account.as_str())), (None, None)] {
        let Err(NoPlan::NotTheOwners(whose)) = plan(&Asked { token, account, ..asked }) else { panic!("{account:?}") };
        assert_eq!((&whose.owner[..], &whose.maker[..], &whose.tree), (ACCOUNT, ACCOUNT, &files.tree));
    }
}

/// A newer seal, another state, a version that no state names, a mode that is altered, a link
/// that counts, a secret, and what does not read signed: each is refused by its name, with a
/// judge's yes there.
#[test]
fn what_cannot_land_is_refused_by_its_name() {
    let mut bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (rig, state) = (&bench.case.files.rig, bench.case.files.now().to_string());
    let sealed_at = bench.case.at(&seal);
    for (at, side, word) in [(sealed_at, Side::Change, "the seal"), (bench.case.at(&state), Side::State, "the snapshot")] {
        let planned = bench.over(&bench.case.lying(unsigned(at)), &seal);
        let found = planned.keeps_out.iter().find_map(|one| if let KeepsOut::Cause(Cause::NotSigned { side: own, things }) = one { (*own == side).then_some(things) } else { None });
        assert!(found.is_some_and(|things| things.iter().any(|thing| thing.said.starts_with(word))), "{word}: {:?}", why(&planned));
        assert!(planned.landing.is_none() && !planned.lands(), "{word}");
    }

    // A test that the altered lines are what it checks.
    let held = &bench.case.files.held[MAIN];
    let links = |home: &str, to: StoredIspan, ty: &str| {
        let from = rig.says_why(None, "It tests that.");
        let end = |words: &StoredIspan| frames::spans_end(&[frames::end_span(&format!("{}.{}", words.chain, words.first), words.width)]);
        let kind = [unit_span(&addr(ty))];
        let (from_span, to_span) = ([stored(&from)], [stored(&to)]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from_span), to: EntrySlot(&to_span), ty: EntrySlot(&kind) });
        address_of(&rig.signed(frames::make_link_ends(home, end(&from), end(&to), ty, None), home, &body))
    };
    let home = bench.case.homes[0].clone();
    // What an issue is about, and a test of another line, are none of them.
    links(&home, words(&held.file, 4, 3), frames::T_CONCERNS);
    links(&home, words(&held.file, 1, 1), "1.1.0.1.0.1.0.3.5");
    assert!(bench.plan(&seal).lands());
    let link = links(&home, words(&held.file, 4, 3), T_TESTS);
    let planned = bench.plan(&seal);
    assert_eq!(why(&planned), ["CountsOn"]);
    assert!(matches!(&planned.keeps_out[0], KeepsOut::Cause(Cause::CountsOn(links)) if links.len() == 1 && links[0].link == link && links[0].path == MAIN));
    let unknown = links(&home, words(&held.file, 5, 1), "1.1.0.1.0.1.0.3.63.9");
    assert!(matches!(&bench.plan(&seal).keeps_out[..], [KeepsOut::Cause(Cause::CountsOn(links))] if links.iter().map(|one| &one.link).collect::<Vec<_>>() == [&link, &unknown]), "a kind that is not known is named");
    let (script, untouched) = (bench.case.another("a line\n"), "the link is on another file");
    bench.says_yes(&script);
    assert!(bench.plan(&script).lands(), "{untouched}");

    for (nothing, files) in [(bench.case.maker.seals(None, &state, &[]), 0), (bench.case.maker.seals(None, &state, &[bench.case.files.changes(SCRIPT, vec![Part::Kept(1, 10)])]), 1)] {
        bench.says_yes(&nothing);
        let planned = bench.plan(&nothing);
        assert!(why(&planned) == ["NotTakenIn"] && matches!(&planned.keeps_out[0], KeepsOut::Cause(Cause::NotTakenIn(all)) if all.len() == files), "a change that changes nothing: {:?}", why(&planned));
    }
    let may_run = {
        let change = crate::tree::by_hand::Changes { executable: false, ..bench.case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New("a line\n")]) };
        bench.case.maker.seals(None, &state, &[change])
    };
    bench.says_yes(&may_run);
    let planned = bench.plan(&may_run);
    assert_eq!(why(&planned), ["NotTakenIn"]);
    assert!(planned.is_not_yet() && planned.landing.is_none());

    // Each half by itself is none, and the file has both: the one is the maker's, and the
    // other stands in a page that it quotes.
    let (half, rest) = ("ghp_a1B2c3D4e5F6g7H8i9", "J0k1L2m3N4o5P6q7R8\n");
    let token = format!("{half}{}", rest.trim_end());
    let page = bench.case.other.says_why(None, rest);
    let first = format!("{}.{}", page.chain, page.first);
    let secret = bench.case.maker.seals(None, &state, &[bench.case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New(half), Part::Quoted(first, rest.len() as u64)])]);
    let the_maker = Turn::Maker(bench.case.maker.account.clone());
    let planned = bench.plan(&secret);
    assert_eq!((why(&planned), &planned.standing.turn), (vec!["NoYes".to_string(), "Secret".to_string()], &the_maker), "no judge comes before who hands it in again");
    bench.says_yes(&secret);
    let planned = bench.plan(&secret);
    assert_eq!(why(&planned), ["Secret"]);
    assert_eq!(planned.standing.turn, the_maker);
    assert!(!planned.is_not_yet() && !format!("{:?}", planned.keeps_out).contains(&token) && matches!(&planned.keeps_out[0], KeepsOut::Secret(stopped) if stopped.matches[0].place.to_string() == format!("{SCRIPT}, line 2")));

    let newer = bench.case.maker.seals(Some((&script, bench.case.maker.places(&script))), &state, &[bench.case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New("another\n")])]);
    let planned = bench.plan(&script);
    assert!(why(&planned) == ["Newer"] && !planned.is_not_yet());
    bench.says_yes(&newer);
    let stray = bench.case.files.held[SCRIPT].clone();
    let stray = rig.version(&stray.file, Some((&stray.version, 10)), None, &[Run::New { atom: None, text: "stray\n" }]);
    let planned = bench.plan(&newer);
    assert!(why(&planned) == ["Versions"] && !planned.is_not_yet());
    assert!(matches!(&planned.keeps_out[0], KeepsOut::Cause(Cause::Versions(files)) if files.iter().map(|one| (one.path.as_str(), &one.version, one.time.is_some())).collect::<Vec<_>>() == [(SCRIPT, &stray, true)]));

    let later = bench.case.files.state(statement::ACT_COMMIT, &[]);
    let planned = bench.plan(&seal);
    assert!(why(&planned).contains(&"Moved".to_string()) && !planned.is_not_yet() && planned.landing.is_none(), "{:?}", why(&planned));
    assert!(matches!(planned.keeps_out.iter().find(|one| matches!(one, KeepsOut::Cause(Cause::Moved { .. }))), Some(KeepsOut::Cause(Cause::Moved { state, is_later: true })) if *state == later));

    // A record that names a branch: the project follows it.
    let record = bench.case.files.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_COMMIT, statement::REF: "refs/heads/main"}), "");
    bench.case.files.writes(&record);
    let over_it = bench.case.whole_file(&bench.case.maker, "docs/a.md", "b\n");
    bench.says_yes(&over_it);
    let planned = bench.plan(&over_it);
    assert!(why(&planned) == ["Follows"] && planned.is_not_yet(), "{:?}", why(&planned));
}

/// A landing's record goes on from the one beneath. Where that holds a member that this build
/// does not know, an import's or a landing's, nothing lands over it, and the member is named with
/// the build that wrote it.
#[test]
fn a_record_beneath_that_says_more_than_this_build_knows_is_named() {
    let mut bench = Bench::new();
    for act in [statement::ACT_COMMIT, statement::ACT_LANDING] {
        let record = bench.case.files.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act, "novelty": 1, statement::BY: "skep 9.9.9"}), "");
        bench.case.files.writes(&record);
        let seal = bench.case.whole_file(&bench.case.maker, MAIN, act);
        bench.says_yes(&seal);
        let planned = bench.plan(&seal);
        let named = planned.keeps_out.iter().find_map(|one| if let KeepsOut::NotKnownBeneath { members, by } = one { Some((members.clone(), by.clone())) } else { None });
        assert_eq!(named, Some((vec!["novelty".to_string()], Some("skep 9.9.9".to_string()))), "{act}: {:?}", why(&planned));
        assert!(planned.landing.is_none() && !planned.lands(), "{act}");
    }
}

/// The project's first landing has a record in no spelling that counts: no record holds a text
/// then, and that is given as why the text beneath a file is held to less.
#[test]
fn older_records_that_do_not_hold_together_are_told_as_why() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let planned = bench.plan(&seal);
    assert!(planned.lands() && planned.older_records.as_ref().is_some_and(|said| said.starts_with("The record of ") && said.contains("does not hold")), "{:?}", planned.older_records);
    assert_eq!(planned.landing.unwrap().record.files[0].beneath, Some(Beneath::NotLookedAt));
}

/// A seal that names a link, or that brings a file in or takes one out, is of a form that this
/// build does not know: it is told by what was met, and nothing of it lands.
#[test]
fn a_seal_that_says_more_than_this_build_knows_is_named_by_that() {
    let bench = Bench::new();
    let (maker, board) = (&bench.case.maker, bench.case.files.rig.board);
    let file = bench.case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New("a line\n")]);
    let (statement, page) = maker.page_of(bench.case.files.now(), &[file]);
    for more in [format!("\"links\":[{{\"make\":\"{T_ACCEPTED}\"}}]"), "\"brings_in\":[{\"path\":\"new.txt\"}]".to_string(), "\"takes_out\":[\"docs/a.md\"]".to_string()] {
        let says = statement.replace("\"ran\":", &format!("{more},\"ran\":"));
        let seal = maker.version(&maker.document(), None, None, &[Run::New { atom: Some(&says), text: &page }]);
        let (own, known) = (OwnSecrets::none(), bench.known());
        let Err(NoPlan::NoSeal(at)) = plan(&bench.asks(board, &seal, &own, &known)) else { panic!("{more}") };
        let name = more.split('"').nth(1).unwrap();
        assert!(matches!(&*at, At::NotKnown { version, met } if *version == seal && met.to_string().contains(&format!("a member `{name}`"))), "{at:?}");
    }
}

/// A list that counts and that lists a file for the person keeps every change out but one of
/// that list, also with the person's yes that another program wrote; and that one lands, and
/// takes the list away.
#[test]
fn where_files_wait_for_the_person_the_list_alone_lands() {
    let mut bench = Bench::with(&|other| Judges { judges: vec![other.to_string()], person_folders: vec!["docs".to_string()], person_files: Vec::<PersonFile>::new(), ..Judges::default() }.text());
    let listed = bench.case.whole_file(&bench.case.maker, "docs/a.md", "b\n");
    let planned = bench.plan(&listed);
    assert_eq!((why(&planned), &planned.standing.turn), (["NoYes", "NoYesOfThePerson", "ListsFiles"].map(String::from).to_vec(), &Turn::Person(ACCOUNT.to_string())), "no word of a judge is taken");
    bench.says_yes(&listed);
    assert_eq!(why(&bench.plan(&listed)), ["NoYesOfThePerson", "ListsFiles"]);
    bench.person_says(&listed, Verdict::Accepted, &[]);
    assert_eq!(why(&bench.plan(&listed)), ["ListsFiles"]);
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let planned = bench.plan(&seal);
    assert!(why(&planned) == ["ListsFiles"] && planned.is_not_yet() && planned.standing.turn == Turn::Person(ACCOUNT.to_string()), "another file waits as well");
    assert!(matches!(bench.weighs(&seal), Err(NotJudged::Lists(files)) if files == ["docs/"]), "nor is a word taken on it");

    let only = naming(&[&bench.case.other.account]);
    let list = bench.case.whole_file(&bench.case.maker, PATH, &only);
    assert!(bench.weighs(&list).is_ok(), "on the list alone one is");
    bench.person_says(&list, Verdict::Accepted, &[]);
    let planned = bench.plan(&list);
    assert!(planned.lands() && planned.changes_the_judges(), "{:?}", why(&planned));
    let made = bench.lands(&planned);
    bench.holds(&planned, &made);
    let after = bench.case.whole_file(&bench.case.maker, "docs/a.md", "b\n");
    bench.says_yes(&after);
    assert!(bench.plan(&after).lands());
}

/// A change of the list alone waits for the person and for nobody else, and while it could land
/// it goes ahead of every other. It holds nothing up once it has landed, whatever they say of
/// it afterwards; nor while a newer seal of it stands, their yes is taken back or the project
/// has moved; and two such lists do not wait for each other.
#[test]
fn a_change_of_the_list_alone_goes_first_while_it_could_land() {
    let mut bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    assert!(bench.plan(&seal).lands());
    let both = naming(&[&bench.case.other.account, &bench.case.judge.account]);
    let list = bench.case.whole_file(&bench.case.maker, PATH, &both);
    bench.says_yes(&list);
    let planned = bench.plan(&list);
    assert!(matches!(&planned.keeps_out[..], [KeepsOut::Cause(Cause::NoYesOfThePerson { by, .. })] if by == ACCOUNT), "a judge's yes stands in nobody's place: {:?}", why(&planned));
    assert!(bench.plan(&seal).lands(), "it waits for nothing that the person did not say yes to");

    let yes = bench.person_says(&list, Verdict::Accepted, &[]);
    let first = bench.plan(&seal);
    assert!(matches!(&first.keeps_out[..], [KeepsOut::Cause(Cause::GoesFirst(goes))] if *goes == list) && first.is_not_yet(), "{:?}", why(&first));
    assert!(bench.plan(&list).lands());
    let no = bench.person_says(&list, Verdict::Declined, &[&yes]);
    assert!(bench.plan(&seal).lands(), "their yes is taken back");
    let again = bench.person_says(&list, Verdict::Accepted, &[&no]);
    assert_eq!(why(&bench.plan(&seal)), ["GoesFirst"]);

    // Another list, with their yes too, over the same state.
    let none = bench.case.whole_file(&bench.case.maker, PATH, &naming(&[]));
    bench.person_says(&none, Verdict::Accepted, &[]);
    assert!(bench.plan(&list).lands() && bench.plan(&none).lands(), "neither waits for the other");
    let newer = bench.case.maker.seals(Some((&none, bench.case.maker.places(&none))), bench.case.files.now(), &[bench.case.files.changes(PATH, vec![Part::New(&both)])]);
    let first = bench.plan(&seal);
    assert!(matches!(&first.keeps_out[..], [KeepsOut::Cause(Cause::GoesFirst(goes))] if *goes == list));
    let no = bench.person_says(&list, Verdict::Declined, &[&again]);
    assert!(bench.plan(&seal).lands(), "of {none}, which has their yes, a newer seal stands, {newer}");
    bench.person_says(&list, Verdict::Accepted, &[&no]);

    let planned = bench.plan(&list);
    let made = bench.lands(&planned);
    bench.holds(&planned, &made);
    let after = bench.case.seals(None);
    bench.says_yes(&after);
    assert!(bench.plan(&after).lands(), "one list has landed, and the others were left behind: {:?}", why(&bench.plan(&after)));
    let no = bench.person_says(&list, Verdict::Declined, &[]);
    bench.person_says(&list, Verdict::Accepted, &[&no]);
    // Who counts goes by what the person says of the list that landed, and it holds nothing up.
    assert!(!why(&bench.plan(&after)).contains(&"GoesFirst".to_string()));
}

/// What this machine last knew of the project, held to the board: the same is told in the
/// record, with the text beneath a file that was itself held; another state, and another text
/// for a version, land nothing.
#[test]
fn what_this_machine_knew_is_held_to() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (rig, own) = (&bench.case.files.rig, OwnSecrets::none());
    let chain: String = rig.board.board_term().unwrap().unwrap().chain.iter().map(|byte| format!("{byte:02x}")).collect();
    let found = Trees::new(rig.board, None).current(&bench.case.files.tree).unwrap();
    let statement = bench.plan(&seal).standing.rests.record.clone().unwrap().statement;
    let keeps = |name: &str, statement: &[u8], text: &dyn Fn(&str) -> Text| {
        let known = Known::in_store(&bench.store.path().join(name));
        known.keep(&Kept { held: true, ..Kept::of(&chain, &rig.board.dialed().to_string(), &found.state, Some(statement), text) }, None).expect("kept");
        plan(&bench.asks(rig.board, &seal, &own, &known)).unwrap()
    };
    let true_text = |path: &str| Text::Held(sum(bench.case.files.held[path].text.as_bytes()));
    let same = keeps("same", &statement, &true_text);
    assert!(same.lands() && same.known.as_ref().unwrap().verdict == Shown::Same, "{:?}", why(&same));
    let record = &same.landing.as_ref().unwrap().record;
    assert_eq!((record.base_held, record.files[0].beneath), (BaseHeld::Kept, Some(Beneath::Kept)));
    let served = keeps("served", &statement, &|path| if let Text::Held(hash) = true_text(path) { Text::Served(hash) } else { Text::NotHad });
    assert_eq!(served.landing.unwrap().record.files[0].beneath, Some(Beneath::NotLookedAt), "one that was only served holds nothing");
    let another = keeps("another", b"{}", &true_text);
    assert!(why(&another) == ["KnownOtherwise"] && another.is_not_yet() && another.standing.turn == Turn::Owner(ACCOUNT.to_string()));
    let false_text = keeps("text", &statement, &|_| Text::Held([7; 32]));
    assert!(matches!(&false_text.keeps_out[..], [KeepsOut::TextBeneath { path, held_to: HeldTo::ThisMachine }] if path == MAIN) && false_text.landing.is_none());
    let damaged = Known::in_store(&bench.store.path().join("same"));
    std::fs::write(damaged.path_of(&chain, &bench.case.files.tree), "{").unwrap();
    assert_eq!(why(&plan(&bench.asks(rig.board, &seal, &own, &damaged)).unwrap()), ["KnownNotRead"]);
}

/// A plan asks for nothing twice: each piece, each link and the words of the seal are read
/// once, and the same whoever asks as the one reading of signatures alone.
#[test]
fn a_plan_asks_for_nothing_twice() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let sent: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log = sent.clone();
    let board = bench.case.lying(Box::new(move |path, asked, _| log.lock().unwrap().push(format!("{path} {asked}"))));
    assert!(bench.over(&board, &seal).lands());
    let of_the_plan = std::mem::take(&mut *sent.lock().unwrap());
    let rests = Asks::new(&board, Some(&bench.case.files.rig.token)).about(&seal, bench.case.files.now()).unwrap();
    assert!(rests.is_signed());
    let alone = sent.lock().unwrap().clone();
    println!("a plan: {} requests; what it rests on alone: {}", of_the_plan.len(), alone.len());
    let mut counts: BTreeMap<&String, usize> = BTreeMap::new();
    of_the_plan.iter().for_each(|one| *counts.entry(one).or_default() += 1);
    let twice: Vec<(&&String, &usize)> = counts.iter().filter(|(_, count)| **count > 1).collect();
    assert!(twice.is_empty(), "{twice:#?}");
    let piece = bench.case.files.piece_of(&bench.case.files.held[MAIN].version).to_string();
    for about in [&piece, &seal] {
        let reads = |sent: &[String]| sent.iter().filter(|one| ["read_link", "retrieve_v", "retrieve_i", "image"].iter().any(|op| one.contains(&format!("\"op\":\"{op}\""))) && one.contains(&format!("\"{about}\""))).count();
        assert_eq!(reads(&of_the_plan), reads(&alone), "{about}");
    }
}
