//! A landing by skep's own act (`skep_client::landing::act`), on boards that are made for it:
//! each shape of a change, held byte by byte and address by address to what was sealed; what
//! comes between its two looks (`looks`); a board that foretells another thing than was sealed
//! (`foretold`); a run that is stopped, and answers that are lost (`stops`); and what is told of
//! a seal once it has landed, with what the machine keeps (`told`).

use std::sync::Mutex;

use skep_client::board::frames::{self as wire, T_READ_WITH};
use skep_client::change::standing::InProject;
use skep_client::landing::act::{first_look, land, Ended, Landed, Outcome};
use skep_client::tree::names::Entry;
use skep_client::sign::Signer;
use skep_identity::PublicKey;

use super::*;

mod foretold;
mod looks;
mod stops;
mod told;

/// What a door does with a request: it is given the request, its body, and what passes it on.
type Judge = Box<dyn Fn(&Request, &Value, &dyn Fn() -> Result<Response, DialError>) -> Result<Response, DialError> + Send + Sync>;

struct Door {
    inner: PlainHttp,
    judge: Judge,
}

impl Dialer for Door {
    fn exchange(&self, origin: &skep_client::origin::Origin, req: &Request) -> Result<Response, DialError> {
        let asked = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        (self.judge)(req, &asked, &|| self.inner.exchange(origin, req))
    }

    fn stream(&self, origin: &skep_client::origin::Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.inner.stream(origin, head, body, on_interim)
    }
}

/// The signer of a lander, which counts what it signs.
struct Counted<'s>(&'s HybridSigner, AtomicUsize);

impl Signer for Counted<'_> {
    fn public_key(&self) -> &PublicKey {
        Signer::public_key(self.0)
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Signer::sign(self.0, payload)
    }
}

/// An answer of the board, by its body.
fn says(answer: Value) -> Result<Response, DialError> {
    Ok(Response { status: 200, headers: Headers::default(), body: answer.to_string().into_bytes() })
}

fn rejects(op: &str, code: &str) -> Result<Response, DialError> {
    says(json!({"resp": "rejected", "op": op, "code": code, "disposition": "permanent"}))
}

/// Every request that went by a door, in order.
type Sent = Arc<Mutex<Vec<Value>>>;

/// Returns those of `sent` that name `op`.
fn of_the_op(sent: &Sent, op: &str) -> Vec<Value> {
    sent.lock().unwrap().iter().filter(|one| one["op"] == op).cloned().collect()
}

impl Bench {
    /// A board through a door that `judge` keeps, and what went by it.
    fn through(&self, judge: impl Fn(&Request, &Value, &dyn Fn() -> Result<Response, DialError>) -> Result<Response, DialError> + Send + Sync + 'static) -> (Board, Sent) {
        let sent: Sent = Arc::default();
        let log = sent.clone();
        let judge: Judge = Box::new(move |req, asked, on| {
            log.lock().unwrap().push(asked.clone());
            judge(req, asked, on)
        });
        (Board::new(origin_of(self.case.files.rig.port()), Door { inner: PlainHttp::patient(), judge }), sent)
    }

    /// Lands `seal` by way of `board`, what the machine knew standing in `known`: the run, and how
    /// many signatures it made.
    fn run_in(&self, board: &Board, seal: &str, known: &Known, between: impl FnOnce()) -> (Outcome, usize) {
        let own = OwnSecrets::none();
        let asked = self.asks(board, seal, &own, known);
        let first = first_look(&asked).unwrap_or_else(|no| panic!("{no:?}"));
        assert!(first.lands(), "the first look: {:?}", why(&first));
        between();
        let signer = Counted(&self.case.files.rig.signer, AtomicUsize::new(0));
        let outcome = land(&asked, &signer, first);
        (outcome, signer.1.load(Ordering::SeqCst))
    }

    fn acts(&self, seal: &str) -> Outcome {
        self.run_in(self.case.files.rig.board, seal, &self.known(), || ()).0
    }

    /// Lands `seal` by the act, and takes up what the project holds now.
    #[track_caller]
    fn goes_in(&mut self, seal: &str) -> Box<Landed> {
        let outcome = self.acts(seal);
        let Ended::Landed(landed) = outcome.ended else { panic!("{:?} {:?}", outcome.ended, why(&outcome.planned)) };
        self.takes_up(&outcome.planned, &landed.state);
        landed
    }

    /// Takes up the state `made`, by `planned`, for whatever comes next.
    fn takes_up(&mut self, planned: &Planned, made: &str) {
        let found = Trees::new(self.case.files.rig.board, None).current(&self.case.files.tree).unwrap();
        assert_eq!(found.acted.snapshot, made);
        for file in &planned.standing.rests.files {
            let Some(Entry::File(now)) = found.state.names().at(&file.path) else { panic!("{}", file.path) };
            let held = self.case.files.held.get_mut(&file.path).unwrap();
            (held.version, held.text) = (now.version.clone().unwrap(), String::from_utf8(file.after.bytes.clone()).unwrap());
        }
        self.case.files.pieces.push((made.to_string(), found.state.namers()[made].clone()));
        self.case.files.last = Some(made.to_string());
    }

    /// The address of each word of `version`, as somebody with no account is told them.
    fn addresses(&self, version: &str) -> Vec<String> {
        let board = self.case.files.rig.board;
        let count: u64 = sole(&read(board, None, &frames::doc_metadata(&[version])))["own_count"].as_str().unwrap().parse().unwrap();
        if count == 0 {
            return Vec::new();
        }
        let (mut all, mut from) = (Vec::new(), 1);
        while from <= count {
            let told = read(board, None, &frames::image(version, from, count - from + 1));
            for run in told["ispans"].as_array().unwrap() {
                let (chain, first) = run["i_start"].as_str().unwrap().rsplit_once('.').unwrap();
                let (first, width): (u64, u64) = (first.parse().unwrap(), run["width"].as_str().unwrap().parse().unwrap());
                all.extend((first..first + width).map(|n| format!("{chain}.{n}")));
            }
            from = all.len() as u64 + 1;
        }
        all
    }

    /// The documents of links that the project leads to for `account`.
    fn documents_of_links(&self, account: &str) -> Vec<String> {
        let rig = &self.case.files.rig;
        let told = read(rig.board, None, &wire::window_four(wire::Slot::Any, wire::Slot::Spans(&[wire::i_span(&self.case.files.tree, 1)]), wire::Slot::Any, wire::Slot::Spans(&[wire::i_span(T_READ_WITH, 1)]), None, 100));
        let all = told["window"]["batch"].as_array().unwrap_or_else(|| panic!("{told}"));
        all.iter().filter_map(|link| document_of(link.as_str()?)).filter(|home| account_of(home).as_deref() == Some(account)).collect()
    }
}

/// What a part of a changed file is made of, for the address that each of its words has to have.
fn addresses_of(parts: &[Part<'_>], before: &[String], seal: &str, first_new: u64) -> Vec<String> {
    let (edition, mut next) = (document_of(seal).unwrap(), first_new);
    let mut all = Vec::new();
    for part in parts {
        match part {
            Part::Kept(at, width) => all.extend_from_slice(&before[*at as usize - 1..(*at + *width) as usize - 1]),
            Part::New(text) => {
                all.extend((next..next + text.len() as u64).map(|n| format!("{edition}.0.1.{n}")));
                next += text.len() as u64;
            }
            Part::Quoted(address, width) => {
                let (chain, first) = address.rsplit_once('.').unwrap();
                let first: u64 = first.parse().unwrap();
                all.extend((first..first + width).map(|n| format!("{chain}.{n}")));
            }
        }
    }
    all
}

/// Each shape of a change lands by the act, one after the other in one project whose lander keeps
/// no links there yet: one line altered, lines taken out alone, a file emptied, one written anew
/// from its first word to its last, a passage moved, one quoted from another public page, and
/// eleven files at once. Each word has the address that it had, or the one that the seal gave it;
/// no other file is touched; all of it stands at one position; and the lander has one document of
/// links in the end.
#[test]
fn each_shape_of_a_change_lands_word_for_word_and_address_for_address() {
    let person = Rig::new();
    let [maker, judge, nobody] = [1, 2, 3].map(|n| nth_agent_of(&person, 1, n, 790 + n, 90 + n as u8));
    let homes = [person.document(), judge.document(), judge.document()];
    let list = naming(&[&judge.account]);
    let many: Vec<String> = (0..11).map(|n| format!("many/{n:02}.txt")).collect();
    let lines = "one\ntwo\nthree\nfour\nfive\n";
    let mut all: Vec<(&str, &str, bool)> = vec![("a.txt", lines, false), ("b.sh", "#!/bin/sh\necho\n", true), (PATH, "{}", false)];
    all.extend(many.iter().map(|path| (path.as_str(), "x\ny\n", false)));
    let files = Files::new(person, &all);
    let (quoted, _) = judge.file("words of a page\n");
    let case = Case { files, maker, judge: nobody, other: judge, homes, quoted: quoted.clone(), record: Default::default(), seal: String::new() };
    let mut bench = Bench { case, store: TempDir::new().unwrap() };
    assert_eq!(bench.documents_of_links(ACCOUNT), Vec::<String>::new());
    let seal = bench.case.whole_file(&bench.case.files.rig, PATH, &list);
    bench.person_says(&seal, Verdict::Accepted, &[]);
    bench.goes_in(&seal);
    assert_eq!(bench.documents_of_links(ACCOUNT).len(), 1, "the first landing makes it");

    let quote = || Part::Quoted(format!("{quoted}.0.1.1"), 16);
    let eleven: Vec<(&str, Vec<Part<'_>>)> = many.iter().map(|path| (path.as_str(), vec![Part::New("z\n"), Part::Kept(3, 2)])).collect();
    let changes: Vec<(&str, Vec<(&str, Vec<Part<'_>>)>)> = vec![
        ("one line", vec![("a.txt", vec![Part::Kept(1, 4), Part::New("2\n"), Part::Kept(9, 16)])]),
        ("lines go alone", vec![("a.txt", vec![Part::Kept(1, 4), Part::Kept(13, 10)])]),
        ("a passage is moved", vec![("a.txt", vec![Part::Kept(5, 5), Part::Kept(1, 4), Part::Kept(10, 5)])]),
        ("one is quoted", vec![("a.txt", vec![Part::Kept(1, 5), quote(), Part::Kept(6, 9)]), ("b.sh", vec![Part::Kept(1, 10), Part::New("true\n")])]),
        ("all of it anew", vec![("a.txt", vec![Part::New("nothing\nof what was\n")])]),
        ("it is emptied", vec![("a.txt", vec![])]),
        ("it is filled again", vec![("a.txt", vec![Part::New("back\n")])]),
        ("eleven at once", eleven),
    ];
    for (what, change) in changes {
        let before: BTreeMap<String, Vec<String>> = bench.case.files.held.iter().map(|(path, held)| (path.clone(), bench.addresses(&held.version))).collect();
        let named: Vec<_> = change.iter().map(|(path, parts)| bench.case.files.changes(path, parts.clone())).collect();
        let seal = bench.case.maker.seals(None, bench.case.files.now(), &named);
        bench.says_yes(&seal);
        let digest = bench.case.files.rig.digest_of(&seal);
        let outcome = bench.acts(&seal);
        let Ended::Landed(landed) = &outcome.ended else { panic!("{what}: {:?} {:?}", outcome.ended, why(&outcome.planned)) };
        assert!(landed.read_back.is_ok() && landed.kept.is_ok() && landed.since.as_ref().is_ok_and(|since| since.is_nothing()) && !landed.was_found, "{what}: {landed:?}");
        bench.takes_up(&outcome.planned, &landed.state);
        bench.holds(&outcome.planned, &landed.state);
        assert_eq!(outcome.planned.older_records, None, "{what}: each record holds");

        // Every word of every file by its address; the new ones stand behind the statement, the
        // title and the summary of the seal, file by file.
        let mut first_new = 13;
        for (path, held) in &bench.case.files.held {
            let parts = change.iter().find(|(own, _)| own == path).map(|(_, parts)| parts);
            let expected = match parts {
                Some(parts) => {
                    let own = addresses_of(parts, &before[path], &seal, first_new);
                    first_new += parts.iter().map(|part| if let Part::New(text) = part { text.len() as u64 } else { 0 }).sum::<u64>();
                    own
                }
                None => before[path].clone(),
            };
            assert_eq!(bench.addresses(&held.version), expected, "{what}: {path}");
        }

        // All of it at one position, and the record says what was read.
        let (board, at) = (bench.case.files.rig.board, landed.at.unwrap());
        let word = bench.case.files.rig.word(&landed.state);
        let Covers::Landing { landing, .. } = &signed(&word).covers else { panic!("{word:?}") };
        for version in &landing.versions {
            assert_eq!(sole(&read(board, None, &frames::doc_metadata(&[&version.version])))["at"], json!(at), "{what}: {}", version.version);
        }
        assert!(landing.links.iter().all(|link| bench.case.files.rig.link(&link.address).at == Some(at)), "{what}");
        assert_eq!(landing.sealed().map(|link| &*link.to[0].start).collect::<Vec<_>>(), [seal.as_str()]);
        let record = Record::of(landing.statement().unwrap()).unwrap();
        assert_eq!(record.read.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), digest);
        assert_eq!(outcome.staged.as_ref().map(|draft| account_of(draft).unwrap()).as_deref(), Some(ACCOUNT));
        assert!(matches!(&bench.plan(&seal).standing.is_in, InProject::Since(since) if since.state == landed.state && since.at == at && since.time.is_some()), "{what}");
    }
    assert_eq!(bench.documents_of_links(ACCOUNT).len(), 1, "and every later one uses it");
}

/// A change of more places than one list takes lands, its nearest places joined, and the words
/// between keep their addresses. And one file lands past its sixty-fourth version in a row.
#[test]
fn more_places_than_one_list_takes_and_a_long_row_of_versions_land() {
    const LINES: u64 = 4_100;
    let mut bench = Bench::new();
    let text = "ab\n".repeat(LINES as usize);
    let seal = bench.case.whole_file(&bench.case.maker, README, &text);
    bench.says_yes(&seal);
    bench.goes_in(&seal);
    let before = bench.addresses(&bench.case.files.held[README].version);
    let parts: Vec<Part<'_>> = (0..LINES).flat_map(|n| [Part::New("X"), Part::Kept(2 + 3 * n, 2)]).collect();
    let seal = bench.case.maker.seals(None, bench.case.files.now(), &[bench.case.files.changes(README, parts.clone())]);
    bench.says_yes(&seal);
    let outcome = bench.acts(&seal);
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?} {:?}", outcome.ended, why(&outcome.planned)) };
    assert_eq!(outcome.planned.landing.as_ref().unwrap().versions[0].stretches.len(), 4_096, "as many as one list takes");
    bench.takes_up(&outcome.planned, &landed.state);
    assert_eq!(bench.case.files.held[README].text, "Xb\n".repeat(LINES as usize));
    assert_eq!(bench.addresses(&bench.case.files.held[README].version), addresses_of(&parts, &before, &seal, 13));

    for n in 0..60 {
        let text = format!("the {n}th text\n");
        let seal = bench.case.whole_file(&bench.case.maker, README, &text);
        bench.case.lands_at_once(&AtOnce::of(&seal, README, &text));
    }
    for n in 0..4 {
        let held = bench.case.files.held[README].text.len() as u64;
        let parts = if n % 2 == 0 { vec![Part::New("anew\n")] } else { vec![Part::Kept(1, held), Part::New("more\n")] };
        let seal = bench.case.maker.seals(None, bench.case.files.now(), &[bench.case.files.changes(README, parts)]);
        bench.says_yes(&seal);
        bench.goes_in(&seal);
    }
    let version = &bench.case.files.held[README].version;
    assert!(version.rsplit_once('.').unwrap().1.parse::<u64>().unwrap() > 65, "{version}");
}
