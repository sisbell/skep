use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::board::fake::{self, Fake};
use crate::dial::DialError;

const HERS: &str = "1.0.1";
const STAGING: &str = "1.0.1.0.69";
const CHANGE: &str = "1.0.1.0.70";
const DRAFT: &str = "1.0.1.0.71";
const PAGE: &str = "1.0.1.0.72";
const TREE: &str = "1.0.1.0.65";
const FILE: &str = "1.0.1.0.68";
const AGENTS: &str = "1.0.1.1.1.0.64";

/// A document as the scripted board has it.
#[derive(Clone, Default)]
struct Doc {
    published: bool,
    withheld: bool,
    base: Option<String>,
    source: Option<&'static str>,
    values: Vec<String>,
}

/// What a scripted board has: its documents, and its links by their address, each with
/// what it leads from, what it leads to and its type.
#[derive(Clone, Default)]
struct World {
    docs: BTreeMap<String, Doc>,
    links: Vec<(String, String, String, &'static str)>,
    /// The op of which each request is cut off.
    lost: Option<&'static str>,
    /// The most links that one search answers.
    most: Option<usize>,
    /// The drafts that bear the mark of a merge.
    merged: Vec<&'static str>,
    /// The words of the staging draft, where they are others than `hole`.
    words: Option<String>,
}

fn numbers(address: &str) -> Vec<u64> {
    address.split('.').map(|number| number.parse().unwrap()).collect()
}

/// Whether the span `asked` holds the address `at`, as the board reads a span: from its
/// start to where its width carries that.
fn holds(asked: &Value, at: &str) -> bool {
    let (start, width) = (numbers(asked["start"].as_str().unwrap()), numbers(asked["width"].as_str().unwrap()));
    let mut reach = start[..width.len()].to_vec();
    *reach.last_mut().unwrap() += width.last().unwrap();
    (start..reach).contains(&numbers(at))
}

impl World {
    /// Her project with one file, a change of it with its draft of that file, and a page
    /// that belongs to nothing.
    fn new() -> World {
        let title = format!(r#"{{"type":"works-on","schema":1,"state":"{TREE}.0.2.9","title":{{"address":"{STAGING}.0.1.1","width":5}}}}"#);
        let entry = format!(r#"{{"type":"file","file":"{FILE}","draft":"{DRAFT}","position":7}}"#);
        let mut world = World::default();
        world.docs.insert(STAGING.to_string(), Doc::default());
        world.docs.insert(CHANGE.to_string(), Doc { values: vec![title, entry], ..Doc::default() });
        world.docs.insert(DRAFT.to_string(), Doc { base: Some(format!("{FILE}.1")), ..Doc::default() });
        world.docs.insert(PAGE.to_string(), Doc::default());
        world.link(STAGING, STAGING, TREE, T_STAGES_FOR);
        world.link(STAGING, CHANGE, TREE, T_WORKS_ON);
        world.link(TREE, PAGE, FILE, T_PATH);
        world
    }

    fn link(&mut self, home: &str, from: &str, to: &str, ty: &'static str) {
        let n = self.links.iter().filter(|(at, ..)| at.starts_with(&format!("{home}.0.2."))).count() + 1;
        self.links.push((format!("{home}.0.2.{n}"), from.to_string(), to.to_string(), ty));
    }

    fn answer(&self, frame: &Value) -> Value {
        match frame["op"].as_str().unwrap() {
            "doc_metadata" => {
                let entry = |doc: &Value| match self.docs.get(doc.as_str().unwrap()) {
                    None => json!({"code": "doc_not_registered", "disposition": "reorder"}),
                    Some(one) if one.withheld => json!({"code": "withheld", "disposition": "reorder", "site": {"addr": doc}}),
                    Some(one) => json!({"doc": doc, "published": one.published, "owner": account_of(doc.as_str().unwrap()), "base": one.base, "source": one.source, "source_copied": one.source.map(|_| "3"), "base_copied": one.base.as_ref().map(|_| "3"), "merge": self.merged.iter().any(|merged| doc == merged).then(|| json!({"at": 5, "head": one.base, "head_copied": "3", "sides": []})), "own_count": one.values.len().to_string()}),
                };
                json!({"resp": "doc_metadata", "as_of": 9, "docs": frame["docs"].as_array().unwrap().iter().map(entry).collect::<Vec<_>>()})
            }
            "find_links_ftt" => {
                let is_in = |slot: &str, at: &str| frame["q"][slot].as_array().is_none_or(|spans| spans.iter().any(|span| holds(span, at)));
                let found: Vec<&String> = self.links.iter().filter(|(at, from, to, ty)| is_in("home", home_of_link(at).unwrap()) && is_in("from", from) && is_in("to", to) && is_in("ty", ty)).map(|(at, ..)| at).collect();
                if self.most.is_some_and(|most| found.len() > most) {
                    return json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": "find_links_ftt"});
                }
                json!({"resp": "addrs", "as_of": 9, "addrs": found})
            }
            "read_link" => {
                let entry = |link: &Value| {
                    let (_, from, to, ty) = self.links.iter().find(|(at, ..)| link == at).unwrap();
                    json!({"at": 3, "link": {"slots": [frames::unit_span(from), frames::unit_span(to), frames::unit_span(ty)]}, "retracted_at": null})
                };
                json!({"resp": "link_value", "as_of": 9, "links": frame["links"].as_array().unwrap().iter().map(entry).collect::<Vec<_>>()})
            }
            "retrieve_v" => json!({"resp": "delivery", "as_of": 9, "items": self.docs[frame["specs"][0]["doc"].as_str().unwrap()].values.iter().map(|value| json!({"atom": value})).collect::<Vec<_>>()}),
            // Every word of such a draft was typed into the staging draft.
            "image" => json!({"resp": "ispans", "ispans": [{"i_start": format!("{STAGING}.0.1.40"), "width": frame["region"][0]["width"].as_str().unwrap().trim_start_matches("0.")}]}),
            "retrieve_i" => {
                let words = self.words.as_deref().unwrap_or("hole");
                json!({"resp": "i_delivery", "as_of": 9, "items": [{"start": frame["spans"][0]["start"], "width": words.len().to_string(), "value": {"content": words}}]})
            }
            op => panic!("the look sent an op this board does not answer: {op}"),
        }
    }

    fn board(self) -> Arc<Fake> {
        Fake::failing(move |req| {
            let frame = fake::frame(req);
            if frame["op"].as_str() == self.lost {
                return Err(DialError::Io("the line was cut".to_string()));
            }
            Ok(fake::json(200, self.answer(&frame)))
        })
    }
}

fn a(text: &str) -> Address {
    parse_address(text).unwrap()
}

/// What `who` is answered who would publish `draft`, which quotes the first four
/// positions of `origin` where one is given; and how many requests it took.
fn asked(world: World, who: &str, draft: &str, origin: Option<&str>) -> (Result<(), Fault>, usize) {
    let fake = world.board();
    let (board, token) = (fake::board(&fake), Token::parse(&"9f".repeat(16)).unwrap());
    let door = Door::new(&board, &token);
    let passages: Vec<Passage> = origin.iter().map(|origin| Passage { origin: a(origin), first: 1, at: 6, width: 4 }).collect();
    let answer = refuse(&door, who, &OwnSecrets::none(), Goes { into: &a(draft), onto: None, drafts: &[a(draft)], passages: &passages, links: &[] });
    let took = fake.sent.lock().unwrap().len();
    (answer, took)
}

fn kept(world: World, who: &str, draft: &str, origin: Option<&str>) -> KeptIn {
    match asked(world, who, draft, origin).0 {
        Err(Fault::OfAChange(kept)) => *kept,
        other => panic!("{draft}, quoting {origin:?}: {other:?}"),
    }
}

/// Each document of a change is known for what it is, by itself and where a page quotes
/// it, and the refusal says where the passage stands and nothing that is not so.
#[test]
fn each_document_of_a_change_is_known_for_what_it_is() {
    let project = || TREE.to_string();
    let file = Of::File { file: FILE.to_string(), change: CHANGE.to_string(), project: project(), copied_from: None, left_by_a_move: false, taken_out: false };
    for (document, of) in [(STAGING, Of::Staging { projects: vec![project()] }), (CHANGE, Of::Change { project: project() }), (DRAFT, file)] {
        let itself = kept(World::new(), HERS, document, None);
        assert_eq!((itself.document.to_string(), &itself.of, &itself.quoted, &itself.owner), (document.to_string(), &of, &None, &None));
        let said = itself.to_string();
        assert!(said.starts_with(&format!("Nothing was published by this: {document} belongs to a change. It is ")) && said.contains("by `skep seal -m <summary> --change "), "{said}");
        let quoted = kept(World::new(), HERS, PAGE, Some(document));
        assert_eq!((quoted.document.to_string(), &quoted.of), (document.to_string(), &of));
        assert_eq!(quoted.quoted, Some(Quoted { draft: a(PAGE), places: vec![(6, 4)], words: Some("hole".to_string()) }));
        let said = quoted.to_string();
        assert!(said.contains("positions 6 to 9 of it (“hole”)") && said.contains(&format!("Take the passage out of {PAGE}")), "{said}");
        assert!(!said.contains("not public"), "whether the words are public is not said: {said}");
    }
}

/// What a change had edited in a file that it takes out is kept in as it was before, by
/// itself and where a page quotes it: it was never handed in. So it is beside a file that the
/// change brings in.
#[test]
fn what_was_edited_in_a_file_that_goes_is_kept_in() {
    let mut world = World::new();
    let values = &mut world.docs.get_mut(CHANGE).unwrap().values;
    values[0] = values[0].replacen(r#""schema":1"#, r#""schema":4"#, 1);
    values[1] = format!(r#"{{"type":"removed","file":"{FILE}","path":"a.txt","draft":"{DRAFT}"}}"#);
    values.push(r#"{"type":"added","path":"b.txt","draft":"1.0.1.0.79","position":8,"imported":[]}"#.to_string());
    let of = Of::File { file: FILE.to_string(), change: CHANGE.to_string(), project: TREE.to_string(), copied_from: None, left_by_a_move: false, taken_out: true };
    for refused in [kept(world.clone(), HERS, DRAFT, None), kept(world, HERS, PAGE, Some(DRAFT))] {
        assert_eq!((&refused.of, refused.document.to_string()), (&of, DRAFT.to_string()), "{refused}");
    }
}

/// A copy that was staged from a change's draft of a file shows the file as the change has
/// it, and is kept in as that draft is, also at a second hand; one staged from the file
/// itself goes out, and so does a page that quotes what was typed into the copy.
#[test]
fn a_copy_of_a_changes_draft_is_kept_in_as_the_draft_is() {
    let (copy, second, by_hand) = ("1.0.1.0.75", "1.0.1.0.76", "1.0.1.0.77");
    let mut world = World::new();
    for (draft, source) in [(copy, Some(DRAFT)), (second, Some(copy)), (by_hand, None)] {
        world.docs.insert(draft.to_string(), Doc { base: Some(format!("{FILE}.1")), source, ..Doc::default() });
    }
    for draft in [copy, second] {
        let refused = kept(world.clone(), HERS, draft, None);
        assert_eq!(refused.of, Of::File { file: FILE.to_string(), change: CHANGE.to_string(), project: TREE.to_string(), copied_from: Some(DRAFT.to_string()), left_by_a_move: false, taken_out: false }, "{draft}");
        assert!(refused.to_string().contains(&format!("a copy of {DRAFT}")) && refused.to_string().contains(&format!("staged from {FILE} itself")), "{refused}");
    }
    assert_eq!(asked(world.clone(), HERS, by_hand, None).0, Ok(()));
    assert_eq!(asked(world, HERS, PAGE, Some(copy)).0, Ok(()));
}

/// The draft that a move replaced is guarded by what the board says that the one in its
/// place was made from, and so is the one that the way back left, by its other base: also
/// where a page quotes a word that was typed there. A copy by hand of either is a copy.
#[test]
fn a_draft_that_a_move_left_behind_is_kept_in_and_is_no_part_of_the_change() {
    let (older, newer, copy, by_hand) = ("1.0.1.0.75", "1.0.1.0.76", "1.0.1.0.77", "1.0.1.0.78");
    let of = |copied_from: &str, left_by_a_move| Of::File { file: FILE.to_string(), change: CHANGE.to_string(), project: TREE.to_string(), copied_from: Some(copied_from.to_string()), left_by_a_move, taken_out: false };
    // The change has DRAFT: it was made from the older one, and the newer from it.
    let mut world = World::new();
    let base = |n: u64| Some(format!("{FILE}.{n}"));
    for (draft, base, source) in [(older, base(1), None), (DRAFT, base(2), Some(older)), (newer, base(3), Some(DRAFT)), (copy, base(1), Some(older)), (by_hand, base(2), None)] {
        world.docs.insert(draft.to_string(), Doc { base, source, ..Doc::default() });
    }
    for draft in [older, newer] {
        for refused in [kept(world.clone(), HERS, draft, None), kept(world.clone(), HERS, PAGE, Some(draft))] {
            assert_eq!(refused.of, of(DRAFT, true), "{draft}");
            assert!(refused.to_string().contains("It is no part of the change now") && refused.to_string().contains(&format!("is in {DRAFT} now")), "{refused}");
        }
    }
    // A copy by hand that took a merge has another base too, and is one all the same.
    world.docs.get_mut(newer).unwrap().source = None;
    world.docs.insert("1.0.1.0.79".to_string(), Doc { base: base(3), source: Some(DRAFT), ..Doc::default() });
    world.merged = vec!["1.0.1.0.79"];
    assert_eq!(kept(world.clone(), HERS, "1.0.1.0.79", None).of, of(DRAFT, false));
    assert_eq!(asked(world.clone(), HERS, PAGE, Some("1.0.1.0.79")).0, Ok(()));
    assert_eq!(kept(world.clone(), HERS, copy, None).of, of(DRAFT, false));
    assert_eq!(asked(world.clone(), HERS, PAGE, Some(copy)).0, Ok(()));
    assert_eq!(asked(world, HERS, by_hand, None).0, Ok(()));
}

/// The first words of a passage are shown, and where the check for secrets stops anything
/// in it none are: it is told by its place alone.
#[test]
fn a_quoted_passage_shows_its_first_words_and_never_a_secret() {
    let shown = |words: &str| kept(World { words: Some(words.to_string()), ..World::new() }, HERS, PAGE, Some(STAGING));
    let long = "a door that nobody has closed since the day before yesterday, and another behind it";
    assert_eq!(shown(long).quoted.unwrap().words.as_deref(), Some("a door that nobody has closed since the day before yesterday …"));
    // Made here, so that no file holds what reads as a token.
    let token = format!("ghp{}{}", '_', "q7Zk2Vw9RtB4xLm8NcY3sHd6JfP1gKa5TeUo");
    let refused = shown(&format!("a key: {token}"));
    assert_eq!(refused.quoted.as_ref().unwrap().words, None);
    assert!(!refused.to_string().contains("ghp_") && refused.to_string().contains("positions 6 to 9 of it, and"), "{refused}");
}

/// A second staging draft is known as the first is, and so is one whose own link was
/// taken back while a change keeps to it; with neither link it is a draft like another.
#[test]
fn a_staging_draft_is_known_by_either_link_that_stands_in_it() {
    let mut world = World::new();
    world.link(PAGE, PAGE, TREE, T_STAGES_FOR);
    assert!(matches!(kept(world, HERS, PAGE, None).of, Of::Staging { .. }), "a second");
    let mut world = World::new();
    world.links.remove(0);
    assert!(matches!(kept(world.clone(), HERS, STAGING, None).of, Of::Staging { .. }), "a change keeps to it");
    world.links.remove(0);
    assert_eq!(asked(world, HERS, STAGING, None).0, Ok(()));
}

/// Only what stands in the owner's own private documents marks a draft
/// (CHANGE-SETS-1363): a link of another account's, an agent's beneath her or a
/// stranger's, marks nothing, and neither does one of hers in a published document.
/// Where others wrote so many that the board lists none of them, her own are found
/// still, and a page of hers goes out.
#[test]
fn only_the_owners_own_private_documents_mark_a_draft() {
    for home in ["1.0.1.1.1.0.64", "1.0.2.0.64"] {
        for ty in [T_STAGES_FOR, T_WORKS_ON] {
            let mut world = World::new();
            for _ in 0..9 {
                world.link(home, PAGE, TREE, ty);
            }
            assert_eq!(asked(world.clone(), HERS, PAGE, None).0, Ok(()), "{home}, {ty}");
            // The nine and her own two are more than one search answers.
            world.most = Some(4);
            assert_eq!(asked(world.clone(), HERS, PAGE, None).0, Ok(()), "{home}, {ty}, too many");
            assert!(matches!(kept(world, HERS, STAGING, None).of, Of::Staging { .. }), "{home}, {ty}, too many");
        }
    }
    let mut world = World::new();
    world.docs.insert("1.0.1.0.80".to_string(), Doc { published: true, ..Doc::default() });
    world.link("1.0.1.0.80", PAGE, TREE, T_WORKS_ON);
    assert_eq!(asked(world, HERS, PAGE, None).0, Ok(()), "homed in a published document");
}

/// A passage of another account's draft is asked about where the publisher may read that
/// draft, and the refusal says whose it is; of one that they may not read nothing is
/// said, and it goes out as a window does.
#[test]
fn a_passage_of_anothers_staging_draft_is_kept_in_where_it_can_be_read() {
    let mut world = World::new();
    world.docs.insert(AGENTS.to_string(), Doc::default());
    world.link(AGENTS, AGENTS, TREE, T_STAGES_FOR);
    let refused = kept(world.clone(), HERS, PAGE, Some(AGENTS));
    assert_eq!((refused.owner.as_deref(), &refused.of), (Some("1.0.1.1.1"), &Of::Staging { projects: vec![TREE.to_string()] }));
    assert!(refused.to_string().contains("the account 1.0.1.1.1 keeps") && refused.to_string().contains("only when its maker, the account 1.0.1.1.1, hands the change in, and nobody else can") && !refused.to_string().contains("skep seal"), "{refused}");
    // The agent's page that quotes hers.
    world.docs.insert("1.0.1.1.1.0.66".to_string(), Doc::default());
    assert_eq!(kept(world.clone(), "1.0.1.1.1", "1.0.1.1.1.0.66", Some(STAGING)).owner.as_deref(), Some(HERS));
    world.docs.get_mut(AGENTS).unwrap().withheld = true;
    assert_eq!(asked(world, HERS, PAGE, Some(AGENTS)).0, Ok(()));
}

/// A look that failed says that it is not known, whichever of its requests is lost, and
/// nothing else (SP-14).
#[test]
fn a_look_that_fails_is_no_answer() {
    for lost in ["find_links_ftt", "read_link", "doc_metadata", "retrieve_v"] {
        for draft in [STAGING, DRAFT, PAGE] {
            let world = World { lost: Some(lost), ..World::new() };
            match asked(world, HERS, draft, None).0 {
                Err(fault @ Fault::ChangeNotKnown { .. }) => {
                    let said = fault.to_string();
                    assert!(said.contains(&format!("whether {draft} belongs to a change, or holds anything of one, is not known")) && said.contains("nothing was published by this"), "{said}");
                }
                // What a change's document says is asked of a draft of a file alone.
                Err(Fault::OfAChange(_)) => assert!(lost == "retrieve_v" && draft == STAGING, "{lost}, {draft}"),
                other => assert!(lost == "retrieve_v" && draft == PAGE, "{lost}, {draft}: {other:?}"),
            }
        }
    }
    // A board that is busy for a moment is asked again, and one that stays busy says nothing.
    let busy = Arc::new(AtomicUsize::new(0));
    for (times, known) in [(2, true), (100, false)] {
        busy.store(times, Ordering::SeqCst);
        let (left, world) = (Arc::clone(&busy), World::new());
        let fake = Fake::new(move |req| {
            if left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1)).is_ok() {
                return fake::json(503, json!({"error": "scan_busy", "detail": "retry shortly", "op": "find_links_ftt"}));
            }
            fake::json(200, world.answer(&fake::frame(req)))
        });
        let (board, token) = (fake::board(&fake), Token::parse(&"9f".repeat(16)).unwrap());
        let answer = refuse(&Door::new(&board, &token), HERS, &OwnSecrets::none(), Goes { into: &a(STAGING), onto: None, drafts: &[a(STAGING)], passages: &[], links: &[] });
        assert!(matches!(&answer, Err(Fault::OfAChange(_))) == known && matches!(&answer, Err(Fault::ChangeNotKnown { .. })) != known, "{times}: {answer:?}");
    }
}

/// A change that holds something this build does not know (CODE-ORGANIZATION-1128) keeps
/// in a draft that was made from a file of its project, and names itself there, at its
/// own document and at the words that it stages. A page, and a draft made from a page
/// that the project has not, go out.
#[test]
fn a_change_that_is_not_known_keeps_in_what_may_be_its_own_and_is_named() {
    let mut world = World::new();
    let values = &mut world.docs.get_mut(CHANGE).unwrap().values;
    values[0] = values[0].replacen(r#""schema":1,"#, r#""schema":1,"more":true,"#, 1);
    let unknown = [Unknown { change: CHANGE.to_string(), met: "it has a member `more`, at position 1".to_string() }];
    let by_hand = "1.0.1.0.75";
    world.docs.insert(by_hand.to_string(), Doc { base: Some(format!("{FILE}.1")), ..Doc::default() });
    world.docs.insert("1.0.1.0.76".to_string(), Doc { base: Some("1.0.1.0.77.1".to_string()), ..Doc::default() });
    for (document, of) in [(DRAFT, None), (by_hand, None), (CHANGE, Some(Of::Change { project: TREE.to_string() })), (STAGING, Some(Of::Staging { projects: vec![TREE.to_string()] }))] {
        let not_known = Of::NotKnown { change: CHANGE.to_string(), project: TREE.to_string() };
        let kept = kept(world.clone(), HERS, document, None);
        assert_eq!((&kept.of, &kept.unknown[..]), (&of.unwrap_or(not_known), &unknown[..]), "{document}");
        assert!(kept.to_string().contains(&format!("The change {CHANGE} holds something that this build of skep does not know")), "{kept}");
    }
    assert!(kept(world.clone(), HERS, DRAFT, None).to_string().contains(&format!("whether {DRAFT} belongs to a change is not known")));
    for page in [PAGE, "1.0.1.0.76"] {
        assert_eq!(asked(world.clone(), HERS, page, None).0, Ok(()), "{page}");
    }
    // The project has the file no more: the change's draft is known by its name there.
    world.links.retain(|(.., ty)| *ty != T_PATH);
    assert!(matches!(kept(world.clone(), HERS, DRAFT, None).of, Of::NotKnown { .. }));
    assert_eq!(asked(world, HERS, by_hand, None).0, Ok(()));
}

/// Whoever has begun no change is asked one request. With a change a page of theirs takes
/// six: the links, what they say, what the board says of the page and of the draft that the
/// change keeps to, and the change's document in two, which alone says whether a draft that
/// was made from no file is one of its new files.
#[test]
fn a_look_costs_whoever_has_no_change_one_request() {
    let mut world = World::new();
    let took = |world: World| asked(world, HERS, PAGE, None);
    assert_eq!(took(world.clone()), (Ok(()), 6));
    world.links.clear();
    assert_eq!(took(world), (Ok(()), 1));
}

/// A draft that quotes one document at thousands of places is asked about as one that
/// quotes it once.
#[test]
fn a_document_that_is_quoted_at_many_places_is_asked_about_once() {
    let mut world = World::new();
    world.docs.insert("1.0.2.0.64".to_string(), Doc::default());
    let fake = world.board();
    let (board, token, own) = (fake::board(&fake), Token::parse(&"9f".repeat(16)).unwrap(), OwnSecrets::none());
    let took = |places: u64| {
        fake.sent.lock().unwrap().clear();
        let passages: Vec<Passage> = (0..places).map(|k| Passage { origin: a("1.0.2.0.64"), first: 1 + 2 * k, at: 1 + 2 * k, width: 1 }).collect();
        let answer = refuse(&Door::new(&board, &token), HERS, &own, Goes { into: &a(PAGE), onto: None, drafts: &[a(PAGE)], passages: &passages, links: &[] });
        assert_eq!(answer, Ok(()));
        fake.sent.lock().unwrap().len()
    };
    assert_eq!(took(60_000), took(1));
}

/// A share that is refused names each file's draft by its path, spelled in the caller's
/// own act; and where they were not read it says so, and not that there are none.
#[test]
fn a_share_that_is_refused_names_each_files_own_draft() {
    let shared = |world: World| {
        let fake = world.board();
        no_share_of_a_change(&fake::board(&fake), &Token::parse(&"9f".repeat(16)).unwrap(), &a(STAGING))
    };
    let Err(NoShare::Refused(refused)) = shared(World::new()) else { panic!("a staging draft") };
    let Some([one]) = refused.drafts.as_deref() else { panic!("{refused:?}") };
    assert_eq!((one.change.as_str(), one.file.as_str(), one.draft.as_str()), (CHANGE, FILE, DRAFT));
    let said = refused.said(&|draft| format!("share --doc {draft}"));
    assert!(said.contains(&format!("in the change {CHANGE}: share --doc {DRAFT}")) && said.contains("but not the new words"), "{said}");
    let Err(NoShare::Refused(refused)) = shared(World { lost: Some("retrieve_v"), ..World::new() }) else { panic!("known all the same") };
    assert_eq!(refused.drafts, None);
    assert!(refused.to_string().contains("was not read now") && !refused.to_string().contains("None of these"), "{refused}");
    assert!(matches!(shared(World { lost: Some("find_links_ftt"), ..World::new() }), Err(NoShare::NotKnown { .. })));
}

/// Her world once the change was handed in on the page `EDITION`: the title's record, in
/// the draft that it was typed in. `named` says whether the change's document names it.
fn handed_in(named: bool) -> World {
    let mut world = World::new();
    world.docs.insert(EDITION.to_string(), Doc { published: true, ..Doc::default() });
    world.link(STAGING, &format!("{STAGING}.0.1.1"), &format!("{EDITION}.0.1.2"), T_CORRESPONDENCE);
    if named {
        let values = &mut world.docs.get_mut(CHANGE).unwrap().values;
        values[0] = values[0].replacen(r#""schema":1"#, r#""schema":2"#, 1).replacen("}}", &format!(r#"}},"edition":"{EDITION}"}}"#), 1);
    }
    world
}

const EDITION: &str = "1.0.1.0.79";
const OWN_PAGE: &str = "1.0.1.0.78";

/// No version is added by hand to a page on which a change was handed in
/// (CHANGE-SETS-1362), whether the change's document could name it or not. Nobody else's
/// link makes another page one, nor words that were once published by hand; and a copy by
/// another account is that account's.
#[test]
fn a_page_on_which_a_change_was_handed_in_gets_no_version_by_hand() {
    let asked = |world: World, who: &str, onto: &str| {
        let fake = world.board();
        let answer = no_version_by_hand(&fake::board(&fake), &Token::parse(&"9f".repeat(16)).unwrap(), who, &a(onto));
        let took = fake.sent.lock().unwrap().len();
        (answer, took)
    };
    for named in [true, false] {
        for onto in [EDITION.to_string(), format!("{EDITION}.1")] {
            let (answer, _) = asked(handed_in(named), HERS, &onto);
            let Err(Fault::OfAChange(kept)) = answer else { panic!("{named}, {onto}: {answer:?}") };
            assert_eq!(kept.of, Of::Edition { change: Some(CHANGE.to_string()) });
            assert!(kept.to_string().contains(&format!("`skep seal -m <summary> --change {CHANGE}`")), "{kept}");
        }
        assert_eq!(asked(handed_in(named), "1.0.2", EDITION), (Ok(()), 0), "a copy into another account");
        assert_eq!(asked(handed_in(named), HERS, OWN_PAGE), (Ok(()), 3), "another page of hers: the links, what they say, and the records");
    }
    let mut world = World::new();
    world.docs.insert(OWN_PAGE.to_string(), Doc { published: true, ..Doc::default() });
    world.link("1.0.2.0.64", OWN_PAGE, TREE, frames::T_FOR_TREE);
    world.link("1.0.2.0.64", &format!("{STAGING}.0.1.1"), &format!("{OWN_PAGE}.0.1.2"), T_CORRESPONDENCE);
    assert_eq!(asked(world.clone(), HERS, OWN_PAGE).0, Ok(()), "a stranger's links");
    world.link(STAGING, &format!("{STAGING}.0.1.90"), &format!("{OWN_PAGE}.0.1.2"), T_CORRESPONDENCE);
    assert_eq!(asked(world, HERS, OWN_PAGE).0, Ok(()), "no change's title");
    for lost in ["find_links_ftt", "read_link", "retrieve_v"] {
        let (answer, _) = asked(World { lost: Some(lost), ..handed_in(true) }, HERS, EDITION);
        assert!(matches!(answer, Err(Fault::ChangeNotKnown { .. })), "{lost}: {answer:?}");
    }
    let nothing_begun = World { links: Vec::new(), ..World::new() };
    assert_eq!(asked(nothing_begun, HERS, OWN_PAGE), (Ok(()), 1));
}

/// The document of a change is shared with nobody before the change is handed in
/// (CHANGE-SETS-1380), and like any draft after it; a file's own draft goes as before.
#[test]
fn the_document_of_a_change_is_shared_with_nobody_before_its_seal() {
    let shared = |world: World, document: &str| {
        let fake = world.board();
        no_share_of_a_change(&fake::board(&fake), &Token::parse(&"9f".repeat(16)).unwrap(), &a(document))
    };
    let Err(NoShare::Refused(refused)) = shared(World::new(), CHANGE) else { panic!("the document of a change") };
    let said = refused.said(&|draft| format!("share --doc {draft}"));
    assert!(refused.is_a_change && said.contains(&format!("by `skep seal -m <summary> --change {CHANGE}`")) && said.contains(&format!("share --doc {DRAFT}")), "{said}");
    assert_eq!(shared(World::new(), DRAFT), Ok(()));
    for named in [true, false] {
        assert_eq!(shared(handed_in(named), CHANGE), Ok(()), "{named}");
        assert!(matches!(shared(handed_in(named), STAGING), Err(NoShare::Refused(_))), "the words of other changes stand there");
    }
    assert!(matches!(shared(World { lost: Some("find_links_ftt"), ..World::new() }, CHANGE), Err(NoShare::NotKnown { .. })));
}

/// No public link leads to a private document of a change before its seal
/// (CHANGE-SETS-1011), by whoever can read it; one that is homed in private is let by, and
/// so is every link between other documents, for one request.
#[test]
fn no_public_link_leads_to_a_private_document_of_a_change() {
    let public = "1.0.1.0.1";
    let linked = |mut world: World, who: &str, home: &str, to: &[&str]| {
        world.docs.insert(public.to_string(), Doc { published: true, ..Doc::default() });
        world.docs.insert("1.0.1.1.1.0.1".to_string(), Doc { published: true, ..Doc::default() });
        let fake = world.board();
        let ends = LinkEnds { homes: vec![a(home)], documents: to.iter().map(|to| a(to)).collect(), places: Vec::new() };
        let answer = no_link_to(&fake::board(&fake), &Token::parse(&"9f".repeat(16)).unwrap(), who, &ends);
        let took = fake.sent.lock().unwrap().len();
        (answer, took)
    };
    for document in [STAGING, CHANGE, DRAFT] {
        for to in [document.to_string(), format!("{document}.0.1.1")] {
            for (who, home) in [(HERS, public), ("1.0.1.1.1", "1.0.1.1.1.0.1")] {
                let (answer, _) = linked(World::new(), who, home, &[public, &to]);
                let Err(Fault::OfAChange(kept)) = answer else { panic!("{who}, {to}: {answer:?}") };
                assert_eq!((kept.document.to_string().as_str(), kept.owner.is_some()), (document, who != HERS));
                assert!(kept.said_of_a_link().starts_with("No link was written: ") && kept.said_of_a_link().contains("skep seal") == (who == HERS), "{}", kept.said_of_a_link());
            }
        }
        assert_eq!(linked(World::new(), HERS, PAGE, &[document]), (Ok(()), 1), "homed in private");
        let after = linked(handed_in(false), HERS, public, &[document]).0;
        assert_eq!(after.is_err(), document == STAGING, "{document} after the seal: {after:?}");
    }
    assert_eq!(linked(World::new(), HERS, public, &[public, public]), (Ok(()), 1));
    assert_eq!(linked(World::new(), HERS, public, &[PAGE]).0, Ok(()), "a draft of no change");
    assert!(matches!(linked(World { lost: Some("doc_metadata"), ..World::new() }, HERS, public, &[CHANGE]).0, Err(Fault::ChangeNotKnown { .. })));
}

/// A passage that a seal has published is not called private where it is quoted from the
/// draft that it was typed in: the page that holds it is named.
#[test]
fn a_quoted_passage_that_a_seal_has_published_is_told_so() {
    let mut world = World::new();
    world.docs.insert(AGENTS.to_string(), Doc::default());
    world.link(AGENTS, AGENTS, TREE, T_STAGES_FOR);
    for k in 1..=3 {
        world.link(AGENTS, &format!("{AGENTS}.0.1.{k}"), &format!("1.0.1.1.1.0.70.0.1.{}", k + 5), T_CORRESPONDENCE);
    }
    assert_eq!(kept(world.clone(), HERS, PAGE, Some(AGENTS)).published_in, None, "the fourth word is in no record");
    world.link(AGENTS, &format!("{AGENTS}.0.1.4"), "1.0.1.1.1.0.70.0.1.9", T_CORRESPONDENCE);
    let kept = kept(world, HERS, PAGE, Some(AGENTS));
    assert_eq!(kept.published_in.as_deref(), Some("1.0.1.1.1.0.70"));
    assert!(kept.to_string().contains("Its words are public by now") && kept.to_string().contains("Quote the passage from 1.0.1.1.1.0.70 instead"), "{kept}");
}

/// The draft of a file that a change brings in was made from no file, and is the change's all
/// the same: neither it, nor a page that quotes it, nor a copy of it goes out by hand, and no
/// public link leads to it (CHANGE-SETS-1363). A change in a form that this build does not
/// know keeps in what it names.
#[test]
fn the_draft_of_a_new_file_is_kept_in_as_any_draft_of_the_change_is() {
    const NEW: &str = "1.0.1.0.79";
    const COPY: &str = "1.0.1.0.80";
    let world = |schema: u64| {
        let mut world = World::new();
        let values = &mut world.docs.get_mut(CHANGE).unwrap().values;
        values[0] = values[0].replacen(r#""schema":1"#, &format!(r#""schema":{schema}"#), 1);
        values[1] = format!(r#"{{"type":"added","path":"b.txt","draft":"{NEW}","position":8,"imported":[]}}"#);
        world.docs.insert(NEW.to_string(), Doc { values: vec!["x".to_string()], ..Doc::default() });
        world.docs.insert(COPY.to_string(), Doc { source: Some(NEW), ..Doc::default() });
        world
    };
    for (document, quotes) in [(NEW, None), (PAGE, Some(NEW)), (COPY, None)] {
        let kept = kept(world(4), HERS, document, quotes);
        assert!(matches!(&kept.of, Of::File { file, change, .. } if file == NEW && change == CHANGE), "{document}: {kept:?}");
        assert!(kept.said().contains(&format!("a new file that your change {CHANGE} brings into the project {TREE}")) && kept.said().contains("skep seal"), "{}", kept.said());
        assert!(!kept.said().contains("goes out as a page of its own"), "{}", kept.said());
    }
    assert!(matches!(kept(world(9), HERS, NEW, None).of, Of::NotKnown { .. }), "a form of a later build");
    // One that no change names, as a stopped import leaves it: its words are the staging
    // draft's, and a link to it tells that it stands.
    let mut left = World::new();
    left.docs.insert(NEW.to_string(), Doc { values: vec!["x".to_string()], ..Doc::default() });
    left.docs.insert("1.0.1.0.1".to_string(), Doc { published: true, ..Doc::default() });
    let linked = |world: World, to: &str| {
        let fake = world.board();
        let ends = LinkEnds { homes: vec![a("1.0.1.0.1")], documents: vec![a(to)], places: Vec::new() };
        no_link_to(&fake::board(&fake), &Token::parse(&"9f".repeat(16)).unwrap(), HERS, &ends)
    };
    let Err(Fault::OfAChange(kept)) = linked(left.clone(), NEW) else { panic!("a draft that no change names") };
    assert!(matches!(kept.of, Of::Unnamed { .. }) && kept.said_of_a_link().contains("no change names it"), "{}", kept.said_of_a_link());
    assert_eq!(linked(left, PAGE), Ok(()), "an empty draft of her own");
}
