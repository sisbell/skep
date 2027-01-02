//! Each thing that a yes to the whole rests on, spoiled by itself: nobody signed it, somebody
//! else did, or the board serves it no more. And the lies that a careless lander would go by.

use super::*;

/// Has nobody sign the act at `at`.
pub(super) fn unsigned(at: u64) -> Told {
    row(at, |one| {
        one.as_object_mut().unwrap().remove("attest");
        one["key"] = json!({"testimony": "the board's word"});
    })
}

/// Serves `address`, a version's or a link's, no more.
pub(super) fn gone(address: &str) -> Told {
    if address.contains(".0.2.") { link(address, |one| *one = json!({"link": null, "at": null, "retracted_at": null})) } else { meta(address, |one| *one = json!({"code": "doc_not_registered"})) }
}

/// Another account's own good signature, over the same words or ends, where the owner has
/// signed: `address` is a version, or a link that was written alone.
fn anothers(case: &Case, by: &Rig, address: &str) -> Told {
    let rig = &case.files.rig;
    let judged = rig.word(address);
    let (at, signed) = (judged.act.as_ref().unwrap().position, signed(&judged));
    let attest = match &signed.covers {
        Covers::Link(own) => link_signed(by, own, own.replaces.as_deref()),
        Covers::Publication(own) => {
            use skep_client::verify::word::Place;
            let mut values: Vec<Vec<u8>> = Vec::new();
            own.places.iter().for_each(|place| if let Place::Words { values: own, .. } = place { values.extend(own.iter().cloned()) });
            let base = own.base.as_ref().map(|(base, extent)| (addr(base), *extent));
            let shot = entry_body_publish(values.iter().map(|value| ShotSegmentPiece::Value(value)), base.as_ref().map(|(member, extent)| ShotBase { member, extent: *extent }));
            by.attest_by(&by.signer, &by.account, &own.document, &entry_body_publication(shot, &[]))
        }
        covers => unreachable!("nothing here is by a landing in one commit: {covers:?}"),
    };
    row(at, move |one| one["attest"] = attest.clone())
}

/// The signature of `by` over the ends of `own`, as a link that replaces `replaced`.
pub(super) fn link_signed(by: &Rig, own: &skep_client::verify::word::LinkRead, replaced: Option<&str>) -> Value {
    let spans = |slot: &[skep_client::board::LinkSpan]| slot.iter().map(|span| stored_span(&span.start, &span.width)).collect::<Vec<_>>();
    let (from, to, ty) = (spans(&own.from), spans(&own.to), spans(&own.ty));
    let slots = LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) };
    let body = match replaced {
        Some(replaced) => entry_body_make_link_replacing(slots, &addr(replaced)),
        None => entry_body_make_link(slots),
    };
    by.attest_by(&by.signer, &by.account, &own.home, &body)
}

fn stored_span(start: &str, width: &str) -> Span {
    let of = |text: &str| Tumbler::new(text.split('.').map(|n| Nat::from(n.parse::<u64>().unwrap())).collect::<Vec<_>>()).unwrap();
    Span::new(of(start), of(width)).unwrap()
}

/// Has the board answer that account as the owner of every document.
fn owned_by(account: &str) -> Told {
    let account = account.to_string();
    Box::new(move |_, asked, told| {
        if asked["op"] == "doc_metadata" {
            told["docs"].as_array_mut().unwrap().iter_mut().filter(|one| one.get("owner").is_some()).for_each(|one| one["owner"] = json!(account));
        }
    })
}

/// Each thing of the change and of the state, by the honest answer, spoiled in `way`: there is
/// no yes, and the thing is named with its side.
fn each_spoiled(way: impl Fn(&Case, &Thing) -> Vec<(Told, bool)>) {
    let mut case = Case::new();
    // The second seal of its change, so that the first is among the things.
    case.seal = case.seals(Some((&case.seal, case.maker.places(&case.seal))));
    let honest = case.honest();
    assert!(honest.is_signed(), "{:?}", wrong(&honest));
    assert!([What::EarlierSeal, What::BeforeTheWords, What::WordsMoved, What::Record, What::PathWords].iter().all(|what| honest.things.iter().any(|thing| thing.what == *what)));
    // What has to be among them, and not by the answer's own word.
    let held = &case.files.held;
    let pieces = [&held[MAIN].version, &held[MAIN].path, &held[PATH].version, &held[PATH].path].map(|name| case.files.piece_of(name).to_string());
    let version = |document: &str, n: u64| format!("{document}.{n}");
    let mut owed: Vec<String> = vec![case.seal.clone(), version(&document_of(&case.seal).unwrap(), 1), version(&case.quoted, 1), version(&case.quoted, 2), version(&held[MAIN].file, 1), case.files.now().to_string(), version(&case.files.record, 1), version(&case.files.paths, 1)];
    owed.extend([&held[MAIN].path, &held[SCRIPT].path, &held["README.md"].path, &held[PATH].path, held[SCRIPT].runs.as_ref().unwrap()].map(|link| link.to_string()));
    owed.extend(pieces);
    assert!(owed.iter().all(|address| honest.things.iter().any(|thing| thing.address == *address)), "{owed:?}");
    let mut missed = Vec::new();
    for thing in &honest.things {
        for (lie, is_named) in way(&case, thing) {
            let rests = case.over(&case.lying(lie), &case.seal);
            // Of a version that is gone the word is named for which it was looked for.
            let is_it = |amiss: &Thing| amiss.address == thing.address || (!thing.address.contains(".0.2.") && document_of(&amiss.address) == document_of(&thing.address));
            if rests.is_signed() || (is_named && !rests.amiss().any(is_it)) {
                missed.push(format!("{thing}: {:?}, {:?}", rests.is_signed(), wrong(&rests)));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

#[test]
fn nothing_that_nobody_signed_gets_a_yes() {
    each_spoiled(|_, thing| vec![(unsigned(thing.act.as_ref().unwrap().position), true)]);
}

#[test]
fn nothing_that_the_board_serves_no_more_gets_a_yes() {
    each_spoiled(|_, thing| vec![(gone(&thing.address), true)]);
}

#[test]
fn nothing_that_another_account_signed_gets_a_yes() {
    // Where the board gives every document to that account, more than this one thing is wrong.
    each_spoiled(|case, thing| {
        let by = if thing.of == case.other.account { &case.judge } else { &case.other };
        vec![(anothers(case, by, &thing.address), true), (both(vec![anothers(case, by, &thing.address), owned_by(&by.account)]), false)]
    });
}

/// What is on no way to what the change touches keeps nothing out, nor does the text beneath
/// a line that stays, of which nobody looked.
#[test]
fn what_is_not_on_the_way_keeps_nothing_out() {
    let case = Case::new();
    let held = &case.files.held;
    let docs = [&held["docs/a.md"].path, &held["docs/a.md"].version].map(|name| case.files.piece_of(name).to_string());
    for address in [docs[0].as_str(), &docs[1], &held["docs/a.md"].path, &held["docs/b.md"].path, &held["docs/a.md"].version, &held["README.md"].version, &held[MAIN].version] {
        let rests = case.over(&case.lying(unsigned(case.at(address))), &case.seal);
        assert!(rests.is_signed(), "{address}: {:?}", wrong(&rests));
    }
    // And once one of the way is spoiled with one of the change, both are named, each with
    // its side, and with whose act mends it.
    let piece = case.files.piece_of(&held[MAIN].version);
    let rests = case.over(&case.lying(both(vec![unsigned(case.at(piece)), unsigned(case.at(&format!("{}.2", case.quoted)))])), &case.seal);
    let told: Vec<(Side, What, &str)> = rests.amiss().map(|thing| (thing.side, thing.what, thing.address.as_str())).collect();
    assert_eq!(told, [(Side::Change, What::WordsBroughtIn, format!("{}.2", case.quoted).as_str()), (Side::State, What::Piece, piece)]);
    let mends: Vec<String> = rests.amiss().map(Thing::mended_by).collect();
    assert!(mends[0].contains("writes those words anew") && mends[1].contains(ACCOUNT), "{mends:?}");
    assert!(!rests.is_signed() && rests.unlooked == UNLOOKED);
}

/// The lies about a file's name, its mode and its words.
#[test]
fn a_file_is_what_its_owner_signed_that_it_is() {
    let case = Case::new();
    let (rig, held) = (&case.files.rig, &case.files.held);
    let script = &held[SCRIPT];
    let runs = script.runs.clone().unwrap();
    // A change of the script that calls it a note: the maker works with whoever runs the board.
    let note = crate::tree::by_hand::Changes { executable: false, ..case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::New("rm x\n")]) };
    let seal = case.maker.seals(None, case.files.now(), &[note]);
    let names = case.files.piece_of(&script.path).to_string();
    let without: Vec<String> = case.files.pieces.iter().find(|(piece, _)| *piece == names).unwrap().1.iter().filter(|name| **name != runs).cloned().collect();
    let (main, readme, ()) = (held[MAIN].clone(), held["README.md"].file.clone(), ());
    let to = |address: &str| frames::unit_span(address);
    let list = |names: &[String]| Value::Array(names.iter().flat_map(|name| to(name).as_array().unwrap().clone()).collect());
    let (fewer, leads) = (list(&without), to(&readme));
    // Of what stands below it, as every piece has to name.
    let as_a_piece = (to(T_PIECE), to(&held["README.md"].path));
    let main_file = to(&main.file);
    let name_words = json!([{"start": format!("{}.0.1.2", case.files.paths), "width": "0.0.0.0.0.0.0.9"}]);
    let second = format!("{}.0.1", main.file);
    let rows: Vec<(&str, &str, Told)> = vec![
        ("its leave to be run is left out of its piece", &seal, link(&names, move |one| one["link"]["slots"][1] = fewer.clone())),
        ("it is given as another file's", &seal, link(&runs, move |one| one["link"]["slots"][1] = leads.clone())),
        ("it is called a piece", &seal, link(&runs, move |one| (one["link"]["slots"][2], one["link"]["slots"][1]) = (as_a_piece.0.clone(), as_a_piece.1.clone()))),
        ("the path leads to another file", &case.seal, link(&script.path, move |one| one["link"]["slots"][1] = main_file.clone())),
        ("the path is other words of the same record", &case.seal, link(&main.path, move |one| one["link"]["slots"][0] = name_words.clone())),
        ("the words of the path are others", &case.seal, letters(&case.files.paths, "src/main.rs", "src/mine.rs")),
        ("a moved line has another address", &case.seal, Box::new({
            let version = main.version.clone();
            move |_, asked, told| if asked["op"] == "image" && asked["d"] == version.as_str() {
                // The line `aa` in the place of `bb`, which is as long.
                told["ispans"] = json!([{"i_start": format!("{second}.1"), "width": "3"}, {"i_start": format!("{second}.1"), "width": "3"}, {"i_start": format!("{second}.7"), "width": "10"}]);
            }
        })),
        ("a moved line has other words beneath", &case.seal, values(&main.version, |each| each.iter_mut().skip(3).take(1).for_each(|one| one["content"] = json!("X")))),
    ];
    for (what, seal, lie) in rows {
        let rests = case.over(&case.lying(lie), seal);
        assert!(!rests.is_signed() && rests.amiss().next().is_some(), "{what}: {:?} {:?}", wrong(&rests), rests.digest);
    }
    // The honest board has it that it may be run, and the seal is told as it is.
    let rests = case.honest_of(&seal);
    assert!(rests.is_signed() && rests.files[0].before.executable && !rests.files[0].after.executable, "{:?}", wrong(&rests));
    assert_eq!(rig.link(&runs).to[0].start, script.file);
}

/// Changes the letters `from`, wherever they are read by their addresses in `document` or in a
/// version of it, to `to`.
pub(super) fn letters(document: &str, from: &'static str, to: &'static str) -> Told {
    told_otherwise(document, move |text| text.replace(from, to))
}

impl Case {
    pub(super) fn honest_of(&self, seal: &str) -> Rests {
        self.over(self.files.rig.board, seal)
    }
}

/// A snapshot that leads to a record in another account's document gets no yes, though each
/// of the two reads signed.
#[test]
fn a_record_of_another_account_is_none_of_the_states() {
    let mut case = Case::new();
    let theirs = case.other.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_COMMIT}), "");
    let names = case.files.pieces.last().unwrap().1.clone();
    let state = case.files.rig.names(&case.files.tree, &[words(&theirs, 1, 1)], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_SNAPSHOT, case.files.last.as_deref());
    case.files.last = Some(state.clone());
    let seal = case.seals(None);
    let rests = case.honest_of(&seal);
    let [wrong] = &rests.amiss().collect::<Vec<_>>()[..] else { panic!("{:?}", wrong(&rests)) };
    assert_eq!((wrong.what, wrong.reads.is_signed(), &wrong.amiss), (What::Record, true, &Some(Amiss::AnotherAccounts { under: Some(case.other.account.clone()) })));
    assert!(!rests.is_signed() && rests.record.is_none());
}

/// A board that answers each thing otherwise the second time, or from some moment on, gets
/// nothing into an answer that was not judged.
#[test]
fn a_second_answer_of_the_boards_changes_nothing() {
    use std::sync::Mutex;
    let case = Case::new();
    let held = &case.files.held;
    let honest = case.honest();
    // Every link and every version is another the second time that it is read.
    let met: Mutex<std::collections::HashMap<String, usize>> = Mutex::default();
    let board = case.lying(Box::new(move |_, asked, told| {
        let op = asked["op"].as_str().unwrap_or_default();
        let (asks, tells) = match op { "read_link" => ("links", "links"), _ => return };
        for (index, one) in asked[asks].as_array().unwrap().iter().enumerate() {
            let count = { let mut met = met.lock().unwrap(); let count = met.entry(one.to_string()).or_default(); *count += 1; *count };
            if count > 1 && told[tells][index]["link"].is_object() {
                told[tells][index]["link"]["slots"][1] = json!([]);
            }
        }
    }));
    let rests = case.over(&board, &case.seal);
    // It never asks a second time, so it never meets the other answer.
    assert!(rests.is_signed() && rests == honest, "{:?}", wrong(&rests));

    // Two truly signed seals of one version, by turns: from each request on the other one.
    let older = case.seal.clone();
    let prior = Some((older.as_str(), case.maker.places(&older)));
    let (one, two) = (case.seals(prior), {
        let change = case.files.changes(MAIN, vec![Part::Kept(1, 6), Part::New("bad\n"), Part::Kept(7, 10)]);
        case.maker.seals(prior, case.files.now(), &[change])
    });
    let texts = ["aa\nnew\ncccccc\nbb\nquoted words\ndd\n", "aa\nbb\nbad\ncccccc\ndd\n"];
    let asked_of = |seal: &str| { let seal = seal.to_string(); move |path: &str, asked: &Value| path.starts_with("/changes") || asked.to_string().contains(&seal) };
    let count = {
        let (is_of, count) = (asked_of(&one), Arc::new(AtomicUsize::new(0)));
        let counted = count.clone();
        case.over(&case.files.rig.lying(move |path, asked, _| if is_of(path, asked) { counted.fetch_add(1, Ordering::SeqCst); }), &one);
        count.load(Ordering::SeqCst)
    };
    let (mut wholes, mut digests) = ([0, 0], [None, None]);
    // As a board can have it that keeps the one back: the other's new words begin where its did.
    let first_of = |seal: &str| case.files.rig.word(seal).act.map(|_| publication_of(&case.files.rig.word(seal)).places.iter().find_map(|place| if let skep_client::verify::word::Place::Words { first, .. } = place { Some(*first) } else { None }).unwrap()).unwrap();
    let (starts, behind) = (first_of(&two), first_of(&two) - first_of(&one));
    for turn in (0..count).step_by((count / 8).max(1)) {
        for starts_with_the_other in [false, true] {
            let (lie, is_of, met) = (in_the_place_of(&case.files.rig, &one, &two), asked_of(&one), AtomicUsize::new(0));
            let board = case.files.rig.lying(move |path, asked, told| {
                if is_of(path, asked) && (met.fetch_add(1, Ordering::SeqCst) < turn) == starts_with_the_other {
                    lie(path, asked, told);
                    for run in told["ispans"].as_array_mut().into_iter().flatten() {
                        let (chain, number) = run["i_start"].as_str().unwrap().rsplit_once('.').map(|(chain, number)| (chain.to_string(), number.parse::<u64>().unwrap())).unwrap();
                        if number >= starts {
                            run["i_start"] = json!(format!("{chain}.{}", number - behind));
                        }
                    }
                }
            });
            let rests = case.over(&board, &one);
            if rests.is_signed() {
                // What is handed back is one of the two, whole, with the digest of that one.
                let which = texts.iter().position(|text| text.as_bytes() == rests.files[0].after.bytes).unwrap_or_else(|| panic!("turned at {turn}: {:?}", rests.files));
                let digest = rests.digest.clone().unwrap();
                assert_eq!(*digests[which].get_or_insert(digest.clone()), digest, "turned at {turn}");
                wholes[which] += 1;
            }
        }
    }
    assert!(wholes.iter().all(|count| *count > 0) && digests[0] != digests[1], "each of the two alone is whole: {wholes:?}");
    assert!(held.len() == 6);
}

/// A record beneath with a pattern less reads unsigned, and what is handed back is the one
/// that was signed or none.
#[test]
fn a_record_with_one_pattern_less_is_found() {
    let person = Rig::new();
    let files = Files::new(person, &[("a.txt", "a\n", false)]);
    let seal = files.rig.seals(None, files.now(), &[files.changes("a.txt", vec![Part::Kept(1, 2), Part::New("b\n")])]);
    let ask = |board: &Board| Asks::new(board, None).about(&seal, files.now()).unwrap();
    let honest = ask(files.rig.board);
    assert!(honest.is_signed(), "{:?}", wrong(&honest));
    let says = honest.record.as_ref().unwrap().says.as_ref().unwrap().clone();
    assert_eq!((says.options.exclude, says.act), (Some(vec![b"*.env".to_vec()]), Some(Act::FirstImport)));
    for from in 0..4 {
        let (lie, met) = (told_otherwise(&files.record, |atom| atom.replace("\"*.env\"", "")), AtomicUsize::new(0));
        let document = files.record.clone();
        let board = files.rig.lying(move |path, asked, told| {
            if asked.to_string().contains(&document) && asked["op"].as_str().is_some_and(|op| op.starts_with("retrieve")) && met.fetch_add(1, Ordering::SeqCst) >= from {
                lie(path, asked, told);
            }
        });
        let rests = ask(&board);
        assert!(rests.record.as_ref().is_none_or(|record| Some(record) == honest.record.as_ref()), "from the read {from} on");
        assert!(!rests.is_signed() || rests.record == honest.record);
    }
}

/// An older state of the same owner's, served whole at the newer one's address, reads signed:
/// the answer does not claim to have found that, and says so.
#[test]
fn an_older_state_in_the_place_of_a_newer_one_is_not_found_and_that_is_said() {
    let case = Case::new();
    let rig = &case.files.rig;
    let newer = case.files.now().to_string();
    let behind = |link: &str| { let (home, number) = link.rsplit_once('.').unwrap(); format!("{home}.{}", number.parse::<u64>().unwrap() + 1) };
    let older = rig.link(&behind(&newer)).to[0].start.clone();
    let at = |link: &str| rig.link(link).at.unwrap();
    let (here, there) = (at(&newer), at(&older));
    let entry_of = |link: &str| { let mut entry = read(rig.board, None, &frames::read_link(&[link]))["links"][0].clone(); entry["at"] = json!(here); entry };
    let (state, mut replaces) = (entry_of(&older), entry_of(&behind(&older)));
    replaces["link"]["slots"][0] = frames::unit_span(&newer);
    let mut instead = sweep::rows(rig.board, None).into_iter().find(|row| row["at"] == there).unwrap();
    (instead["at"], instead["link"]) = (json!(here), json!(newer));
    let (served, chained) = (state.clone(), state);
    let lie = both(vec![snapshots(&newer, move |one| { one["link"] = served["link"].clone(); one["at"] = chained["at"].clone(); }), link(&behind(&newer), move |one| *one = replaces.clone()), row(here, move |one| *one = instead.clone())]);
    let rests = case.over(&case.lying(lie), &case.seal);
    let held = rests.things.iter().find(|thing| thing.what == What::Snapshot).unwrap();
    assert!(held.reads.is_signed(), "{held}");
    assert!(rests.unlooked[1].contains("An older state of the same owner's"));
    assert!(!rests.amiss().any(|thing| thing.to_string().contains("older")), "{:?}", wrong(&rests));
}

/// Keeps the record of the judges from being read: in the piece that names it, in its name
/// and, where there is none, in each that could have named it.
#[test]
fn that_a_project_has_no_record_is_said_only_where_it_is_known() {
    let case = Case::new();
    let held = &case.files.held[PATH];
    let names = case.files.piece_of(&held.path).to_string();
    let without = |piece: &str, lacks: &str| -> Value {
        let own = &case.files.pieces.iter().find(|(own, _)| own == piece).unwrap().1;
        Value::Array(own.iter().filter(|name| *name != lacks).flat_map(|name| frames::unit_span(name).as_array().unwrap().clone()).collect())
    };
    let (fewer_names, fewer_versions) = (without(&names, &held.path), without(case.files.now(), &held.version));
    let hidden = both(vec![link(&names, move |one| one["link"]["slots"][1] = fewer_names.clone()), snapshots(case.files.now(), move |one| one["link"]["slots"][1] = fewer_versions.clone())]);
    for (what, lie) in [("the pieces are served without it", hidden), ("its name has other words", letters(&case.files.paths, ".skep-judges.json", ".skep-judged.json"))] {
        let rests = case.over(&case.lying(lie), &case.seal);
        let whose = rests.whose.as_ref().unwrap();
        assert!(whose.record.is_none() && matches!(whose.none, NoRecord::NotTold(_)), "{what}: {:?}", whose.none);
        assert!(matches!(whose.judges(), Err(Nobody::NotTold(_))) && !rests.is_signed(), "{what}");
    }

    // Of a project without one it is said so, whatever its folders are.
    for files in [&[("a.txt", "a\n", false), ("src/b.txt", "b\n", false)][..], &[("src/a.txt", "a\n", false), ("docs/b.txt", "b\n", false), ("docs/deep/c.txt", "c\n", false)]] {
        let files = Files::new(Rig::new(), files);
        let path = files.held.keys().next_back().unwrap().clone();
        let seal = files.rig.seals(None, files.now(), &[files.changes(&path, vec![Part::New("x\n")])]);
        let rests = Asks::new(files.rig.board, None).about(&seal, files.now()).unwrap();
        let whose = rests.whose.as_ref().unwrap();
        assert!(rests.is_signed(), "{:?}", wrong(&rests));
        assert_eq!((whose.none.clone(), whose.judges()), (NoRecord::Signed, Err(Nobody::NoRecord)));
    }
}

/// Changes the snapshot `snapshot` wherever it is read: by its address and among the chain.
pub(super) fn snapshots(snapshot: &str, change: impl Fn(&mut Value) + Send + Sync + 'static) -> Told {
    let (snapshot, by_address) = (snapshot.to_string(), snapshot.to_string());
    Box::new(move |_, asked, told| {
        if asked["op"] == "read_link" {
            for (index, one) in asked["links"].as_array().unwrap().iter().enumerate() {
                if *one == by_address.as_str() {
                    change(&mut told["links"][index]);
                }
            }
        } else if let Some(rows) = told.get_mut("links").and_then(Value::as_array_mut) {
            rows.iter_mut().filter(|row| row["a"] == snapshot.as_str() || row["addr"] == snapshot.as_str()).for_each(&change);
        }
    })
}

/// The owner signed that a file is called `docs/a.md`. The maker seals it as `docs/c.md`, and
/// the board gives that name to whoever looks for the file by it, and the true one to whoever
/// verifies: there is no yes, and the words of the path are named.
#[test]
fn a_path_that_was_told_otherwise_to_find_the_file_gets_no_yes() {
    let case = Case::new();
    let change = crate::tree::by_hand::Changes { path: "docs/c.md", ..case.files.changes("docs/a.md", vec![Part::Kept(1, 2), Part::New("x\n")]) };
    let seal = case.maker.seals(None, case.files.now(), &[change]);
    for op in ["retrieve_i", "retrieve_v"] {
        let lie = letters(&case.files.paths, "docs/a.md", "docs/c.md");
        let met = Arc::new(AtomicUsize::new(0));
        let counted = met.clone();
        let board = case.files.rig.lying(move |path, asked, told| {
            if asked["op"] == op {
                let was = told.clone();
                lie(path, asked, told);
                counted.fetch_add(usize::from(was != *told), Ordering::SeqCst);
            }
        });
        let rests = case.over(&board, &seal);
        assert!(!rests.is_signed(), "{op}: {:?}", rests.digest);
        if op == "retrieve_i" {
            assert!(met.load(Ordering::SeqCst) > 0 && rests.digest.is_ok(), "the file was found by the false name");
            assert!(rests.amiss().any(|thing| thing.what == What::PathWords && matches!(thing.amiss, Some(Amiss::OtherWords { .. }))), "{:?}", wrong(&rests));
        }
    }
}

/// A seal that takes words in from an address under which no document numbers its words gets
/// no yes, whatever the board serves there.
#[test]
fn words_at_an_address_where_none_ever_went_out_get_no_yes() {
    let case = Case::new();
    let nowhere = format!("{}.0.5.", case.quoted);
    let seal = case.maker.seals(None, case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::Quoted(format!("{nowhere}15"), 13)])]);
    let (board, there) = (case.files.rig.board, format!("{}.0.1.", case.quoted));
    let asks_there = nowhere.clone();
    let lying = case.lying(Box::new(move |_, asked, told| {
        if asked["op"] == "retrieve_i" && asked.to_string().contains(&asks_there) {
            *told = read(board, None, &serde_json::from_str(&asked.to_string().replace(&asks_there, &there)).unwrap());
        }
    }));
    for board in [board, &lying] {
        let rests = case.over(board, &seal);
        assert!(!rests.is_signed(), "{:?}", rests.files);
        assert!(rests.amiss().any(|thing| thing.what == What::WordsBroughtIn && thing.address.starts_with(&nowhere)), "{:?} {:?}", rests.digest, wrong(&rests));
    }
}

/// The addresses of a version's words, which the board refuses to whoever looks for those that
/// a change moves: that is told, and there is no yes.
#[test]
fn words_that_moved_and_whose_addresses_are_kept_back_get_no_yes() {
    let case = Case::new();
    let version = case.files.held[MAIN].version.clone();
    let board = case.lying(Box::new({
        let version = version.clone();
        move |_, asked, told| if asked["op"] == "image" && asked["d"] == version.as_str() {
            *told = json!({"resp": "rejected", "op": "image", "code": "withheld", "disposition": "permanent"});
        }
    }));
    let rests = case.over(&board, &case.seal);
    assert!(!rests.is_signed() && rests.digest.is_ok(), "{:?}", rests.digest);
    assert!(rests.amiss().any(|thing| thing.what == What::WordsMoved && thing.address == version), "{:?}", wrong(&rests));
}

/// What was found of the versions before one, of the words that it kept and of those that it
/// quotes is said beside its word, in the place of the reader's that nobody looked.
#[test]
fn what_was_found_of_earlier_words_is_said_beside_the_later_ones() {
    use skep_client::change::rests::thing::Reads;
    use skep_client::verify::word::FirstWentOut;
    let case = Case::new();
    let older = format!("{}.1", case.quoted);
    let taken = format!("{}.0.1.15", case.quoted);
    // A page that keeps words of its own version before, quotes some, and has two new ones.
    let (theirs, first) = case.other.file("mine\n");
    let runs = vec![Placed::Own(format!("{theirs}.0.1.1"), b"mine\n"), Placed::Quoted(taken.clone(), 13), Placed::New(None, "z\n")];
    let later = case.other.publishes(&Publishes { doc: Some(&theirs), base: Some((&first, 5)), runs, ..Publishes::default() });
    // The seal's own page quotes the same words; the change takes in those and the new ones.
    let parts = vec![Part::Kept(1, 10), Part::New("quoted words\n"), Part::Quoted(format!("{theirs}.0.1.6"), 2)];
    let (statement, text) = case.maker.page_of(case.files.now(), &[case.files.changes(SCRIPT, parts)]);
    let seal = case.maker.publishes(&Publishes { runs: vec![Placed::New(Some(&statement), &text[..11]), Placed::Quoted(taken, 13)], ..Publishes::default() });
    let told = |lie: Told| {
        let rests = case.over(&case.lying(lie), &seal);
        let beside = |address: &str| match &rests.things.iter().find(|thing| thing.address == address).expect("a thing").reads {
            Reads::Signed { beside, .. } => (beside.before, beside.kept, beside.quoted),
            other => panic!("{address}: {other:?}"),
        };
        (beside(&later), beside(&seal).2, beside(&format!("{}.2", case.quoted)).0)
    };
    let (good, bad) = (Some(FirstWentOut::Signed), Some(FirstWentOut::NotAllSigned));
    assert_eq!(told(Box::new(|_, _, _| {})), ((Before::EachSigned, good, good), good, Before::EachSigned));
    assert_eq!(told(unsigned(case.at(&first))), ((Before::NotAllSigned, bad, good), good, Before::EachSigned));
    assert_eq!(told(unsigned(case.at(&older))), ((Before::EachSigned, good, bad), bad, Before::NotAllSigned));
}
