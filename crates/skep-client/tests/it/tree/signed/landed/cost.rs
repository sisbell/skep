//! What an answer over landings costs, in requests, and that it ends.

use skep_client::sign::signer_from_seed;

use super::*;
use crate::common::{keyed_sub_account, wire_home, wire_link, wire_session};

fn counted<T>(ground: &Ground, ask: impl FnOnce(&Board) -> T) -> (T, usize) {
    let (board, sent) = ground.rig.door(None, |_, _, _| {});
    let answer = ask(&board);
    (answer, sent.load(Ordering::SeqCst))
}

/// Each state on the way costs two requests whatever it changed, many files of one state
/// pay for the way once, and many things of one landing for the landing once. What a
/// stranger writes makes none of it longer.
#[test]
fn the_way_back_costs_two_requests_a_state_and_a_landing_is_read_once() {
    let ground = Ground::new();
    let mut made = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let first = made.clone();
    let of_still = |ground: &Ground| {
        let (files, sent) = counted(ground, |board| Reader::new(board, None).project(&ground.tree).unwrap().files(None, &["a.txt"]).unwrap());
        assert!(matches!(files.files[0].word, Word::Signed(_)), "{files:?}");
        sent
    };
    let mut costs = Vec::new();
    for texts in [["1\n", "1\n"], ["2\n", "2\n"], ["3\n", "3\n"], ["4\n", "4\n"]] {
        made = ground.lands(&made, &of(&[("run.sh", Some(texts[0])), ("sub/b.txt", Some(texts[1]))]));
        costs.push(of_still(&ground));
    }
    println!("COST of one file by the landings on the way: {costs:?}");
    // What a search over the project's links takes grows by a request now and then.
    assert!(costs.windows(2).skip(1).all(|pair| pair[1] - pair[0] <= 4), "{costs:?}");
    let (one, all) = (of_still(&ground), counted(&ground, |board| Reader::new(board, None).project(&ground.tree).unwrap().files(None, &["a.txt", "run.sh", "sub/b.txt"]).unwrap()).1);
    println!("COST of one file {one}, of three {all}");
    assert!(all < one + 20, "{one}, {all}");

    let (alone, of_one) = counted(&ground, |board| Reader::new(board, None).word_of(&first.state).unwrap());
    let (together, of_all) = counted(&ground, |board| Reader::new(board, None).words_of(&first.wrote).unwrap());
    println!("COST of one thing of a landing {of_one}, of all {} of them {of_all}", together.len());
    assert!(is_signed(&alone) && together.iter().all(is_signed));
    assert!(of_all <= of_one + 2, "{of_one}, {of_all}");

    let theirs = signer_from_seed(&[52; 32]);
    let another = keyed_sub_account(ground.rig.board, &ground.rig.dir.path().join("anchors"), &ground.rig.signer, 2, 702, &theirs, "another");
    let session = wire_session(ground.rig.board, 702, &theirs);
    let home = wire_home(ground.rig.board, &session, &theirs, &another).expect("their home");
    let (seal_link, seal) = first.sealed.clone().unwrap();
    for to in [&seal, &ground.tree, &seal_link, &first.record] {
        for ty in [T_SEALED_FOR, T_SNAPSHOT, T_PIECE] {
            wire_link(ground.rig.board, &session, &theirs, &another, &home, &[format!("{}.0.1.1", first.record)], &[to.to_string()], &[ty.to_string()]).expect("their link");
        }
    }
    assert_eq!(of_still(&ground), one);
    let (again, sent) = counted(&ground, |board| Reader::new(board, None).word_of(&first.state).unwrap());
    assert_eq!((landing_of(&again), sent), (landing_of(&alone), of_one));
}

/// A board that makes links up without end, or states, is left soon, and nothing reads
/// signed by it: a home in which a link stands at each power of two and none between, one
/// whose every link stands at the landing's position, a list of states that never ends, and
/// states that lead in a circle.
#[test]
fn what_a_board_makes_up_without_end_is_left_soon() {
    let ground = Ground::new();
    let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let two = ground.lands(&one, &of(&[("run.sh", Some("two\n"))]));
    let entry = |address: &str| read(ground.rig.board, None, &frames::read_link(&[address]))["links"][0].clone();
    let note = entry(two.wrote.iter().find(|link| link.starts_with(&format!("{}.0.2.", ground.links))).unwrap());
    let (links, at) = (format!("{}.0.2.", ground.links), two.at);
    let made_up = |is: fn(u64) -> bool, positions: bool| -> Told {
        let (links, note) = (links.clone(), note.clone());
        Box::new(move |_, asked, told| {
            if asked["op"] != "read_link" {
                return;
            }
            for (index, one) in asked["links"].as_array().unwrap().iter().enumerate() {
                let Some(number) = one.as_str().unwrap().strip_prefix(&links).and_then(|number| number.parse::<u64>().ok()) else { continue };
                told["links"][index] = if is(number) { note.clone() } else { json!({"link": null, "at": null, "retracted_at": null}) };
                if !positions {
                    told["links"][index]["at"] = Value::Null;
                }
            }
        })
    };
    for lie in [made_up(|number| number.is_power_of_two(), false), made_up(|number| number < 1 << 40, true)] {
        let (board, sent) = ground.rig.door(None, lie);
        let judged = word(&board, &two.state);
        assert!(matches!(judged.word, Word::NotDeterminable(_)), "{judged:?}, {at}");
        assert!(sent.load(Ordering::SeqCst) < 1_000, "{}", sent.load(Ordering::SeqCst));
    }
    // Pages of the project's states that go on for good.
    let tree = ground.tree.clone();
    let (board, sent) = ground.rig.door(None, move |_, asked, told| {
        if told["resp"] == "link_value_page" {
            let number = asked["cur"].as_str().and_then(|cur| cur.rsplit_once('.')).map_or(1, |(_, number)| number.parse::<u64>().unwrap());
            (told["exhausted"], told["next"]) = (json!(false), json!(format!("{tree}.0.2.{}", number + 1)));
        }
    });
    assert!(Reader::new(&board, None).project(&ground.tree).is_err());
    assert!(sent.load(Ordering::SeqCst) < 2_000);
    // The state beneath replaces the one above it.
    let over = { let mut link = entry(&landing_of(&ground.rig.word(&one.state)).replaces); link["link"]["slots"][1][0]["start"] = json!(two.state); link };
    let replaces = landing_of(&ground.rig.word(&one.state)).replaces.clone();
    let board = ground.rig.lying(link(&replaces, move |one| *one = over.clone()));
    let reader = Reader::new(&board, None);
    let opened = reader.project(&ground.tree);
    if let Ok(mut project) = opened {
        let files = project.files(Some(&two.state), &["a.txt", "still.txt"]).unwrap();
        assert!(files.files.iter().all(|file| !matches!(file.word, Word::Signed(_))), "{files:?}");
    }
}
