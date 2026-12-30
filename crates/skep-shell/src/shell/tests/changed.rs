//! A DRAFT THAT CHANGED between the opening of its publication and its confirm.
//!
//! What is held here is one promise, told in each way the shell tells apart: no
//! word that stands in a draft published whole is left out of its page with
//! nobody told, none goes out that no answer named before, and of a part that
//! was chosen every answer says what it leaves behind (`shell/publication.rs`,
//! **What was told**, **Put out meanwhile** and **The landing**). Every case ends
//! in the page read beside the draft. What an answer names is read as its reader
//! reads it: by its place in the draft.

use skep_client::board::frames;

use super::door::After;
use super::merge::{family_ground, merged_into, page_panel, Family};
use super::publication::{a_token, another_hand, published_ground, relayed_ground, second_device, staged_ground, Ground};
use super::*;

/// The account every draft here is of.
pub(super) const OWN: &str = "1.0.1";

/// Returns every word of a document, in order, `?` for one that is withheld.
pub(super) fn words(g: &Ground, doc: &str) -> String {
    let read = g.op(frames::retrieve_v(doc, 1, 1_000));
    read["items"].as_array().into_iter().flatten().map(|i| i["content"].as_str().unwrap_or("?")).collect()
}

pub(super) fn insert(g: &Ground, doc: &str, at: usize, text: &str) {
    g.op(json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "values": [text], "as_of": g.position()}));
}

pub(super) fn delete(g: &Ground, doc: &str, at: usize, width: usize) {
    g.op(json!({"op": "delete", "doc": doc, "p": {"subspace": "1", "ordinal": at.to_string()}, "width": width.to_string(), "as_of": g.position()}));
}

/// Puts `width` words of `source`, from `from` on, into `doc` at `at`, as they are
/// quoted: by their own addresses.
pub(super) fn copy(g: &Ground, doc: &str, at: usize, source: &str, from: usize, width: usize) {
    g.op(json!({"op": "copy", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "specs": [{"source": source, "span": {"start": format!("1.{from}"), "width": format!("0.{width}")}}], "as_of": g.position()}));
}

/// Opens the publication of `draft` in `form`, `doc` or `mint` with a `selection`
/// where one is chosen.
pub(super) fn open(g: &Ground, draft: &str, form: Value) -> Value {
    let mut args = json!({"session": g.session, "draft": draft, "readable_drafts": [], "published": []});
    args.as_object_mut().unwrap().extend(form.as_object().unwrap().clone());
    let panel = g.call("publication.open", args).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    if let Some(restated) = panel.get("restated") {
        crate::shapes::assert_declared("Restated", restated);
    }
    panel
}

pub(super) fn confirm(g: &Ground) -> Value {
    answered(g, json!({}))
}

/// Confirms the standing publication with `answers`, the answer held to its shape.
pub(super) fn answered(g: &Ground, answers: Value) -> Value {
    let answer = g.call("publication.confirm", json!({"session": g.session, "answers": answers})).unwrap_or_else(|r| panic!("{r}"));
    let shape = match answer["outcome"].as_str() {
        Some("acknowledged") => "Acknowledged",
        Some("restated") => "Restated",
        _ => "PublicationRefused",
    };
    crate::shapes::assert_declared(shape, &answer);
    answer
}

/// Confirms where the answer has to be a re-statement, nothing sent.
#[track_caller]
pub(super) fn restated(g: &Ground, answers: Value) -> Value {
    let before = g.position();
    let answer = answered(g, answers);
    assert_eq!((answer["outcome"].as_str(), g.position()), (Some("restated"), before), "told, and nothing sent: {answer}");
    answer
}

/// Confirms where the answer has to be the acknowledgment, and answers it.
#[track_caller]
pub(super) fn published(g: &Ground) -> Value {
    let answer = confirm(g);
    assert_eq!(answer["outcome"].as_str(), Some("acknowledged"), "{answer}");
    answer
}

/// The stretches that `member` of an answer names, each by its place and its width;
/// none where the answer has no such member.
pub(super) fn told(answer: &Value, member: &str) -> Vec<(u64, u64)> {
    for stretch in answer[member].as_array().into_iter().flatten() {
        crate::shapes::assert_declared("DraftStretch", stretch);
    }
    answer[member].as_array().into_iter().flatten().map(|s| (s["ordinal"].as_u64().unwrap(), s["width"].as_u64().unwrap())).collect()
}

/// The versions published from the draft `d`, by the board's own feed.
pub(super) fn publications(g: &Ground, d: &str) -> usize {
    let entry = g.shell.sessions.get(&g.session).unwrap();
    changes_under(&entry.board, &entry.token, d, 0).iter().filter(|row| row["op"] == "publish").count()
}

/// Every way a draft gains words, as one change of `abcdefgh`, with the places where
/// they then stand; and the ways it changes and gains none.
///
/// The confirm that meets the change says it and sends nothing, and the next one
/// publishes the draft as it stands: no other row than the ones that gain a word has
/// `added`, and none has a word spelled. A word set a second time is added though its
/// address is an old one, at the end and at the start; one that only moved is not.
#[test]
fn what_a_draft_gained_is_told_by_its_place_and_then_goes_out_with_the_rest() {
    let g = published_ground().0;
    let page = {
        let d = g.draft("page");
        open(&g, &d, json!({"mint": OWN}));
        published(&g)["member"].as_str().unwrap().to_string()
    };
    type Change<'c> = &'c dyn Fn(&str);
    let rows: [(&str, Change, &[(u64, u64)]); 12] = [
        ("typed at the end", &|d| insert(&g, d, 9, "XY"), &[(9, 2)]),
        ("typed at the start", &|d| insert(&g, d, 1, "XY"), &[(1, 2)]),
        ("typed at both", &|d| (insert(&g, d, 9, "XY"), insert(&g, d, 1, "Z")).0, &[(1, 1), (10, 2)]),
        ("put in the place of others", &|d| (delete(&g, d, 3, 2), insert(&g, d, 3, "XYZ")).1, &[(3, 3)]),
        ("every word anew", &|d| (delete(&g, d, 1, 8), insert(&g, d, 1, "XYZ")).1, &[(1, 3)]),
        ("quoted from a page", &|d| copy(&g, d, 4, &page, 1, 4), &[(4, 4)]),
        ("its own words again at the end", &|d| copy(&g, d, 9, d, 2, 3), &[(9, 3)]),
        ("its own words again at the start", &|d| copy(&g, d, 1, d, 2, 3), &[(1, 3)]),
        ("all of them again, and a line", &|d| (insert(&g, d, 9, "XY"), copy(&g, d, 11, d, 1, 8)).1, &[(9, 10)]),
        ("moved to the end", &|d| (copy(&g, d, 9, d, 1, 3), delete(&g, d, 1, 3)).1, &[]),
        ("taken out", &|d| delete(&g, d, 3, 2), &[]),
        ("taken out where they stand twice", &|d| delete(&g, d, 2, 1), &[]),
    ];
    for (what, change, gained) in rows {
        let d = g.draft("abcdefgh");
        if what == "taken out where they stand twice" {
            copy(&g, &d, 9, &d, 1, 4);
        }
        open(&g, &d, json!({"mint": OWN}));
        change(&d);
        let answer = restated(&g, json!({}));
        assert_eq!(told(&answer, "added"), gained, "{what}: {answer}");
        assert!(gained.is_empty() == answer.get("added").is_none() && !answer.to_string().contains("XY"), "{what}: {answer}");
        let acked = published(&g);
        assert_eq!(words(&g, acked["member"].as_str().unwrap()), words(&g, &d), "{what}: the page is the draft");
        assert!(acked.get("not_chosen").is_none(), "{what}: no part was chosen: {acked}");
    }
    // Brought back from its past, once they were told as gone.
    let d = g.draft("abcdefgh");
    open(&g, &d, json!({"mint": OWN}));
    delete(&g, &d, 3, 2);
    restated(&g, json!({}));
    g.op(frames::reinstate(&d, 3, &[json!({"origin": d, "i_start": format!("{d}.0.1.3"), "width": "2"})], g.position(), None));
    assert_eq!(told(&restated(&g, json!({})), "added"), [(3, 2)], "brought back");
    assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "abcdefgh");
}

/// A secret stops a publication, another publication takes its place, the draft is
/// mended by another hand, and it is opened again: the opening says what the mend put
/// in, its price is of the draft as it stands, and the next confirm publishes it.
#[test]
fn an_opening_again_tells_what_changed_while_the_publication_was_held() {
    let (g, edition, d) = staged_ground(&format!("Fetch it with {} daily.", a_token()));
    let form = json!({"doc": edition});
    open(&g, &d, form.clone());
    assert_eq!(confirm(&g)["arm"].as_str(), Some("leak_gate"), "the premise");
    let b = g.draft("another page");
    open(&g, &b, json!({"mint": OWN}));
    let width = a_token().chars().count();
    let second = second_device(&g.dir, &g.sd);
    delete(&second, &d, 15, width);
    insert(&second, &d, 15, "the usual token");
    second.shell.shutdown();
    let panel = open(&g, &d, form.clone());
    assert!(panel["hold"]["since"].is_u64(), "from behind the other page: {panel}");
    assert_eq!((told(&panel["restated"], "added"), panel["price"]["values"].as_u64()), (vec![(15, 15)], Some(36)), "{panel}");
    assert!(open(&g, &d, form).get("restated").is_none(), "a change is told once");
    assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "Fetch it with the usual token daily.");
}

/// A part was chosen. Every answer says so and names what stays behind; an opening
/// that names no part keeps it; words put among the chosen ones, or a second copy of
/// some of them, stop the confirm once and are never taken in; words put beside them
/// stop nothing and are named afterwards. A whole draft's words passed as a selection
/// are a part from then on.
#[test]
fn a_chosen_part_takes_nothing_in_and_says_what_it_leaves_behind() {
    let (g, edition) = published_ground();
    let part = |d: &str, ispans: &[(u64, u64)]| json!({"mint": OWN, "selection": ispans.iter().map(|(from, width)| json!({"origin": d, "i_start": from, "width": width})).collect::<Vec<_>>()});
    let d = g.draft("abcdefgh");
    let whole = json!({"mint": OWN});
    for form in [part(&d, &[(1, 5)]), whole.clone()] {
        assert_eq!(told(&open(&g, &d, form), "not_chosen"), [(6, 3)]);
    }
    insert(&g, &d, 3, "XY");
    copy(&g, &d, 11, &d, 1, 2);
    let answer = restated(&g, json!({}));
    assert_eq!((told(&answer, "added"), told(&answer, "not_chosen")), (vec![(3, 2), (11, 2)], vec![(3, 2), (8, 5)]), "{answer}");
    let acked = published(&g);
    assert_eq!((words(&g, acked["member"].as_str().unwrap()).as_str(), told(&acked, "not_chosen")), ("abcde", vec![(3, 2), (8, 5)]), "{acked}");

    // As many letters in the place of those between two chosen stretches: no
    // chosen word moves.
    let d = g.draft("abcdefgh");
    open(&g, &d, part(&d, &[(1, 2), (5, 2)]));
    delete(&g, &d, 3, 2);
    insert(&g, &d, 3, "XY");
    assert_eq!(told(&restated(&g, json!({})), "added"), [(3, 2)]);
    assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "abef");

    // Of words that stand twice, those that were chosen: where they are taken out
    // they are gone, and a word typed into them does not bring the others in. What
    // came to stand whole at a second place since goes out at both.
    let d = g.draft("abcdefgh");
    copy(&g, &d, 9, &d, 1, 4);
    open(&g, &d, part(&d, &[(1, 4), (6, 2)]));
    delete(&g, &d, 1, 4);
    assert_eq!(restated(&g, json!({}))["selection"][0]["placement"].as_str(), Some("absent"));
    copy(&g, &d, 1, &d, 2, 2);
    assert_eq!(restated(&g, json!({}))["selection"][0], json!({"ispan": 1, "placement": {"places": [1, 4]}}));
    assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "fgfg");

    // Words of a page, chosen where they are quoted, and one typed among them: what is
    // left of them stands side by side in the version, which the board holds as one.
    let page = g.draft("a page of words");
    open(&g, &page, whole.clone());
    let page = published(&g)["member"].as_str().unwrap().to_string();
    let d = g.draft("mine ");
    copy(&g, &d, 6, &page, 1, 6);
    let origin = page.rsplit_once('.').unwrap().0;
    open(&g, &d, json!({"mint": OWN, "selection": [{"origin": origin, "i_start": 1, "width": 6}]}));
    insert(&g, &d, 8, "XY");
    assert_eq!(told(&restated(&g, json!({})), "added"), [(8, 2)]);
    assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "a page");

    // Beside the chosen ones.
    let d = g.draft("abcdefgh");
    open(&g, &d, part(&d, &[(1, 5)]));
    insert(&g, &d, 9, "XY");
    assert_eq!(told(&published(&g), "not_chosen"), [(6, 5)], "named, and nothing stopped");

    // And where something else is told, what stands beside them is told with it.
    let staged = g.staged(&edition, "abcdefgh");
    open(&g, &staged, json!({"doc": edition, "selection": [{"origin": staged, "i_start": 1, "width": 5}]}));
    let second = second_device(&g.dir, &g.sd);
    open(&second, &g.staged(&edition, "version one"), json!({"doc": edition}));
    published(&second);
    second.shell.shutdown();
    insert(&g, &staged, 9, "XY");
    let answer = restated(&g, json!({}));
    assert_eq!((answer["standing"].as_str(), told(&answer, "added"), told(&answer, "not_chosen")), (Some("superseded_first"), vec![(9, 2)], vec![(6, 5)]), "{answer}");
    g.call("publication.cancel", json!({"session": g.session})).unwrap();

    let d = g.draft("abcdefgh");
    open(&g, &d, whole.clone());
    assert_eq!(told(&open(&g, &d, part(&d, &[(1, 8)])), "not_chosen"), []);
    insert(&g, &d, 9, "XY");
    let acked = published(&g);
    assert_eq!((words(&g, acked["member"].as_str().unwrap()).as_str(), told(&acked, "not_chosen")), ("abcdefgh", vec![(9, 2)]), "{acked}");
}

/// An answer given at one quoted passage is taken for no other: where another stands
/// under its number the windows are told first, each with its origin; where words are
/// typed ahead of a passage its number moves, and that is told too, with a passage that
/// was published meanwhile.
#[test]
fn an_answer_at_a_quoted_passage_is_taken_for_no_other() {
    let (g, edition, d) = staged_ground("abcd");
    let (first, second) = (g.draft("first"), g.draft("other"));
    copy(&g, &d, 5, &first, 1, 5);
    let panel = open(&g, &d, json!({"doc": edition}));
    let origin = |windows: &Value| windows.as_array().into_iter().flatten().map(|w| (w["ispan"].as_u64().unwrap(), w["origin"].as_str().unwrap().to_string())).collect::<Vec<_>>();
    assert_eq!(origin(&panel["windows"]), [(1, first)], "the premise: {panel}");
    delete(&g, &d, 5, 5);
    copy(&g, &d, 5, &second, 1, 5);
    let answer = restated(&g, json!({"1.0": "keep_private"}));
    assert_eq!((told(&answer, "added"), origin(&answer["windows"])), (vec![(5, 5)], vec![(1, second.clone())]), "{answer}");

    // Another number and the same naming: no word of a record.
    insert(&g, &d, 1, "Z");
    let answer = restated(&g, json!({"1.0": "keep_private"}));
    assert_eq!((origin(&answer["windows"]), answer.get("parts")), (vec![(2, second.clone())], None), "{answer}");
    insert(&g, &d, 4, "XY");
    let other = second_device(&g.dir, &g.sd);
    open(&other, &second, json!({"mint": OWN}));
    published(&other);
    other.shell.shutdown();
    let answer = restated(&g, json!({"2.0": "keep_private"}));
    assert_eq!((told(&answer, "added"), origin(&answer["windows"])), (vec![(4, 2)], vec![(4, second)]), "{answer}");
    assert_eq!((answer["parts"][0]["ispan"].as_u64(), answer["parts"][0]["record"].is_string()), (Some(4), true), "published since: {answer}");
    assert_eq!(answered(&g, json!({"4.0": "counterpart"}))["outcome"].as_str(), Some("acknowledged"));
    assert_eq!(words(&g, &format!("{edition}.1")), "ZabXYcdother");
}

/// A first publication whose answer was lost, of a draft's own words and of one that
/// holds nothing but a quotation, whose words the publication gives no new address:
/// the next confirm finds it and names it, as its own acknowledgment where the words
/// have a record and else as the page that the draft went out as. No later opening
/// makes a second page, whatever the draft gained or lost since. What it gained goes
/// out as the next version, by an opening that names the document.
#[test]
fn a_first_publication_whose_answer_was_lost_is_never_made_twice() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let page = g.draft("page");
    open(&g, &page, json!({"mint": OWN}));
    let page = published(&g)["member"].as_str().unwrap().to_string();
    for quoted in [false, true] {
        let d = if quoted { g.addr(json!({"op": "create_new_document", "account": OWN})) } else { g.draft("abcd") };
        if quoted {
            copy(&g, &d, 1, &page, 1, 4);
        }
        open(&g, &d, json!({"mint": OWN}));
        relay.meets("publish", || After::Lose);
        let lost = g.call("publication.confirm", json!({"session": g.session})).unwrap_err();
        assert_eq!(lost.name(), "unreachable", "{lost}");
        relay.up();
        let first = confirm(&g);
        let found = (first["outcome"].as_str(), first["via"].as_str(), first["arm"].as_str());
        assert_eq!(found, if quoted { (Some("refused"), None, Some("already_published")) } else { (Some("acknowledged"), Some("records"), None) }, "quoted {quoted}: {first}");
        let page = first["member"].clone();
        if !quoted {
            open(&g, &d, json!({"mint": OWN}));
        }
        let found = |lacks: &[(u64, u64)]| {
            let refused = confirm(&g);
            assert_eq!(refused["member"], page, "quoted {quoted}: {refused}");
            assert_eq!((refused["arm"].as_str(), refused["own"].as_bool(), told(&refused, "lacks")), (Some("already_published"), Some(true), lacks.to_vec()), "quoted {quoted}: {refused}");
            crate::shapes::assert_declared("AlreadyPublished", &json!({"member": refused["member"], "doc": refused["doc"], "own": refused["own"], "lacks": refused["lacks"], "ways": refused["ways"]}));
            refused["doc"].as_str().unwrap().to_string()
        };
        found(&[]);
        insert(&g, &d, 5, "XY");
        found(&[(5, 2)]);
        delete(&g, &d, 1, 6);
        insert(&g, &d, 1, "anew");
        assert_eq!(told(&open(&g, &d, json!({"mint": OWN}))["already_published"], "lacks"), [(1, 4)], "an opening again says it");
        let doc = found(&[(1, 4)]);
        assert_eq!(publications(&g, &d), 1, "quoted {quoted}: one page");
        assert_eq!(open(&g, &d, json!({"doc": doc}))["standing"], "at_head", "the next version, with nothing given up");
        published(&g);
        assert_eq!(words(&g, &format!("{doc}.2")), "anew", "quoted {quoted}");
    }
    g.shell.shutdown();
    drop(sd);
}

/// Another draft's publication names this one and puts its words out. They are not put
/// out beside it a second time while this draft says nothing of its own, whether its
/// publication stood or a part of it was chosen; once it does, by a word more, a word of
/// its base less or another order, that goes out, none of the old words told as gone.
#[test]
fn words_that_another_draft_put_out_are_not_put_out_beside_it() {
    let (g, edition, d) = staged_ground("abcdefgh");
    open(&g, &d, json!({"doc": edition}));
    published(&g);
    let e1 = format!("{edition}.1");
    let second = second_device(&g.dir, &g.sd);
    let put_out = |d: &str| {
        let alternative = g.op(frames::stage(d, None))["addr"].as_str().unwrap().to_string();
        open(&second, &alternative, json!({"doc": edition, "also": [d]}));
        published(&second)["member"].as_str().unwrap().to_string()
    };
    type Change<'c> = &'c dyn Fn(&str);
    let rows: [(&str, Change); 3] = [("a word more", &|d| insert(&g, d, 11, "XY")), ("one of its base less", &|d| delete(&g, d, 5, 1)), ("another order", &|d| (copy(&g, d, 11, d, 1, 2), delete(&g, d, 1, 2)).1)];
    for (what, change) in rows {
        let d = g.staged(&e1, "N ");
        open(&g, &d, json!({"doc": edition}));
        let member = put_out(&d);
        for reopened in [false, true] {
            let refused = confirm(&g);
            assert_eq!((refused["arm"].as_str(), refused["member"].as_str(), refused["own"].as_bool(), told(&refused, "lacks")), (Some("already_published"), Some(member.as_str()), Some(false), vec![]), "{what}: {refused}");
            // One of them is never opened again: its words go to their new address
            // and it gains a word in the one look.
            if !reopened && what != "a word more" {
                assert!(open(&g, &d, json!({"doc": edition}))["already_published"].is_object(), "{what}");
            }
        }
        change(&d);
        let answer = restated(&g, json!({}));
        assert!(!answer["selection"].to_string().contains("absent"), "{what}: no word of it is gone: {answer}");
        let acked = published(&g);
        assert_eq!(words(&g, acked["member"].as_str().unwrap()), words(&g, &d), "{what}: {acked}");
    }
    let d = g.staged(&e1, "N ");
    open(&g, &d, json!({"doc": edition, "selection": [{"origin": d, "i_start": 1, "width": 2}]}));
    put_out(&d);
    let refused = confirm(&g);
    assert_eq!((refused["arm"].as_str(), told(&refused, "not_chosen")), (Some("already_published"), vec![(3, 8)]), "{refused}");
    second.shell.shutdown();
}

/// Another hand writes while a call is at its reads. A word put in as the opening reads
/// the draft is no word that the opening told, and the confirm tells it. Words put ahead
/// of the others after the confirm has read them would have the signature be over other
/// words than are sent, or the board find a passage elsewhere than it was read: either
/// is told as the change it is, never as a fault, and the next confirm publishes the
/// draft as it stands.
#[test]
fn what_another_hand_writes_while_a_call_reads_is_told() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    for (opening, met, at) in [(true, "image", 9), (false, "find_links_v", 1), (false, "publish_cost", 1)] {
        let d = g.draft("abcdefgh");
        if !opening {
            open(&g, &d, json!({"mint": OWN}));
        }
        let (hand, written) = (another_hand(sd.port()), d.clone());
        relay.meets(met, move || {
            hand(&json!({"op": "insert", "doc": written, "at": {"subspace": "1", "ordinal": at.to_string()}, "values": ["XY"]}));
            After::Pass
        });
        if opening {
            open(&g, &d, json!({"mint": OWN}));
        }
        let answer = confirm(&g);
        assert_eq!((answer["outcome"].as_str(), told(&answer, "added")), (Some("restated"), vec![(at, 2)]), "{met}: {answer}");
        assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), words(&g, &d), "{met}");
    }
    g.shell.shutdown();
    drop(sd);
}

/// No empty page and no empty version goes out: of a draft that was empty as it was
/// opened, of one that was emptied since, and of one whose every word was left out by
/// an answer. Filled again, the draft goes out.
#[test]
fn an_empty_draft_is_refused_whenever_it_was_emptied() {
    let (g, edition, s) = staged_ground("ab");
    delete(&g, &s, 1, 2);
    let minted = g.addr(json!({"op": "create_new_document", "account": OWN}));
    for (d, form) in [(s, json!({"doc": edition})), (minted, json!({"mint": OWN}))] {
        open(&g, &d, form.clone());
        for _ in 0..2 {
            let before = g.position();
            let refused = g.call("publication.confirm", json!({"session": g.session})).unwrap_err();
            assert_eq!((refused.name(), g.position()), ("selection_not_arranged", before), "{form}: {refused}");
            open(&g, &d, form.clone());
        }
        insert(&g, &d, 1, "filled");
        assert_eq!(told(&restated(&g, json!({})), "added"), [(1, 6)], "{form}");
        assert_eq!(words(&g, published(&g)["member"].as_str().unwrap()), "filled", "{form}");
    }
    let (origin, d) = (g.draft("quote"), g.addr(json!({"op": "create_new_document", "account": OWN})));
    copy(&g, &d, 1, &origin, 1, 5);
    open(&g, &d, json!({"mint": OWN}));
    let refused = answered(&g, json!({"0.0": "drop"}));
    assert_eq!((refused["arm"].as_str(), refused["inert"].as_str()), (Some("inert"), Some("empty")), "{refused}");
}

/// Lands the standing merge.
fn land(g: &Ground, answers: Value) -> Result<Value, Refusal> {
    let answer = g.call("merge.land", json!({"session": g.session, "answers": answers}))?;
    crate::shapes::assert_declared(match answer["outcome"].as_str() { Some("landed") => "MergeLanded", Some("restated") => "Restated", _ => "PublicationRefused" }, &answer);
    Ok(answer)
}

/// Lands where the answer has to be a re-statement: nothing sent, no record of the
/// merge written and no version marked superseded.
#[track_caller]
fn landing_restated(g: &Ground, f: &Family) -> Value {
    let before = g.position();
    let answer = land(g, json!({})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((answer["outcome"].as_str(), g.position()), (Some("restated"), before), "{answer}");
    assert_eq!(g.op(frames::in_claims(&f.e11))["claims"], json!([]), "no version is superseded");
    answer
}

/// A line put into a draft beside a merge is told by the landing that meets it, which
/// writes nothing, and the next landing publishes the draft as it stands, once, with
/// its claim and its record: over a publication opened before the merge, and over the
/// one that the landing itself left standing where a secret stopped it. What the merge
/// brought is told by none of them.
#[test]
fn a_landing_tells_what_was_put_in_beside_the_merge() {
    for opened in [true, false] {
        let (g, f) = family_ground();
        let l = g.addr(frames::stage(&f.e2, None));
        if opened {
            page_panel(&g, &f, &l);
        }
        merged_into(&g, &f, &f.e11, &l);
        let end = words(&g, &l).chars().count() + 1;
        let gained = if opened {
            insert(&g, &l, end, " more");
            [(end as u64, 5)]
        } else {
            let token = a_token();
            insert(&g, &l, end, &token);
            assert_eq!(land(&g, json!({})).unwrap()["arm"].as_str(), Some("leak_gate"), "the premise");
            delete(&g, &l, end, token.chars().count());
            insert(&g, &l, end, " mended");
            [(end as u64, 7)]
        };
        let answer = landing_restated(&g, &f);
        assert_eq!(told(&answer, "added"), gained, "opened {opened}: {answer}");
        let landed = land(&g, json!({})).unwrap();
        assert_eq!((landed["outcome"].as_str(), landed["supersede"].clone(), landed["record"].is_string()), (Some("landed"), json!([f.e11]), true), "opened {opened}: {landed}");
        assert_eq!(words(&g, landed["member"].as_str().unwrap()), words(&g, &l), "opened {opened}: the page is the draft");
    }
}

/// A part chosen before the merge leaves the merge behind, and its landing would mark
/// the version merged in as superseded for good: the landing says first which words
/// stay behind, the merge's among them.
#[test]
fn a_part_chosen_before_a_merge_is_told_what_it_leaves_behind_before_it_lands() {
    let (g, f) = family_ground();
    let l = g.addr(frames::stage(&f.e2, None));
    open(&g, &l, json!({"doc": f.edition, "selection": [{"origin": f.edition, "i_start": 1, "width": 3}]}));
    merged_into(&g, &f, &f.e11, &l);
    let answer = landing_restated(&g, &f);
    let all = words(&g, &l).chars().count() as u64;
    let brought = words(&g, &l).find(" today").unwrap() as u64 + 1;
    assert_eq!((told(&answer, "added"), told(&answer, "not_chosen"), &answer["marker"]["sides"]), (vec![(brought, 6)], vec![(4, all - 3)], &json!([f.e11])), "{answer}");
    let landed = land(&g, json!({})).unwrap();
    assert_eq!((landed["outcome"].as_str(), words(&g, landed["member"].as_str().unwrap()).as_str(), told(&landed, "not_chosen")), (Some("landed"), "the", vec![(4, all - 3)]), "{landed}");
}

/// The answer that a landing gives at a passage of its panel is not taken for the
/// passage that the merge set under the same number: that one is asked, with the
/// document it is of.
#[test]
fn a_landings_answer_is_taken_for_no_passage_the_merge_brought() {
    let (g, f) = family_ground();
    let (own, theirs) = (g.draft("mine "), g.draft("side "));
    let quoting = |from: &str, quoted: &str| {
        let d = g.addr(frames::stage(from, None));
        copy(&g, &d, 1, quoted, 1, 5);
        d
    };
    let (l, side) = (quoting(&f.e2, &own), quoting(&f.e1, &theirs));
    let panel = page_panel(&g, &f, &l);
    assert_eq!((panel["windows"][0]["ispan"].as_u64(), panel["windows"][0]["origin"].as_str()), (Some(0), Some(own.as_str())), "the premise: {panel}");
    let composed = g.call("merge.compose", json!({"session": g.session, "doc": f.edition, "draft": side, "into": l})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(composed["outcome"].as_str(), Some("landed"), "{composed}");
    assert!(words(&g, &l).starts_with("side "), "the premise: the side's passage is the first: {}", words(&g, &l));
    let before = g.position();
    let owed = land(&g, json!({"0.0": "keep_private"})).unwrap_err().to_value();
    assert_eq!((owed["name"].as_str(), owed["parts"][0]["ispan"].as_u64(), owed["parts"][0]["origin"].as_str(), g.position()), (Some("window_parts_owed"), Some(0), Some(theirs.as_str()), before), "{owed}");
    assert_eq!(land(&g, json!({"0.0": "keep_private"})).unwrap()["outcome"].as_str(), Some("landed"), "answered now");
}
