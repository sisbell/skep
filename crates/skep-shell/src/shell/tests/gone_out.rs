//! A DRAFT THAT HAS GONE OUT makes no other page, and A YES publishes what it was
//! given to (`shell/publication.rs`, **Gone out**, **The statement** and **An answer
//! that was lost**).
//!
//! What became of a draft is crossed with who opens it next as a new page. Every
//! case ends at the board: how many pages hold the draft's words, and what the page
//! reads once the answer's own way on was taken.

use skep_client::board::frames;

use super::changed::{confirm, copy, delete, insert, open, published, publications, told as stretches, words, OWN};
use super::door::After;
use super::publication::{ground, published_ground, relayed_ground, second_device, Ground};
use super::*;
use std::sync::mpsc::channel;

/// Does the calls of a way on in order, as they are written, and confirms its opening.
fn go_on(g: &Ground, way: &Value) -> Value {
    fn filled(v: &Value, addr: &Value, last: &Value) -> Value {
        match v {
            Value::String(s) if s == "$stage.addr" => addr.clone(),
            Value::String(s) if s.starts_with("$last.") => last[&s["$last.".len()..]].clone(),
            Value::Array(list) => list.iter().map(|v| filled(v, addr, last)).collect(),
            Value::Object(members) => members.iter().map(|(k, v)| (k.clone(), filled(v, addr, last))).collect(),
            v => v.clone(),
        }
    }
    let (mut addr, mut last, mut answer) = (Value::Null, Value::Null, Value::Null);
    for step in way.as_array().expect("a list of calls") {
        crate::shapes::assert_declared("WayStep", step);
        let mut with = filled(&step["with"], &addr, &last);
        let call = step["call"].as_str().unwrap();
        answer = if ["stage", "copy"].contains(&call) {
            with["op"] = json!(call);
            if let Some(from) = with.as_object_mut().unwrap().remove("from_") {
                with["from"] = from;
            }
            g.op(with)
        } else {
            with["session"] = json!(g.session);
            g.call(call, with).unwrap_or_else(|r| panic!("{step}: {r}"))
        };
        if call == "stage" {
            addr = answer["addr"].clone();
        }
        last = answer.clone();
        if call == "publication.open" {
            answer = published(g);
        }
    }
    answer
}

/// Returns `d` published as a page of its own.
fn page(g: &Ground, d: &str) -> String {
    open(g, d, json!({"mint": OWN}));
    published(g)["member"].as_str().unwrap().to_string()
}

fn part(d: &str, from: u64, width: u64) -> Value {
    json!([{"origin": d, "i_start": from, "width": width}])
}

/// Every way that the code tells apart by which a draft goes out, and every way by
/// which one only seems to have, each opened next as a new page by whoever may: in
/// the session that knows of it, in one that begins after it, on another device, and
/// on a device that had opened it before. One that went out makes no other page and
/// its answer names the version that holds its words; one that did not makes its own.
#[test]
fn a_draft_that_has_gone_out_makes_no_other_page_whoever_opens_it() {
    let (g, _) = published_ground();
    let quoted = page(&g, &g.draft("a page that stands"));
    let second = second_device(&g.dir, &g.sd);
    let stage = |from: &str| g.addr(frames::stage(from, None));
    let new = || g.addr(json!({"op": "create_new_document", "account": OWN}));
    let quoting = || {
        let d = new();
        copy(&g, &d, 1, &quoted, 3, 4);
        d
    };
    let beside = |rendering: &str, d: &str| {
        open(&g, rendering, json!({"mint": OWN, "also": [d]}));
        published(&g);
    };
    type Made<'c> = (&'static str, bool, Box<dyn Fn() -> String + 'c>, Box<dyn Fn(&str) + 'c>);
    let rows: Vec<Made> = vec![
        ("the whole of it, as a page", true, Box::new(|| g.draft("abcdef")), Box::new(|d| drop(page(&g, d)))),
        (
            "a part of it",
            true,
            Box::new(|| g.draft("abcdef")),
            Box::new(|d| {
                open(&g, d, json!({"mint": OWN, "selection": part(d, 1, 3)}));
                published(&g);
            }),
        ),
        ("words quoted alone", true, Box::new(quoting), Box::new(|d| drop(page(&g, d)))),
        (
            "as a version",
            true,
            Box::new(|| g.staged(&quoted, "new ")),
            Box::new(|d| {
                open(&g, d, json!({"doc": quoted.rsplit_once('.').unwrap().0}));
                published(&g);
            }),
        ),
        (
            "as a version, and a merge has moved its base since",
            true,
            Box::new(|| g.staged(&page(&g, &g.draft("one.\ntwo.\n")), "new ")),
            Box::new(|d| {
                let base = || g.op(frames::doc_metadata(&[d]))["docs"][0]["base"].as_str().unwrap().to_string();
                let doc = base().rsplit_once('.').unwrap().0.to_string();
                let version = |d: &str| {
                    open(&g, d, json!({"doc": doc}));
                    published(&g);
                };
                version(d);
                let made = base();
                let (next, side) = (g.staged(&made, "and "), stage(&made));
                version(&next);
                insert(&g, &side, 15, "three.\n");
                g.call("merge.compose", json!({"session": g.session, "doc": doc, "draft": side, "into": d})).unwrap_or_else(|r| panic!("{r}"));
                assert!(base() != made && words(&g, d) == "and new one.\ntwo.\nthree.\n", "the premise: its base is a version that it did not make");
            }),
        ),
        ("named beside another that says it all", true, Box::new(|| g.draft("abcdef")), Box::new(|d| beside(&stage(d), d))),
        (
            "and put back to before it went out",
            true,
            Box::new(|| g.draft("abcdef")),
            Box::new(|d| {
                let before = g.position();
                page(&g, d);
                delete(&g, d, 1, 2);
                g.call("history.restore", json!({"session": g.session, "draft": d, "at": before, "as_of": g.position()})).unwrap_or_else(|r| panic!("{r}"));
            }),
        ),
        ("staged from a page and left as it was", false, Box::new(|| stage(&quoted)), Box::new(|_| {})),
        (
            "an alternative of one that went out",
            false,
            Box::new(|| {
                let d = g.draft("abcdef");
                page(&g, &d);
                stage(&d)
            }),
            Box::new(|_| {}),
        ),
        (
            "named beside another that lacks a word of it",
            false,
            Box::new(|| g.draft("abcdef")),
            Box::new(|d| {
                let rendering = stage(d);
                delete(&g, &rendering, 1, 2);
                beside(&rendering, d);
            }),
        ),
    ];
    for (what, out, made, goes) in &rows {
        for opener in ["the same session", "one that begins after it", "another device", "one that had opened it before"] {
            let d = made();
            if opener == "one that had opened it before" {
                open(&second, &d, json!({"mint": OWN}));
            }
            goes(&d);
            let next = if opener == "one that begins after it" {
                g.call("session", json!({"board": g.board})).unwrap()["session"].as_str().unwrap().to_string()
            } else {
                g.session.clone()
            };
            let at = if opener.contains("device") || opener.contains("before") { &second } else { &g };
            let before = publications(&g, &d);
            let mut said = Value::Null;
            if opener != "one that had opened it before" {
                let session = if std::ptr::eq(at, &second) { second.session.clone() } else { next.clone() };
                said = at.call("publication.open", json!({"session": session, "draft": d, "mint": OWN, "readable_drafts": [], "published": []})).unwrap_or_else(|r| panic!("{what}, {opener}: {r}"))["already_published"].clone();
                assert_eq!(said.is_object(), *out, "{what}, {opener}: the opening says it: {said}");
            }
            let session = if std::ptr::eq(at, &second) { second.session.clone() } else { next };
            let mut answer = at.call("publication.confirm", json!({"session": session})).unwrap_or_else(|r| panic!("{what}, {opener}: {r}"));
            // One that had opened the draft before is told of what became of its
            // words first, where they have another address by now.
            if answer["outcome"] == "restated" {
                answer = at.call("publication.confirm", json!({"session": session})).unwrap_or_else(|r| panic!("{what}, {opener}: {r}"));
            }
            let made_now = publications(&g, &d) - before;
            if *out {
                assert_eq!((answer["arm"].as_str(), made_now), (Some("already_published"), 0), "{what}, {opener}: {answer}");
                let member = answer["member"].as_str().unwrap();
                assert!(said.is_null() || said["member"] == answer["member"], "{what}, {opener}: {said} {answer}");
                let page = words(&g, member);
                assert!(!page.is_empty() && words(&g, &d).contains(page.trim()) || *what == "named beside another that says it all", "{what}, {opener}: the version named holds its words: {page:?}");
            } else {
                assert_eq!((answer["outcome"].as_str(), made_now), (Some("acknowledged"), 1), "{what}, {opener}: {answer}");
            }
        }
    }
    second.shell.shutdown();
}

/// The side of a merge has not gone out by the merge, though every word of it stands
/// in the version: it makes a page of its own, also where its publication stood open
/// before the merge was made. A draft that a merge was landed in and withdrawn from has
/// not either, though its base has moved to a version that was made since.
#[test]
fn a_merge_puts_out_neither_its_side_nor_a_draft_it_was_taken_out_of() {
    let (g, _) = published_ground();
    for opened_first in [false, true] {
        // A page of three lines, whose head changed the last one.
        let e1 = page(&g, &g.draft("one.\ntwo.\nthree.\n"));
        let edition = e1.rsplit_once('.').unwrap().0;
        let staged = |from: &str| g.addr(frames::stage(from, None));
        let head = staged(&e1);
        insert(&g, &head, 11, "and ");
        open(&g, &head, json!({"doc": edition}));
        published(&g);
        let side = staged(&e1);
        insert(&g, &side, 1, "so ");
        if opened_first {
            open(&g, &side, json!({"mint": OWN}));
        }
        let merged = |side: &str, into: Option<&str>| {
            let mut args = json!({"session": g.session, "doc": edition, "draft": side});
            if let Some(into) = into {
                args["into"] = json!(into);
            }
            let merged = g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"));
            assert_eq!(merged["gaps"], json!([]), "the premise: {merged}");
            merged["into"].as_str().unwrap().to_string()
        };
        let into = merged(&side, None);
        let landed = g.call("merge.land", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(words(&g, landed["member"].as_str().unwrap()), "so one.\ntwo.\nand three.\n", "{landed}");
        assert_eq!(publications(&g, &side), 1, "the premise: the version's row names the side");
        assert!(open(&g, &side, json!({"mint": OWN})).get("already_published").is_none(), "opened first {opened_first}: it has not gone out");
        let mut answer = confirm(&g);
        if answer["outcome"] == "restated" {
            answer = confirm(&g);
        }
        assert_eq!(answer["outcome"], "acknowledged", "opened first {opened_first}: {answer}");
        assert_eq!(open(&g, &into, json!({"mint": OWN}))["already_published"]["member"], landed["member"], "the draft that it was landed in has");

        let (taken_out, other) = (staged(&e1), staged(&e1));
        insert(&g, &other, 6, "or ");
        merged(&other, Some(&taken_out));
        g.call("merge.withdraw", json!({"session": g.session, "draft": taken_out})).unwrap_or_else(|r| panic!("{r}"));
        open(&g, &taken_out, json!({"mint": OWN, "also": [other]}));
        published(&g);
    }
}

/// Each way on that the answer names gets there, done as it is written. A passage of a
/// draft of which another one is out goes beside it, and the third stays private; the
/// same passage gets a page of its own, once; what was typed into a draft that another
/// one's publication named goes in where it stands; and a page that has gone on keeps
/// what it gained.
#[test]
fn each_way_on_that_the_answer_names_gets_there() {
    let (g, _) = published_ground();
    let text = "tea is free. open on monday. the roof leaks. ";
    let notebook = || {
        let d = g.draft(text);
        open(&g, &d, json!({"mint": OWN, "selection": part(&d, 1, 13)}));
        let first = published(&g)["edition"].as_str().unwrap().to_string();
        (d, first)
    };
    let monday = |d: &str| json!({"mint": OWN, "selection": part(d, 14, 16)});

    let (d, first) = notebook();
    let said = open(&g, &d, monday(&d))["already_published"].clone();
    assert_eq!(stretches(&said, "lacks"), [(14, 32)], "{said}");
    go_on(&g, &said["ways"]["next_version"]);
    assert_eq!(words(&g, &first), "tea is free. open on monday. ");
    assert_eq!(open(&g, &d, monday(&d))["already_published"]["ways"], json!({}), "nothing of it is left to go out");

    let (d, first) = notebook();
    let said = open(&g, &d, monday(&d))["already_published"].clone();
    let own = go_on(&g, &said["ways"]["own_page"])["member"].clone();
    assert_eq!((words(&g, own.as_str().unwrap()).as_str(), words(&g, &first).as_str()), ("open on monday. ", "tea is free. "));
    let again = open(&g, &d, monday(&d))["already_published"].clone();
    assert_eq!((again["member"].clone(), again["ways"].clone()), (own, json!({})), "and no second one: {again}");

    let (d, first) = notebook();
    let gone_on = g.addr(frames::stage(&format!("{first}.1"), None));
    insert(&g, &gone_on, 14, "coffee is not. ");
    open(&g, &gone_on, json!({"doc": first}));
    published(&g);
    go_on(&g, &open(&g, &d, monday(&d))["already_published"]["ways"]["next_version"]);
    assert_eq!(words(&g, &first), "tea is free. open on monday. coffee is not. ");

    let d = g.draft("abcdef");
    open(&g, &g.addr(frames::stage(&d, None)), json!({"mint": OWN, "also": [d]}));
    let first = published(&g)["edition"].as_str().unwrap().to_string();
    insert(&g, &d, 4, "XY");
    insert(&g, &d, 9, "Z");
    let ways = open(&g, &d, json!({"mint": OWN}))["already_published"]["ways"].clone();
    assert!(ways["own_page"].is_null(), "a text that has words on a page is shown no way to a second one: {ways}");
    go_on(&g, &ways["next_version"]);
    assert_eq!(words(&g, &first), "abcXYdefZ");

    // A part that went out and was taken out of the draft since is told as gone out.
    let (d, first) = notebook();
    delete(&g, &d, 1, 13);
    let gone = g.call("publication.open", json!({"session": g.session, "draft": d, "mint": OWN, "selection": part(&d, 1, 13), "readable_drafts": [], "published": []})).unwrap_err();
    assert_eq!((gone.name(), gone.to_value()["doc"].as_str()), ("already_published", Some(first.as_str())), "{gone}");

    // A removal taken back puts words in under the address they were typed at, which is
    // another than on the page: the page lacks none of them all the same.
    let d = g.draft("abcdef");
    page(&g, &d);
    delete(&g, &d, 3, 2);
    g.op(frames::reinstate(&d, 3, &[json!({"origin": d, "i_start": format!("{d}.0.1.3"), "width": "2"})], g.position(), None));
    let said = open(&g, &d, json!({"mint": OWN}))["already_published"].clone();
    assert_eq!((words(&g, &d).as_str(), stretches(&said, "lacks"), &said["ways"]), ("abcdef", vec![], &json!({})), "{said}");

    // One that another's publication named has its own base on another page still: what is
    // new goes out on the page that holds its words.
    let source = page(&g, &g.draft("one.\ntwo.\n"));
    let d = g.staged(&source, "new ");
    open(&g, &g.addr(frames::stage(&d, None)), json!({"mint": OWN, "also": [d]}));
    let first = published(&g)["edition"].as_str().unwrap().to_string();
    insert(&g, &d, 5, "line ");
    go_on(&g, &open(&g, &d, json!({"mint": OWN}))["already_published"]["ways"]["next_version"]);
    assert_eq!(words(&g, &first), "new line one.\ntwo.\n");

    // Written anew it is offered a page of its own; typed again word for word, which
    // the page has already, it is not.
    let d = g.draft("one text");
    page(&g, &d);
    delete(&g, &d, 1, 8);
    insert(&g, &d, 1, "one text");
    assert!(open(&g, &d, json!({"mint": OWN}))["already_published"]["ways"]["own_page"].is_null());
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    delete(&g, &d, 1, 8);
    insert(&g, &d, 1, "another altogether");
    let own = go_on(&g, &open(&g, &d, json!({"mint": OWN}))["already_published"]["ways"]["own_page"]);
    assert_eq!(words(&g, own["member"].as_str().unwrap()), "another altogether");
}

/// Where the read that would tell whether the draft went out gets no answer, nothing
/// goes out, at the opening and at the confirm: that is said, with why and with what
/// gets on, and what is said gets on.
#[test]
fn a_read_that_does_not_tell_is_never_taken_for_a_draft_that_did_not_go_out() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let d = g.draft("abcdef");
    let rows: &'static str = Box::leak(format!("/changes?*&under={d}&drafts=true").into_boxed_str());
    let form = json!({"session": g.session, "draft": d, "mint": OWN, "readable_drafts": [], "published": []});
    for at_the_opening in [true, false] {
        if !at_the_opening {
            g.call("publication.open", form.clone()).unwrap();
        }
        relay.meets(rows, || After::Lose);
        let refused = if at_the_opening { g.call("publication.open", form.clone()) } else { g.call("publication.confirm", json!({"session": g.session})) }.unwrap_err();
        relay.up();
        let said = refused.to_value();
        crate::shapes::assert_declared("HaltFace", &said);
        assert_eq!(refused.name(), "gone_out_unknown", "at the opening {at_the_opening}: {said}");
        assert!(said["state"].as_str().unwrap().contains(&d) && said["act"].as_str().unwrap().contains("open the draft again"), "{said}");
        assert_eq!(publications(&g, &d), 0, "nothing went out");
    }
    page(&g, &d);
    g.shell.shutdown();
    drop(sd);
}

/// A yes publishes what it names and nothing else. Two tasks share the session: a yes to
/// the first draft publishes it though the other's publication stands by now, which
/// stays as it is. One that names nothing, a name that a newer statement followed, one
/// that was given up, one that was published, or one that nobody ever gave publishes
/// nothing and is told what became of it. A count says whose figures it gives.
#[test]
fn a_yes_publishes_what_it_names_and_is_told_what_became_of_the_rest() {
    let (g, _) = published_ground();
    let (a, b) = (g.draft("the page of a"), g.draft("the page of b"));
    let name = |answer: &Value, draft: &str| {
        assert_eq!(answer["draft"].as_str(), Some(draft), "{answer}");
        answer["statement"].as_str().unwrap().to_string()
    };
    let yes = |statement: Value| g.call("publication.confirm", json!({"session": g.session, "statement": statement})).unwrap_or_else(|r| panic!("{r}"));
    let refused = |statement: &str| {
        let before = g.position();
        let answer = yes(json!(statement));
        crate::shapes::assert_declared("PublicationRefused", &answer);
        assert_eq!((answer["arm"].as_str(), answer["statement"].as_str(), g.position()), (Some("other_statement"), Some(statement), before), "{answer}");
        assert!(["state", "cause", "act"].iter().all(|word| answer["refusal"][word].is_string()), "{answer}");
        answer
    };
    let first = name(&open(&g, &a, json!({"mint": OWN})), &a);
    let of_b = name(&open(&g, &b, json!({"mint": OWN})), &b);
    let counted = g.call("publication.count", json!({"session": g.session})).unwrap();
    let newer_of_b = name(&counted, &b);
    assert_eq!(refused(&of_b)["became"], "followed");
    let none = yes(Value::Null);
    assert_eq!((none["arm"].as_str(), none["became"].as_str(), none["statement"].is_null()), (Some("other_statement"), Some("not_named"), true), "{none}");
    let unknown = refused("st-0");
    assert!(unknown["became"] == "not_known" && unknown["refusal"]["state"].as_str().unwrap().contains("not known here"), "whether it went out is not said: {unknown}");

    // The count that names a's publication counts that one, though b's stands.
    let counted = g.call("publication.count", json!({"session": g.session, "statement": first})).unwrap();
    let second = name(&counted, &a);
    let stale = g.call("publication.count", json!({"session": g.session, "statement": first})).unwrap_err();
    assert_eq!((stale.name(), stale.to_value()["became"].clone()), ("other_statement", json!("followed")), "{stale}");
    let acked = yes(json!(second));
    assert_eq!(words(&g, acked["member"].as_str().unwrap()), "the page of a", "{acked}");
    assert_eq!(publications(&g, &b), 0);
    for told in [&first, &second] {
        let answer = refused(told);
        assert_eq!((answer["became"].as_str(), answer["member"].clone(), answer["draft"].as_str()), (Some(if *told == first { "followed" } else { "published" }), acked["member"].clone(), Some(a.as_str())), "{answer}");
    }
    let acked = yes(json!(newer_of_b));
    assert_eq!(words(&g, acked["member"].as_str().unwrap()), "the page of b", "it stood as it was: {acked}");
    let c = g.draft("never");
    let given_up = name(&open(&g, &c, json!({"mint": OWN})), &c);
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    assert_eq!(refused(&given_up)["became"], "given_up");
    assert_eq!(publications(&g, &c), 0);
}

/// What is answered of one draft while another's publication is opened is written onto
/// neither the other's nor lost: the yes to each publishes its own.
#[test]
fn an_answer_of_one_draft_changes_nothing_of_a_publication_opened_meanwhile() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let (a, b) = (g.draft("AAAAAAAA"), g.draft("BBBBBBBB"));
    open(&g, &a, json!({"mint": OWN}));
    insert(&g, &a, 1, "more");
    let (met, meets) = channel::<()>();
    let (opened, opens) = channel::<()>();
    relay.meets("find_links_v", move || {
        met.send(()).unwrap();
        opens.recv().unwrap();
        After::Pass
    });
    let form = json!({"session": g.session, "draft": b, "mint": OWN, "readable_drafts": [], "published": []});
    let (of_a, of_b) = thread::scope(|scope| {
        let at = &g;
        let second = scope.spawn(move || {
            meets.recv().unwrap();
            let of_b = at.call("publication.open", form).unwrap();
            opened.send(()).unwrap();
            of_b
        });
        let of_a = confirm(&g);
        (of_a, second.join().unwrap())
    });
    assert_eq!((of_a["outcome"].as_str(), of_a["draft"].as_str(), of_b["draft"].as_str()), (Some("restated"), Some(a.as_str()), Some(b.as_str())), "{of_a}");
    for (statement, reads) in [(&of_b["statement"], "BBBBBBBB"), (&of_a["statement"], "moreAAAAAAAA")] {
        let acked = g.call("publication.confirm", json!({"session": g.session, "statement": statement})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(acked["outcome"], "acknowledged", "{acked}");
        assert_eq!(words(&g, acked["member"].as_str().unwrap()), reads);
    }
    g.shell.shutdown();
    drop(sd);
}

/// Two calls of one program say yes at one moment to a draft in which nothing was typed,
/// which no word of its own would tell from another: one page is made, and the second is
/// told of it, whether it names the same statement or an older one.
#[test]
fn two_yeses_at_one_moment_make_one_page() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let quoted = page(&g, &g.draft("a page that stands"));
    for older in [false, true] {
        let d = g.addr(json!({"op": "create_new_document", "account": OWN}));
        copy(&g, &d, 1, &quoted, 3, 4);
        let opened = open(&g, &d, json!({"mint": OWN}))["statement"].clone();
        let newest = if older { g.call("publication.count", json!({"session": g.session})).unwrap()["statement"].clone() } else { opened.clone() };
        let yes = |statement: &Value| g.call("publication.confirm", json!({"session": g.session, "statement": statement})).unwrap_or_else(|r| panic!("{r}"));
        let (met, meets) = channel::<()>();
        let (ended, ends) = channel::<()>();
        // The first request is held until the second call has ended, or for as long as
        // one that does not wait for the first would take.
        relay.meets("publish", move || {
            met.send(()).unwrap();
            let _ = ends.recv_timeout(Duration::from_secs(2));
            After::Pass
        });
        let (first, second) = thread::scope(|scope| {
            let (yes, opened) = (&yes, &opened);
            let second = scope.spawn(move || {
                meets.recv().unwrap();
                let told = yes(opened);
                let _ = ended.send(());
                told
            });
            (yes(&newest), second.join().unwrap())
        });
        assert_eq!((first["outcome"].as_str(), publications(&g, &d)), (Some("acknowledged"), 1), "{first} {second}");
        assert_eq!((second["became"].as_str(), &second["member"]), (Some(if older { "followed" } else { "published" }), &first["member"]), "older {older}: {second}");
    }
    g.shell.shutdown();
    drop(sd);
}

/// Whoever lost an answer asks again under the same name and has the version, whole and
/// in part, at a first page and at a later version, while the session stands and after it
/// ended; and nothing goes out twice. A name whose session ended with nothing under way
/// was given up; one whose request the board has not shown may still land, and nobody is
/// told that it did not.
#[test]
fn a_lost_answer_is_told_under_the_name_it_was_asked_by() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let base = page(&g, &g.draft("a page"));
    let trunk = base.rsplit_once('.').unwrap().0.to_string();
    for (later, chosen, ended) in [(false, false, true), (false, true, false), (true, false, false), (true, true, true)] {
        let what = format!("later {later}, a part {chosen}, ended {ended}");
        let session = g.call("session", json!({"board": g.board})).unwrap()["session"].as_str().unwrap().to_string();
        let head = g.op(frames::doc_metadata(&[&trunk]))["docs"][0]["head"].as_str().unwrap().to_string();
        let d = g.addr(if later { frames::stage(&head, None) } else { json!({"op": "create_new_document", "account": OWN}) });
        insert(&g, &d, 1, "abcdef");
        let mut form = json!({"session": session, "draft": d, "readable_drafts": [], "published": []});
        form[if later { "doc" } else { "mint" }] = if later { json!(trunk) } else { json!(OWN) };
        if chosen {
            form["selection"] = part(&d, 1, 3);
        }
        let statement = g.call("publication.open", form).unwrap()["statement"].clone();
        relay.meets("publish", || After::Lose);
        let yes = json!({"session": session, "statement": statement});
        assert_eq!(g.call("publication.confirm", yes.clone()).unwrap_err().name(), "unreachable", "{what}");
        relay.up();
        let session = if ended {
            g.shell.sessions.close(&session).expect("the session stood");
            g.call("session", json!({"board": g.board})).unwrap()["session"].clone()
        } else {
            json!(session)
        };
        insert(&g, &d, 1, "new ");
        let told = g.call("publication.confirm", json!({"session": session, "statement": statement})).unwrap_or_else(|r| panic!("{what}: {r}"));
        assert_eq!((told["outcome"].as_str(), told["became"].as_str()), if ended { (Some("refused"), Some("published")) } else { (Some("acknowledged"), None) }, "{what}: {told}");
        let reads = words(&g, told["member"].as_str().unwrap());
        assert!(if chosen { reads == "abc" } else { reads.starts_with("abcdef") }, "{what}: {reads}");
        // What was typed since is in no version yet, and that is said.
        let left_out = stretches(&told, if chosen { "not_chosen" } else { "lacks" });
        assert_eq!(left_out.first(), (!ended).then_some(&(1, 4)), "{what}: {told}");
        assert!(ended || left_out.len() == if chosen { 2 } else { 1 }, "{what}: {told}");
        assert_eq!(publications(&g, &d), 1, "{what}");
        let again = g.call("publication.confirm", json!({"session": session, "statement": statement})).unwrap();
        assert_eq!((again["became"].as_str(), again["member"].clone()), (Some("published"), told["member"].clone()), "{what}: {again}");
    }
    // Words typed since, said by an opening or by the confirm that meets them, are not
    // told as in the version that landed: they go out as the next.
    for opened in [true, false] {
        let d = g.addr(frames::stage(&base, None));
        let form = json!({"doc": trunk});
        insert(&g, &d, 1, "first ");
        let first = open(&g, &d, form.clone())["statement"].clone();
        relay.meets("publish", || After::Lose);
        g.call("publication.confirm", json!({"session": g.session})).unwrap_err();
        relay.up();
        insert(&g, &d, 1, "then ");
        if opened {
            open(&g, &d, form.clone());
            let told = g.call("publication.confirm", json!({"session": g.session, "statement": first})).unwrap();
            assert_eq!((told["became"].as_str(), words(&g, told["member"].as_str().unwrap()).as_str()), (Some("published"), "first a page"), "{told}");
        }
        let answer = confirm(&g);
        let landed = if opened { g.call("publication.confirm", json!({"session": g.session, "statement": first})).unwrap() } else { answer.clone() };
        assert_eq!((words(&g, landed["member"].as_str().unwrap()).as_str(), landed["became"].as_str()), ("first a page", if opened { Some("published") } else { None }), "opened {opened}: {landed}");
        let next = if opened {
            answer
        } else {
            open(&g, &d, form);
            published(&g)
        };
        assert_eq!((next["outcome"].as_str(), words(&g, next["member"].as_str().unwrap()).as_str()), (Some("acknowledged"), "then first a page"), "opened {opened}: {next}");
        assert_eq!(publications(&g, &d), 2, "opened {opened}");
    }
    let session = g.call("session", json!({"board": g.board})).unwrap()["session"].as_str().unwrap().to_string();
    let statement = g.call("publication.open", json!({"session": session, "draft": g.draft("never"), "mint": OWN, "readable_drafts": [], "published": []})).unwrap()["statement"].clone();
    g.shell.sessions.close(&session).expect("the session stood");
    let told = g.call("publication.confirm", json!({"session": g.session, "statement": statement})).unwrap();
    assert_eq!(told["became"], "given_up", "{told}");
    // A count after the lost answer says the same words under another name: whoever asks
    // by either is told of the request, as it stands and once the publication is given up.
    for landed in [false, true] {
        g.position();
        let d = g.draft("still on its way");
        let sent = open(&g, &d, json!({"mint": OWN}))["statement"].clone();
        relay.meets("publish", move || if landed { After::Lose } else { After::Cut });
        assert_eq!(g.call("publication.confirm", json!({"session": g.session, "statement": sent})).unwrap_err().name(), "unreachable");
        relay.up();
        let none = g.call("publication.confirm", json!({"session": g.session, "statement": null})).unwrap();
        assert!(none["became"] == "not_named" && none["refusal"]["state"].as_str().unwrap().contains("may still land"), "{none}");
        let counted = g.call("publication.count", json!({"session": g.session, "statement": sent})).unwrap()["statement"].clone();
        let became = |statement: &Value| {
            let told = g.call("publication.confirm", json!({"session": g.session, "statement": statement})).unwrap();
            assert_eq!(told["member"].is_string(), landed, "landed {landed}: {told}");
            told["became"].as_str().unwrap().to_string()
        };
        assert_eq!(became(&sent), if landed { "followed" } else { "may_land" }, "landed {landed}");
        g.call("publication.cancel", json!({"session": g.session})).unwrap();
        assert_eq!([became(&sent), became(&counted)], if landed { ["followed", "published"] } else { ["may_land", "may_land"] }, "landed {landed}");
        assert_eq!(publications(&g, &d), usize::from(landed));
    }
    // Opened anew it says something else, and what the first yes was to may still land.
    // (The shell holds typed lines after an outage until it has heard from the board.)
    g.position();
    let d = g.draft("still on its way");
    let sent = open(&g, &d, json!({"mint": OWN}))["statement"].clone();
    relay.meets("publish", || After::Cut);
    assert_eq!(g.call("publication.confirm", json!({"session": g.session, "statement": sent})).unwrap_err().name(), "unreachable");
    relay.up();
    insert(&g, &d, 1, "now ");
    open(&g, &d, json!({"mint": OWN}));
    let told = g.call("publication.confirm", json!({"session": g.session, "statement": sent})).unwrap();
    assert_eq!(told["became"], "may_land", "{told}");
    g.shell.shutdown();
    drop(sd);
}

/// The board starts again without the log that its feed is made of. A draft that went out
/// as a page is still told so, by what its own metadata says, and not to write its text
/// into a new draft, which would make a second page of it.
#[test]
fn a_draft_that_went_out_is_told_so_though_the_board_lost_its_rows() {
    let dir = TempDir::new().unwrap();
    let board = dir.path().join("board");
    let sd = spawn(&board, true);
    let first = ground(&dir, &sd);
    let d = first.draft("the words of a page");
    let member = page(&first, &d);
    let port = sd.port();
    first.shell.shutdown();
    drop((first, sd));
    for log in ["commits.log", "feed-index.log"] {
        std::fs::remove_file(board.join(log)).unwrap_or_else(|e| panic!("{log}: {e}"));
    }
    let sd = spawn_at(&board, true, port);
    let g = second_device(&dir, &sd);
    let deadline = Instant::now() + Duration::from_secs(180);
    let said = loop {
        match g.call("publication.open", json!({"session": g.session, "draft": d, "mint": OWN, "readable_drafts": [], "published": []})) {
            Ok(panel) => break panel,
            // While the feed is made anew nothing is said of the draft.
            Err(refused) => assert!(refused.to_value().to_string().contains("rebuil") && Instant::now() < deadline, "{refused}"),
        }
        thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(said["already_published"]["member"].as_str(), Some(member.as_str()), "{said}");
    assert_eq!(confirm(&g)["arm"], "already_published");
    g.shell.shutdown();
    drop(sd);
}
