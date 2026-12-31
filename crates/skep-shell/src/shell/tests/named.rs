//! A LANDING PUBLISHES THE MERGE THAT ITS CALLER WAS SHOWN (`shell/merge/named.rs`;
//! PUB-2908): tasks that share one session each compose one, and none lands another's.
//!
//! Every case ends at the board: which page has a new version, and what it reads.

use skep_client::board::frames;

use super::publication::{ground_under, Ground};
use super::unsettled::{meeting, stage, words, write, Meeting};
use super::*;

/// The page that two hands change, each at a line of its own: no gap is left.
const LIST: &str = "one: a\ntwo: a\nthree: a\nfour: a\nfive: a\n";

/// Runs `case` with an agent at the shell, no person present.
fn with_an_agent(case: impl FnOnce(&Ground)) {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let g = ground_under(&dir, &sd, ArmConfig::Refuse);
    case(&g);
    g.shell.shutdown();
    sd.shutdown();
}

/// A page whose head has `one: b`, and whose version beside it has `five: <with>`.
fn apart(g: &Ground, with: &'static str) -> Meeting {
    meeting(g, LIST, |head| write(g, head, "one: a", "one: b"), |other| write(g, other, "five: a", with))
}

fn compose(g: &Ground, m: &Meeting, more: Value) -> Value {
    let report = m.compose(g, more);
    assert!(report["outcome"] != "refused" && report.get("unsettled").is_none(), "{report}");
    report
}

fn into(report: &Value) -> &str {
    report["into"].as_str().unwrap()
}

fn land(g: &Ground, with: Value) -> Result<Value, Refusal> {
    let mut args = with;
    args["session"] = json!(g.session);
    g.call("merge.land", args)
}

/// Checks that the landing publishes nothing, since it does not say which merge it
/// means, and that what it is told says what to name.
fn sends_nothing(g: &Ground, with: Value, says: &str) {
    let before = g.position();
    let refusal = land(g, with.clone()).expect_err(&format!("{with} lands"));
    let told = refusal.to_value();
    assert_eq!((refusal.name(), g.position()), ("which_merge", before), "{with}: {told}");
    assert!(told["state"].as_str().is_some_and(|state| state.starts_with("nothing was published")) && told["act"].as_str().is_some_and(|act| act.contains(says)), "{with}: {told}");
}

/// The version of the page of `m` that its merge makes.
fn next(m: &Meeting) -> String {
    format!("{}.3", m.doc)
}

fn is_out(g: &Ground, member: &str) -> bool {
    g.op(frames::doc_metadata(&[member]))["docs"][0]["code"].is_null()
}

/// Checks that `landed` is the merge of `m`, alone and whole.
fn is_the_merge_of(g: &Ground, m: &Meeting, landed: &Value, reads: &str) {
    assert_eq!((landed["outcome"].as_str(), landed["member"].as_str()), (Some("landed"), Some(next(m).as_str())), "{landed}");
    assert_eq!(words(g, &next(m)), LIST.replace("one: a", "one: b").replace("five: a", reads));
}

/// TWO TASKS EACH COMPOSE A MERGE, and each lands its own, whichever is first to
/// land. A landing that names none sends nothing, before the first is out and after
/// it, when it may be that one's call sent again.
#[test]
fn each_of_two_tasks_lands_its_own_merge_in_either_order() {
    for first_lands_first in [true, false] {
        with_an_agent(|g| {
            let (one, other) = (apart(g, "five: one's"), apart(g, "five: the other's"));
            let (ones, others) = (compose(g, &one, json!({})), compose(g, &other, json!({})));
            sends_nothing(g, json!({}), "`into` and `as_of`");
            let mut turns = [(&one, &ones, "five: one's"), (&other, &others, "five: the other's")];
            if !first_lands_first {
                turns.reverse();
            }
            let [(m, report, reads), (later, later_report, later_reads)] = turns;
            is_the_merge_of(g, m, &land(g, json!({"into": into(report), "as_of": report["as_of"]})).unwrap_or_else(|r| panic!("{r}")), reads);
            assert!(!is_out(g, &next(later)), "the other task's merge went out with it");
            sends_nothing(g, json!({}), "`into` and `as_of`");
            // The first one's call sent again: its own merge is gone, and no other goes out.
            let again = land(g, json!({"into": into(report), "as_of": report["as_of"]})).expect_err("landed twice");
            assert_eq!(again.name(), "no_merge");
            assert!(!is_out(g, &next(later)));
            // By the report alone, which is of one draft.
            is_the_merge_of(g, later, &land(g, json!({"as_of": later_report["as_of"]})).unwrap_or_else(|r| panic!("{r}")), later_reads);
        });
    }
}

/// WHAT ANOTHER TASK DOES MEANWHILE changes nothing for a landing that is named: it
/// opens a publication, takes its own merge back, or was refused one. One that is not
/// named is stopped by each that asked for a merge.
#[test]
fn a_named_landing_goes_out_whatever_another_task_did_meanwhile() {
    with_an_agent(|g| {
        let (one, other) = (apart(g, "five: one's"), apart(g, "five: the other's"));
        let report = compose(g, &one, json!({}));
        // Nobody asked for another yet: there is one that it can mean.
        let refused = g.call("merge.compose", json!({"session": g.session, "doc": other.doc, "draft": g.draft("never staged")})).expect_err("a draft with no base");
        assert_eq!(refused.name(), "base_unknown");
        sends_nothing(g, json!({}), "`into` and `as_of`");
        compose(g, &other, json!({}));
        let page = g.draft("a page of the other task's");
        g.call("publication.open", json!({"session": g.session, "draft": page, "mint": "1.0.1"})).unwrap_or_else(|r| panic!("{r}"));
        // The unnamed undo is the latest one's, as it was.
        let undone = g.call("merge.undo", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
        assert_ne!(undone["draft"], report["into"]);
        let none = g.call("merge.undo", json!({"session": g.session})).expect_err("it takes back no other task's merge");
        assert_eq!(none.name(), "no_merge");
        is_the_merge_of(g, &one, &land(g, json!({"into": into(&report)})).unwrap_or_else(|r| panic!("{r}")), "five: one's");
        assert!(!is_out(g, &next(&other)));
    });
}

/// ONE MERGE ALONE lands as it always did, with nothing named, and so it does where
/// it was composed twice.
#[test]
fn one_merge_alone_lands_with_nothing_named() {
    with_an_agent(|g| {
        let one = apart(g, "five: one's");
        let report = compose(g, &one, json!({}));
        assert_eq!(compose(g, &one, json!({"into": into(&report)}))["outcome"], "reopened");
        is_the_merge_of(g, &one, &land(g, json!({})).unwrap_or_else(|r| panic!("{r}")), "five: one's");
    });
}

/// TWO MERGES IN ONE DRAFT, one landed over the other: the draft does not say which
/// is meant, and the report does. The report of the first lands nothing.
#[test]
fn of_two_merges_in_one_draft_the_report_says_which() {
    with_an_agent(|g| {
        let one = apart(g, "five: one's");
        // A second version beside the head, by another hand.
        let first = format!("{}.1", one.doc);
        let beside = stage(g, &first);
        write(g, &beside, "three: a", "three: the other's");
        let draft = stage(g, &one.head);
        let report = compose(g, &one, json!({"into": draft}));
        let other = g.call("merge.compose", json!({"session": g.session, "doc": one.doc, "draft": beside, "into": draft})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(other["outcome"], "landed", "{other}");
        sends_nothing(g, json!({"into": draft}), "`as_of` too");
        sends_nothing(g, json!({"into": draft, "as_of": report["as_of"]}), "with no `into`");
        let landed = land(g, json!({"into": draft, "as_of": other["as_of"]})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(landed["outcome"], "landed", "{landed}");
        assert_eq!(words(g, &next(&one)), LIST.replace("one: a", "one: b").replace("three: a", "three: the other's"));
    });
}

/// A PERSON AT THE PAGE lands the merge that it shows, the latest, and names none.
#[test]
fn at_the_page_the_latest_merge_lands_with_nothing_named() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let g = ground_under(&dir, &sd, ArmConfig::default());
    let (one, other) = (apart(&g, "five: one's"), apart(&g, "five: the other's"));
    compose(&g, &one, json!({}));
    compose(&g, &other, json!({}));
    is_the_merge_of(&g, &other, &land(&g, json!({})).unwrap_or_else(|r| panic!("{r}")), "five: the other's");
    assert!(!is_out(&g, &next(&one)));
    g.shell.shutdown();
    sd.shutdown();
}
