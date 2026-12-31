//! NO MERGE GOES PUBLIC WITH A GAP THAT NOBODY SETTLED, and whoever is stopped gets
//! through (`shell/gaps.rs`, `shell/merge/answered.rs`; CHANGE-SETS-1070, CLIENT-2470).
//!
//! Every way by which the words of a merge can go out is crossed with a gap that is open
//! and the same one settled. A case ends at the board: what was published, what is marked
//! superseded, what the page reads and what its record says of the gap.

use skep_client::board::frames;

use super::door::After;
use super::publication::{a_token, another_hand, ground, published_ground, relayed_ground, second_device, Ground};
use super::*;

/// The page that two hands change, a line for each shelf.
const SHELVES: &str = "Shelf 1: count it monthly.\nShelf 5: count it monthly.\nShelf 9: count it monthly.\n";

/// The account every draft here is of.
const OWN: &str = "1.0.1";

pub(super) fn words(g: &Ground, doc: &str) -> String {
    g.text(doc, 10_000)
}

fn insert(g: &Ground, doc: &str, at: usize, text: &str) {
    g.op(json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "values": [text], "as_of": g.position()}));
}

/// Quotes `width` words of `source`, from `from` on, in `doc` at `at`.
fn quote(g: &Ground, doc: &str, at: usize, source: &str, from: usize, width: usize) {
    g.op(json!({"op": "copy", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "specs": [{"source": source, "span": {"start": format!("1.{from}"), "width": format!("0.{width}")}}], "as_of": g.position()}));
}

/// Opens the publication of `draft` in `form`.
fn open(g: &Ground, draft: &str, form: Value) -> Value {
    let mut args = json!({"session": g.session, "draft": draft, "readable_drafts": [], "published": []});
    args.as_object_mut().unwrap().extend(form.as_object().unwrap().clone());
    let panel = g.call("publication.open", args).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("PublicationPanel", &panel);
    panel
}

/// Puts `new` in the place of `old` in `doc`.
pub(super) fn write(g: &Ground, doc: &str, old: &str, new: &str) {
    let answer = g.call("text.replace", json!({"session": g.session, "doc": doc, "old": old, "new": new})).unwrap_or_else(|r| panic!("{r}"));
    assert!(answer["outcome"] == "replaced", "{old:?} in {doc}: {answer}");
}

pub(super) fn stage(g: &Ground, from: &str) -> String {
    g.addr(frames::stage(from, None))
}

/// Confirms the publication that stands, no answer at a gap in the call.
fn confirm(g: &Ground) -> Value {
    g.call("publication.confirm", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"))
}

/// Publishes `draft` as `form` asks, and returns the version.
fn publish(g: &Ground, draft: &str, form: Value) -> String {
    open(g, draft, form);
    let answer = confirm(g);
    assert_eq!(answer["outcome"], "acknowledged", "{answer}");
    answer["member"].as_str().unwrap().to_string()
}

/// A document of `text`, its head changed by one hand and an alternative by another.
pub(super) struct Meeting {
    pub(super) doc: String,
    pub(super) head: String,
    alternative: String,
}

pub(super) fn meeting(g: &Ground, text: &str, head: impl Fn(&str), alternative: impl Fn(&str)) -> Meeting {
    let first = publish(g, &g.draft(text), json!({"mint": OWN}));
    let doc = first.rsplit_once('.').unwrap().0.to_string();
    let (one, other) = (stage(g, &first), stage(g, &first));
    head(&one);
    alternative(&other);
    let head = publish(g, &one, json!({"doc": doc}));
    let alternative = publish(g, &other, json!({"doc": doc}));
    assert!(alternative.starts_with(&format!("{first}.")), "the premise: it stands beside the head: {alternative}");
    Meeting { doc, head, alternative }
}

/// The second shelf counted every Friday by the head, and once a year by the other.
fn shelves(g: &Ground) -> Meeting {
    let change = |with: &'static str| move |d: &str| write(g, d, "Shelf 5: count it monthly.", with);
    meeting(g, SHELVES, change("Shelf 5: count it every Friday."), change("Shelf 5: count it once a year."))
}

impl Meeting {
    /// Composes the merge, into `into` where one is named.
    pub(super) fn compose(&self, g: &Ground, more: Value) -> Value {
        let mut args = json!({"session": g.session, "doc": self.doc, "alternative": self.alternative, "resolutions": {}});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let answer = g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"));
        crate::shapes::assert_declared(if answer["outcome"] == "refused" { "PublicationRefused" } else { "MergeReport" }, &answer);
        answer
    }

    /// Lands the merge in `into`, or a draft staged for it from the head, the
    /// alternative's words taken at its gap where it is to be `settled`; returns the draft.
    fn landed(&self, g: &Ground, into: Option<&str>, settled: bool) -> String {
        let into = into.map_or_else(|| stage(g, &self.head), str::to_string);
        let report = self.compose(g, json!({"into": into}));
        if settled {
            let answered = self.compose(g, json!({"into": into, "resolutions": {"1": {"keep_only": 1}}, "as_of": report["unsettled"]["as_of"]}));
            assert!(answered["outcome"] == "landed" && answered.get("unsettled").is_none(), "{answered}");
        }
        into
    }

    fn superseded(&self, g: &Ground) -> bool {
        !g.op(frames::in_claims(&self.alternative))["claims"].as_array().unwrap().is_empty()
    }
}

/// The versions that the claimant's account published after `since`.
fn versions(g: &Ground, since: u64) -> Vec<String> {
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let rows = changes_under(&entry.board, &entry.token, OWN, since);
    rows.iter().filter(|row| row["op"] == "publish").map(|row| row["docs"][0].as_str().unwrap().to_string()).collect()
}

/// The pieces of the line of `doc` that holds `word`, as a selection names them.
fn line_with(g: &Ground, doc: &str, word: &str) -> Value {
    let text = words(g, doc);
    let at = text.find(word).unwrap();
    let from = text[..at].rfind('\n').map_or(0, |n| n + 1);
    let to = text[at..].find('\n').map_or(text.len(), |n| at + n + 1);
    let image = g.op(frames::image(doc, from as u64 + 1, (to - from) as u64));
    let piece = |r: &Value| {
        let (origin, at) = r["i_start"].as_str().unwrap().rsplit_once(".0.1.").unwrap();
        json!({"origin": origin, "i_start": at.parse::<u64>().unwrap(), "width": r["width"].as_str().unwrap().parse::<u64>().unwrap()})
    };
    image["ispans"].as_array().unwrap().iter().map(piece).collect()
}

/// Every way by which a merge's words go public, by whatever call and whatever became of
/// the merged draft since. With the gap open nothing is published, nothing is marked
/// superseded and the answer names that gap alone; with it settled the same way goes
/// through, and the page has the line that was chosen.
#[test]
fn no_way_publishes_a_gap_that_nobody_settled_and_each_publishes_a_settled_one() {
    let (g, _) = published_ground();
    let land = |g: &Ground| g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let as_page = |g: &Ground, draft: &str, more: Value| {
        let mut form = json!({"mint": OWN});
        form.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        open(g, draft, form);
        confirm(g)
    };
    // The merged draft is itself the side of a merge.
    let again = |m: &Meeting, into: &str| {
        let args = json!({"session": g.session, "doc": m.doc, "draft": into, "resolutions": {}});
        g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"))["into"].as_str().unwrap().to_string()
    };
    // What the way is, whether it adds a version to the document, and the way itself.
    type Way<'w> = (&'static str, bool, Box<dyn Fn(&Meeting, bool) -> Value + 'w>);
    let ways: Vec<Way> = vec![
        ("the landing", true, Box::new(|m, settled| (m.landed(&g, None, settled), land(&g)).1)),
        (
            "the page's next version", true,
            Box::new(|m, settled| {
                open(&g, &m.landed(&g, None, settled), json!({"doc": m.doc}));
                confirm(&g)
            }),
        ),
        ("a page of its own", false, Box::new(|m, settled| as_page(&g, &m.landed(&g, None, settled), json!({})))),
        (
            "a part that holds the place", false,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                as_page(&g, &into, json!({"selection": line_with(&g, &into, "Shelf 5")}))
            }),
        ),
        ("a copy of the draft", false, Box::new(|m, settled| as_page(&g, &stage(&g, &m.landed(&g, None, settled)), json!({})))),
        (
            "a draft with no recorded base", false,
            Box::new(|m, settled| {
                let bare = g.addr(json!({"op": "create_new_document", "account": OWN}));
                as_page(&g, &m.landed(&g, Some(&bare), settled), json!({}))
            }),
        ),
        (
            "the merge withdrawn, its words kept", false,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                g.call("merge.withdraw", json!({"session": g.session, "draft": into})).unwrap_or_else(|r| panic!("{r}"));
                as_page(&g, &into, json!({}))
            }),
        ),
        (
            "the merge undone, its words brought back", false,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                let at = g.position();
                g.call("merge.undo", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
                g.call("history.restore", json!({"session": g.session, "draft": into, "at": at, "as_of": g.position()})).unwrap_or_else(|r| panic!("{r}"));
                as_page(&g, &into, json!({}))
            }),
        ),
        (
            "quoted by a draft that names it nowhere", false,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                let quoting = g.draft("From the shelves: ");
                quote(&g, &quoting, 19, &into, 1, words(&g, &into).len());
                as_page(&g, &quoting, json!({}))
            }),
        ),
        (
            "named beside another draft", false,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                as_page(&g, &stage(&g, &into), json!({"also": [into]}))
            }),
        ),
        (
            "the side of another merge", true,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                let gone_on = stage(&g, &m.head);
                write(&g, &gone_on, "Shelf 9: count it monthly.", "Shelf 9: count it daily.");
                publish(&g, &gone_on, json!({"doc": m.doc}));
                again(m, &into);
                land(&g)
            }),
        ),
        (
            "the side of another merge, on a page of its own",
            true,
            Box::new(|m, settled| {
                let into = m.landed(&g, None, settled);
                let gone_on = stage(&g, &m.head);
                write(&g, &gone_on, "Shelf 9: count it monthly.", "Shelf 9: count it daily.");
                publish(&g, &gone_on, json!({"doc": m.doc}));
                as_page(&g, &again(m, &into), json!({}))
            }),
        ),
        (
            "a publication opened before the merge came in", true,
            Box::new(|m, settled| {
                let draft = stage(&g, &m.head);
                insert(&g, &draft, 1, "Count: ");
                open(&g, &draft, json!({"doc": m.doc}));
                m.landed(&g, Some(&draft), settled);
                let answer = confirm(&g);
                if answer["outcome"] == "restated" { confirm(&g) } else { answer }
            }),
        ),
    ];
    let one = shelves(&g);
    for (way, adds, go) in &ways {
        for settled in [false, true] {
            let another = adds.then(|| shelves(&g));
            let m = another.as_ref().unwrap_or(&one);
            let before = g.position();
            let answer = go(m, settled);
            // The one version that a way makes on the way to its own has the head's line.
            let gone: Vec<String> = versions(&g, before).into_iter().filter(|version| !words(&g, version).contains("Shelf 5: count it every Friday.\n")).collect();
            if settled {
                assert!(["landed", "acknowledged"].map(Some).contains(&answer["outcome"].as_str()), "{way}: {answer}");
                assert_eq!(gone.len(), 1, "{way}: {gone:?}");
                assert!(words(&g, &gone[0]).contains("Shelf 5: count it once a year.\n") && !words(&g, &gone[0]).contains("Friday"), "{way}: {:?}", words(&g, &gone[0]));
            } else {
                assert!(gone.is_empty() && !m.superseded(&g), "{way}: published with a gap that nobody settled: {:?}", gone.iter().map(|version| words(&g, version)).collect::<Vec<_>>());
                assert_eq!((answer["outcome"].as_str(), answer["arm"].as_str()), (Some("refused"), Some("unsettled_gaps")), "{way}: {answer}");
                assert_eq!(answer["gaps"].as_array().unwrap().len(), 1, "{way}: the open gap and no other: {answer}");
                crate::shapes::assert_declared("PublicationRefused", &answer);
            }
        }
    }
}

/// A gap is met wherever its words stand. A quotation beside the page's own line, one in
/// that line's place whose private side the publication names, a copy of a draft that the
/// merge was withdrawn from, a merge made anew since, a side that quotes, a second copy of
/// the line in the merged draft, and lines that were moved together: none hides it, and none
/// stops it once it is settled.
///
/// The ways are gone through by a third of them a test.
fn met_wherever_its_words_stand(third: usize) {
    let (g, _) = published_ground();
    let line = |doc: &str| {
        let text = words(&g, doc);
        let from = text.find("Shelf 5").unwrap();
        (from + 1, text[from..].find('\n').unwrap() + 1)
    };
    let land = || g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    // The page's next version from a draft staged from its head, in which the merged line
    // stands `behind` the page's text or in the place of its own line.
    let quoting = |m: &Meeting, into: &str, behind: bool| {
        let draft = stage(&g, &m.head);
        let (at, width) = line(&draft);
        let at = if behind {
            words(&g, &draft).len() + 1
        } else {
            g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": at.to_string()}, "width": width.to_string(), "as_of": g.position()}));
            at
        };
        let (from, width) = line(into);
        quote(&g, &draft, at, into, from, width);
        draft
    };
    let next = |m: &Meeting, draft: &str, also: &[&str]| {
        open(&g, draft, json!({"doc": m.doc, "also": also}));
        confirm(&g)
    };
    // The same merge with its side still a private draft.
    let unchanged = std::cell::Cell::new(0);
    let private = |settled: bool| {
        let mut m = shelves(&g);
        m.alternative = stage(&g, &format!("{}.1", m.doc));
        unchanged.set(g.position());
        write(&g, &m.alternative, "Shelf 5: count it monthly.", "Shelf 5: count it once a year.");
        let compose = |more: Value| {
            let mut args = json!({"session": g.session, "doc": m.doc, "draft": m.alternative, "resolutions": {}});
            args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"))
        };
        let report = compose(json!({}));
        let into = report["into"].as_str().unwrap().to_string();
        if settled {
            compose(json!({"into": into, "resolutions": {"1": {"keep_only": 1}}, "as_of": report["unsettled"]["as_of"]}));
        }
        (m, into)
    };
    let put_back = |draft: &str, at: u64| g.call("history.restore", json!({"session": g.session, "draft": draft, "at": at, "as_of": g.position()})).unwrap_or_else(|r| panic!("{r}"));
    // That merge made anew in the same draft once its side changed another shelf instead:
    // it has no gap now.
    let anew = |m: &Meeting, into: &str| {
        g.call("merge.withdraw", json!({"session": g.session, "draft": into})).unwrap_or_else(|r| panic!("{r}"));
        put_back(&m.alternative, unchanged.get());
        write(&g, &m.alternative, "Shelf 9: count it monthly.", "Shelf 9: count it daily.");
        let report = g.call("merge.compose", json!({"session": g.session, "doc": m.doc, "draft": m.alternative, "into": into, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
        assert!(report["outcome"] == "landed" && report["gaps"] == json!([]), "{report}");
    };
    type Way<'w> = (&'static str, Box<dyn Fn(bool) -> Value + 'w>);
    let ways: Vec<Way> = vec![
        ("quoted behind the page's own line", Box::new(|settled| {
            let m = shelves(&g);
            next(&m, &quoting(&m, &m.landed(&g, None, settled), true), &[])
        })),
        ("quoted in the line's place, the private side named", Box::new(|settled| {
            let (m, into) = private(settled);
            next(&m, &quoting(&m, &into, false), &[&m.alternative])
        })),
        ("copied from a draft that the merge was withdrawn from, the private side named", Box::new(|settled| {
            let (m, into) = private(settled);
            g.call("merge.withdraw", json!({"session": g.session, "draft": into})).unwrap_or_else(|r| panic!("{r}"));
            next(&m, &stage(&g, &into), &[&m.alternative])
        })),
        ("the merge made anew without it, and the draft put back to how it stood before", Box::new(|settled| {
            let (m, into) = private(settled);
            let stood = g.position();
            anew(&m, &into);
            put_back(&into, stood);
            next(&m, &into, &[&m.alternative])
        })),
        ("quoted before the merge was made anew in that draft, which is named", Box::new(|settled| {
            let (m, into) = private(settled);
            let draft = quoting(&m, &into, true);
            anew(&m, &into);
            next(&m, &draft, &[&m.alternative, &into])
        })),
        ("quoted by the side of another merge", Box::new(|settled| {
            let m = shelves(&g);
            let side = quoting(&m, &m.landed(&g, None, settled), false);
            let gone_on = stage(&g, &m.head);
            write(&g, &gone_on, "Shelf 9: count it monthly.", "Shelf 9: count it daily.");
            publish(&g, &gone_on, json!({"doc": m.doc}));
            let report = g.call("merge.compose", json!({"session": g.session, "doc": m.doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
            assert_eq!(report["unsettled"]["gaps"].as_array().map(Vec::len), (!settled).then_some(1), "composing tells it: {report}");
            land()
        })),
        ("quoted behind a page whose last words have the addresses before it", Box::new(|settled| {
            // One hand wrote into a line that the other took out; its words were published
            // right behind the page's own.
            let m = meeting(&g, SHELVES, |d| write(&g, d, "Shelf 5: count it monthly.\n", ""), |d| write(&g, d, "monthly.\nShelf 9", "monthly or once a year.\nShelf 9"));
            let into = stage(&g, &m.head);
            let report = m.compose(&g, json!({"into": into}));
            if settled {
                m.compose(&g, json!({"into": into, "resolutions": {"1": {"keep_only": 1}}, "as_of": report["unsettled"]["as_of"]}));
            }
            let text = words(&g, &into);
            let from = text.find(if settled { "Shelf 5" } else { " or once" }).unwrap();
            let draft = stage(&g, &m.head);
            quote(&g, &draft, words(&g, &draft).len() + 1, &into, from + 1, text[from..].find('\n').unwrap() + 1);
            next(&m, &draft, &[])
        })),
        ("quoted whole in a draft that is then copied, every word the page's own", Box::new(|settled| {
            // One hand wrote into a line that the other took out: what is left of it stands
            // before the next line, and nothing of it is the other's.
            let m = meeting(&g, SHELVES, |d| write(&g, d, "count it monthly.\nShelf 9", "count it once a year.\nShelf 9"), |d| write(&g, d, "Shelf 5: count it monthly.\n", ""));
            let into = stage(&g, &m.head);
            let report = m.compose(&g, json!({"into": into}));
            if settled {
                m.compose(&g, json!({"into": into, "resolutions": {"1": {"keep_only": 0}}, "as_of": report["unsettled"]["as_of"]}));
            }
            let draft = stage(&g, &m.head);
            g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": "1"}, "width": words(&g, &draft).len().to_string(), "as_of": g.position()}));
            quote(&g, &draft, 1, &into, 1, words(&g, &into).len());
            let copy = stage(&g, &draft);
            if settled {
                // The line taken is the page's: a line more, for something to go out.
                insert(&g, &copy, 1, "New.\n");
            }
            next(&m, &copy, &[])
        })),
        ("quoted whole, the two sides' words meeting within the place", Box::new(|settled| {
            // One hand wrote on at the end of the last line and added a line; the other put
            // another line in that one's stead. The place reaches to the end of the text.
            let end = SHELVES.len();
            let one = |d: &str| (insert(&g, d, end + 1, "Shelf 10: new.\n"), insert(&g, d, end, " Or weekly.")).1;
            let other = |d: &str| (write(&g, d, "Shelf 9: count it monthly.\n", ""), insert(&g, d, SHELVES.find("Shelf 9").unwrap() + 1, "Shelf 6: once a year.\n")).1;
            let m = meeting(&g, SHELVES, one, other);
            let into = stage(&g, &m.head);
            let report = m.compose(&g, json!({"into": into}));
            if settled {
                m.compose(&g, json!({"into": into, "resolutions": {report["unsettled"]["gaps"][0]["gap"].as_str().unwrap(): {"keep_only": 1}}, "as_of": report["unsettled"]["as_of"]}));
            }
            let draft = stage(&g, &m.head);
            g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": "1"}, "width": words(&g, &draft).len().to_string(), "as_of": g.position()}));
            quote(&g, &draft, 1, &into, 1, words(&g, &into).len());
            next(&m, &draft, &[])
        })),
        ("quoted into a version that has the two lines apart", Box::new(|settled| {
            // Every word that is quoted stands in the page, in that order.
            let m = shelves(&g);
            let into = m.landed(&g, None, settled);
            let apart = m.landed(&g, None, false);
            write(&g, &apart, "every Fridaonce", "every Friday.\nShelf 5: count it once");
            let stopped = land();
            let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {"1": "as_it_reads"}, "as_of": stopped["as_of"]})).unwrap_or_else(|r| panic!("{r}"));
            let draft = stage(&g, landed["member"].as_str().unwrap_or_else(|| panic!("{landed}")));
            let text = words(&g, &draft);
            let (from, to) = (text.find("Shelf 5").unwrap(), text.find("Shelf 9").unwrap());
            g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": (from + 1).to_string()}, "width": (to - from).to_string(), "as_of": g.position()}));
            let (at, width) = line(&into);
            quote(&g, &draft, from + 1, &into, at, width);
            next(&m, &draft, &[])
        })),
        ("copied in the merged draft, one of the two written anew", Box::new(|settled| {
            let m = shelves(&g);
            let into = m.landed(&g, None, settled);
            let (from, width) = line(&into);
            quote(&g, &into, words(&g, &into).len() + 1, &into, from, width);
            if !settled {
                write(&g, &into, "Shelf 5: count it every Fridaonce a year.\nShelf 9", "Shelf 5: count it once a year.\nShelf 9");
            }
            let answer = land();
            if answer["outcome"] == "restated" { land() } else { answer }
        })),
        ("both lines of it moved together", Box::new(|settled| {
            let at = SHELVES.find("Shelf 9").unwrap() + 1;
            let m = meeting(&g, SHELVES, |d| insert(&g, d, at, "Shelf 7: every Friday.\n"), |d| insert(&g, d, at, "Shelf 7: count it once a year.\n"));
            let into = stage(&g, &m.head);
            let report = m.compose(&g, json!({"into": into}));
            if settled {
                m.compose(&g, json!({"into": into, "resolutions": {"1": "keep_both"}, "as_of": report["unsettled"]["as_of"]}));
            }
            g.call("text.move", json!({"session": g.session, "doc": into, "first": 3, "last": 4, "before": 1})).unwrap_or_else(|r| panic!("{r}"));
            let again = m.compose(&g, json!({"into": into}));
            assert_eq!((again["gaps"][0]["settled"].as_bool(), again.get("unsettled").is_none()), (Some(settled), settled), "one answer does not say both: {again}");
            if !settled {
                // Put apart, the later one first, they show an order and no choice.
                g.call("text.move", json!({"session": g.session, "doc": into, "first": 1, "last": 1, "before": 4})).unwrap_or_else(|r| panic!("{r}"));
                let apart = m.compose(&g, json!({"into": into}));
                assert_eq!((&apart["gaps"][0]["settled"], apart["unsettled"].is_object()), (&json!(false), true), "{apart}");
            }
            land()
        })),
    ];
    for (way, go) in ways.iter().skip(third).step_by(3) {
        for settled in [false, true] {
            let before = g.position();
            let answer = go(settled);
            let gone: Vec<String> = versions(&g, before).iter().map(|version| words(&g, version)).filter(|text| text.contains("Fridaonce")).collect();
            if settled {
                let page = words(&g, answer["member"].as_str().unwrap_or_else(|| panic!("{way}: {answer}")));
                assert!(page.contains("once a year.\n") && !page.contains("Fridaonce"), "{way}: {page:?}");
            } else {
                assert_eq!((answer["outcome"].as_str(), answer["arm"].as_str()), (Some("refused"), Some("unsettled_gaps")), "{way}: {answer}");
                assert_eq!(answer["gaps"].as_array().unwrap().len(), 1, "{way}: {answer}");
                assert!(gone.is_empty() && answer["member"].is_null(), "{way}: published with a gap that nobody settled: {gone:?}");
                if way.starts_with("quoted") {
                    // No answer is laid in a draft that only quotes: none is offered that
                    // changes what stands there.
                    let gap = &answer["gaps"][0];
                    assert!(gap["choices"].as_array().unwrap().iter().all(|choice| choice["reads"]["text"] == gap["now"]["text"]) && gap["landed_in"].is_string(), "{way}: {gap}");
                }
            }
        }
    }
}

#[test]
fn a_gap_is_met_wherever_its_words_were_quoted_copied_or_moved_a_first_third() {
    met_wherever_its_words_stand(0);
}

#[test]
fn a_gap_is_met_wherever_its_words_were_quoted_copied_or_moved_a_second_third() {
    met_wherever_its_words_stand(1);
}

#[test]
fn a_gap_is_met_wherever_its_words_were_quoted_copied_or_moved_a_last_third() {
    met_wherever_its_words_stand(2);
}

/// A gap that is settled in the merge that stands in the draft is not asked a second time
/// for an earlier merge of the same two, which lies open elsewhere.
#[test]
fn what_is_settled_in_the_merge_that_stands_is_asked_for_no_other() {
    let (g, _) = published_ground();
    let m = shelves(&g);
    let side = stage(&g, &format!("{}.1", m.doc));
    write(&g, &side, "Shelf 5: count it monthly.", "Shelf 5: count it once a year.");
    let compose = |more: Value| {
        let mut args = json!({"session": g.session, "doc": m.doc, "draft": side, "resolutions": {}});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"))
    };
    let first = stage(&g, &m.head);
    compose(json!({"into": first}));
    write(&g, &first, "Shelf 9", "A word more.\nShelf 9");
    // The side was written on since, so the merge made anew is another. The draft that it
    // lands in quotes what was typed in the draft of the first.
    write(&g, &side, "Shelf 9: count it monthly.", "Shelf 9: count it daily.");
    let into = stage(&g, &m.head);
    let report = compose(json!({"into": into}));
    let answered = compose(json!({"into": into, "resolutions": {"1": "keep_both"}, "as_of": report["unsettled"]["as_of"]}));
    assert!(answered["outcome"] == "landed" && answered.get("unsettled").is_none(), "{answered}");
    quote(&g, &into, words(&g, &into).len() + 1, &first, words(&g, &first).find("A word more").unwrap() + 1, 13);
    let panel = open(&g, &into, json!({"doc": m.doc, "also": [side, first]}));
    assert!(panel.get("unsettled").is_none(), "{panel}");
    let mut answer = confirm(&g);
    if answer["outcome"] == "restated" {
        answer = confirm(&g);
    }
    assert_eq!(answer["outcome"], "acknowledged", "{answer}");
}

/// What one hand changes of a page.
type Edit<'e> = Box<dyn Fn(&str) + 'e>;

/// Both sides moved the same lines. Until somebody chooses, the merge has them in the
/// head's order, so every word of it stands so in a version too. A draft that quotes the
/// merged lines is asked all the same, since nothing says where they were quoted from.
#[test]
fn moved_lines_that_are_quoted_are_asked_though_the_head_has_them_so() {
    let (g, _) = published_ground();
    let lines = |d: &str, first: u64, last: u64, before: Option<u64>| {
        let mut args = json!({"session": g.session, "doc": d, "first": first, "last": last});
        if let Some(before) = before {
            args["before"] = json!(before);
        }
        g.call("text.move", args).unwrap_or_else(|r| panic!("{r}"));
    };
    let m = meeting(&g, "One.\nTwo.\nThree.\nFour.\nFive.\n", |d| lines(d, 1, 2, Some(5)), |d| lines(d, 2, 3, None));
    let into = m.landed(&g, None, false);
    assert_eq!(words(&g, &into), words(&g, &m.head), "the premise: the head's order");
    let quoting = g.draft("From the list:\n");
    quote(&g, &quoting, 16, &into, 1, words(&g, &into).len());
    open(&g, &quoting, json!({"mint": OWN}));
    let before = g.position();
    let answer = confirm(&g);
    assert!(answer["arm"] == "unsettled_gaps" && answer["gaps"][0]["kind"] == "moves" && versions(&g, before).is_empty(), "{answer}");

    // The page's own lines stand beside the quoted ones and are asked nothing: a draft of
    // the page that quotes all of them is stopped for these, one that quotes a line goes out.
    for (width, asked) in [(words(&g, &into).len(), true), (5, false)] {
        let draft = stage(&g, &m.head);
        insert(&g, &draft, 1, "A heading.\n");
        quote(&g, &draft, words(&g, &draft).len() + 1, &into, 1, width);
        open(&g, &draft, json!({"doc": m.doc}));
        let answer = confirm(&g);
        assert_eq!(answer["arm"] == "unsettled_gaps", asked, "{width} positions of them: {answer}");
        assert_eq!(answer["outcome"] == "acknowledged", !asked, "{answer}");
    }

    // Quoted whole with a line of the other side's behind them, they are the merge's and not
    // the page's, though they stand in its place.
    let other = |d: &str| (lines(d, 2, 3, None), insert(&g, d, words(&g, d).len() + 1, "Six.\n")).1;
    let m = meeting(&g, "One.\nTwo.\nThree.\nFour.\nFive.\n", |d| lines(d, 1, 2, Some(5)), other);
    let into = m.landed(&g, None, false);
    let draft = stage(&g, &m.head);
    g.op(json!({"op": "delete", "doc": draft, "p": {"subspace": "1", "ordinal": "1"}, "width": words(&g, &draft).len().to_string(), "as_of": g.position()}));
    quote(&g, &draft, 1, &into, 1, words(&g, &into).len());
    open(&g, &draft, json!({"doc": m.doc}));
    let answer = confirm(&g);
    assert!(answer["arm"] == "unsettled_gaps" && answer["gaps"].as_array().unwrap().iter().any(|gap| gap["kind"] == "moves"), "{answer}");

    // One line that both quoted, each at another place: undone and brought back, the merge
    // stands again, and what it leaves to a choice is asked, though the page has it so.
    let line = publish(&g, &g.draft("Quoted.\n"), json!({"mint": OWN}));
    let at_the_end = |d: &str| (quote(&g, d, words(&g, d).len() + 1, &line, 1, 8), insert(&g, d, words(&g, d).len() + 1, "More.\n")).1;
    let m = meeting(&g, "One.\nTwo.\n", |d| quote(&g, d, 1, &line, 1, 8), at_the_end);
    let into = m.landed(&g, None, false);
    let landed_at = g.position();
    g.call("merge.undo", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    g.call("history.restore", json!({"session": g.session, "draft": into, "at": landed_at, "as_of": g.position()})).unwrap_or_else(|r| panic!("{r}"));
    open(&g, &into, json!({"doc": m.doc}));
    let answer = confirm(&g);
    assert!(answer["arm"] == "unsettled_gaps" && answer["gaps"][0]["kind"] == "moves", "{answer}");
}

/// A draft of the page is not taken for a merge that lies open beside it, though a line
/// that somebody took out by hand has the two around it meet as they do in that merge. What
/// was quoted into the draft is another page's.
#[test]
fn a_line_taken_out_by_hand_is_nobodys_merge() {
    let (g, _) = published_ground();
    let other = publish(&g, &g.draft("Of another page.\n"), json!({"mint": OWN}));
    let moved = |d: &str| drop(g.call("text.move", json!({"session": g.session, "doc": d, "first": 2, "last": 2})).unwrap_or_else(|r| panic!("{r}")));
    let m = meeting(&g, "One.\nTwo.\nThree.\nFour.\n", |d| write(&g, d, "One.\n", "One.\nNew.\n"), moved);
    let into = m.landed(&g, None, false);
    assert_eq!(words(&g, &into), "One.\nNew.\nThree.\nFour.\nTwo.\n", "the premise: the merge has the line so");
    let draft = stage(&g, &m.head);
    write(&g, &draft, "New.\nTwo.\n", "New.\n");
    quote(&g, &draft, words(&g, &draft).len() + 1, &other, 1, 17);
    open(&g, &draft, json!({"doc": m.doc}));
    let answer = confirm(&g);
    assert_eq!(answer["outcome"], "acknowledged", "{answer}");
    assert_eq!(words(&g, answer["member"].as_str().unwrap()), "One.\nNew.\nThree.\nFour.\nOf another page.\n");
}

/// Two hands each took words out of one line, and what is left reads as neither of them
/// had it. Every word of the merge is the page's own, so nothing in the draft says that a
/// merge came in; its copy is asked all the same.
#[test]
fn a_merge_that_only_takes_words_out_is_asked_in_a_copy_too() {
    let (g, _) = published_ground();
    let text = "one two three four five.\nEnd.\n";
    for settled in [false, true] {
        let m = meeting(&g, text, |d| write(&g, d, " two three", ""), |d| write(&g, d, " three four", ""));
        let copied = stage(&g, &m.landed(&g, None, settled));
        let before = g.position();
        open(&g, &copied, json!({"doc": m.doc}));
        let answer = confirm(&g);
        let gone: Vec<String> = versions(&g, before).iter().map(|version| words(&g, version)).collect();
        if settled {
            assert_eq!(gone, ["one two five.\nEnd.\n"], "{answer}");
        } else {
            assert!(gone.is_empty() && answer["arm"] == "unsettled_gaps", "{gone:?} {answer}");
        }
    }
}

/// One way through for each kind of gap a merge's report knows, by the tools alone: the
/// second answer that the gap offers is laid in the draft, and the page has the place as
/// that answer was shown. The record names the choice, and whoever made it.
#[test]
fn each_kind_of_gap_is_settled_by_an_answer_and_goes_out_as_it_was_shown() {
    let (g, _) = published_ground();
    let list = "Tea.\nJam.\nOil.\nEgg.\nEnd.\n";
    let lines = |d: &str, first: u64, last: u64, before: Option<u64>| {
        let mut args = json!({"session": g.session, "doc": d, "first": first, "last": last});
        if let Some(before) = before {
            args["before"] = json!(before);
        }
        let moved = g.call("text.move", args).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(moved["outcome"], "moved", "{moved}");
    };
    fn put<'e>(g: &'e Ground, old: &'static str, new: &'static str) -> Edit<'e> {
        Box::new(move |d: &str| write(g, d, old, new))
    }
    let kinds: Vec<(&str, Edit, Edit)> = vec![
        ("order", put(&g, "Oil.\n", "Oil.\nMilk.\n"), put(&g, "Oil.\n", "Oil.\nBread.\n")),
        ("collision", put(&g, "Jam.", "Red fruit."), put(&g, "Jam.", "Blue plums.")),
        ("corner", put(&g, "Jam.\nOil.\n", ""), put(&g, "Jam.\n", "Jam.\nNew.\n")),
        ("cut", Box::new(|d: &str| lines(d, 3, 3, Some(2))), put(&g, "Jam.\n", "Jam.\nNew.\n")),
        ("line", put(&g, "Jam.\n", "Jam.\nMilk.\n"), put(&g, "Jam.", "Jam, two.")),
        ("moves", Box::new(|d: &str| lines(d, 1, 2, Some(5))), Box::new(|d: &str| lines(d, 2, 3, None))),
    ];
    for (kind, head, alternative) in &kinds {
        let m = meeting(&g, list, head, alternative);
        let report = m.compose(&g, json!({}));
        let (into, mut asked) = (report["into"].clone(), report["unsettled"].clone());
        assert_eq!(asked["gaps"][0]["kind"].as_str(), Some(*kind), "{asked}");
        // An answer can bring two changes together that did not meet before it.
        let mut shown = Vec::new();
        while asked.is_object() {
            crate::shapes::assert_declared("UnsettledGaps", &asked);
            let gap = &asked["gaps"][0];
            crate::shapes::assert_declared("OpenGap", gap);
            let choice = &gap["choices"][1];
            shown.push(choice["reads"]["text"].as_str().unwrap().to_string());
            let answered = m.compose(&g, json!({"into": into, "resolutions": {gap["gap"].as_str().unwrap(): choice["answer"]}, "as_of": asked["as_of"]}));
            assert_eq!(answered["outcome"], "landed", "{kind}: {answered}");
            asked = answered["unsettled"].clone();
        }
        let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
        let page = words(&g, landed["member"].as_str().unwrap_or_else(|| panic!("{kind}: {landed}")));
        assert!(shown.iter().all(|text| page.contains(text.as_str())), "{kind}: {page:?} holds {shown:?}");
        let record = m.compose(&g, json!({}))["record"].clone();
        let by: Vec<&Value> = record["gaps"].as_array().unwrap().iter().map(|gap| &gap["resolved_by"]).collect();
        assert!(!by.is_empty() && by.iter().all(|by| **by == "person"), "{kind}: {record}");
    }
}

/// The words at the place are what settles it. A letter taken out of the merged line shows
/// no choice, and the gap is asked again; `as_it_reads` then takes what stands, the
/// merger's own words get through with no answer, and one side's words typed again are
/// that side's choice. The record says so of each, and quotes no word.
#[test]
fn words_of_the_mergers_own_get_through_and_the_record_says_whose_they_are() {
    let (g, _) = published_ground();
    let rows: [(&str, bool, Value); 3] = [
        ("Shelf 5: ask in spring.\n", false, json!("own")),
        ("Shelf 5: count it once a year.\n", false, json!([1])),
        ("Shelf 5: count it every Fridaonce year.\n", true, json!("own")),
    ];
    for (line, asked, placed) in rows {
        let m = shelves(&g);
        let into = m.landed(&g, None, false);
        let merged = words(&g, &into).lines().nth(1).unwrap().to_string() + "\n";
        write(&g, &into, &merged, line);
        let mut answer = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(answer["arm"] == "unsettled_gaps", asked, "{line:?}: {answer}");
        if asked {
            let gap = &answer["gaps"][0];
            let taken = json!({"session": g.session, "resolutions": {gap["gap"].as_str().unwrap(): "as_it_reads"}, "as_of": answer["as_of"]});
            assert!(gap["choices"].as_array().unwrap().iter().any(|choice| choice["answer"] == "as_it_reads"), "it is offered: {gap}");
            answer = g.call("merge.land", taken).unwrap_or_else(|r| panic!("{r}"));
        }
        let page = words(&g, answer["member"].as_str().unwrap_or_else(|| panic!("{line:?}: {answer}")));
        assert_eq!(page.lines().nth(1).unwrap().to_string() + "\n", line, "{page:?}");
        let record = m.compose(&g, json!({}))["record"].clone();
        assert_eq!((&record["gaps"][0]["placed"], &record["gaps"][0]["resolved_by"]), (&placed, &json!("person")), "{line:?}: {record}");
        assert!(!["Friday", "year", "spring"].iter().any(|word| record.to_string().contains(word)), "{record}");
    }
}

/// An answer goes by the report it was read from. One that names no report, a position
/// at which nothing was told, or a report that a newer version was published since, is
/// taken for no gap: nothing lands in the draft and nothing goes out.
#[test]
fn an_answer_to_another_report_is_taken_for_no_gap() {
    let (g, _) = published_ground();
    let m = shelves(&g);
    let report = m.compose(&g, json!({}));
    let into = report["into"].as_str().unwrap().to_string();
    let as_of = report["unsettled"]["as_of"].clone();
    let answer = json!({"1": {"keep_only": 1}});
    let nameless = g.call_once("merge.compose", json!({"session": g.session, "doc": m.doc, "alternative": m.alternative, "into": into, "resolutions": answer})).unwrap_err();
    assert_eq!((nameless.name(), nameless.to_value()["what"].as_str()), ("malformed_args", Some("as_of")));
    let taken_for_none = |as_of: &Value, why: &str| {
        let before = g.position();
        let refused = m.compose(&g, json!({"into": into, "resolutions": answer, "as_of": as_of}));
        assert_eq!((refused["arm"].as_str(), refused["not_taken"][0]["why"].as_str()), (Some("other_report"), Some(why)), "{refused}");
        assert_eq!(g.position(), before, "nothing was written");
        let landed = g.call("merge.land", json!({"session": g.session, "resolutions": answer, "as_of": as_of})).unwrap_or_else(|r| panic!("{r}"));
        assert!(landed["outcome"] == "refused" && g.position() == before, "{landed}");
        refused
    };
    taken_for_none(&json!(1), "other_report");
    // The head moves on: the board would refuse the claim, so the merge is made again on
    // the newer one, which the answer says how to do.
    let newer = stage(&g, &m.head);
    write(&g, &newer, "Shelf 1: count it monthly.", "Shelf 1: count it daily.");
    publish(&g, &newer, json!({"doc": m.doc}));
    let again = taken_for_none(&as_of, "changed_since")["how"]["again"].clone();
    let mut with = again["with"].clone();
    with["session"] = json!(g.session);
    with["resolutions"] = json!({});
    let made = g.call(again["call"].as_str().unwrap(), with).unwrap_or_else(|r| panic!("{again}: {r}"));
    assert!(made["outcome"] == "landed" && made["into"] != into.as_str(), "{made}");
    assert!(words(&g, made["into"].as_str().unwrap()).starts_with("Shelf 1: count it daily.\n"));

    // A private side that was written on since is another side than the one that was read:
    // even an answer that the merged words hold is not taken by its landing.
    let side = stage(&g, &m.head);
    write(&g, &side, "Shelf 5: count it every Friday.", "Shelf 5: count it at dawn.");
    let newest = stage(&g, made["head"].as_str().unwrap());
    write(&g, &newest, "Shelf 5: count it every Friday.", "Shelf 5: count it at noon.");
    publish(&g, &newest, json!({"doc": m.doc}));
    let report = g.call("merge.compose", json!({"session": g.session, "doc": m.doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let as_of = report["unsettled"]["as_of"].clone();
    write(&g, &side, "Shelf 9: count it monthly.", "Shelf 9: leave it.");
    let before = g.position();
    let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {"1": "keep_both"}, "as_of": as_of})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!((landed["arm"].as_str(), &landed["not_taken"][0]["why"], g.position()), (Some("other_report"), &json!("changed_since"), before), "{landed}");
}

/// Where the read that tells of merges gets no answer, nothing goes out, at the opening,
/// at the confirm and at the landing, and it is said why and what gets on.
#[test]
fn a_read_that_does_not_tell_is_never_taken_for_no_merge() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let m = shelves(&g);
    let into = m.landed(&g, None, false);
    let rows: &'static str = Box::leak(format!("/changes?*&under={into}&drafts=true").into_boxed_str());
    let form = json!({"session": g.session, "draft": into, "doc": m.doc, "readable_drafts": [], "published": []});
    let before = g.position();
    for call in ["publication.open", "publication.confirm", "merge.land"] {
        let args = if call == "publication.open" { form.clone() } else { json!({"session": g.session, "resolutions": {}}) };
        relay.meets(rows, || After::Lose);
        let refused = g.call(call, args).unwrap_err();
        relay.up();
        assert_eq!(refused.name(), "gaps_unknown", "{call}: {}", refused.to_value());
        crate::shapes::assert_declared("HaltFace", &refused.to_value());
        g.call("publication.open", form.clone()).unwrap_or_else(|r| panic!("{r}"));
    }
    assert!(versions(&g, before).is_empty() && !m.superseded(&g));
    g.shell.shutdown();
    drop(sd);
}

/// The board starts again without the log that its feed is made of, so the row of a
/// landing says no more what was merged. The draft that holds the merge is published by
/// nobody then, while the feed is made anew and after it; words typed by hand still are.
#[test]
fn a_row_that_the_board_lost_is_never_taken_for_no_merge() {
    let dir = TempDir::new().unwrap();
    let board = dir.path().join("board");
    let sd = spawn(&board, true);
    let first = ground(&dir, &sd);
    let m = shelves(&first);
    let bare = first.addr(json!({"op": "create_new_document", "account": OWN}));
    let into = m.landed(&first, Some(&bare), false);
    let typed = first.draft("Ask Mara in spring.\n");
    let side = stage(&first, &format!("{}.1", m.doc));
    write(&first, &side, "Shelf 9: count it monthly.", "Shelf 9: count it twice.");
    let port = sd.port();
    first.shell.shutdown();
    drop((first, sd));
    for log in ["commits.log", "feed-index.log"] {
        std::fs::remove_file(board.join(log)).unwrap_or_else(|e| panic!("{log}: {e}"));
    }
    let sd = spawn_at(&board, true, port);
    let g = second_device(&dir, &sd);
    let form = |draft: &str| json!({"session": g.session, "draft": draft, "mint": OWN, "readable_drafts": [], "published": []});
    let deadline = Instant::now() + Duration::from_secs(180);
    let said = loop {
        let refused = g.call("publication.open", form(&into)).unwrap_err();
        let said = refused.to_value();
        // While the feed is made anew nothing is said of the draft, by whichever question
        // comes first.
        if !said.to_string().contains("rebuil") {
            assert_eq!(refused.name(), "gaps_unknown", "{said}");
            break said;
        }
        assert!(Instant::now() < deadline, "the feed was never whole again: {said}");
        thread::sleep(Duration::from_millis(100));
    };
    assert!(said["cause"].as_str().unwrap().contains("lost") && said["act"].as_str().unwrap().contains("type"), "why, and what gets on: {said}");
    publish(&g, &typed, json!({"mint": OWN}));
    // A merge still lands in a draft, with the word that nobody can say what its private
    // side brings; it goes out no more than the other.
    let report = g.call("merge.compose", json!({"session": g.session, "doc": m.doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    crate::shapes::assert_declared("MergeReport", &report);
    assert!(report["outcome"] == "landed" && report["gaps_unknown"]["cause"].as_str().unwrap().contains("lost"), "{report}");
    let refused = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_err();
    assert_eq!(refused.name(), "gaps_unknown", "{refused}");
    g.shell.shutdown();
    drop(sd);
}

/// Another program lands the merge in the draft while its publication is confirmed, at
/// each kind of request that the confirm makes up to its last. The confirm that meets it
/// publishes no gap, and the one after it neither.
#[test]
fn a_merge_that_comes_in_while_a_confirm_runs_is_met() {
    let dir = TempDir::new().unwrap();
    let (sd, g, relay) = relayed_ground(&dir);
    let m = shelves(&g);
    let elsewhere = m.landed(&g, None, false);
    let image = g.op(frames::image(&elsewhere, 1, words(&g, &elsewhere).len() as u64));
    for request in ["doc_metadata", "image", "/changes?*&under=", "publish"] {
        let draft = stage(&g, &m.head);
        insert(&g, &draft, 1, "Count: ");
        open(&g, &draft, json!({"doc": m.doc}));
        let held = words(&g, &draft).len() as u64;
        let pieces: Vec<Value> = image["ispans"].as_array().unwrap().iter().map(|r| frames::shot_ispan(&r["i_start"].as_str().unwrap().rsplit_once(".0.1.").unwrap().0.to_string(), r["i_start"].as_str().unwrap(), r["width"].as_str().unwrap().parse().unwrap())).collect();
        let head_extent = words(&g, &m.head).len() as u64;
        let pair = Some((m.head.as_str(), head_extent));
        let landing = frames::set_arrangement(&draft, &[frames::placed(1, held, &pieces)], 0, pair, pair, Some((&[m.alternative.as_str()], None)), None);
        let hand = another_hand(sd.port());
        let before = g.position();
        relay.meets(request, move || {
            hand(&landing);
            After::Pass
        });
        let mut last = json!(null);
        for _ in 0..4 {
            last = match g.call("publication.confirm", json!({"session": g.session, "resolutions": {}})) {
                Ok(answer) => answer,
                Err(refused) => refused.to_value(),
            };
            if last["arm"] == "unsettled_gaps" {
                break;
            }
        }
        assert_eq!(last["arm"], "unsettled_gaps", "at {request}: {last}");
        assert!(versions(&g, before).is_empty() && !m.superseded(&g), "at {request}");
        g.call("publication.cancel", json!({"session": g.session})).unwrap();
    }
    g.shell.shutdown();
    drop(sd);
}

/// The answer to a landing, or to the confirm of a draft that carries a merge, is lost.
/// Whoever goes on is told of the version that went out, once, and its record says what
/// was chosen there; what was typed into the draft since is named; another answer after it
/// is told that the page is public, and is not on the record.
#[test]
fn a_publication_whose_answer_was_lost_is_found_with_its_choice_and_never_made_again() {
    for (by_a_confirm, another) in [(false, false), (false, true), (true, false)] {
        let dir = TempDir::new().unwrap();
        let (sd, g, relay) = relayed_ground(&dir);
        let m = shelves(&g);
        let into = m.landed(&g, None, true);
        let before = g.position();
        let call = if by_a_confirm { "publication.confirm" } else { "merge.land" };
        if by_a_confirm {
            open(&g, &into, json!({"doc": m.doc}));
        }
        relay.meets("publish", || After::Lose);
        g.call(call, json!({"session": g.session, "resolutions": {}})).unwrap_err();
        relay.up();
        // (The shell holds typed lines after an outage until it has heard from the board.)
        g.position();
        insert(&g, &into, 1, "Later. ");
        let answer = if another {
            let as_of = g.position();
            g.call("merge.land", json!({"session": g.session, "resolutions": {"1": {"keep_only": 0}}, "as_of": as_of}))
        } else {
            g.call(call, json!({"session": g.session, "resolutions": {}}))
        };
        let landed = answer.unwrap_or_else(|r| panic!("{r}"));
        let versions = versions(&g, before);
        assert_eq!(versions.len(), 1, "one version: {versions:?}");
        // A confirm that finds its version says so and writes the record with it; whatever
        // else it answers, no second version is made, and the merge is found below.
        if !by_a_confirm || landed["outcome"] == "acknowledged" {
            assert_eq!(landed["member"].as_str(), Some(versions[0].as_str()), "{landed}");
            assert!(landed["record"].is_string(), "its record is written with it: {landed}");
            let typed = &landed["lacks"][0];
            assert_eq!((&typed["ordinal"], &typed["width"], landed["lacks"].as_array().map(Vec::len)), (&json!(1), &json!(7), Some(1)), "what was typed since is said: {landed}");
        }
        assert!(words(&g, &versions[0]).contains("once a year.\n"));
        let merged = m.compose(&g, json!({}));
        assert!(merged["outcome"] == "merged" && merged.get("unsettled").is_none(), "{merged}");
        assert_eq!((&merged["record"]["gaps"][0]["placed"], &merged["record"]["gaps"][0]["resolved_by"]), (&json!([1]), &json!("person")), "{merged}");
        g.shell.shutdown();
        drop(sd);
    }
}

/// Composing over words that stood in a draft names them, the first time too, and says
/// first until when an undo puts them back and then what does after that; both do. The
/// words that the merge itself takes out are not among them.
#[test]
fn what_a_landing_puts_aside_is_named_with_how_it_comes_back() {
    let (g, _) = published_ground();
    for written_since in [false, true] {
        let m = shelves(&g);
        let draft = stage(&g, &m.head);
        insert(&g, &draft, 1, "Ask Mara first.\n");
        let stood = words(&g, &draft);
        let report = m.compose(&g, json!({"into": draft}));
        let aside = &report["put_aside"];
        assert!(aside.is_object(), "{stood:?} is gone from the draft and named nowhere: {report}");
        crate::shapes::assert_declared("PutAside", aside);
        assert_eq!(aside["stretches"].as_array().unwrap().len(), 1, "{aside}");
        assert_eq!(aside["stretches"][0]["reads"]["text"], "Ask Mara first.\n");
        assert_eq!((&aside["until"]["call"], &aside["until"]["holds"]), (&json!("merge.undo"), &json!("until_the_next_write")));
        assert!(!words(&g, &draft).contains("Mara"));
        let way = if written_since { "then" } else { "until" };
        if written_since {
            insert(&g, &draft, 1, "Shelves. ");
        }
        let mut with = aside[way]["with"].clone();
        with["session"] = json!(g.session);
        // `$position` of a call that comes after a write is the draft's newest one.
        if with["as_of"].is_u64() {
            with["as_of"] = json!(g.position());
        }
        let call = if aside[way]["call"] == "restore_text" { "history.restore" } else { "merge.undo" };
        g.call(call, with).unwrap_or_else(|r| panic!("{way}: {r}"));
        assert_eq!(words(&g, &draft), stood, "{way}");
    }
}

/// What was settled stays settled: at the other gaps when one more is answered, in the
/// next session, on another device, once the merge was withdrawn and put back, and where
/// it is composed again with no draft named. Each landing with another answer has a record
/// of its own.
#[test]
fn an_answer_stands_for_as_long_as_the_draft_holds_it() {
    let (g, _) = published_ground();
    let change = |friday: &'static str, daily: &'static str| {
        let g = &g;
        move |d: &str| (write(g, d, "Shelf 5: count it monthly.", friday), write(g, d, "Shelf 9: count it monthly.", daily)).1
    };
    let m = meeting(&g, SHELVES, change("Shelf 5: count it every Friday.", "Shelf 9: count it daily."), change("Shelf 5: count it once a year.", "Shelf 9: leave it."));
    let report = m.compose(&g, json!({}));
    let into = report["into"].as_str().unwrap().to_string();
    let open = |report: &Value| -> Vec<String> { report["unsettled"]["gaps"].as_array().into_iter().flatten().map(|gap| gap["gap"].as_str().unwrap().to_string()).collect() };
    assert_eq!(open(&report), ["1", "2"], "{report}");
    let mut records = vec![report["record_link"].clone()];
    for (side, line) in [(0, "every Friday.\n"), (1, "once a year.\n")] {
        let asked = m.compose(&g, json!({"into": into}));
        let as_of = asked["unsettled"]["as_of"].clone();
        let answered = m.compose(&g, json!({"into": into, "resolutions": {"1": {"keep_only": side}}, "as_of": as_of}));
        assert_eq!(open(&answered), ["2"], "{answered}");
        assert!(words(&g, &into).contains(line), "{:?}", words(&g, &into));
        assert!(!records.contains(&answered["record_link"]), "a record of its own: {answered}");
        records.push(answered["record_link"].clone());
    }
    let withdrawn = g.call("merge.withdraw", json!({"session": g.session, "draft": into})).unwrap_or_else(|r| panic!("{r}"));
    g.call("merge.undo", json!({"session": g.session, "draft": into, "withdrawal": withdrawn["position"]})).unwrap_or_else(|r| panic!("{r}"));
    let second = second_device(&g.dir, &g.sd);
    let next = g.call("session", json!({"board": g.board})).unwrap()["session"].clone();
    for (who, ground, session) in [("this session", &*g, json!(g.session)), ("the next session", &*g, next), ("another device", &second, json!(second.session))] {
        for named in [true, false] {
            let mut args = json!({"session": session, "doc": m.doc, "alternative": m.alternative, "resolutions": {}});
            if named {
                args["into"] = json!(into);
            }
            let again = ground.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"));
            assert_eq!((again["outcome"].as_str(), again["into"].as_str()), (Some("reopened"), Some(into.as_str())), "{who}, named {named}: {again}");
            assert_eq!(open(&again), ["2"], "{who}, named {named}: {again}");
            assert_eq!((&again["gaps"][0]["placed"], &again["gaps"][0]["resolved_by"]), (&json!([1]), &json!("person")), "{who}: {again}");
        }
    }
    let report = m.compose(&g, json!({"into": into}));
    let stopped = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let asked: Vec<&str> = stopped["gaps"].as_array().unwrap_or_else(|| panic!("{stopped}")).iter().map(|gap| gap["gap"].as_str().unwrap()).collect();
    assert_eq!(asked, ["2"], "its landing asks what is open and no more: {stopped}");
    let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {"2": "keep_both"}, "as_of": report["unsettled"]["as_of"]})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(landed["outcome"], "landed", "and takes the answer that was read before it: {landed}");
    assert!(words(&g, landed["member"].as_str().unwrap()).contains("Shelf 5: count it once a year.\n"));
    second.shell.shutdown();
}

/// Words that are public as the merge wrote them ask nobody any more: a word typed between
/// them, in the merged draft or in a draft of the page that quotes something, goes out as
/// it always did. Words of the two sides that no version has beside each other are asked.
#[test]
fn what_is_public_is_asked_no_more_and_a_new_mixture_is() {
    let (g, _) = published_ground();
    let private = g.draft("words of a private note. ");
    let m = shelves(&g);
    // The same merge stands in another draft, and nobody settled it there.
    m.landed(&g, None, false);
    let into = stage(&g, &m.head);
    let report = m.compose(&g, json!({"into": into}));
    let as_of = report["unsettled"]["as_of"].clone();
    m.compose(&g, json!({"into": into, "resolutions": {"1": "keep_both"}, "as_of": as_of}));
    let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let version = landed["member"].as_str().unwrap_or_else(|| panic!("{landed}"));
    // A passage of the version, on a page of its own.
    let passage = g.draft("The page says:\n");
    let text = words(&g, version);
    let (at, end) = (text.find("Shelf 5").unwrap(), text.find("Shelf 9").unwrap());
    quote(&g, &passage, 16, version, at + 1, end - at);
    publish(&g, &passage, json!({"mint": OWN}));
    let from_the_page = stage(&g, version);
    quote(&g, &from_the_page, 1, &private, 1, 8);
    for draft in [&into, &from_the_page] {
        write(&g, draft, "Fridaonce", "Frida, once");
        let panel = open(&g, draft, json!({"doc": m.doc}));
        assert!(panel.get("unsettled").is_none(), "{panel}");
        let answers: serde_json::Map<String, Value> = panel["windows"].as_array().unwrap().iter().map(|window| (format!("{}.0", window["ispan"]), json!("keep_private"))).collect();
        let answer = g.call("publication.confirm", json!({"session": g.session, "resolutions": {}, "answers": answers})).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(answer["outcome"], "acknowledged", "{answer}");
    }
    // The same two sides once more, in a draft that takes a word of each from its version.
    let quoting = g.draft("Notes: ");
    let (friday, year) = (words(&g, &m.head), words(&g, &m.alternative));
    let place = |text: &str, word: &str| (text.find(word).unwrap() + 1, word.len());
    let (at, width) = place(&year, "once a");
    quote(&g, &quoting, 8, &m.alternative, at, width);
    let (at, width) = place(&friday, "every F");
    quote(&g, &quoting, 8, &m.head, at, width);
    open(&g, &quoting, json!({"mint": OWN}));
    let answer = confirm(&g);
    assert_eq!((answer["arm"].as_str(), words(&g, &quoting).as_str()), (Some("unsettled_gaps"), "Notes: every Fonce a"), "{answer}");
}

/// A value that the check for secrets stops is told at a gap by its kind and its place,
/// never by what it says, in each answer that tells the gap.
#[test]
fn a_secret_at_a_gap_is_told_by_its_kind() {
    let (g, _) = published_ground();
    let token = a_token();
    let first = publish(&g, &g.draft(SHELVES), json!({"mint": OWN}));
    let doc = first.rsplit_once('.').unwrap().0.to_string();
    let head = stage(&g, &first);
    write(&g, &head, "Shelf 5: count it monthly.", "Shelf 5: count it every Friday.");
    publish(&g, &head, json!({"doc": doc}));
    let side = stage(&g, &first);
    write(&g, &side, "Shelf 5: count it monthly.", &format!("Shelf 5: its key is {token}."));
    let report = g.call("merge.compose", json!({"session": g.session, "doc": doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let into = report["into"].as_str().unwrap();
    // The side's words are private, and where no answer says what becomes of them they are
    // told as well, by a refusal of its own.
    let opened = open(&g, into, json!({"doc": doc}));
    let owed = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_err().to_value();
    assert!(owed["name"] == "window_parts_owed" && !owed.to_string().contains(&token) && owed.to_string().contains("its key is ["), "{owed}");
    g.call("publication.cancel", json!({"session": g.session})).unwrap();
    let opened_whole = open(&g, into, json!({"doc": doc, "also": [side]}));
    assert!(!opened_whole.to_string().contains(&token));
    let stopped = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    assert!(stopped["arm"] == "leak_gate" && !stopped.to_string().contains(&token), "{stopped}");
    for (what, told) in [("composed", &report["unsettled"]), ("opened", &opened["unsettled"])] {
        let gap = &told["gaps"][0];
        assert!(!told.to_string().contains(&token), "{what}: {told}");
        assert_eq!(gap["sides"][1]["reads"]["secret"].as_array().map(Vec::len), Some(1), "{what}: its kind is said: {gap}");
        assert!(gap["sides"][0]["reads"]["text"].as_str().unwrap().contains("every Friday"), "{what}: {gap}");
    }
}

/// One answer is enough to decide by: what stood at the place, what each side reads there
/// in whole lines and whose it is, how it reads merged and by each choice, the lines
/// around it, and whether the sides say the same. A line too long to be told whole says
/// how much is left out and by which call the rest is read.
#[test]
fn a_gap_is_told_so_that_the_merger_can_decide_by_the_answer_alone() {
    let (g, _) = published_ground();
    let told = |m: &Meeting| m.compose(&g, json!({}))["unsettled"]["gaps"][0].clone();
    let m = shelves(&g);
    let gap = told(&m);
    let read = |v: &Value| v["reads"]["text"].as_str().unwrap().to_string();
    assert_eq!(gap["stood"]["text"], "Shelf 5: count it monthly.\n");
    assert_eq!((&gap["place"]["before"]["text"], &gap["place"]["after"]["text"]), (&json!("Shelf 1: count it monthly.\n"), &json!("Shelf 9: count it monthly.\n")));
    for (side, at, line) in [(0, &m.head, "Shelf 5: count it every Friday.\n"), (1, &m.alternative, "Shelf 5: count it once a year.\n")] {
        let told = &gap["sides"][side];
        assert_eq!((read(told).as_str(), told["at"].as_str(), &told["account"], &told["yours"]), (line, Some(at.as_str()), &json!(OWN), &json!(true)), "{told}");
        assert!(gap["choices"].as_array().unwrap().iter().any(|choice| choice["answer"] == json!({"keep_only": side}) && read(choice) == line), "{gap}");
    }
    let laid = gap["choices"].as_array().unwrap().iter().find(|choice| choice["answer"] == "keep_both").unwrap();
    assert!(read(laid).contains("Frida") && read(laid).contains("year") && gap["now"] == laid["reads"], "{gap}");
    assert_eq!(gap["alike"], json!(false));

    // Each side put a line in where none was: nothing stood there, and that is what is said.
    let line = |new: &'static str| {
        let g = &g;
        move |d: &str| write(g, d, "Shelf 5: count it monthly.\n", new)
    };
    let between = told(&meeting(&g, SHELVES, line("Shelf 5: count it monthly.\nShelf 6: new.\n"), line("Shelf 5: count it monthly.\nShelf 7: new.\n")));
    assert_eq!((&between["stood"]["text"], &between["sides"][0]["reads"]["text"]), (&json!(""), &json!("Shelf 6: new.\n")), "{between}");

    // The same words by one edit and by two.
    let twice = |d: &str| (write(&g, d, "5: count it monthly.", "5: count it every Friday."), write(&g, d, "5: count it every Friday.", "5: count it once a month.")).1;
    let same = told(&meeting(&g, SHELVES, |d| write(&g, d, "5: count it monthly.", "5: count it once a month."), twice));
    assert!(same["alike"] == json!(true) && read(&same["sides"][0]) == read(&same["sides"][1]), "{same}");

    let long = format!("{} monthly {}\n", "early ".repeat(300), "late ".repeat(300));
    let m = meeting(&g, &long, |d| write(&g, d, "monthly", "on Fridays"), |d| write(&g, d, "monthly", "yearly"));
    let side = told(&m)["sides"][1]["reads"].clone();
    crate::shapes::assert_declared("GapText", &side);
    crate::shapes::assert_declared("TextCut", &side["cut"]);
    let (shown, left_out) = (side["text"].as_str().unwrap(), side["cut"]["left_out"].as_u64().unwrap());
    assert!(shown.contains("yearly") && shown.contains("characters left out]") && left_out > 1_000, "{side}");
    let mut whole = side["cut"]["read"]["with"].clone();
    whole["op"] = side["cut"]["read"]["call"].clone();
    assert_eq!(g.op(whole)["items"][0]["content"], long.replace("monthly", "yearly"));

    // Paragraphs that nobody breaks: of the one beside the place, the end that is next to it
    // is told, and what is left out is never said to be withheld.
    let paragraph = |word: &str| format!("{}\n", format!("The {word} runs on and on. ").repeat(100));
    let long = format!("{}{} monthly.\n{}", paragraph("first"), paragraph("second").trim_end(), paragraph("third"));
    let gap = told(&meeting(&g, &long, |d| write(&g, d, "monthly", "on Fridays"), |d| write(&g, d, "monthly", "yearly")));
    let (before, after) = (&gap["place"]["before"], &gap["place"]["after"]);
    assert!(before["text"].as_str().unwrap().ends_with("The first runs on and on. \n") && after["text"].as_str().unwrap().starts_with("The third runs on and on. "), "{before} {after}");
    assert!(before["cut"]["left_out"].as_u64() > Some(1_000) && !gap.to_string().contains("may not read") && !gap.to_string().contains("withheld"), "{gap}");
    // The line beside the place is told as far where the place's own is nearly as long as is
    // read beside it; and where that one's beginning is not reached, more of it is not told
    // for the line before.
    for (times, reached) in [(144, true), (400, false)] {
        let own = "The second runs on and on. ".repeat(times);
        let gap = told(&meeting(&g, &format!("{}{own}monthly.\nEnd.\n", paragraph("first")), |d| write(&g, d, "monthly", "on Fridays"), |d| write(&g, d, "monthly", "yearly")));
        let before = &gap["place"]["before"];
        let text = before["text"].as_str().unwrap();
        let as_said = if reached { text.ends_with("The first runs on and on. \n") && text.len() > 900 && text.matches("left out]").count() == 1 } else { text.is_empty() && before["cut"]["goes_on"] == json!(true) };
        assert!(as_said, "{times}: {before}");
        assert!(!gap.to_string().contains("may not read"), "{gap}");
    }
}

/// A page of short lines, for a side that takes one out.
const NUMBERS: &str = "One.\nTwo here.\nThree.\nFour.\n";

/// Takes `width` words out of `doc` at `at`.
fn take_out(g: &Ground, doc: &str, at: usize, width: usize) {
    g.op(json!({"op": "delete", "doc": doc, "p": {"subspace": "1", "ordinal": at.to_string()}, "width": width.to_string(), "as_of": g.position()}));
}

/// Quotes the lines of `source` from the one that has `first` up to the one that has `last`,
/// in `doc` at `at`.
fn quote_lines(g: &Ground, doc: &str, at: usize, source: &str, (first, last): (&str, &str)) {
    let text = words(g, source);
    let from = text[..text.find(first).unwrap()].rfind('\n').map_or(0, |n| n + 1);
    let to = text.find(last).map(|at| at + text[at..].find('\n').unwrap() + 1).unwrap();
    quote(g, doc, at, source, from + 1, to - from);
}

/// A draft of `m`'s page with all of `source` quoted in the place of its own text.
fn quoted_whole(g: &Ground, m: &Meeting, source: &str) -> String {
    let draft = stage(g, &m.head);
    take_out(g, &draft, 1, words(g, &draft).len());
    quote(g, &draft, 1, source, 1, words(g, source).len());
    draft
}

/// One side took `out` out of the page, a line or words of one, and the other put `with` in
/// the place of `old` right beside that; the head is the first of the two where `first`. The
/// two are merged, and the gap between them lies open in the draft that is named beside them.
fn taken_out(g: &Ground, out: &'static str, (old, with): (&'static str, &'static str), first: bool) -> (Meeting, String) {
    let (removes, writes) = (|d: &str| write(g, d, out, ""), |d: &str| write(g, d, old, with));
    let m = if first { meeting(g, NUMBERS, removes, writes) } else { meeting(g, NUMBERS, writes, removes) };
    let report = m.compose(g, json!({}));
    let gaps = &report["unsettled"]["gaps"];
    assert_eq!((gaps.as_array().map(Vec::len), gaps[0]["kind"].as_str()), (Some(1), Some("line")), "the premise: {gaps}");
    let into = report["into"].as_str().unwrap().to_string();
    (m, into)
}

/// The line below taken out beside words at the end of a line, words of a line taken out
/// beside a new line, and the page's last line.
const TAKEN_OUT: [(&str, (&str, &str)); 3] = [("Three.\n", ("Two here.", "Two here. Or never.")), (" here", ("Three.", "A half more.\nThree.")), ("Four.\n", ("Three.", "Three. Or never."))];

/// Asserts that the publication of `draft` in `form` is told one gap at its opening and
/// stopped for it, that nothing went out, and that the answer it offers publishes the draft
/// as it stands.
fn stopped_and_then_out(g: &Ground, way: &str, draft: &str, form: Value) {
    let (before, stands) = (g.position(), words(g, draft));
    let panel = open(g, draft, form);
    assert_eq!(panel["unsettled"]["gaps"].as_array().map(Vec::len), Some(1), "{way}: the opening tells it: {stands:?} {panel}");
    let stopped = confirm(g);
    assert_eq!((stopped["arm"].as_str(), stopped["gaps"].as_array().map(Vec::len)), (Some("unsettled_gaps"), Some(1)), "{way}: {stands:?} {stopped}");
    assert!(versions(g, before).is_empty(), "{way}: {stands:?} went out");
    let gap = &stopped["gaps"][0];
    let answer = json!({gap["gap"].as_str().unwrap(): gap["choices"][0]["answer"]});
    let out = g.call("publication.confirm", json!({"session": g.session, "resolutions": answer, "as_of": stopped["as_of"]})).unwrap_or_else(|r| panic!("{way}: {r}"));
    assert_eq!(out["outcome"], "acknowledged", "{way}: {out}");
    assert_eq!(words(g, out["member"].as_str().unwrap()), stands, "{way}");
}

/// One side takes a line out, or words of a line, and the other writes right beside that. The
/// merge leaves the place to a choice, though one side alone has words there. Quoted out of
/// the merged draft it goes out by no way until somebody chooses, and then as it stands.
#[test]
fn a_line_that_a_side_took_out_is_asked_wherever_the_place_was_quoted() {
    asked_wherever_it_was_quoted(TAKEN_OUT[0]);
}

#[test]
fn words_that_a_side_took_out_are_asked_wherever_the_place_was_quoted() {
    asked_wherever_it_was_quoted(TAKEN_OUT[1]);
}

#[test]
fn the_last_line_that_a_side_took_out_is_asked_wherever_the_place_was_quoted() {
    asked_wherever_it_was_quoted(TAKEN_OUT[2]);
}

fn asked_wherever_it_was_quoted((out, writes): (&'static str, (&'static str, &'static str))) {
    let (g, _) = published_ground();
    for first in [true, false] {
        let (m, into) = taken_out(&g, out, writes, first);
        let what = format!("{out:?} taken out by the {}", if first { "head" } else { "other" });
        let page = g.addr(json!({"op": "create_new_document", "account": OWN}));
        quote(&g, &page, 1, &into, 1, words(&g, &into).len());
        stopped_and_then_out(&g, &format!("{what}, on a page of its own"), &page, json!({"mint": OWN}));
        let draft = quoted_whole(&g, &m, &into);
        let copy = stage(&g, &draft);
        g.call("merge.withdraw", json!({"session": g.session, "draft": into})).unwrap_or_else(|r| panic!("{r}"));
        for (way, draft) in [("in the page's place, the merge withdrawn", &draft), ("in a copy", &copy)] {
            stopped_and_then_out(&g, &format!("{what}, {way}"), draft, json!({"mint": OWN}));
        }
    }
}

/// However little of the place is quoted, or however it is written on in, it is asked: the
/// words alone, put into the page's own line; the line in that line's place, taken from the
/// side that wrote it; lines of it at the top of the page and at its end. A letter gone, a
/// word more and an empty line decide nothing. A draft that quotes the place is asked as the
/// side of another merge too.
#[test]
fn what_a_side_took_out_is_asked_however_little_of_the_place_was_quoted() {
    let (g, _) = published_ground();
    let (out, writes) = TAKEN_OUT[0];
    type Way<'w> = (&'static str, Box<dyn Fn(&Meeting, &str, &str) + 'w>);
    let ways: Vec<Way> = vec![
        ("the words alone", Box::new(|_, into, d| {
            let at = |doc: &str, what: &str| words(&g, doc).find(what).unwrap();
            quote(&g, d, at(d, "here.") + 6, into, at(into, " Or never.") + 1, 10);
        })),
        ("the line from its own version", Box::new(|m, _, d| {
            take_out(&g, d, 6, 10);
            quote_lines(&g, d, 6, &m.alternative, ("Two", "Two"));
        })),
        ("at the top", Box::new(|_, into, d| quote_lines(&g, d, 1, into, ("Two", "Four")))),
        ("at the end", Box::new(|_, into, d| quote_lines(&g, d, words(&g, d).len() + 1, into, ("One", "Four")))),
        ("a letter gone", Box::new(|_, into, d| {
            quote_lines(&g, d, 1, into, ("Two", "Four"));
            write(&g, d, "never.\nF", "never.\n");
        })),
        ("a word more and an empty line", Box::new(|_, into, d| {
            quote_lines(&g, d, 1, into, ("Two", "Four"));
            write(&g, d, "never.\n", "never. Really.\n\n");
        })),
    ];
    for (way, quotes) in &ways {
        let (m, into) = taken_out(&g, out, writes, true);
        let draft = stage(&g, &m.head);
        quotes(&m, &into, &draft);
        stopped_and_then_out(&g, way, &draft, json!({"doc": m.doc}));
    }
    // The page has the line that the other took out. The merge is undone in a draft of it, and
    // that is put back to how it stood: no hand took the line out there.
    let (m, _) = taken_out(&g, out, writes, false);
    let draft = m.landed(&g, None, false);
    let landed_at = g.position();
    g.call("merge.undo", json!({"session": g.session})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(words(&g, &draft), words(&g, &m.head), "the premise");
    g.call("history.restore", json!({"session": g.session, "draft": draft, "at": landed_at, "as_of": g.position()})).unwrap_or_else(|r| panic!("{r}"));
    stopped_and_then_out(&g, "undone and brought back", &draft, json!({"doc": m.doc}));
    // The draft that quotes it is the side of another merge.
    let (m, into) = taken_out(&g, out, writes, true);
    let side = quoted_whole(&g, &m, &into);
    let newer = stage(&g, &m.head);
    write(&g, &newer, "One.", "Number one.");
    publish(&g, &newer, json!({"doc": m.doc}));
    let before = g.position();
    let report = g.call("merge.compose", json!({"session": g.session, "doc": m.doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(report["unsettled"]["gaps"].as_array().map(Vec::len), Some(1), "{report}");
    let stopped = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    assert!(stopped["arm"] == "unsettled_gaps" && versions(&g, before).is_empty(), "{stopped}");
}

/// Both sides took lines out, and what is left meets as neither has it. Nobody has a word
/// there, so nothing of the place is in the draft but the words around it: quoted, it is
/// asked, also where the first letter behind it was written anew or taken out, or the last one
/// before it too. The end of a line written anew does not hide a place either.
#[test]
fn a_place_where_nobody_has_a_word_is_asked_however_the_words_around_it_were_edited() {
    let (g, _) = published_ground();
    let page = |source: &str| {
        let draft = g.addr(json!({"op": "create_new_document", "account": OWN}));
        quote(&g, &draft, 1, source, 1, words(&g, source).len());
        draft
    };
    for (old, new, in_the_page) in [("Five", "Five", false), ("Five", "Hive", false), ("Five", "ive", true), ("One.\nFive", "One.ive", false), ("One.\nFive", "One.ive", true)] {
        // What went out once is public, so each is a merge of its own.
        let m = meeting(&g, "One.\nTwo.\nThree.\nFour.\nFive.\n", |d| write(&g, d, "Two.\nThree.\n", ""), |d| write(&g, d, "Three.\nFour.\n", ""));
        let into = m.landed(&g, None, false);
        assert_eq!(words(&g, &into), "One.\nFive.\n", "the premise");
        let draft = if in_the_page { quoted_whole(&g, &m, &into) } else { page(&into) };
        if old != new {
            write(&g, &draft, old, new);
        }
        stopped_and_then_out(&g, &format!("{old:?} written {new:?}"), &draft, if in_the_page { json!({"doc": m.doc}) } else { json!({"mint": OWN}) });
    }
    // Each passage that is left stands so in the newest version, which wrote the line.
    let (_, into) = taken_out(&g, TAKEN_OUT[0].0, TAKEN_OUT[0].1, false);
    let draft = page(&into);
    let end = words(&g, &draft).find("\nFour").unwrap() + 1;
    take_out(&g, &draft, end, 1);
    insert(&g, &draft, end, " So.\n");
    stopped_and_then_out(&g, "the line's end written anew", &draft, json!({"mint": OWN}));
}

/// The side was a private draft when it was merged and is public now, so its words have other
/// addresses in the version than in the merge. Quoted from there into a draft of that version,
/// in the place of the lines that the other side took out, they are the merge's place all the
/// same.
#[test]
fn words_that_were_published_since_the_merge_are_met_where_they_are_quoted() {
    let (g, _) = published_ground();
    let first = publish(&g, &g.draft("One.\nTwo.\nThree.\nFour.\n"), json!({"mint": OWN}));
    let doc = first.rsplit_once('.').unwrap().0;
    let (head, side) = (stage(&g, &first), stage(&g, &first));
    write(&g, &head, "Two.\nThree.\n", "");
    write(&g, &side, "Three.", "Half.\nThree.");
    publish(&g, &head, json!({"doc": doc}));
    let report = g.call("merge.compose", json!({"session": g.session, "doc": doc, "draft": side, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(report["unsettled"]["gaps"][0]["kind"], "corner", "the premise: {report}");
    let version = publish(&g, &side, json!({"doc": doc}));
    let draft = stage(&g, &version);
    take_out(&g, &draft, 6, "Two.\nHalf.\nThree.\n".len());
    quote_lines(&g, &draft, 6, &version, ("Half", "Half"));
    assert_eq!(words(&g, &draft), "One.\nHalf.\nFour.\n");
    stopped_and_then_out(&g, "quoted from the version", &draft, json!({"doc": doc}));
}

/// An answer in the merged draft counts for whoever quotes the place after it, a letter
/// mended there included. Once it was taken back, by a withdrawal or an undo, it counts for
/// nothing. Of two open gaps the one that is not decided is asked, and that one alone.
#[test]
fn an_answer_beside_what_was_taken_out_counts_until_it_is_taken_back() {
    let (g, _) = published_ground();
    let (out, writes) = TAKEN_OUT[0];
    for back in [None, Some("merge.withdraw"), Some("merge.undo")] {
        let (m, into) = taken_out(&g, out, writes, true);
        let asked = m.compose(&g, json!({"into": into}));
        let answered = m.compose(&g, json!({"into": into, "resolutions": {"1": "keep_both"}, "as_of": asked["unsettled"]["as_of"]}));
        assert!(answered["outcome"] == "landed" && answered.get("unsettled").is_none(), "{answered}");
        if let Some(call) = back {
            let mut args = json!({"session": g.session});
            if call == "merge.withdraw" {
                args["draft"] = json!(into);
            }
            g.call(call, args).unwrap_or_else(|r| panic!("{call}: {r}"));
        }
        let draft = quoted_whole(&g, &m, &into);
        if back.is_some() {
            stopped_and_then_out(&g, &format!("{back:?}"), &draft, json!({"doc": m.doc}));
        } else {
            write(&g, &draft, "never.", "ever.");
            publish(&g, &draft, json!({"doc": m.doc}));
        }
    }
    let m = meeting(&g, NUMBERS, |d| (write(&g, d, out, ""), write(&g, d, "One.", "First.")).1, |d| (write(&g, d, writes.0, writes.1), write(&g, d, "One.", "Number 1.")).1);
    let into = m.landed(&g, None, false);
    let asked = m.compose(&g, json!({"into": into}))["unsettled"].clone();
    let collision = asked["gaps"].as_array().unwrap().iter().find(|gap| gap["kind"] == "collision").unwrap_or_else(|| panic!("{asked}"));
    m.compose(&g, json!({"into": into, "resolutions": {collision["gap"].as_str().unwrap(): "keep_both"}, "as_of": asked["as_of"]}));
    stopped_and_then_out(&g, "one of two decided", &quoted_whole(&g, &m, &into), json!({"doc": m.doc}));
}

/// Where the two changes do not stand together nobody is asked: a line that both sides left
/// alone, one side's own line at the top of a page, at its end and on a page of its own, a
/// line that the owner of the draft took out by hand, and words of the owner's own in that
/// place or between the two. The merge lies open all the while.
#[test]
fn a_quotation_with_nothing_undecided_in_it_goes_out() {
    let (g, _) = published_ground();
    let (out, writes) = TAKEN_OUT[0];
    let other = publish(&g, &g.draft("Of another page.\n"), json!({"mint": OWN}));
    type Way<'w> = (&'static str, bool, Box<dyn Fn(&Meeting, &str, &str) + 'w>);
    let ways: Vec<Way> = vec![
        ("a line left alone", true, Box::new(|_, into, d| quote_lines(&g, d, 1, into, ("One", "One")))),
        ("one side's line at the top", true, Box::new(|_, into, d| quote_lines(&g, d, 1, into, ("Two", "Two")))),
        ("one side's line at the end", true, Box::new(|_, into, d| quote_lines(&g, d, words(&g, d).len() + 1, into, ("Two", "Two")))),
        ("a line taken out by hand, another page quoted", false, Box::new(|_, _, d| {
            write(&g, d, out, "");
            quote(&g, d, 1, &other, 1, 17);
        })),
        ("the page's own line put back, the one below taken out by hand", false, Box::new(|m, _, d| {
            take_out(&g, d, 6, 20);
            quote_lines(&g, d, 6, &m.head, ("Two", "Two"));
            write(&g, d, out, "");
        })),
        ("the one below taken out first", false, Box::new(|_, into, d| {
            write(&g, d, out, "");
            take_out(&g, d, 6, 20);
            quote_lines(&g, d, 6, into, ("Two", "Two"));
        })),
        ("a line of the owner's own in that place", true, Box::new(|_, into, d| {
            quote_lines(&g, d, 1, into, ("Two", "Four"));
            write(&g, d, "Two here. Or never.", "Count to three.");
        })),
        ("a line of the owner's own between", true, Box::new(|_, into, d| {
            quote_lines(&g, d, 1, into, ("Two", "Four"));
            write(&g, d, "never.\n", "never.\nThree and a half.\n");
        })),
    ];
    for (way, removed_by_the_head, quotes) in &ways {
        let (m, into) = taken_out(&g, out, writes, *removed_by_the_head);
        let draft = stage(&g, &m.head);
        quotes(&m, &into, &draft);
        let panel = open(&g, &draft, json!({"doc": m.doc}));
        let answer = confirm(&g);
        assert!(panel.get("unsettled").is_none() && answer["outcome"] == "acknowledged", "{way}: {:?} {answer}", words(&g, &draft));
    }
    // A draft whose owner took the line out by hand, and a copy of it, each as the page's next
    // version and as a page of its own. What went out once is public, so each has its own page.
    for (copied, as_a_page) in [(false, true), (true, false), (true, true)] {
        let (m, _) = taken_out(&g, out, writes, false);
        let mut draft = stage(&g, &m.head);
        write(&g, &draft, out, "");
        quote(&g, &draft, 1, &other, 1, 17);
        if copied {
            draft = stage(&g, &draft);
        }
        publish(&g, &draft, if as_a_page { json!({"mint": OWN}) } else { json!({"doc": m.doc}) });
    }
    // A part that takes one side's line and not what it meets.
    let (m, into) = taken_out(&g, out, writes, true);
    let draft = quoted_whole(&g, &m, &into);
    let version = publish(&g, &draft, json!({"mint": OWN, "selection": line_with(&g, &draft, "Two")}));
    assert_eq!(words(&g, &version), "Two here. Or never.\n");
    let page = g.draft("It says:\n");
    quote_lines(&g, &page, 10, &into, ("Two", "Two"));
    publish(&g, &page, json!({"mint": OWN}));
    // The other version gone on from, a line of it taken out by hand and one of the newest
    // version quoted: the page went on meanwhile, and the two were merged once more.
    let newer = stage(&g, &m.head);
    insert(&g, &newer, 1, "Notice.\n");
    publish(&g, &newer, json!({"doc": m.doc}));
    m.compose(&g, json!({}));
    let draft = stage(&g, &m.alternative);
    write(&g, &draft, out, "");
    quote_lines(&g, &draft, 1, &newer, ("Notice", "Notice"));
    publish(&g, &draft, json!({"doc": m.doc}));
}

/// Several who quote harmless lines out of a merge with an open gap publish at one moment.
/// The board can be too busy for one of them; none is told that a gap is open, or that this
/// cannot be told.
#[test]
fn many_who_quote_harmless_lines_at_one_moment_are_not_stopped_by_the_gate() {
    let (g, _) = published_ground();
    let (out, writes) = TAKEN_OUT[0];
    let work: Vec<(String, Vec<String>)> = (0..6).map(|_| {
        let (_, into) = taken_out(&g, out, writes, true);
        let drafts = [("One", "One"), ("Two", "Two"), ("Four", "Four")].map(|lines| {
            let draft = g.draft("It says:\n");
            quote_lines(&g, &draft, 10, &into, lines);
            draft
        });
        (g.call("session", json!({"board": g.board})).unwrap()["session"].as_str().unwrap().to_string(), drafts.to_vec())
    }).collect();
    let (ground, start) = (&*g, std::sync::Barrier::new(work.len()));
    let answers: Vec<Value> = thread::scope(|scope| {
        let hands: Vec<_> = work.iter().map(|(session, drafts)| {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                drafts.iter().map(|draft| {
                    let form = json!({"session": session, "draft": draft, "mint": OWN, "readable_drafts": [], "published": []});
                    let said = ground.call("publication.open", form).and_then(|_| ground.call("publication.confirm", json!({"session": session, "resolutions": {}})));
                    said.unwrap_or_else(|refused| refused.to_value())
                }).collect::<Vec<_>>()
            })
        }).collect();
        hands.into_iter().flat_map(|hand| hand.join().unwrap()).collect()
    });
    for answer in &answers {
        assert!(!["unsettled_gaps", "gaps_unknown"].iter().any(|name| answer["arm"] == *name || answer["name"] == *name), "{answer}");
    }
    assert!(answers.iter().filter(|answer| answer["outcome"] == "acknowledged").count() > answers.len() / 2, "{answers:?}");
}

/// Has the board go on until it gives up every state from before now.
fn gives_up_the_past(g: &super::OverDaemon<Ground>) {
    let (now, other) = (g.position(), g.draft("x"));
    let entry = g.shell.sessions.get(&g.session).unwrap();
    let much = "Another shelf is counted here. ".repeat(2_000);
    for _ in 0..12 {
        for _ in 0..12 {
            insert(g, &other, 1, &much);
        }
        g.sd.daemon().checkpoint_now();
        let past = entry.board.op_at(Some(&entry.token), now, &frames::span_set(&other)).unwrap();
        if matches!(past, skep_client::board::AtAnswer::HistoryReclaimed { .. }) {
            return;
        }
    }
    panic!("the board holds the state at {now} still");
}

/// A board gives up its past states, and a merge is composed of its sides as they stood.
/// What its record and the versions since tell is known all the same: a merge with no gap,
/// or with a settled one, goes out by every way, for whoever writes on in its draft, copies
/// it or quotes the page. A gap that nobody settled, the merge's own or one that a side
/// brought, goes out by none.
#[test]
fn a_board_that_gave_up_its_past_states_stops_open_gaps_alone() {
    let (g, _) = published_ground();
    // The page's second version, and a private draft of the first with `line` changed.
    let sides = |line: &'static str, with: &'static str| {
        let first = publish(&g, &g.draft(SHELVES), json!({"mint": OWN}));
        let doc = first.rsplit_once('.').unwrap().0.to_string();
        let (one, side) = (stage(&g, &first), stage(&g, &first));
        write(&g, &one, "Shelf 5: count it monthly.", "Shelf 5: count it every Friday.");
        write(&g, &side, line, with);
        publish(&g, &one, json!({"doc": doc}));
        (doc, side)
    };
    let compose = |doc: &str, side: &str, more: Value| {
        let mut args = json!({"session": g.session, "doc": doc, "draft": side, "resolutions": {}});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let report = g.call("merge.compose", args).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(report["outcome"], "landed", "{report}");
        report
    };
    let named = |report: &Value| report["into"].as_str().unwrap().to_string();
    let gap = || sides("Shelf 5: count it monthly.", "Shelf 5: count it once a year.");

    let (page, side) = sides("Shelf 9: count it monthly.", "Shelf 9: gone.");
    let published = named(&compose(&page, &side, json!({})));
    let landed = g.call("merge.land", json!({"session": g.session, "resolutions": {}})).unwrap_or_else(|r| panic!("{r}"));
    let version = landed["member"].as_str().unwrap_or_else(|| panic!("{landed}")).to_string();
    let settled: Vec<(String, String, String)> = [true, false].map(|by_answer| {
        let (doc, side) = gap();
        let report = compose(&doc, &side, json!({}));
        let into = named(&report);
        if by_answer {
            compose(&doc, &side, json!({"into": into, "resolutions": {"1": {"keep_only": 1}}, "as_of": report["unsettled"]["as_of"]}));
        } else {
            let mixed = words(&g, &into).lines().find(|line| line.starts_with("Shelf 5")).unwrap().to_string();
            write(&g, &into, &mixed, "Shelf 5: count it once a year.");
        }
        insert(&g, &side, 1, "The side is written on.\n");
        (doc, into, side)
    }).into();
    let (open_doc, open_side) = gap();
    let open_draft = named(&compose(&open_doc, &open_side, json!({})));
    // The merged draft with its open gap is itself merged, with no gap of that merge's own.
    let brought_into = stage(&g, &format!("{open_doc}.2"));
    write(&g, &brought_into, "Shelf 1: count it monthly.", "Shelf 1: count it daily.");
    publish(&g, &brought_into, json!({"doc": open_doc}));
    let brought = named(&compose(&open_doc, &open_draft, json!({})));
    for side in [&open_side, &open_draft] {
        insert(&g, side, 1, "The side is written on.\n");
    }

    // Two public versions, one of which took out a line that the other wrote beside: the place
    // is quoted before the past is gone, and what is harmless too.
    let quoting: Vec<(&str, Meeting, String)> = [("the place", true), ("the place", false), ("one side's own line", true), ("a line taken out by hand", false)].map(|(what, first)| {
        let (m, into) = taken_out(&g, TAKEN_OUT[0].0, TAKEN_OUT[0].1, first);
        let draft = if what == "the place" { quoted_whole(&g, &m, &into) } else { stage(&g, &m.head) };
        match what {
            "one side's own line" => quote_lines(&g, &draft, 1, &into, ("Two", "Two")),
            "a line taken out by hand" => {
                write(&g, &draft, TAKEN_OUT[0].0, "");
                quote_lines(&g, &draft, 1, &into, ("One", "One"));
            }
            _ => {}
        }
        (what, m, draft)
    }).into();
    // What was quoted before the two were ever merged can be of no merge of them.
    let (out, (old, new)) = TAKEN_OUT[0];
    let m = meeting(&g, NUMBERS, |d| write(&g, d, old, new), |d| write(&g, d, out, ""));
    let early = stage(&g, &m.head);
    quote(&g, &early, 1, &version, 1, 8);
    take_out(&g, &early, 1, 8);
    write(&g, &early, out, "");
    m.compose(&g, json!({}));
    quote_lines(&g, &early, 1, &m.head, ("One", "One"));

    gives_up_the_past(&g);
    publish(&g, &early, json!({"doc": m.doc}));
    for (what, m, draft) in &quoting {
        if *what == "the place" {
            stopped_and_then_out(&g, what, draft, json!({"doc": m.doc}));
        } else {
            publish(&g, draft, json!({"doc": m.doc}));
        }
    }
    let since = g.position();
    for draft in [&open_draft, &brought] {
        let form = json!({"session": g.session, "draft": draft, "doc": open_doc, "readable_drafts": [], "published": []});
        let refused = g.call("publication.open", form).unwrap_err();
        assert_eq!(refused.name(), "gaps_unknown", "{}", refused.to_value());
    }
    assert!(versions(&g, since).is_empty());

    let copy = stage(&g, &published);
    let text = words(&g, &version);
    let quoting = g.draft("The page says  for the one shelf, and  for the next.\n");
    for (at, what) in [(39, "gone"), (15, "every Friday")] {
        quote(&g, &quoting, at, &version, text.find(what).unwrap() + 1, what.len());
    }
    publish(&g, &quoting, json!({"mint": OWN}));
    let ways = [(&page, &published, None), (&page, &copy, None)].into_iter().chain(settled.iter().map(|(doc, into, side)| (doc, into, Some(side))));
    for (doc, draft, side) in ways {
        insert(&g, draft, 1, "A heading.\n");
        let version = publish(&g, draft, json!({"doc": doc, "also": side.into_iter().collect::<Vec<_>>()}));
        assert!(words(&g, &version).starts_with("A heading.\nShelf 1"), "{draft}");
    }
}
