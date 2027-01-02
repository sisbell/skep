use serde_json::json;

use super::*;

/// wire.md's own example answers, decoded.
///
/// They are the `addrs` of a discovery, the slots of a `read_link`
/// entry, the extent of a `span_set`, the pairs of a `compare` and the
/// page of one that is no report; and, each the line under its
/// `<!-- wire: response … -->` marker in §The response envelope, the
/// `link_value` example's entry with its age and the null form, the
/// `homes` example, the `links` window, the `page` window, the
/// `edition_claims` row, the `doc_metadata` example entry's `at`, and
/// the `line_numbers` example with its masked twin.
#[test]
fn the_reads_decode_the_wires_own_examples() {
    assert_eq!(addrs(&json!({"addrs":["1.0.1.0.1.0.2.1"],"as_of":9,"resp":"addrs"})), Some(vec!["1.0.1.0.1.0.2.1"]));
    assert_eq!(addrs(&json!({"as_of":9,"n":2,"resp":"count"})), None, "no discovery's answer");
    let link = json!({"as_of":9,"links":[{"at":null,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"time":null,"time_from":null}],"resp":"link_value"});
    let entry = sole_entry(&link).expect("a list of one");
    assert_eq!((link_slot_starts(entry, 0), link_slot_starts(entry, 1)), (SlotStarts::Starts(vec!["1.0.1.0.1.0.1.1"]), SlotStarts::Starts(vec!["1.0.1.0.64.0.1.1"])));
    assert_eq!(link_slot_starts(&json!({"at":null,"link":null,"time":null,"time_from":null}), 1), SlotStarts::NoLink);
    assert_eq!(content_extent(&json!({"as_of":9,"resp":"span_set","set":[{"start":"1.1","width":"0.5"}]})), Some(5));
    assert_eq!(content_extent(&json!({"as_of":9,"resp":"span_set","set":[]})), Some(0));
    // `<!-- wire: response compare -->`: the report's one pair; and
    // `<!-- wire: response compare_page -->`, a page of one, which is no
    // report — its pairs are read with the pages after it or not at all.
    let pair = json!({"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"});
    let report = compare_pairs(&json!({"as_of":9,"pairs":[pair.clone()],"resp":"compare"})).expect("a compare answer");
    assert_eq!(report, [Correspondence { d1: "1.0.1.0.1".into(), d2: "1.0.1.0.64".into(), u1: 1, u2: 3, width: 5 }]);
    let page = json!({"as_of":9,"next":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"pairs":[pair],"resp":"compare_page"});
    assert_eq!(compare_pairs(&page), None, "a short page is no report");
    // `<!-- wire: response link_value -->`: the three slots as spans with
    // the age and the state, an active link's.
    let aged = json!({"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":null,"time":1786838400047u64,"time_from":"feed"}],"resp":"link_value"});
    let value = link_value(sole_entry(&aged).expect("a list of one")).expect("a link_value entry").expect("a link");
    assert_eq!((value.from.len(), value.to.len(), value.ty.len(), value.at, value.retracted_at), (1, 1, 1, Some(7), None));
    // `<!-- wire: response link_value_two -->`: the same link retracted at
    // 8, beside an absent address, each in its place.
    let two = json!({"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":8,"time":1786838400047u64,"time_from":"feed"},{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"});
    let entries: Vec<Option<LinkValue>> = list_entries(&two).expect("a list of two").iter().map(|entry| link_value(entry).expect("an entry")).collect();
    assert_eq!(entries.iter().map(|entry| entry.as_ref().map(|link| (link.at, link.retracted_at))).collect::<Vec<_>>(), [Some((Some(7), Some(8))), None], "the retracted link's state, and the absent address's none");
    let to = |addrs: &[&str]| self::link(addrs, &[]);
    assert!(!value.to_exactly("1.0.1.0.64.0.1.1"), "a span of six positions is no address's unit span");
    assert!(to(&["1.0.1.0.64.0.2.1"]).to_exactly("1.0.1.0.64.0.2.1") && !to(&["1.0.1.0.64"]).to_exactly("1.0.1.0.64.0.2.1") && !to(&["1.0.1.0.64.0.2.1", "1.0.1.0.64.0.2.2"]).to_exactly("1.0.1.0.64.0.2.1"), "a `to` is exactly an address where it is that one unit span, not one containing it and not two");
    assert_eq!((value.from[0].count(), value.to[0].count(), value.ty[0].is_unit()), (Some(5), Some(6), true));
    assert_eq!(value.type_address(), Some("1.0.1.0.65.0.1.1"));
    assert!(value.typed_exactly("1.0.1.0.65.0.1.1") && !value.typed_exactly("1.0.1.0.65.0.1"));
    // `<!-- wire: response link_value_null -->`: the absent address's answer.
    assert_eq!(link_value(&json!({"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null})), Some(None));
    assert_eq!(list_entries(&json!({"as_of":9,"n":2,"resp":"count"})), None, "no list answer");
    // `<!-- wire: response homes -->`.
    let (rows, exhausted) = homes(&json!({"as_of":9,"exhausted":true,"homes":[{"home":"1.0.1.0.1","n":2},{"home":"1.0.1.0.64","n":1}],"resp":"homes"})).expect("a homes answer");
    assert_eq!((rows, exhausted), (vec![HomeCount { home: "1.0.1.0.1".into(), n: 2 }, HomeCount { home: "1.0.1.0.64".into(), n: 1 }], true));
    // `<!-- wire: response links -->`: an active link beside one retracted at 8.
    let window = history(&json!({"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.1.0.2.1","at":5,"retracted_at":null},{"a":"1.0.1.0.1.0.2.2","at":6,"retracted_at":8}],"next":"1.0.1.0.1.0.2.2","resp":"links"})).expect("a links answer");
    assert_eq!(window.links, vec![HistoryRow { a: "1.0.1.0.1.0.2.1".into(), at: Some(5), retracted_at: None }, HistoryRow { a: "1.0.1.0.1.0.2.2".into(), at: Some(6), retracted_at: Some(8) }]);
    assert_eq!((window.next.as_deref(), window.exhausted), (Some("1.0.1.0.1.0.2.2"), false));
    // `<!-- wire: response page -->`; an empty window keeps its cursor.
    let page = link_page(&json!({"as_of":9,"resp":"page","window":{"batch":["1.0.1.0.1.0.2.1"],"exhausted":true,"next":"1.0.1.0.1.0.2.1"}})).expect("a page answer");
    assert_eq!(page, LinkPage { batch: vec!["1.0.1.0.1.0.2.1".into()], next: Some("1.0.1.0.1.0.2.1".into()), exhausted: true });
    let paged = |window: Value| link_page(&json!({"as_of":9,"resp":"page","window":window}));
    assert_eq!(paged(json!({"batch":[],"exhausted":true,"next":null})), Some(LinkPage { batch: Vec::new(), next: None, exhausted: true }), "an empty window at the start");
    assert_eq!(paged(json!({"batch":[],"exhausted":true,"next":"1.0.1.0.1.0.2.9"})).and_then(|p| p.next).as_deref(), Some("1.0.1.0.1.0.2.9"), "an empty window past a cursor");
    assert_eq!(paged(json!({"batch":["1.0.1.0.1.0.2.1"],"exhausted":false,"next":null})).map(|p| p.next), Some(None), "`next` is the answer's own member");
    assert_eq!((paged(json!({"batch":[],"next":null})), link_page(&json!({"as_of":9,"n":2,"resp":"count"}))), (None, None), "no `exhausted`; no page answer");
    // `<!-- wire: response edition_claims -->`.
    let claims = edition_claims(&json!({"as_of":9,"claims":[{"active":true,"claim":"1.0.1.0.67.0.2.1","home":"1.0.1.0.67","to":[{"start":"1.0.1.0.1","width":"0.0.0.0.1"}]}],"resp":"edition_claims"})).expect("an edition_claims answer");
    assert_eq!(claims, vec![EditionClaim { claim: "1.0.1.0.67.0.2.1".into(), home: "1.0.1.0.67".into(), to: vec![LinkSpan { start: "1.0.1.0.1".into(), width: "0.0.0.0.1".into() }], active: true }]);
    assert!(claims[0].to[0].is_unit(), "a unit span at the document");
    // `<!-- wire: response doc_metadata -->`: the member's own mint at 7,
    // its shot made against the memberless document.
    let answer = json!({"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","doc":"1.0.1.0.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"time":1786838400047u64,"time_from":"feed"}],"resp":"doc_metadata"});
    let meta = metadata(sole_entry(&answer).expect("a list of one")).expect("a doc_metadata entry");
    assert_eq!((meta.at, meta.placed, meta.base_extent, meta.published, meta.owner.as_str()), (Some(7), Some(5), Some(3), true, "1.0.1"));
    assert_eq!(meta.arranged_at, ArrangedAt::At(7), "the shot's own arrangement");
    assert_eq!(meta.shot_base.as_deref(), Some("1.0.1.0.1"), "the shot's recorded base");
    assert_eq!(meta.own_count, Some(5), "the member's own count");
    assert_eq!(
        (meta.base, meta.base_copied, meta.source, meta.source_copied),
        (None, None, None, None),
        "a member records no base"
    );
    // `<!-- wire: response doc_metadata_unborn -->`: a staged draft, its
    // base the member copied and `base_copied` what the copy took, its
    // `source_copied` the same five.
    let staged = metadata(&json!({"arranged_at":8,"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.1.0.64","merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":1786838400052u64,"time_from":"anchor"})).expect("a doc_metadata entry");
    assert_eq!((staged.base.as_deref(), staged.base_copied, staged.source.as_deref(), staged.placed), (Some("1.0.1.0.1.1"), Some(5), Some("1.0.1.0.1.1"), None));
    assert_eq!((staged.source_copied, staged.shot_base), (Some(5), None), "the copy's count; no shot minted it");
    assert_eq!(staged.arranged_at, ArrangedAt::At(8), "arranged last by the stage that minted it");
    // `<!-- wire: response doc_metadata_fork -->`: a fork minted before
    // the position map, its `arranged_at` `null`; an older board's
    // entry, carrying no such member, is another answer, though
    // neither serves a position (the mutant that reads the two alike
    // lets a merge's fence pass over a board that keeps no position).
    let mut fork = json!({"arranged_at":null,"at":null,"base":null,"base_copied":null,"base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.2.0.1","merge":null,"own_count":"5","owner":"1.0.2","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":null,"time_from":null});
    let never = metadata(&fork).expect("a doc_metadata entry").arranged_at;
    assert_eq!((never, never.position()), (ArrangedAt::Unarranged, None), "never arranged since its mint");
    fork.as_object_mut().expect("an object").remove("arranged_at");
    let unserved = metadata(&fork).expect("a doc_metadata entry").arranged_at;
    assert_eq!((unserved, unserved.position()), (ArrangedAt::Unserved, None), "no member served");
    // An entry without `own_count` — a board that serves no such count —
    // reads it as `None`, and everything else as before.
    let mut older = json!({"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"doc":"1.0.1.0.64","merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","time":1786838400052u64,"time_from":"anchor"});
    let served = metadata(&older).expect("a doc_metadata entry");
    older.as_object_mut().expect("an object").remove("own_count");
    let older = metadata(&older).expect("a doc_metadata entry without the member");
    assert_eq!(older.own_count, None, "no count served");
    assert_eq!(
        Metadata { own_count: Some(5), ..older },
        served,
        "the member is the only difference"
    );
    // `<!-- wire: response line_numbers -->` and `line_numbers_masked`:
    // a line, a start beside a line that names none, the count.
    let numbered = |masked: bool| json!({"as_of":9,"count":{"masked":masked,"n":"2"},"lines":[{"masked":masked,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":masked}],"resp":"line_numbers"});
    for masked in [false, true] {
        let numbers = line_numbers(&numbered(masked)).expect("a line_numbers answer");
        assert_eq!(numbers, LineNumbers { positions: vec![Flagged { number: 2, masked }], lines: vec![Some(Flagged { number: 3, masked }), None], count: Flagged { number: 2, masked } });
    }
    assert_eq!(line_numbers(&json!({"as_of":9,"n":2,"resp":"count"})), None, "no line_numbers answer");
    let mut in_links = numbered(false);
    in_links["lines"][0]["start"]["subspace"] = json!("2");
    assert_eq!(line_numbers(&in_links), None, "a start outside the content subspace is no line's");
    let mut unflagged = numbered(false);
    unflagged["count"].as_object_mut().expect("the count").remove("masked");
    assert_eq!(line_numbers(&unflagged), None, "a number without its flag");
}

/// A `doc_metadata` entry's document, its shot's stretches read whole or
/// said unread, and the time beside its `at`.
///
/// A list with one entry that does not read is no shorter list, whichever
/// entry it is, and an absent member is no `null`: a length summed off
/// either would be wrong and say nothing. The entry around such a list
/// still reads, every other term of it as it stands.
#[test]
fn a_shots_stretches_are_read_whole_or_said_unread() {
    let entry = |stretches: Value| json!({"at":9,"base_extent":"100","doc":"1.0.1.0.64","owner":"1.0.1","placed":"7","published":true,"stretches":stretches,"time":1786838400052u64,"time_from":"anchor"});
    let two = json!([{"start":"3","width":"2","placed":"5"},{"start":"9","width":"1","placed":"2"}]);
    let damaged = |k: usize| {
        let mut list = two.clone();
        list[k].as_object_mut().expect("an entry").remove("width");
        list
    };

    let member = metadata(&entry(two.clone())).expect("a doc_metadata entry");
    assert_eq!(member.doc.as_deref(), Some("1.0.1.0.64"), "the document the member projects to");
    let mut unserved = entry(Value::Null);
    unserved.as_object_mut().expect("an entry").remove("stretches");
    for (what, served, read) in [
        ("a whole list", entry(two.clone()), Stretches::Whole(vec![(3, 2, 5), (9, 1, 2)])),
        ("a list of none", entry(json!([])), Stretches::Whole(Vec::new())),
        ("no list named", entry(Value::Null), Stretches::Unnamed),
        ("a first entry that does not read", entry(damaged(0)), Stretches::Unread),
        ("a later entry that does not read", entry(damaged(1)), Stretches::Unread),
        ("no list", entry(json!("3")), Stretches::Unread),
        ("no such member", unserved, Stretches::Unread),
    ] {
        assert_eq!(shot_stretches(&served), read, "{what}");
        assert_eq!(metadata(&served).expect("the entry around it reads"), Metadata { stretches: read, ..member.clone() }, "{what}: the one term that differs");
    }

    assert_eq!(testimony(&entry(Value::Null)), Some(Testimony { time: 1786838400052, from: TimeFrom::Anchor }));
    assert_eq!(testimony(&json!({"at":7,"time":1786838400047u64,"time_from":"feed"})), Some(Testimony { time: 1786838400047, from: TimeFrom::Feed }));
    assert_eq!((testimony(&json!({"at":7,"time":null,"time_from":null})), testimony(&json!({"at":7,"time":5,"time_from":"a clock"}))), (None, None), "no reading, and a source this client does not know");
}

/// An address longer than this client holds is an address the wire writes.
///
/// It is told from a text that is none by the grammar alone, whatever the
/// size of its numbers, up to the digits the wire lets one carry.
#[test]
fn an_address_is_told_by_its_grammar_whatever_the_size_of_its_numbers() {
    let long = "9".repeat(40);
    let most = "7".repeat(COMPONENT_DIGITS);
    for text in ["1", "1.0.1", "1.0.1.0.1.0.2.1", "1.0.18446744073709551615", &format!("1.0.{long}"), &format!("1.{long}.0.3.0.64"), &format!("1.0.{most}")] {
        assert!(is_address(text), "{}", &text[..text.len().min(60)]);
    }
    assert!(parse_address("1.0.18446744073709551615").is_some() && parse_address(&format!("1.0.{long}")).is_none(), "the premise: this client holds 64 bits of a number");
    for text in ["", "x", "1.0", "0.1", "1.0.0.1", "1.0.01", "1.0.+1", "1.0.1 ", "1..1", &format!("1.0.0{long}"), &format!("1.0.0.{long}"), &format!("{long}.0"), &format!("1.0.{most}7")] {
        assert!(!is_address(text), "{:?}", &text[..text.len().min(60)]);
    }
}

/// Each list an answer holds is answered whole, or said unread.
///
/// One entry that does not read, whichever it is, leaves no shorter list; no
/// list, and an answer of another kind, are no list of none; and a list of
/// none is one. The entries that read around a damaged one are not answered:
/// a claim read short is written a second time, a grant's `to` read short is
/// another account's, and a marker of fewer sides is another merge's. A
/// claim's `active` may be absent, and is then true, and is no claim's where
/// it is no boolean.
#[test]
fn every_list_of_an_answer_is_read_whole_or_said_unread() {
    // The list `at` of `answer`, of two entries, whole and then damaged: the
    // first entry, a later one, no list, no member, none.
    fn held<T: PartialEq + std::fmt::Debug>(what: &str, answer: &Value, at: &str, damaged: &[Value], read: impl Fn(&Value) -> Option<Vec<T>>) {
        let list = answer.pointer(at).and_then(Value::as_array).expect("the list").clone();
        assert_eq!(read(answer).map(|entries| entries.len()), Some(2), "{what}: whole");
        let with = |list: Value| {
            let mut answer = answer.clone();
            *answer.pointer_mut(at).expect("the list") = list;
            read(&answer)
        };
        for bad in damaged {
            for k in 0..2 {
                let mut list = list.clone();
                list[k] = bad.clone();
                assert_eq!(with(json!(list)), None, "{what}: entry {k} is {bad}");
            }
        }
        assert_eq!((with(json!("1.0.1")), with(Value::Null)), (None, None), "{what}: no list");
        assert_eq!(with(json!([])), Some(Vec::new()), "{what}: a list of none");
        assert_eq!(read(&json!({"as_of": 9, "code": "too_many_items", "resp": "rejected"})), None, "{what}: a refusal");
    }
    let no_address = [json!(7), json!("1.0.0.1"), Value::Null];
    let with = |row: &Value, member: &str, value: Option<Value>| {
        let mut row = row.clone();
        match value {
            Some(value) => row[member] = value,
            None => drop(row.as_object_mut().expect("a row").remove(member)),
        }
        row
    };

    let found = json!({"as_of": 9, "resp": "addrs", "addrs": ["1.0.1.0.1.0.2.1", "1.0.1.0.1.0.2.2"]});
    held("addrs", &found, "/addrs", &no_address, |v| addrs(v).map(|found| found.into_iter().map(str::to_string).collect()));

    let page = json!({"as_of": 9, "resp": "page", "window": {"batch": ["1.0.1.0.1.0.2.1", "1.0.1.0.1.0.2.2"], "exhausted": true, "next": "1.0.1.0.1.0.2.2"}});
    held("page", &page, "/window/batch", &no_address, |v| link_page(v).map(|page| page.batch));

    let claim = json!({"claim": "1.0.1.0.1.0.2.4", "old": "1.0.1.0.64.0.2.1", "new": "1.0.1.0.65.0.2.1", "home": "1.0.1.0.1", "active": false});
    let answer = json!({"as_of": 9, "resp": "claims", "claims": [claim, with(&claim, "active", None)]});
    let mut damaged: Vec<Value> = ["claim", "old", "new", "home"].iter().flat_map(|member| [with(&claim, member, None), with(&claim, member, Some(json!("1.0.0.1")))]).collect();
    damaged.extend([with(&claim, "active", Some(json!("yes"))), Value::Null]);
    held("claims", &answer, "/claims", &damaged, claims);
    assert_eq!(claims(&answer).expect("claims").iter().map(|claim| claim.active).collect::<Vec<_>>(), [false, true], "an absent `active` is true");

    let row = json!({"claim": "1.0.1.0.67.0.2.1", "home": "1.0.1.0.67", "to": [{"start": "1.0.1.0.1", "width": "0.0.0.0.1"}], "active": false});
    let answer = json!({"as_of": 9, "resp": "edition_claims", "claims": [row, with(&row, "active", None)]});
    let damaged = [with(&row, "claim", None), with(&row, "home", Some(json!(1))), with(&row, "to", None), with(&row, "to", Some(json!([{"start": "1.0.1.0.1"}]))), with(&row, "active", Some(json!(1)))];
    held("edition_claims", &answer, "/claims", &damaged, edition_claims);
    assert_eq!(edition_claims(&answer).expect("claims").iter().map(|claim| claim.active).collect::<Vec<_>>(), [false, true], "an absent `active` is true");

    let row = json!({"prefix": "1.0.1.0.64", "issuers": ["1.0.1", "1.0.2"]});
    let answer = json!({"as_of": 9, "resp": "universal_grants", "rows": [row, {"prefix": "1.0.2", "issuers": ["1.0.2"]}], "next": "1.0.2", "exhausted": true});
    let damaged = [with(&row, "prefix", None), with(&row, "issuers", None), with(&row, "issuers", Some(json!(["1.0.1", 2]))), with(&row, "issuers", Some(json!([null, "1.0.2"]))), json!("1.0.1")];
    held("universal_grants", &answer, "/rows", &damaged, |v| universal_page(v, None).map(|page| page.rows.into_iter().map(|(prefix, issuers)| (prefix.to_string(), issuers.len())).collect()));

    let feed = json!({"at": 7, "op": "insert", "docs": ["1.0.1.0.64", "1.0.1.0.65"]});
    for (what, docs, read) in [("null", Value::Null, Some(0)), ("whole", feed["docs"].clone(), Some(2)), ("a list of none", json!([]), Some(0)), ("no list", json!("1.0.1.0.64"), None), ("a first that does not read", json!([7, "1.0.1.0.65"]), None), ("a later", json!(["1.0.1.0.64", "x"]), None)] {
        assert_eq!(row_docs(&with(&feed, "docs", Some(docs))).map(|docs| docs.len()), read, "a row's documents: {what}");
    }

    // A marker's sides. What names no head, or no sides, is no marker.
    let entry = json!({"doc": "1.0.1.0.64", "published": false, "owner": "1.0.1", "merge": {"head": "1.0.1.0.1.3", "sides": ["1.0.1.0.1.2.1", "1.0.2.0.64"], "at": 12}});
    let marked = |sides: Option<Value>| {
        let mut entry = entry.clone();
        entry["merge"] = with(&entry["merge"], "sides", sides);
        entry
    };
    let whole = marker_of(&entry).expect("a marker that reads").expect("a marker");
    assert_eq!((whole.sides.len(), whole.head.as_str(), whole.at), (2, "1.0.1.0.1.3", Some(12)));
    for sides in [json!([7, "1.0.2.0.64"]), json!(["1.0.1.0.1.2.1", null]), json!(["1.0.1.0.1.2.1", "1.0.0.64"])] {
        let damaged = marked(Some(sides));
        assert_eq!((marker_of(&damaged), merge_marker(&damaged)), (Err(Unread), None), "{damaged}");
        let around = metadata(&damaged).expect("the entry around it reads");
        assert_eq!((around.merge, around.owner.as_str()), (Err(Unread), "1.0.1"), "the one term that does not");
    }
    assert_eq!(marker_of(&marked(Some(json!([])))).map(|marker| marker.map(|marker| marker.sides)), Ok(Some(Vec::new())), "a list of none is a marker of no side");
    for none in [marked(None), marked(Some(json!("1.0.2.0.64"))), with(&entry, "merge", Some(Value::Null)), with(&entry, "merge", None)] {
        assert_eq!((marker_of(&none), merge_marker(&none)), (Ok(None), Some(None)), "no marker: {none}");
    }

    // A link's slot: no link, every span's start, or unread.
    let link = json!({"at": 7, "link": {"slots": [[{"start": "1.0.1.0.64", "width": "0.0.0.0.1"}], [{"start": "1.0.7", "width": "0.0.1"}, {"start": "1.0.8", "width": "0.0.1"}], []]}});
    assert_eq!((link_slot_starts(&link, 0), link_slot_starts(&link, 1), link_slot_starts(&link, 2)), (SlotStarts::Starts(vec!["1.0.1.0.64"]), SlotStarts::Starts(vec!["1.0.7", "1.0.8"]), SlotStarts::Starts(vec![])));
    assert_eq!(link_slot_starts(&json!({"at": null, "link": null}), 1), SlotStarts::NoLink);
    for (what, slot) in [("no start", json!([{"width": "0.0.1"}])), ("a later without its start", json!([{"start": "1.0.7", "width": "0.0.1"}, {"width": "0.0.1"}])), ("a start that is no address", json!([{"start": "1.0.x", "width": "0.0.1"}])), ("no list", json!("1.0.7"))] {
        let mut damaged = link.clone();
        damaged["link"]["slots"][1] = slot;
        assert_eq!((link_slot_starts(&damaged, 1), link_slot_starts(&damaged, 0)), (SlotStarts::Unread, SlotStarts::Starts(vec!["1.0.1.0.64"])), "{what}");
    }
    for none in [json!({"at": 7}), json!({"link": {}}), json!({"link": {"slots": []}})] {
        assert_eq!(link_slot_starts(&none, 1), SlotStarts::Unread, "{none}");
    }
}

/// A document's length is what its span set says, or is said unread.
///
/// A set with no span at the content's first position, a set of none among
/// them, is a document that holds nothing. A set that is absent or no list, a
/// span with no start, a width that does not parse and an answer of another
/// kind are no length: read as nothing, a record would be written over the
/// first, and a document's text would be taken out of the index.
#[test]
fn a_length_that_does_not_read_is_never_nothing() {
    let extent = |set: Value| content_extent(&json!({"as_of": 9, "resp": "span_set", "set": set}));
    assert_eq!(extent(json!([{"start": "1.1", "width": "0.5"}, {"start": "2.1", "width": "0.3"}])), Some(5), "content before links");
    assert_eq!((extent(json!([])), extent(json!([{"start": "2.1", "width": "0.3"}]))), (Some(0), Some(0)), "no content stands");
    for unread in [
        Value::Null,
        json!("1.1"),
        json!({"start": "1.1", "width": "0.5"}),
        json!([{"start": "1.1", "width": "0.x"}]),
        json!([{"start": "1.1", "width": 5}]),
        json!([{"start": "1.1"}]),
        json!([{"width": "0.5"}]),
        json!([7]),
    ] {
        assert_eq!(extent(unread.clone()), None, "{unread}");
    }
    assert_eq!(content_extent(&json!({"as_of": 9, "resp": "span_set"})), None, "no set");
    assert_eq!(content_extent(&json!({"resp": "rejected", "code": "withheld"})), None, "a refusal");
    assert_eq!(content_extent(&json!({"as_of": 9, "resp": "addrs", "set": []})), None, "another answer");
}

/// A record's value is a delivery's composite item, `atom` or `atom_hex`.
///
/// It is never a run of per-byte values, whatever it spells.
#[test]
fn the_first_atom_is_a_composite_value_and_never_an_ispan() {
    assert_eq!(first_atom(&json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"})), None, "a run is first");
    assert_eq!(first_atom(&json!({"as_of":9,"items":[{"atom":"chunk"}],"resp":"delivery"})).as_deref(), Some(&b"chunk"[..]));
    assert_eq!(first_atom(&json!({"as_of":9,"items":[{"atom_hex":"00ff"}],"resp":"delivery"})).as_deref(), Some(&[0x00, 0xff][..]));
    assert_eq!(first_atom(&json!({"as_of":9,"items":[{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"})), None);
    assert_eq!(first_atom(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected"})), None);
}

/// A delivery's atoms are its composite items at their offsets.
///
/// An ispan's bytes count one position each and are kept nowhere; a
/// `withheld` ispan or a `ref` spells no atom list, as it spells no values.
#[test]
fn a_deliverys_atoms_are_its_composite_items_at_their_offsets() {
    let items = json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"},{"hex":"00ff"},{"atom_hex":"01"}],"resp":"delivery"});
    assert_eq!(delivery_atoms(&items), Some((6, vec![(2, b"chunk".to_vec()), (5, vec![0x01])])));
    assert_eq!(delivery_atoms(&json!({"as_of":9,"items":[{"content":"plain"}],"resp":"delivery"})), Some((5, vec![])));
    assert_eq!(delivery_atoms(&json!({"as_of":9,"items":[{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"})), None);
    assert_eq!(delivery_atoms(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected"})), None);
}

/// A `withheld` item spells no value, and its origin is read off it.
///
/// The examples are wire.md's own, `<!-- wire: response
/// delivery_withheld -->` and `<!-- wire: response delivery -->`: a
/// `ref` spells no value either, and names no origin, nor does a
/// `withheld` rejection, which is no delivery.
#[test]
fn a_withheld_item_spells_no_value_and_names_its_origin() {
    let masked = json!({"as_of":9,"items":[{"content":"a"},{"withheld":{"origin":"1.0.1.0.64","width":"3"}}],"resp":"delivery"});
    assert_eq!((delivery_values(&masked), withheld_origin(&masked)), (None, Some("1.0.1.0.64")));
    let with_ref = json!({"as_of":9,"items":[{"content":"hello"},{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"});
    assert_eq!((delivery_values(&with_ref), withheld_origin(&with_ref)), (None, None));
    assert_eq!(withheld_origin(&json!({"code":"withheld","op":"retrieve_v","resp":"rejected","site":{"addr":"1.0.1.0.64"}})), None);
    let readable = json!({"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"});
    assert_eq!(delivery_values(&readable).map(|v| v.len()), Some(3), "two bytes and one atom");
    assert_eq!(withheld_origin(&readable), None);
}

/// The `ispans` example maps its five I-positions to ordinals 1–5.
///
/// A second ispan continues the count; one ispan that does not parse leaves
/// no map, never a shifted one.
#[test]
fn the_i_map_is_whole_or_absent() {
    let one = json!({"as_of":9,"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}]});
    let ispans = image_ispans(&one, 5).expect("a whole map");
    assert_eq!((ordinal_of(&ispans, "1.0.1.0.1.0.1.1"), ordinal_of(&ispans, "1.0.1.0.1.0.1.5")), (Some(1), Some(5)));
    assert_eq!((ordinal_of(&ispans, "1.0.1.0.1.0.1.6"), ordinal_of(&ispans, "1.0.1.0.1.0.2.1")), (None, None));
    let two = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.4","width":"1"},{"i_start":"1.0.1.0.1.0.1.9","width":"2"}]});
    let ispans = image_ispans(&two, 3).expect("a whole map");
    let ordinals: Vec<Option<u64>> = ["1.0.1.0.1.0.1.4", "1.0.1.0.1.0.1.9", "1.0.1.0.1.0.1.10", "1.0.1.0.1.0.1.5"].iter().map(|a| ordinal_of(&ispans, a)).collect();
    assert_eq!(ordinals, [Some(1), Some(2), Some(3), None]);
    let broken = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"x"},{"i_start":"1.0.1.0.1.0.1.9","width":"1"}]});
    assert_eq!(image_ispans(&broken, 5), None);
    assert_eq!(image_ispans(&json!({"resp":"ispans","ispans":[]}), 5), Some(Vec::new()));
}

/// The map's size is its ispans' and never the widths' a board names.
///
/// An ispan past the extent asked, an ispan whose last I-address passes the
/// range, a short page and a refusal each answer no map, an ispan as wide
/// as the range answers its ordinal at once, and an image of more ispans
/// than one answer carries, read in pages, answers every one.
#[test]
fn the_i_map_is_bounded_by_its_ispans_and_the_extent_asked() {
    let wide = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"18446744073709551615"}]});
    assert_eq!(image_ispans(&wide, 5), None, "an ispan past the extent asked");
    let ispans = image_ispans(&wide, u64::MAX).expect("one ispan");
    assert_eq!(ispans.len(), 1);
    assert_eq!(ordinal_of(&ispans, "1.0.1.0.1.0.1.3"), Some(3));
    let top = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.18446744073709551615","width":"2"}]});
    assert_eq!(image_ispans(&top, 5), None, "the ispan's last I-address past the range");
    let many: Vec<Value> = (1..=MAX_IMAGE_ISPANS as u64 + 1).map(|k| json!({"i_start": format!("1.0.1.0.1.0.1.{}", 2 * k), "width": "1"})).collect();
    let whole = image_ispans(&json!({"resp":"ispans","ispans":many.clone()}), u64::MAX).expect("a whole image, as its pages answered it");
    assert_eq!((whole.len(), whole[MAX_IMAGE_ISPANS].ordinal), (MAX_IMAGE_ISPANS + 1, MAX_IMAGE_ISPANS as u64 + 1), "past one answer's ispans");
    let next = json!({"arranged_at": 7, "at": "4097", "surface": "1.0.1.0.1"});
    let page = json!({"resp":"image_page","as_of":9,"ispans":many[..MAX_IMAGE_ISPANS],"next":next});
    assert_eq!(image_ispans(&page, u64::MAX), None, "a short page is no image, never its first ispans as the whole");
    assert_eq!(image_ispans(&json!({"code":"image_too_large","op":"image","resp":"rejected"}), 5), None);
    let padded = json!({"resp":"ispans","ispans":[{"i_start":"1.0.1.0.1.0.1.01","width":"1"}]});
    assert_eq!(image_ispans(&padded, 5), None, "a component off its one spelling");
}

/// A link whose `to` and type slots hold the unit span at each address.
fn link(to: &[&str], ty: &[&str]) -> LinkValue {
    let unit = |a: &&str| LinkSpan { start: a.to_string(), width: format!("{}1", "0.".repeat(a.split('.').count() - 1)) };
    LinkValue { from: Vec::new(), to: to.iter().map(unit).collect(), ty: ty.iter().map(unit).collect(), at: None, time: None, retracted_at: None }
}

/// The default keeps a link only where its `to` is at or under the address.
///
/// One whose `to` only contains the address is left out, and kept when
/// asked for; a span that runs on past the subtree, or no span, is outside.
#[test]
fn a_link_is_kept_by_default_only_where_its_to_lies_at_or_under_the_address() {
    let mailbox = "1.0.5.0.2";
    let spanned = |start: &str, width: &str| LinkValue { to: vec![LinkSpan { start: start.into(), width: width.into() }], ..link(&[], &[]) };
    assert_eq!(ToFilter::default(), ToFilter::AtOrUnder);
    assert!([mailbox, "1.0.5.0.2.0.2.1", "1.0.5.0.2.1"].iter().all(|at| ToFilter::default().keeps(&link(&[at], &[]), mailbox)), "the mailbox, a link in it and a member of it");
    for around in ["1.0.5", "1"] {
        assert!(!ToFilter::default().keeps(&link(&[around], &[]), mailbox), "{around} only contains the mailbox");
        assert!(ToFilter::Overlapping.keeps(&link(&[around], &[]), mailbox), "{around} is kept when asked for");
    }
    assert!(!spanned(mailbox, "0.0.0.0.2").to_at_or_under(mailbox), "a span from the mailbox that runs on past its subtree");
    for outside in ["1.0.5.0.1", "1.0.5.0.64", "1.0.5.0.200", "1.0.6.0.2", "1.0.5.1.0.2"] {
        assert!(!link(&[outside], &[]).to_at_or_under(mailbox), "{outside} lies outside the mailbox");
    }
    for (start, width) in [(mailbox, "0.0.0.0.0"), (mailbox, "0.0.0.0.0.0.1"), (mailbox, "0.0.0.0.01"), (mailbox, "x"), ("1..5", "0.0.1"), ("", "")] {
        assert!(!spanned(start, width).to_at_or_under(mailbox), "{start:?} with {width:?} is no span");
    }
    assert!(!link(&[mailbox], &[]).to_at_or_under("1.x") && !link(&[], &[]).to_at_or_under(mailbox), "no address; an empty `to`");
}

/// A `to` naming many addresses lies at or under each of them and no other.
#[test]
fn a_to_naming_many_addresses_lies_at_or_under_each_and_no_other() {
    let three = ["1.0.5.0.2", "1.0.6.0.2", "1.0.7.0.2"];
    let many = link(&three, &[]);
    assert!(three.iter().all(|mailbox| many.to_at_or_under(mailbox)), "each of the three mailboxes");
    assert!(!many.to_at_or_under("1.0.8.0.2"), "a fourth, which the slot does not name");
    let passage = LinkSpan { start: "1.0.6.0.64.0.1.3".into(), width: "0.0.0.0.0.0.0.4".into() };
    let reply = LinkValue { to: vec![passage, many.to[0].clone()], ..link(&[], &[]) };
    assert!(reply.to_at_or_under("1.0.5.0.2") && reply.to_at_or_under("1.0.6.0.64"), "a reply's `to`: the mailbox, and the letter a passage of which it answers");
    assert!(!reply.to_at_or_under("1.0.6.0.2") && !reply.to_at_or_under("1.0.6.0.65"), "another mailbox; another letter");
}

/// A type slot lies at or under a type only as one span inside its subtree.
#[test]
fn a_type_slot_lies_at_or_under_a_type_only_as_one_span_inside_its_subtree() {
    let (mail, urgent) = (crate::board::frames::T_MAIL, "1.1.0.1.0.1.0.3.15.1");
    let typed = |ty: &[&str]| link(&[], ty).typed_at_or_under(mail);
    assert!(typed(&[mail]) && typed(&[urgent]), "`mail`, and `urgent` under it");
    assert!(!typed(&[crate::board::frames::REGISTRY_DOCUMENT]) && !typed(&["1"]), "the registry document and the node only contain it");
    assert!(!typed(&[mail, urgent]) && !typed(&[]) && !link(&[], &[mail]).typed_at_or_under("1.x"), "two spans; none; a type that is no address");
}

/// A list answer read with its entries left as bytes says what the same
/// answer parsed whole says: the same envelope, as many entries, each
/// entry the same value, for the three list answers — whatever space the
/// board writes, whatever brackets and quotes its strings hold, and with
/// the list first, last or between the other members. A body that is no
/// list answer is its document, and one that is no JSON is refused as the
/// whole parse refuses it.
#[test]
fn a_list_answer_read_an_entry_at_a_time_says_what_the_whole_parse_says() {
    let lists = [
        r#"{"as_of":9,"links":[{"at":null,"link":null},{"at":5,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[],[]]}}],"resp":"link_value"}"#,
        r#"{"resp":"link_value","links":[],"as_of":9}"#,
        " {\n  \"links\" : [ {\"at\": 1, \"link\": null} ,\t{\"at\": 2, \"link\": null} ] ,\r\n \"as_of\" : 9 , \"resp\" : \"link_value\" }\n",
        r#"{"as_of":3,"docs":[{"doc":"1.0.1.0.64","owner":"1.0.1","published":true,"head":null,"note":"a ] in a string, a \" and a \\"},{"code":"withheld","disposition":"permanent","site":{"addr":"1.0.1.0.65"}}],"resp":"doc_metadata"}"#,
        r#"{"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.64.0.2.1","at":4,"link":{"slots":[[],[],[]]}}],"next":"1.0.1.0.64.0.2.1","resp":"link_value_page"}"#,
        r#"{"as_of":9,"links":[1,"two",[3,[4]],{"five":{"six":[]}},null,true,-7.5e3],"resp":"link_value"}"#,
    ];
    for body in lists {
        let whole: Value = serde_json::from_str(body).expect("JSON");
        let member = if whole["resp"] == "doc_metadata" { "docs" } else { "links" };
        let lean = ListAnswer::of(body.as_bytes().to_vec()).expect("a list answer");
        assert!(matches!(ListAnswer::scanned(body.as_bytes().to_vec()), Ok(ref scanned) if *scanned == lean), "read lean: {body}");
        let parsed = ListAnswer::from(whole.clone());
        let mut envelope = whole.clone();
        envelope[member] = json!([]);
        assert_eq!((lean.document(), parsed.document()), (&envelope, &envelope), "the envelope, its list left empty: {body}");
        let entries = |answer: &ListAnswer| {
            let mut entries = Vec::new();
            answer.each(|index, entry| -> Result<(), usize> { Ok(entries.push((index, entry.clone()))) }, |index| index).expect("each entry reads");
            entries
        };
        let expected: Vec<(usize, Value)> = whole[member].as_array().unwrap().iter().cloned().enumerate().collect();
        assert_eq!((entries(&lean), entries(&parsed)), (expected.clone(), expected), "the entries, in order: {body}");
        assert_eq!((lean.len(), parsed.len(), lean.is_empty()), (Some(whole[member].as_array().unwrap().len()), lean.len(), whole[member].as_array().unwrap().is_empty()));
    }
    // No list answer: the document, whole, with no entry.
    for body in [
        r#"{"code":"too_many_items","disposition":"permanent","op":"read_link","resp":"rejected"}"#,
        r#"{"addrs":["1.0.1.0.1.0.2.1"],"as_of":9,"resp":"addrs"}"#,
        r#"{"as_of":9,"links":{"not":"a list"},"resp":"link_value"}"#,
        r#"[1,2]"#,
    ] {
        let whole: Value = serde_json::from_str(body).expect("JSON");
        let answer = ListAnswer::of(body.as_bytes().to_vec()).expect("a document");
        assert!(ListAnswer::scanned(body.as_bytes().to_vec()).is_err() && answer.len().is_none() && answer.document() == &whole && answer == ListAnswer::from(whole.clone()), "{body}");
    }
    // A member named twice is read as the whole parse reads it.
    for body in [r#"{"as_of":9,"links":[{"at":1}],"links":[{"at":2},{"at":3}],"resp":"link_value"}"#, r#"{"as_of":9,"links":[{"at":1}],"resp":"rejected","resp":"link_value"}"#] {
        let whole: Value = serde_json::from_str(body).expect("JSON");
        assert!(ListAnswer::scanned(body.as_bytes().to_vec()).is_err() && ListAnswer::of(body.as_bytes().to_vec()).expect("a document") == ListAnswer::from(whole), "{body}");
    }
    // No JSON: refused, and an entry that is no JSON is its own read's fault.
    assert!(ListAnswer::of(b"{\"resp\":\"link_value\",\"links\":[".to_vec()).is_err());
    let torn = ListAnswer::of(br#"{"as_of":9,"links":[{"at":1},{"at":},{"at":3}],"resp":"link_value"}"#.to_vec()).expect("an envelope that scans");
    let mut read = Vec::new();
    assert_eq!(torn.each(|index, _| -> Result<(), usize> { Ok(read.push(index)) }, |index| index), Err(1), "the entry that is no JSON, named");
    assert_eq!(read, [0], "and the entries before it read");
}

/// The values page decodes: wire.md's `link_value_page` example to its one
/// row, and a page is malformed — never an absent link — where a row
/// carries no link, no address, or the page no `exhausted`.
#[test]
fn a_page_of_values_decodes_to_its_rows_and_a_row_without_its_link_is_no_page() {
    let page = json!({"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.64.0.2.1","at":4,"link":{"slots":[[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.5"}],[],[{"start":"1.1.0.1.0.1.0.1.4","width":"0.0.0.0.0.0.0.0.1"}]]}}],"next":"1.0.1.0.64.0.2.1","resp":"link_value_page"});
    let decoded = link_value_page(&page).expect("a page");
    assert_eq!((decoded.links.len(), decoded.next.as_deref(), decoded.exhausted), (1, Some("1.0.1.0.64.0.2.1"), false));
    let (address, value) = &decoded.links[0];
    assert_eq!((address.as_str(), value.at, value.retracted_at, value.from[0].start.as_str(), value.typed_exactly("1.1.0.1.0.1.0.1.4")), ("1.0.1.0.64.0.2.1", Some(4), None, "1.0.1.0.64.0.1.1", true));
    assert_eq!(link_value_row(&page["links"][0]).as_ref(), Some(&decoded.links[0]), "a row is its address beside its value");
    let listed = ListAnswer::of(page.to_string().into_bytes()).expect("a list answer");
    assert_eq!((link_value_page_listed(&listed), link_value_page_listed(&ListAnswer::from(page.clone()))), (Some(decoded.clone()), Some(decoded.clone())), "the same page, its rows read one at a time");
    let ended = json!({"as_of":9,"exhausted":true,"links":[],"next":null,"resp":"link_value_page"});
    assert_eq!(link_value_page(&ended), Some(LinkValuePage { links: Vec::new(), next: None, exhausted: true }), "the last page: no row, no cursor");
    for (case, broken) in [
        ("a row with no link", json!({"as_of":9,"exhausted":true,"links":[{"a":"1.0.1.0.64.0.2.1","at":null,"link":null}],"next":null,"resp":"link_value_page"})),
        ("a row with no address", json!({"as_of":9,"exhausted":true,"links":[{"at":4,"link":{"slots":[[],[],[]]}}],"next":null,"resp":"link_value_page"})),
        ("a page that does not say whether it is the last", json!({"as_of":9,"links":[],"next":null,"resp":"link_value_page"})),
        ("a plain page", json!({"as_of":9,"batch":[],"exhausted":true,"next":null,"resp":"page"})),
    ] {
        assert_eq!((link_value_page(&broken), link_value_page_listed(&ListAnswer::from(broken.clone()))), (None, None), "{case}");
    }
}

/// A read of many positions tells each position's atom whatever the board
/// joined: an atom its own position, a run of text or of bytes a position
/// a byte, a withheld span and an unknown item the width each carries; and
/// a delivery that does not hold exactly the positions asked tells none.
#[test]
fn the_atoms_of_many_positions_are_each_found_at_its_own() {
    let delivery = json!({"as_of":9,"resp":"delivery","items":[{"atom":"one"},{"content":"ab"},{"atom_hex":"74776f"},{"withheld":{"origin":"1.0.1.0.64","width":"2"}},{"atom_hex":"zz"},{"ref":"1.0.1.0.64.0.2.1"},{"hex":"0102"},{"atom":"three"}]});
    let atoms = delivery_atoms_at(&delivery, 11).expect("eleven positions");
    let text = |atom: &Option<Vec<u8>>| atom.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    assert_eq!(atoms.iter().map(text).collect::<Vec<_>>(), [Some("one".into()), None, None, Some("two".into()), None, None, None, None, None, None, Some("three".into())]);
    assert_eq!(delivery_atoms_at(&json!({"as_of":9,"resp":"delivery","items":[{"atom":"one"}]}), 1).map(|atoms| atoms[0].clone()), Some(first_atom(&json!({"as_of":9,"resp":"delivery","items":[{"atom":"one"}]}))), "one position: the first atom");
    for positions in [10, 12] {
        assert_eq!(delivery_atoms_at(&delivery, positions), None, "{positions} positions asked of eleven delivered");
    }
    assert_eq!(delivery_atoms_at(&json!({"as_of":9,"resp":"delivery","items":[{"withheld":{"origin":"1.0.1.0.64","width":"18446744073709551615"}}]}), 2), None, "a width past the positions asked is taken at no one's word");
    assert_eq!(delivery_atoms_at(&json!({"resp":"rejected","code":"withheld"}), 1), None);
}

/// A composite value given by its length is one position of a composite
/// value, and an item of a kind this client does not know the positions its
/// kind carries inside itself, at both decoders of a delivery: a width beside
/// the kind is none of the wire's, and a kind with none holds one position.
///
/// The first item is wire.md's own shape, `<!-- wire: response
/// delivery_long_value -->`.
#[test]
fn an_item_of_another_kind_holds_the_width_its_kind_carries() {
    let of = |item: Value| json!({"as_of":9,"resp":"delivery","items":[{"content":"a"}, item, {"atom":"after"}]});
    let marked = of(json!({"long_value":{"bytes":4_000_000,"width":"1"}}));
    let (items, _) = delivery(&marked).expect("a delivery");
    assert_eq!(items, [Delivered::Text(b"a".to_vec()), Delivered::Atom, Delivered::Atom], "a composite value, at one position");
    assert_eq!(delivery_atoms_at(&marked, 3), Some(vec![None, None, Some(b"after".to_vec())]), "its bytes were not asked");
    assert_eq!(delivery_values(&marked), None, "and it spells no value");

    for (item, width) in [
        (json!({"moved":{"to":"1.0.1.0.64","width":"3"}}), 3),
        (json!({"moved":{"width":"3"},"width":"7"}), 3),
        (json!({"moved":{"to":"1.0.1.0.64"}}), 1),
        (json!({"moved":true}), 1),
        (json!({"moved":true,"width":"7"}), 1),
        (json!({"ref":"1.0.1.0.64.0.2.1"}), 1),
    ] {
        let answer = of(item.clone());
        let (items, _) = delivery(&answer).expect("a delivery");
        assert_eq!(items, [Delivered::Text(b"a".to_vec()), Delivered::Unknown { width }, Delivered::Atom], "{item}");
        let atoms = delivery_atoms_at(&answer, 2 + width as usize).unwrap_or_else(|| panic!("{item}: {width} positions between the two"));
        assert_eq!((atoms.last(), atoms.iter().flatten().count()), (Some(&Some(b"after".to_vec())), 1), "{item}: the item after it at its own position");
    }
}

/// THE VERSIONS A ROW SAYS ITS COMMIT MADE: a publication's first document,
/// and of a landing's row each version behind the tree, up to the other
/// documents that it wrote (CHANGE-SETS-1179). A row of an operation that
/// nobody knows, and one that lost its record, say none.
#[test]
fn the_versions_a_row_says_its_commit_made() {
    const D: &str = "1.0.1.0.64";
    let made = |op: Value, docs: Value| -> Vec<String> { versions_made(&json!({"at": 9, "op": op, "docs": docs})).into_iter().map(str::to_string).collect() };
    let none: [&str; 0] = [];
    assert_eq!(made(json!("publish"), json!(["1.0.1.0.64.2", D, "1.0.1.0.70", "1.0.1.0.65.3"])), ["1.0.1.0.64.2"]);
    assert_eq!(made(json!("version"), json!(["1.0.1.0.64.3"])), ["1.0.1.0.64.3"]);
    assert_eq!(made(json!("version"), json!([D])), none, "another account's `version` makes a document of its own");
    let row = json!(["1.0.1.0.60", "1.0.1.0.64.2", "1.0.1.0.65.7", "1.0.1.0.66.1", "1.0.1.0.61", "1.0.1.0.64.1"]);
    assert_eq!(made(json!("land"), row.clone()), ["1.0.1.0.64.2", "1.0.1.0.65.7", "1.0.1.0.66.1"]);
    for (op, docs) in [(json!("transmute"), row.clone()), (json!("insert"), row), (json!("land"), Value::Null), (Value::Null, Value::Null), (json!("publish"), json!([7]))] {
        assert_eq!(made(op.clone(), docs), none, "{op}");
    }
}
