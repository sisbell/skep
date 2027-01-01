use serde_json::json;

use super::*;
use crate::codec::{DaemonOp, JsonCodec};

fn parse(parts: Value) -> Result<Landing, (Option<String>, Option<usize>)> {
    let frame = json!({"op": "land_preview", "id": "any", "tree": "1.0.1.0.64", "parts": parts});
    match JsonCodec.parse_daemon_value(frame) {
        Ok(DaemonOp::LandPreview { landing }) => Ok(*landing),
        Ok(_) => panic!("another frame"),
        Err(e) => Err((e.detail, e.site.and_then(|site| site.index))),
    }
}

/// Checks the flag by which a lander asks not to be held to the newest seal:
/// both frames take it, a client that does not know it asks as with `false`,
/// and nothing but a flag is taken for one, nor is it a part's.
#[test]
fn an_older_seal_is_asked_for_by_one_flag() {
    let asked = |op: &str, more: Value| {
        let mut frame = json!({"op": op, "tree": "1.0.1.0.64", "parts": []});
        frame.as_object_mut().expect("a frame").extend(more.as_object().expect("members").clone());
        match JsonCodec.parse_daemon_value(frame) {
            Ok(DaemonOp::LandPreview { landing } | DaemonOp::Land { landing, .. }) => Ok(landing.allow_older_seal),
            Ok(_) => panic!("another frame"),
            Err(e) => Err(e.detail.expect("a detail")),
        }
    };
    for op in [LAND_PREVIEW, LAND] {
        assert_eq!(asked(op, json!({})), Ok(false));
        assert_eq!(asked(op, json!({"allow_older_seal": null})), Ok(false));
        assert_eq!(asked(op, json!({"allow_older_seal": false})), Ok(false));
        assert_eq!(asked(op, json!({"allow_older_seal": true})), Ok(true));
        for none in [json!("true"), json!(1), json!([true]), json!({})] {
            assert!(asked(op, json!({"allow_older_seal": none})).is_err_and(|e| e.contains("allow_older_seal")), "{op}: {none}");
        }
    }
    let (detail, part) = parse(json!([{"make": "links_document", "allow_older_seal": true}])).expect_err("a part has no such member");
    assert!(part == Some(0) && detail.is_some_and(|detail| detail.contains("allow_older_seal")));
}

/// Checks each form that a part takes, and that a part of a wrong one is
/// refused by its place and with what is wrong.
#[test]
fn a_part_is_read_by_its_make_and_refused_by_its_place() {
    let link = |from: Value| json!({"make": "link", "home": {"part": 0}, "from": from, "to": {"addrs": []}, "ty": {"addrs": ["1.0.2"]}});
    let landing = parse(json!([
        {"make": "links_document"},
        link(json!({"addrs": ["1.0.2", {"part": 0}]})),
        link(json!({"spans": [{"start": "1.0.1.0.64.0.1.2", "width": "3"}]})),
        link(json!({"words": {"part": 7, "spans": [{"ordinal": "2", "width": "99999999999999999999999"}]}})),
        {"make": "file", "ispans": [{"origin": "1.0.1.0.65", "i_start": "1.0.1.0.65.0.1.1", "width": "3"}]},
        {"make": "file", "ispans": []},
        {"make": "file"},
        link(json!({"addrs": [{"document": 4}]})),
    ]))
    .expect("sound forms");
    let from = |at: usize| match &landing.parts[at] {
        Part::Link(link) => link.from.clone(),
        other => panic!("{other:?}"),
    };
    let one = crate::codec::wire_address("1.0.2").expect("an address");
    assert_eq!(from(1), End::Named(vec![Named::Address(one), Named::Part(0)]));
    assert!(matches!(from(2), End::Spans(spans) if spans.len() == 1));
    assert_eq!(from(3), End::Words { part: 7, spans: vec![(2, u64::MAX)] }, "a width past a word lies in no record");
    let placed = |at: usize| match &landing.parts[at] {
        Part::NewFile(shot) => shot.as_ref().map(|shot| (shot.ispans.len(), shot.base.is_none() && shot.draft.is_none())),
        other => panic!("{other:?}"),
    };
    assert_eq!([placed(4), placed(5), placed(6)], [Some((1, true)), Some((0, true)), None], "an empty file is no file without a version");
    assert_eq!(from(7), End::Named(vec![Named::Document(4)]));

    for (part, said) in [
        (json!({"make": "other"}), "field 'make': expected"),
        (json!({}), "missing field 'make'"),
        (json!({"make": "links_document", "published": true}), "unknown field"),
        (json!({"make": "record", "ispans": []}), "draft"),
        (json!({"make": "version", "doc": "1.0.1.0.65", "base": "1.0.1.0.65.1", "ispans": []}), "base_extent"),
        (link(json!({"addrs": [], "spans": []})), "exactly one of"),
        (link(json!({"addrs": [{"part": -1}]})), "part"),
        (link(json!({"addrs": [{"part": 0, "document": 0}]})), "one of"),
        (json!({"make": "file", "ispans": [], "doc": "1.0.1.0.72"}), "unknown field"),
        (json!({"make": "file", "ispans": [], "draft": "1.0.1.0.72"}), "unknown field"),
        (json!({"make": "file", "ispans": null}), "ispans"),
        (link(json!([{"source": "1.0.1.0.64", "span": {"start": "1.1", "width": "0.1"}}])), "from"),
    ] {
        let (detail, at) = parse(json!([{"make": "links_document"}, part])).expect_err("a wrong form");
        let detail = detail.expect("a detail");
        assert_eq!(at, Some(1), "{detail}");
        assert!(detail.contains(said), "{said}: {detail}");
    }
}

/// Checks that a file of more than 4,096 stretches and an end of as many
/// names are read, for the price to refuse by name with the limit
/// (CHANGE-SETS-1355).
#[test]
fn a_list_past_another_requests_cap_is_read() {
    let names = vec!["1.0.2"; 4_097];
    let landing = parse(json!([{"make": "link", "home": "1.0.1.0.64", "from": {"addrs": names}, "to": {"addrs": []}, "ty": {"addrs": []}}]));
    assert!(matches!(&landing.expect("read").parts[0], Part::Link(link) if matches!(&link.from, End::Named(n) if n.len() == 4_097)));
}
