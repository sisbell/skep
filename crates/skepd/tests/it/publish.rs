//! The publish shot and head-float, over the wire (PUB round 2, lane 3.2):
//! `publish` appends the next member of a published document's chain in ONE
//! commit from the client's own ispans (PUB-2.33, PUB-8.1); a bare DOCUMENT
//! address then answers its trunk head from every arrangement reader
//! (PUB-2.49), a version address answers itself forever (PUB-2.50), and a
//! declared deposit into the chain lands in the HEAD member's arrangement
//! (PUB-2.66). The shot's refusals stand in PUB-6.36's order — ownership,
//! registration, the model's own, the base's shape, the SOURCE GATE
//! (`withheld`, naming the origin's document and nothing else, PUB-8.4/8.5),
//! existence — and a refused shot commits nothing.
//!
//! What this file asserts is the TRANSPORT and the ORDER: the codes survive
//! lowering and marshaling with the shapes wire.md pins, the daemon's own
//! publish-class gate (slot 4) stands ahead of the store, and the readers
//! float. The composite's own arithmetic is M5's suite.
//!
//! Every suite runs post-claim on a CLAIMED-PERMISSIVE board (`spawn`): the
//! claimant's doc 1 is the published document under test — born published,
//! holding the ceremony's one record atom at content ordinal 1 — its later
//! flagless mints are the drafts, and a stranger's account supplies the
//! foreign origins.

use crate::common;

use common::*;
use serde_json::Value;

mod records;

/// The ceremony atom: doc 1's one content element.
const ATOM: &str = "1.0.1.0.1.0.1.1";

/// The one feed entry a write produced, off the head as it stood before it.
fn one_entry(port: u16, before: u64, what: &str) -> Value {
    let entries = changes_since(port, None, before);
    assert_eq!(entries.len(), 1, "{what}: one write, one entry: {entries:?}");
    entries[0].clone()
}

/// Assert `not_owner` naming `doc` — slot 1, ahead of every other answer.
fn assert_not_owner(v: &Value, doc: &str) {
    let rej = expect_resp(v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("not_owner"), "{v}");
    assert_eq!(rej["site"]["addr"].as_str(), Some(doc), "{v}");
}

/// A per-byte PROSE insert, undeclared or DECLARED. A declared one names a
/// MEMBER type of the deposit class, ENROLL's (PUB-2.11, PUB-2.64): what
/// these suites deposit is prose — PUB-2.60's residue, bytes of the
/// depositor's choosing under a declared class type — which the door admits
/// on the type alone.
fn insert(doc: &str, at: u64, text: &str, deposit: bool) -> String {
    let declaration = if deposit { format!(r#","deposit":"{T_ENROLL}""#) } else { String::new() };
    format!(
        r#"{{"op":"insert","doc":"{doc}","at":{{"subspace":"1","ordinal":"{at}"}},"values":["{text}"]{declaration}}}"#
    )
}

/// A family shot (the Nelson way, B3-S10): the rendering `draft`, the
/// family's other drafts `also` names, the base and the ispans.
fn publish_family(doc: &str, base: Option<(&str, u64)>, draft: &str, also: &[&str], ispans: &[String]) -> String {
    let base = base
        .map(|(m, extent)| format!(r#","base":"{m}","base_extent":"{extent}""#))
        .unwrap_or_default();
    let also: Vec<String> = also.iter().map(|d| format!(r#""{d}""#)).collect();
    format!(
        r#"{{"op":"publish","doc":"{doc}"{base},"draft":"{draft}","also":[{}],"ispans":[{}]}}"#,
        also.join(","),
        ispans.join(",")
    )
}

/// A second EDITION of the claimant's: an explicit `published:true` mint,
/// from the signed session the publish class demands.
fn edition(port: u16, signed: &str) -> String {
    acked_addr(&op(
        port,
        Some(signed),
        &format!(
            r#"{{"op":"create_new_document","account":"{CLAIMANT_ACCOUNT}","published":true}}"#
        ),
    ))
}

/// The BIRTH extent `doc_metadata` serves for `doc`'s document (PUB-3.19 as
/// RES-276 reads it): the content its birth version `D.1` was minted with,
/// frozen there — where [`content_extent`] of `D.1` is that member's LIVE
/// arrangement, which grows with every deposit it takes as the head. Read as
/// the guest, like [`content_extent`].
fn birth_extent(port: u16, doc: &str) -> u64 {
    let v = op(port, None, &format!(r#"{{"op":"doc_metadata","docs":["{doc}"]}}"#));
    expect_resp(&v, "doc_metadata")["docs"][0]["birth_extent"]
        .as_str()
        .expect("a document with a chain member carries its birth extent")
        .parse()
        .expect("a count")
}

/// The per-byte text at content ordinals `from ..` of `doc`, read as the
/// guest (a published document; see [`content_extent`]).
fn text(port: u16, doc: &str, from: u64, width: u64) -> String {
    text_as(port, None, doc, from, width)
}

/// [`text`] as `token`'s principal — how a DRAFT is read.
fn text_as(port: u16, token: Option<&str>, doc: &str, from: u64, width: u64) -> String {
    let v = op(
        port,
        token,
        &format!(
            r#"{{"op":"retrieve_v","specs":[{{"doc":"{doc}","span":{{"start":"1.{from}","width":"0.{width}"}}}}]}}"#
        ),
    );
    expect_resp(&v, "delivery")["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["content"].as_str().unwrap_or(""))
        .collect()
}

/// The V→I image of content ordinals `from ..` of `doc`: `(i_start, width)`,
/// read as the guest (a published document; see [`content_extent`]).
fn image(port: u16, doc: &str, from: u64, width: u64) -> Vec<(String, String)> {
    image_as(port, None, doc, from, width)
}

/// [`image`] as `token`'s principal — how a DRAFT is imaged.
fn image_as(
    port: u16,
    token: Option<&str>,
    doc: &str,
    from: u64,
    width: u64,
) -> Vec<(String, String)> {
    let v = op(
        port,
        token,
        &format!(
            r#"{{"op":"image","d":"{doc}","region":[{{"start":"1.{from}","width":"0.{width}"}}]}}"#
        ),
    );
    expect_resp(&v, "ispans")["ispans"]
        .as_array()
        .expect("ispans")
        .iter()
        .map(|r| {
            (
                r["i_start"].as_str().expect("i_start").to_string(),
                r["width"].as_str().expect("width").to_string(),
            )
        })
        .collect()
}

/// The origin documents of content ordinals `from ..` of `doc`.
fn origins(port: u16, doc: &str, from: u64, width: u64) -> Vec<String> {
    let v = op(
        port,
        None,
        &format!(
            r#"{{"op":"show_origin","doc":"{doc}","span":{{"start":"1.{from}","width":"0.{width}"}}}}"#
        ),
    );
    addrs_of(&v)
}

fn links_v(port: u16, doc: &str, from: u64, width: u64) -> Vec<String> {
    addrs_of(&op(port, None, &format!(r#"{{"op":"find_links_v",{}}}"#, region(doc, from, width))))
}

/// PUB-2.33 / PUB-2.40 / PUB-2.41 — the ordinary shot: the client's whole
/// rendering, the edition's own positions by reference and the draft's text
/// re-minted under the edition's own I-space, lands as the chain's next
/// member in ONE commit — one feed entry naming the member — and the bare
/// address floats to it. The bare session meets the publish-class gate.
#[test]
fn the_shot_appends_the_next_member_in_one_commit_and_the_bare_address_floats() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    // Doc 1: the atom, then a deposited `ab` — three positions.
    expect_resp(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 2, "ab", true)), "ack_addr");
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 3);
    // The staging draft: doc 1's three by reference (PUB-2.27), then `cd`.
    let d = owner_draft(port, &bare);
    expect_resp(&op(port, Some(&bare), &copy_frame(&d, 1, CLAIMANT_DOC1, 1, 3, None)), "ack");
    let d_text = acked_addr(&op(port, Some(&bare), &insert(&d, 4, "cd", false)));
    assert_eq!(d_text, format!("{d}.0.1.1"));

    let shot = publish_frame(
        CLAIMANT_DOC1,
        Some((CLAIMANT_DOC1, 3)),
        Some(&d),
        &[ispan(CLAIMANT_DOC1, ATOM, 3), ispan(&d, &d_text, 2)],
    );
    // The publish class's input, from a bare session: gated (slot 4).
    let before = head_position(port);
    assert_gated(&op(port, Some(&bare), &shot));
    assert_eq!(head_position(port), before);

    let member = acked_addr(&op(port, Some(&signed), &shot));
    assert_eq!(member, format!("{CLAIMANT_DOC1}.1"), "the chain's first member");
    let feed = changes_since(port, None, before);
    assert_eq!(feed.len(), 1, "one commit: {feed:?}");
    assert_eq!(feed[0]["op"].as_str(), Some("publish"));
    assert_eq!(feed[0]["docs"], serde_json::json!([member]), "the feed names the member minted");

    // The member: five positions, the draft's text as FRESH identity under
    // doc 1's own content chain — no address of the draft (PUB-2.41).
    assert_eq!(content_extent(port, None, &member), 5);
    assert_eq!(text(port, &member, 4, 2), "cd");
    let img = image(port, &member, 1, 5);
    assert!(
        img.iter().all(|(start, _)| start.starts_with("1.0.1.0.1.0.1.")),
        "every ispan is doc 1's own I-space: {img:?}"
    );
    assert_eq!(image(port, &member, 4, 2), vec![("1.0.1.0.1.0.1.4".to_string(), "2".to_string())]);
    // The draft is what it was: the shot read its bytes, not its arrangement
    // (read as its owner — a draft is withheld from the guest).
    assert_eq!(content_extent(port, Some(&bare), &d), 5);
    assert_eq!(image_as(port, Some(&bare), &d, 4, 2), vec![(d_text.clone(), "2".to_string())]);

    // Head-float (PUB-2.49): the bare address answers the member.
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 5);
    assert_eq!(text(port, CLAIMANT_DOC1, 4, 2), "cd");
    assert_eq!(image(port, CLAIMANT_DOC1, 4, 2), image(port, &member, 4, 2));
    sd.shutdown();
}

/// PUB-2.39 / PUB-2.44 / PUB-2.45 / PUB-2.66 — two shots staged off one
/// head both land, the first advancing the trunk and the second as the
/// head's daughter; a deposit that lands in the staging interval is carried
/// by the shot; a deposit into the chain — named bare, by the head, or by a
/// pinned member — lands in the HEAD member's arrangement and nowhere else;
/// the in-place refusal still refuses; and the base's shape refusals are
/// clean no-ops.
#[test]
fn a_daughter_lands_under_its_base_and_a_deposit_lands_in_the_head_member() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    // Shot A off the memberless document: the first member, holding the atom.
    let m1 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(CLAIMANT_DOC1, Some((CLAIMANT_DOC1, 1)), None, &[ispan(CLAIMANT_DOC1, ATOM, 1)]),
    ));
    assert_eq!(m1, format!("{CLAIMANT_DOC1}.1"));
    assert_eq!(content_extent(port, None, &m1), 1);
    assert_eq!(birth_extent(port, CLAIMANT_DOC1), 1, "born with the atom");

    // A deposit into the BARE address while a draft is staged off m1: it
    // lands in the head m1 (PUB-2.66), minted under doc 1's own chain.
    let before_deposit = head_position(port);
    let z = acked_addr(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 2, "z", true)));
    assert_eq!(z, "1.0.1.0.1.0.1.2", "minted under the document's own content chain");
    assert_eq!(content_extent(port, None, &m1), 2, "the head's arrangement grew");
    // …and the birth content did not (PUB-3.19, RES-276): the deposit is
    // I-adjacent to the atom, so m1 now holds ONE ispan of two — nothing in the
    // arrangement marks where the birth content ended, and the extent served
    // is the one frozen at the mint.
    assert_eq!(image(port, &m1, 1, 2), vec![(ATOM.to_string(), "2".to_string())]);
    assert_eq!(birth_extent(port, CLAIMANT_DOC1), 1, "the birth extent stays at the mint's");
    assert_eq!(text(port, &m1, 2, 1), "z");
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 2, "and the bare address floats to it");
    // wire.md §The change feed: a declared deposit "names the address the
    // `insert` was written to, though the arrangement it lands in is the
    // chain's head member". Here the two DIFFER — written to the bare
    // address, landed in m1 — so naming what CHANGED is a distinguishable
    // answer, and the one a client watching its own address never sees.
    let entry = one_entry(port, before_deposit, "the deposit at the bare address");
    assert_eq!(entry["op"].as_str(), Some("insert"));
    assert_eq!(
        entry["docs"],
        serde_json::json!([CLAIMANT_DOC1]),
        "the address written to, not the head member it landed in"
    );

    // The in-place refusal stands on every address of the chain (PUB-2.11):
    // an undeclared append, a declared write at an ARRANGED position of the
    // head, a delete of the member.
    let before = head_position(port);
    assert_refused(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 3, "q", false)), "published_target");
    assert_refused(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 2, "q", true)), "published_target");
    assert_refused(&op(port, Some(&signed), &delete_frame(&m1, 1, 1, None)), "published_target");
    assert_eq!(head_position(port), before);

    // Shot B, staged off m1 BEFORE the deposit (extent 1): the composite
    // appends the deposit the render post-dates (PUB-2.42, PUB-2.45).
    let m2 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(CLAIMANT_DOC1, Some((&m1, 1)), None, &[ispan(CLAIMANT_DOC1, ATOM, 1)]),
    ));
    assert_eq!(m2, format!("{CLAIMANT_DOC1}.2"), "the base was still the head: the trunk advances");
    assert_eq!(content_extent(port, None, &m2), 2);
    assert_eq!(text(port, &m2, 2, 1), "z", "the interval's deposit, carried");

    // Shot C, ALSO staged off m1, after B landed: m1's DAUGHTER, in the
    // nested form (PUB-2.55) — a shot that does not set `require_head` is
    // not refused for a base the trunk has moved past.
    let daughter = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((&m1, 2)),
            None,
            &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(CLAIMANT_DOC1, &z, 1)],
        ),
    ));
    assert_eq!(daughter, format!("{m1}.1"));
    assert_eq!(content_extent(port, None, &daughter), 2);
    // The bare address floats to the TRUNK head alone (PUB-2.53); every
    // member answers itself.
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 2);
    assert_eq!(content_extent(port, None, &m1), 2);

    // A deposit named by the PINNED member m1 lands in the head m2: m1 never
    // grows (PUB-2.66); the atom's identity is minted under m1's own chain.
    let before_pinned = head_position(port);
    let y = acked_addr(&op(port, Some(&signed), &insert(&m1, 3, "y", true)));
    assert_eq!(y, format!("{m1}.0.1.1"));
    assert_eq!(content_extent(port, None, &m1), 2, "a pinned member's arrangement never grows");
    assert_eq!(content_extent(port, None, &m2), 3, "the head's did");
    assert_eq!(text(port, &m2, 3, 1), "y");
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 3);
    // The pack's member-state row 2 — a trunk member that took a deposit while
    // it was the head, now pinned: its arrangement stands at two and its
    // birth content at one, asked of any address of the chain.
    for named in [CLAIMANT_DOC1, m1.as_str(), m2.as_str(), daughter.as_str()] {
        assert_eq!(birth_extent(port, named), 1, "the document's birth extent, asked of {named}");
    }
    // The other direction, and the cell that fixes the rule as "the address
    // NAMED": this deposit named the PINNED member m1 and grew m2, so an
    // entry naming the head would name an address the frame never carried.
    let entry = one_entry(port, before_pinned, "the deposit at the pinned member");
    assert_eq!(entry["docs"], serde_json::json!([m1]), "the pinned address, not the head m2");

    // The base's shape, each a permanent refusal and a clean no-op: once a
    // member exists the birth shape — no base at all — is superseded (the
    // shot must name a base); an extent past the base's count — the
    // memberless base's own pre-chain arrangement holds the one atom, and
    // never floats to the head's three; a base outside the chain; an ispan
    // whose stated origin is not the document that minted it.
    let d = draft_with(port, &bare, "abc");
    let before = head_position(port);
    assert_refused(&op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, None, None, &[])), "base_superseded");
    assert_refused(
        &op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, Some((CLAIMANT_DOC1, 2)), None, &[])),
        "base_extent_too_large",
    );
    assert_refused(
        &op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, Some((&m2, 9)), None, &[])),
        "base_extent_too_large",
    );
    assert_refused(
        &op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, Some((&d, 1)), None, &[])),
        "base_not_in_chain",
    );
    assert_refused(
        &op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, Some((&m2, 3)), None, &[ispan(&d, ATOM, 1)])),
        "bad_ispan",
    );
    assert_eq!(head_position(port), before, "a refused shot commits nothing");
    // The memberless base — the document itself, named by a draft begun
    // before any version — is no refusal once a member stands: the shot
    // lands as the FIRST member's next daughter, m1.2 beside m1.1, holding
    // nothing (no ispans, and the pre-chain arrangement holds nothing past
    // the one position the copy took), the head m2 unmoved.
    let beside = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(CLAIMANT_DOC1, Some((CLAIMANT_DOC1, 1)), None, &[]),
    ));
    assert_eq!(beside, format!("{m1}.2"), "version 1's next daughter, never a trunk member");
    assert_eq!(content_extent(port, None, &beside), 0, "an empty member");
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 3, "the bare address still floats to the head m2");
    sd.shutdown();
}

/// PUB-2.49 / PUB-2.50 / PUB-2.53 — head-float in every arrangement reader:
/// after a shot that re-arranges the edition, `retrieve_v`,
/// `retrieve_doc_v_span`, `retrieve_doc_v_span_set`, `show_origin`,
/// `image`, `find_links_v`, `count_v` and `compare` on the BARE address all
/// answer the trunk head; a version address answers its own member forever;
/// a memberless edition answers its own arrangement; a draft is untouched.
#[test]
fn every_arrangement_reader_of_a_bare_address_answers_the_trunk_head() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    // Doc 1: atom, `a`, `b`. The shot drops `a`: the member is [atom, b].
    expect_resp(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 2, "ab", true)), "ack_addr");
    let b = "1.0.1.0.1.0.1.3";
    assert_eq!(text(port, CLAIMANT_DOC1, 2, 2), "ab", "the pre-chain arrangement");
    let m1 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((CLAIMANT_DOC1, 3)),
            None,
            &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(CLAIMANT_DOC1, b, 1)],
        ),
    ));
    assert_eq!(m1, format!("{CLAIMANT_DOC1}.1"));

    // retrieve_v, retrieve_doc_v_span_set, retrieve_doc_v_span, image,
    // show_origin: the bare address answers [atom, b].
    assert_eq!(text(port, CLAIMANT_DOC1, 2, 1), "b", "ordinal 2 is `b` on the head, `a` before it");
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 2);
    let v = op(port, None, &format!(r#"{{"op":"retrieve_doc_v_span","doc":"{CLAIMANT_DOC1}"}}"#));
    let set = expect_resp(&v, "span_set")["set"].as_array().expect("set").clone();
    assert_eq!(set.len(), 1, "{v}");
    assert_eq!(set[0]["width"].as_str(), Some("0.2"), "the member's two content positions: {v}");
    assert_eq!(
        image(port, CLAIMANT_DOC1, 1, 2),
        vec![(ATOM.to_string(), "1".to_string()), (b.to_string(), "1".to_string())]
    );
    assert_eq!(origins(port, CLAIMANT_DOC1, 1, 2), vec![CLAIMANT_DOC1.to_string()]);

    // find_links_v / count_v: a link FROM `b`, found through the bare
    // address at ordinal 2 — where the pre-chain arrangement holds `a`.
    let link = acked_addr(&op(
        port,
        Some(&signed),
        &format!(
            r#"{{"op":"make_link","home":"{CLAIMANT_DOC1}","from":{{"addrs":["{b}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{CLAIMANT_DOC1}.0.3.6.1"]}}}}"#
        ),
    ));
    let found = links_v(port, CLAIMANT_DOC1, 2, 1);
    assert!(found.contains(&link), "the link from `b` is found at the head's ordinal 2: {found:?}");
    assert_eq!(found, links_v(port, &m1, 2, 1), "the bare address and the head agree");
    assert_eq!(count_v(port, None, CLAIMANT_DOC1, 2, 1), found.len() as u64);

    // compare: the bare address's two positions ARE the member's.
    let v = op(
        port,
        None,
        &format!(
            r#"{{"op":"compare","rho1":[{{"doc":"{CLAIMANT_DOC1}","spans":[{{"start":"1.1","width":"0.2"}}]}}],"rho2":[{{"doc":"{m1}","spans":[{{"start":"1.1","width":"0.2"}}]}}]}}"#
        ),
    );
    let pairs = expect_resp(&v, "compare")["pairs"].as_array().expect("pairs").clone();
    let shared: u64 = pairs.iter().map(|p| p["width"].as_str().expect("width").parse::<u64>().expect("a count")).sum();
    assert_eq!(shared, 2, "{v}");
    assert!(pairs.iter().all(|p| p["d1"].as_str() == Some(CLAIMANT_DOC1)), "the foot keeps the address named: {v}");

    // A version address answers itself forever (PUB-2.50): after the trunk
    // advances to [atom], m1 still answers [atom, b].
    let m2 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(CLAIMANT_DOC1, Some((&m1, 2)), None, &[ispan(CLAIMANT_DOC1, ATOM, 1)]),
    ));
    assert_eq!(m2, format!("{CLAIMANT_DOC1}.2"));
    assert_eq!(content_extent(port, None, CLAIMANT_DOC1), 1);
    assert_eq!(content_extent(port, None, &m1), 2);
    assert_eq!(text(port, &m1, 2, 1), "b");
    assert_eq!(content_extent(port, None, &m2), 1);

    // A memberless edition answers its own arrangement; a draft is inert.
    let e = edition(port, &signed);
    expect_resp(&op(port, Some(&signed), &insert(&e, 1, "xy", true)), "ack_addr");
    assert_eq!(content_extent(port, None, &e), 2);
    assert_eq!(text(port, &e, 1, 2), "xy");
    let d = draft_with(port, &bare, "abc");
    assert_eq!(content_extent(port, Some(&bare), &d), 3);
    assert_eq!(text_as(port, Some(&bare), &d, 1, 3), "abc");
    sd.shutdown();
}

/// PUB-2.66 over the wire: the arrangement a published document held before
/// its first version, served where a read asks (wire.md §Head-float). An
/// edition takes `abc` while memberless, and version 1 is published off it
/// holding `ab`. `image` of the bare edition floats to version 1's two
/// positions; with `own: true` it answers the edition's own three, and
/// `doc_metadata` answers their count as `own_count` — the same through
/// `/op-at` at a position after version 1. The guest reads the own image of
/// the published edition, and is refused `withheld` on the own image of a
/// private draft exactly as on the plain one.
#[test]
fn a_published_documents_arrangement_from_before_version_1_is_served_where_a_read_asks() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    let e = published_edition(port, &signed);
    let first = deposit_text(port, &signed, &e, 1, "abc");
    let v1 = shot(port, &signed, &e, None, None, &[ispan(&e, &first, 2)]);
    assert_eq!(v1, format!("{e}.1"), "version 1");
    let at = head_position(port);
    let image_frame = |doc: &str, own: bool| {
        let own = if own { r#","own":true"# } else { "" };
        format!(r#"{{"d":"{doc}","op":"image"{own},"region":[{{"start":"1.1","width":"0.3"}}]}}"#)
    };
    let ispans_of = |v: &Value| -> Vec<(String, String)> {
        expect_resp(v, "ispans")["ispans"]
            .as_array()
            .expect("ispans")
            .iter()
            .map(|r| {
                let field = |name: &str| r[name].as_str().expect(name).to_string();
                (field("i_start"), field("width"))
            })
            .collect()
    };
    let own_count = |v: &Value| expect_resp(v, "doc_metadata")["docs"][0]["own_count"].clone();
    let meta_frame = format!(r#"{{"docs":["{e}"],"op":"doc_metadata"}}"#);
    let floated = vec![(first.clone(), "2".to_string())];
    let own = vec![(first.clone(), "3".to_string())];
    assert_eq!(ispans_of(&op(port, None, &image_frame(&e, false))), floated, "version 1's `ab`");
    assert_eq!(
        ispans_of(&op(port, None, &image_frame(&e, true))),
        own,
        "the edition's own `abc`, read by the guest"
    );
    assert_eq!(own_count(&op(port, None, &meta_frame)), Value::String("3".into()));
    // The same three reads through `/op-at`, at the position after version 1.
    assert_eq!(ispans_of(&op_at_ok(port, None, at, &image_frame(&e, false))), floated);
    assert_eq!(ispans_of(&op_at_ok(port, None, at, &image_frame(&e, true))), own);
    assert_eq!(own_count(&op_at_ok(port, None, at, &meta_frame)), Value::String("3".into()));
    // The flag opens no document its reader may not read.
    let d = draft_with(port, &bare, "xyz");
    for own in [false, true] {
        let v = op(port, None, &image_frame(&d, own));
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("withheld"), "own: {own}: {v}");
    }
    sd.shutdown();
}

/// When the text a reader reads last changed, over the wire (wire.md §The
/// response envelope, `doc_metadata`'s `arranged_at`): a number, as `at` is,
/// and `null` where the board keeps no entry. A fresh edition answers
/// `null`, and its declared deposit's position once it takes one; once
/// version 1 is published off it, the bare edition answers version 1's
/// position — the head's, the text its readers read. `/op-at` at the
/// deposit's position answers the deposit's, the world as it stood then,
/// never a position the historical door restamps. A draft answers its last
/// edit's position to its owner, and `/op-at` at an earlier edit that
/// edit's.
#[test]
fn doc_metadata_serves_when_the_text_its_readers_read_last_changed() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let arranged_at = |token: Option<&str>, at: Option<u64>, doc: &str| -> Value {
        let frame = format!(r#"{{"docs":["{doc}"],"op":"doc_metadata"}}"#);
        let v = match at {
            Some(at) => op_at_ok(port, token, at, &frame),
            None => op(port, token, &frame),
        };
        expect_resp(&v, "doc_metadata")["docs"][0]["arranged_at"].clone()
    };

    let e = published_edition(port, &signed);
    assert_eq!(arranged_at(None, None, &e), Value::Null, "born empty, never arranged");
    let deposited = op(port, Some(&signed), &insert(&e, 1, "abc", true));
    let (first, deposited_at) = (acked_addr(&deposited), acked_at(&deposited));
    assert_eq!(arranged_at(None, None, &e), Value::from(deposited_at), "memberless: its own");
    let published = op(port, Some(&signed), &publish_frame(&e, None, None, &[ispan(&e, &first, 2)]));
    let (v1, shot_at) = (acked_addr(&published), acked_at(&published));
    assert_eq!(v1, format!("{e}.1"), "version 1");
    assert_eq!(arranged_at(None, None, &e), Value::from(shot_at), "the head's, version 1's");
    assert_eq!(arranged_at(None, None, &v1), Value::from(shot_at));
    assert_eq!(
        arranged_at(None, Some(deposited_at), &e),
        Value::from(deposited_at),
        "as of the deposit, the memberless edition's own"
    );

    let d = owner_draft(port, &bare);
    let inserted_at = acked_at(&op(port, Some(&bare), &insert(&d, 1, "xyz", false)));
    let deleted_at = acked_at(&op(port, Some(&bare), &delete_frame(&d, 1, 1, None)));
    assert!(deleted_at > inserted_at);
    assert_eq!(arranged_at(Some(&bare), None, &d), Value::from(deleted_at), "its last edit's");
    assert_eq!(
        arranged_at(Some(&bare), Some(inserted_at), &d),
        Value::from(inserted_at),
        "as of the insert, the insert's"
    );
    sd.shutdown();
}

/// PUB-2.49 on the POINTWISE PAIR (wire.md §Head-float, as built since
/// `32b70bc`; owner 2026-09-25): `project` and `discoverable_from` on a bare
/// published address answer the HEAD member's arrangement — the link is read
/// against the arrangement a reader of `d` sees, in the head's V-coordinates
/// — and on a pinned older member that member's own; `delete_orphans` on the
/// bare address reads the ADDRESS NAMED, the document's own pre-chain
/// arrangement, and does not float. Three arrangements hold `b` at three
/// different ordinals — the pre-chain at 3, the pinned member at 2, the head
/// at 1 — so each reader's answer names the arrangement it read.
#[test]
fn the_pointwise_pair_floats_to_the_trunk_head_and_delete_orphans_reads_the_address_named() {
    let (_dir, sd, port, signed) = claimant_signed();

    // Doc 1's pre-chain arrangement: [atom, a, b] — `a` at ordinal 2, `b` at 3.
    expect_resp(&op(port, Some(&signed), &insert(CLAIMANT_DOC1, 2, "ab", true)), "ack_addr");
    let a = "1.0.1.0.1.0.1.2";
    let b = "1.0.1.0.1.0.1.3";
    assert_eq!(text(port, CLAIMANT_DOC1, 2, 2), "ab");
    // One link FROM `a` and one FROM `b`, both homed in doc 1.
    let link_from = |addr: &str| -> String {
        acked_addr(&op(
            port,
            Some(&signed),
            &format!(
                r#"{{"op":"make_link","home":"{CLAIMANT_DOC1}","from":{{"addrs":["{addr}"]}},"to":{{"addrs":[]}},"ty":{{"addrs":["{CLAIMANT_DOC1}.0.3.6.1"]}}}}"#
            ),
        ))
    };
    let l_a = link_from(a);
    let l_b = link_from(b);

    // m1 = [atom, b]: `b` at ordinal 2. m2 = [b, atom], the trunk's head: `b`
    // at ordinal 1, and `a` arranged in no member.
    let m1 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((CLAIMANT_DOC1, 3)),
            None,
            &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(CLAIMANT_DOC1, b, 1)],
        ),
    ));
    assert_eq!(m1, format!("{CLAIMANT_DOC1}.1"));
    let m2 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((&m1, 2)),
            None,
            &[ispan(CLAIMANT_DOC1, b, 1), ispan(CLAIMANT_DOC1, ATOM, 1)],
        ),
    ));
    assert_eq!(m2, format!("{CLAIMANT_DOC1}.2"));
    assert_eq!(text(port, CLAIMANT_DOC1, 1, 1), "b", "the head opens on `b`");

    // `project`: the FROM slot's footprint in `d`, read as the guest.
    let project = |link: &str, d: &str| -> Vec<(String, String)> {
        let v = op(port, None, &project_frame(link, 1, d));
        expect_resp(&v, "span_set")["set"]
            .as_array()
            .expect("set")
            .iter()
            .map(|s| {
                (
                    s["start"].as_str().expect("start").to_string(),
                    s["width"].as_str().expect("width").to_string(),
                )
            })
            .collect()
    };
    let one_at = |ordinal: u64| vec![(format!("1.{ordinal}"), "0.1".to_string())];
    // The bare address answers the HEAD member's arrangement (`b` at 1, `a`
    // absent); the pinned member its own (`b` at 2); neither the pre-chain
    // arrangement's (`b` at 3, `a` at 2).
    assert_eq!(project(&l_b, CLAIMANT_DOC1), one_at(1), "the bare address floats to the head");
    assert_eq!(project(&l_b, &m2), one_at(1), "and agrees with the head named");
    assert_eq!(project(&l_b, &m1), one_at(2), "a pinned member answers its own arrangement");
    assert!(
        project(&l_a, CLAIMANT_DOC1).is_empty(),
        "`a` is arranged in no member: the bare address does not read the pre-chain arrangement"
    );
    assert!(project(&l_a, &m1).is_empty());

    // `discoverable_from`: the same float, as a bool.
    let discoverable = |link: &str, d: &str| -> bool {
        let v = op(port, None, &discoverable_from_frame(link, d));
        expect_resp(&v, "bool")["val"].as_bool().expect("val")
    };
    assert!(discoverable(&l_b, CLAIMANT_DOC1), "reachable from the head");
    assert!(discoverable(&l_b, &m1), "and from the pinned member");
    assert!(
        !discoverable(&l_a, CLAIMANT_DOC1),
        "reachable through the pre-chain arrangement alone: not from the head"
    );
    assert!(!discoverable(&l_a, &m1));

    // `delete_orphans` on the bare address reads the ADDRESS NAMED — the
    // pre-chain arrangement [atom, a, b], three positions: a delete of
    // ordinal 3 (`b`) is in range and orphans the link from `b`. On the head,
    // two positions, the same request is out of bounds.
    let orphans_of = |d: &str| -> Value {
        op(
            port,
            None,
            &format!(
                r#"{{"d":"{d}","op":"delete_orphans","p":{{"ordinal":"3","subspace":"1"}},"width":"1"}}"#
            ),
        )
    };
    let v = orphans_of(CLAIMANT_DOC1);
    assert_eq!(expect_resp(&v, "orphans")["orphaned"], serde_json::json!([l_b]), "{v}");
    let v = orphans_of(&m2);
    assert_eq!(
        expect_resp(&v, "rejected")["code"].as_str(),
        Some("out_of_bounds"),
        "the head holds two positions: {v}"
    );
    sd.shutdown();
}

/// THE PUBLICATION's FEED ROW AND ITS RECORDS (the link-sets design §5.7;
/// wire.md §The change feed, §The publish shot and head-float): a drafted
/// shot's ONE commit mints, per piece of draft identity it re-inserts, one
/// correspondence record homed in the draft — `from` the draft-native
/// I-span, `to` the member's span it became, typed `3.102.1`, the draft's
/// first link, readable to the draft's owner and withheld from a guest —
/// and its row names the member FIRST and the draft beside it to the
/// owner, the member alone to the guest, KEEPING its `attest` on both pages
/// (the exemption: the preimage names no member the reduction withholds).
/// A second shot re-inserting an ispan the record names is refused
/// `already_published`, permanent, `site.addr` the member, nothing
/// committed; one re-inserting nothing mints no record and names its
/// rendering draft all the same — the member and the draft to the owner, the
/// member alone to the guest (B3-S10: the row is where a draft's base reads).
#[test]
fn a_drafted_shots_row_names_the_draft_beside_the_member_for_its_owner_and_keeps_its_attest() {
    const T_CORRESPONDENCE: &str = "1.1.0.1.0.1.0.3.102.1";
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "abc");
    let d_text = format!("{d}.0.1.1");

    let before = head_position(port);
    let member = acked_addr(&op(port, Some(&signed), &publish_frame(&e, None, Some(&d), &[ispan(&d, &d_text, 3)])));
    assert_eq!(member, format!("{e}.1"));
    // The record: the draft's first link, from the draft's ispan to the
    // member's fresh ispan.
    let record = read_link(port, Some(&bare), &format!("{d}.0.2.1"));
    assert_eq!(record["slots"][0][0]["start"].as_str(), Some(d_text.as_str()), "`from` the draft's ispan: {record}");
    assert_eq!(
        record["slots"][1][0]["start"].as_str(),
        Some(image(port, &member, 1, 3)[0].0.as_str()),
        "`to` the member's fresh ispan: {record}"
    );
    assert_eq!(record["slots"][2][0]["start"].as_str(), Some(T_CORRESPONDENCE), "{record}");
    assert!(
        read_link(port, None, &format!("{d}.0.2.1")).is_null(),
        "the draft is withheld from a guest: a link read of it answers absence, as for an address never deposited"
    );
    // The row: the member first and the draft beside it for the owner, the
    // member alone for the guest, the `attest` kept on both.
    let owners = changes_since(port, Some(&signed), before);
    let guests = changes_since(port, None, before);
    assert_eq!((owners.len(), guests.len()), (1, 1), "one commit: {owners:?} / {guests:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([member, d]), "the member first, the draft beside it: {}", owners[0]);
    assert_eq!(guests[0]["docs"], serde_json::json!([member]), "reduced to the member: {}", guests[0]);
    assert!(owners[0]["attest"].is_object(), "the owner's row carries the attest: {}", owners[0]);
    assert_eq!(guests[0]["attest"], owners[0]["attest"], "the guest's reduced row keeps it: the exemption");
    assert!(guests[0].get("key").is_none(), "a signed row carries no key: {}", guests[0]);

    // The twin fence: the same words again, whole or a piece.
    let before = head_position(port);
    for width in [3, 1] {
        let v = op(port, Some(&signed), &publish_frame(&e, Some((&member, 3)), Some(&d), &[ispan(&d, &d_text, width)]));
        let rej = expect_resp(&v, "rejected");
        assert_eq!(rej["code"].as_str(), Some("already_published"), "{v}");
        assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
        assert_eq!(rej["site"]["addr"].as_str(), Some(member.as_str()), "the member the words were published into: {v}");
    }
    assert_eq!(head_position(port), before, "nothing committed");
    assert!(changes_since(port, None, before).is_empty());

    // A shot re-inserting nothing: no record, and the draft on the row all
    // the same — its owner's page names it beside the member, a guest's the
    // member alone.
    let m2 = acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&member, 3)), Some(&d), &[ispan(&e, &image(port, &member, 1, 3)[0].0, 3)])));
    assert_eq!(m2, format!("{e}.2"));
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners[0]["docs"], serde_json::json!([m2, d]), "nothing re-inserted: the rendering draft named all the same: {}", owners[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([m2]), "reduced to the member for a guest: {}", guests[0]);
    assert!(read_link(port, Some(&bare), &format!("{d}.0.2.2")).is_null(), "no second record");
    sd.shutdown();
}

/// THE FAMILY ON THE WIRE (the Nelson way, B3-S10; the link-sets design
/// §5.7; wire.md §Arrangement `publish`, §The publish shot and head-float,
/// §The change feed): D stages E.1 and is re-windowed onto it, then goes on
/// with `xy` of its own; A, an alternative of D's, holds D's whole
/// arrangement BY IDENTITY — E's words and D's unpublished `xy` — and `pq`
/// of its own. A's shot naming D among `also` — `places` carrying A's own
/// positions for D's `xy` and its `pq`, `also_places` carrying D's own
/// position for `xy`, both sent by hand (the client sends neither yet) —
/// lands E.2 with fresh identity for every re-minted ispan, one
/// correspondence record homed in A for its own words and one in D for D's,
/// the row's `docs` `[E.2, A, D]` to the owner — the member, the rendering
/// draft, then the draft `also` named — and `[E.2]` to a guest; and BOTH
/// DRAFTS ARE RE-WINDOWED in the one commit (skep #739): A images E's
/// identity throughout, D images E's identity where its own `xy` were, its
/// private copy gone. THE TWIN FENCE reaches across the family: D's re-shot
/// of the words A published from it is `already_published`, `site.addr`
/// E.2, and so is a family shot of D's naming A among `also` with A's
/// words; `also` naming a draft the caller does not own is `not_owner`,
/// `site.addr` that draft; each commits nothing. And the shape is the
/// codec's: `also` without `draft`, and an `also_places` entry naming a
/// draft `also` does not, are `malformed`, while a place beside an ispan of a
/// draft `also` names is ADMITTED by the codec and judged by the store.
/// Last, a family shot whose commit writes the `also` draft alone names the
/// rendering draft first all the same: `[E.3, A, D]`.
#[test]
fn a_family_shot_re_mints_another_drafts_words_homes_each_record_in_its_draft_and_names_every_draft_on_the_row() {
    const T_CORRESPONDENCE: &str = "1.1.0.1.0.1.0.3.102.1";
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    // D stages E.1 from `abc`, re-windowed onto it at its place, then goes
    // on with `xy` of its own.
    let d = draft_with(port, &bare, "abc");
    let mut first: Value = serde_json::from_str(&publish_frame(&e, None, Some(&d), &[ispan(&d, &format!("{d}.0.1.1"), 3)])).expect("a frame");
    first["places"] = serde_json::json!([{"subspace": "1", "ordinal": "1"}]);
    let e1 = acked_addr(&op(port, Some(&signed), &first.to_string()));
    assert_eq!(e1, format!("{e}.1"));
    expect_resp(&op(port, Some(&bare), &insert(&d, 4, "xy", false)), "ack_addr");
    let d_xy = format!("{d}.0.1.4");
    // A, an alternative of D's: D's whole arrangement by identity, and `pq`.
    let a_draft = owner_draft(port, &bare);
    expect_resp(&op(port, Some(&bare), &copy_frame(&a_draft, 1, &d, 1, 5, None)), "ack");
    expect_resp(&op(port, Some(&bare), &insert(&a_draft, 6, "pq", false)), "ack_addr");
    let a_pq = format!("{a_draft}.0.1.1");
    assert_eq!(
        image_as(port, Some(&bare), &a_draft, 1, 7),
        vec![(format!("{e}.0.1.1"), "3".to_string()), (d_xy.clone(), "2".to_string()), (a_pq.clone(), "2".to_string())],
        "the premise: A holds E's identity, D's own words by identity, and its own"
    );
    // A's shot naming D among `also`: A's places for D's `xy` (4) and its
    // own `pq` (6) in `places`, D's place for `xy` (4) in `also_places`.
    let before = head_position(port);
    let mut family: Value = serde_json::from_str(&publish_family(&e, Some((&e1, 3)), &a_draft, &[&d], &[ispan(&e, &format!("{e}.0.1.1"), 3), ispan(&d, &d_xy, 2), ispan(&a_draft, &a_pq, 2)])).expect("a frame");
    family["places"] = serde_json::json!([null, {"subspace": "1", "ordinal": "4"}, {"subspace": "1", "ordinal": "6"}]);
    family["also_places"] = serde_json::json!([{"draft": d, "places": [null, {"subspace": "1", "ordinal": "4"}]}]);
    let e2 = acked_addr(&op(port, Some(&signed), &family.to_string()));
    assert_eq!(e2, format!("{e}.2"));
    assert_eq!(text(port, &e2, 1, 7), "abcxypq");
    assert_eq!(image(port, &e2, 1, 7), vec![(format!("{e}.0.1.1"), "7".to_string())], "fresh identity for every re-minted ispan, I-adjacent to E's own");
    // The records: D's second link names D's words, A's first names A's,
    // each `to` the member's fresh identity; no other record in either.
    let record_in_d = read_link(port, Some(&bare), &format!("{d}.0.2.2"));
    assert_eq!(record_in_d["slots"][0][0]["start"].as_str(), Some(d_xy.as_str()), "D's record names D's own words: {record_in_d}");
    assert_eq!(record_in_d["slots"][1][0]["start"].as_str(), Some(format!("{e}.0.1.4").as_str()), "`to` the member's fresh identity: {record_in_d}");
    assert_eq!(record_in_d["slots"][2][0]["start"].as_str(), Some(T_CORRESPONDENCE), "{record_in_d}");
    let record_in_a = read_link(port, Some(&bare), &format!("{a_draft}.0.2.1"));
    assert_eq!(record_in_a["slots"][0][0]["start"].as_str(), Some(a_pq.as_str()), "A's record names A's own words: {record_in_a}");
    assert_eq!(record_in_a["slots"][1][0]["start"].as_str(), Some(format!("{e}.0.1.6").as_str()), "{record_in_a}");
    assert_eq!(record_in_a["slots"][2][0]["start"].as_str(), Some(T_CORRESPONDENCE), "{record_in_a}");
    assert!(read_link(port, Some(&bare), &format!("{a_draft}.0.2.2")).is_null(), "one record in A");
    assert!(read_link(port, Some(&bare), &format!("{d}.0.2.3")).is_null(), "one new record in D");
    // The row.
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([e2, a_draft, d]), "the member, the rendering draft, then the draft `also` named: {}", owners[0]);
    assert!(owners[0]["attest"].is_object(), "{}", owners[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([e2]), "reduced to the member for a guest: {}", guests[0]);
    // Both drafts re-windowed in the one commit: A at its places, D at its own.
    assert_eq!(text_as(port, Some(&bare), &a_draft, 1, 7), "abcxypq", "A reads the same text");
    assert_eq!(image_as(port, Some(&bare), &a_draft, 1, 7), vec![(format!("{e}.0.1.1"), "7".to_string())], "A images E's identity throughout: D's words and its own re-windowed at A's places");
    assert_eq!(text_as(port, Some(&bare), &d, 1, 5), "abcxy", "D reads the same text");
    assert_eq!(image_as(port, Some(&bare), &d, 1, 5), vec![(format!("{e}.0.1.1"), "5".to_string())], "D images E's identity where its own `xy` were: re-windowed at its own place, its private copy gone");
    // THE TWIN FENCE across the family. Both drafts window E's identity for
    // the published words now, so the suite's signer — which reads an ispan's
    // values through the draft's arrangement — is handed them: the daemon
    // composes the same body off the content store, by I-address.
    let before = head_position(port);
    let v = op_with_publish_values(port, &signed, &publish_frame(&e, Some((&e2, 7)), Some(&d), &[ispan(&d, &d_xy, 2)]), &[b"x", b"y"]);
    let rej = expect_resp(&v, "rejected");
    assert_eq!(
        (rej["code"].as_str(), rej["disposition"].as_str(), rej["site"]["addr"].as_str()),
        (Some("already_published"), Some("permanent"), Some(e2.as_str())),
        "D's re-shot of the words A published from it: {v}"
    );
    let v = op_with_publish_values(port, &signed, &publish_family(&e, Some((&e2, 7)), &d, &[&a_draft], &[ispan(&a_draft, &a_pq, 1)]), &[b"p"]);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["site"]["addr"].as_str()), (Some("already_published"), Some(e2.as_str())), "A's words from a family shot of D's: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // `also` naming a draft the caller does not own.
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let account = expect_resp(&v, "maybe_addr")["addr"].as_str().expect("a delegable prefix").to_string();
    expect_resp(&op(port, Some(&boot), &format!(r#"{{"op":"delegate","new_prefix":"{account}","new_id":902}}"#)), "ack_addr");
    let stranger = open_session(port, 902);
    let s_draft = acked_addr(&op(port, Some(&stranger), &format!(r#"{{"op":"create_new_document","account":"{account}"}}"#)));
    let before = head_position(port);
    let v = op(port, Some(&signed), &publish_family(&e, Some((&e2, 7)), &d, &[&s_draft], &[ispan(&e, &format!("{e}.0.1.1"), 7)]));
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["site"]["addr"].as_str()), (Some("not_owner"), Some(s_draft.as_str())), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // The shape, at the codec, ahead of every store.
    let v = op_as_written(port, Some(&signed), &format!(r#"{{"op":"publish","doc":"{e}","also":["{d}"],"ispans":[]}}"#));
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "`also` without `draft`: {v}");
    // A place beside an ispan of a draft `also` names is the codec's to admit
    // and the store's to judge: this one meets the twin fence (D's `xy` are
    // published), so the refusal is the store's `already_published`, never
    // the codec's `malformed`.
    let mut placed: Value = serde_json::from_str(&publish_family(&e, Some((&e2, 7)), &a_draft, &[&d], &[ispan(&d, &d_xy, 2)])).expect("a frame");
    placed["places"] = serde_json::json!([{"subspace": "1", "ordinal": "4"}]);
    let v = op_with_publish_values(port, &signed, &placed.to_string(), &[b"x", b"y"]);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("already_published"), Some("publish")), "a place beside an ispan of a draft `also` names is admitted by the codec and judged by the store: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // An `also_places` entry naming a draft `also` does not name is
    // `malformed`, `site.index` the entry.
    let mut strangers: Value = serde_json::from_str(&publish_family(&e, Some((&e2, 7)), &a_draft, &[&d], &[ispan(&e, &format!("{e}.0.1.1"), 7)])).expect("a frame");
    strangers["also_places"] = serde_json::json!([{"draft": a_draft, "places": [{"subspace": "1", "ordinal": "1"}]}]);
    let v = op_as_written(port, Some(&signed), &strangers.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str(), rej["site"].clone()), (Some("malformed"), Some("unparseable"), serde_json::json!({"index": 0})), "an `also_places` entry naming the rendering draft, which `also` does not name: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // A family shot whose commit writes the `also` draft alone — A's own
    // words none, E's by reference and D's new `zz` re-minted: the row names
    // A, the rendering draft, first all the same, then D, the one draft
    // written, so D written alone never stands where A does.
    let d_zz = acked_addr(&op(port, Some(&bare), &insert(&d, 6, "zz", false)));
    let before = head_position(port);
    let shot = publish_family(&e, Some((&e2, 7)), &a_draft, &[&d], &[ispan(&e, &format!("{e}.0.1.1"), 7), ispan(&d, &d_zz, 2)]);
    let e3 = acked_addr(&op(port, Some(&signed), &shot));
    assert_eq!(e3, format!("{e}.3"));
    assert_eq!(text(port, &e3, 1, 9), "abcxypqzz");
    assert!(read_link(port, Some(&bare), &format!("{a_draft}.0.2.2")).is_null(), "nothing written in A");
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners[0]["docs"], serde_json::json!([e3, a_draft, d]), "the member, the rendering draft unwritten, then the `also` draft written: {}", owners[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([e3]), "reduced to the member for a guest: {}", guests[0]);
    sd.shutdown();
}

/// PUB-8.1 / PUB-8.4 / PUB-8.5 / PUB-6.36 — the source gate: an ispan onto a
/// document the caller may not read is `withheld`, naming the origin's
/// DOCUMENT in `site.addr` and nothing else, BEHIND ownership (a stranger's
/// shot answers `not_owner` whatever its ispans) and AHEAD of existence (a
/// dangling ispan onto an unreadable origin is withheld, not dangling) —
/// whatever bytes the shot's signature was made over: the true ones or a
/// wrong guess, the answer is the same, the write-path check reading no
/// value the caller may not read. Since the address form (l6-A4,
/// 2026-09-29) such an ispan is a WINDOW the check composes by address, unread,
/// and an UNATTESTED shot naming one — as every unattested shot, (1) standing
/// ahead of the composition — meets the check's own `attestation_required`
/// ahead of the store's gate; the signed cells answer the store's `withheld`.
/// A readable origin is placed as a window that answers its origin.
#[test]
fn the_source_gate_answers_behind_ownership_and_ahead_of_existence() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    // A stranger: its own account, its home (published, empty — bare writes
    // into a home are gated by design) and a private draft holding `xy`.
    let boot = open_session(port, 0);
    let v = op(port, Some(&boot), r#"{"op":"next_account_prefix","parent":"1"}"#);
    let account =
        expect_resp(&v, "maybe_addr")["addr"].as_str().expect("a delegable prefix").to_string();
    let v = op(
        port,
        Some(&boot),
        &format!(r#"{{"op":"delegate","new_prefix":"{account}","new_id":901}}"#),
    );
    expect_resp(&v, "ack_addr");
    let stranger = open_session(port, 901);
    let mint = format!(r#"{{"op":"create_new_document","account":"{account}"}}"#);
    let s_home = acked_addr(&op(port, Some(&stranger), &mint));
    let s_draft = acked_addr(&op(port, Some(&stranger), &mint));
    let s_text = acked_addr(&op(port, Some(&stranger), &insert(&s_draft, 1, "xy", false)));
    assert_eq!(s_text, format!("{s_draft}.0.1.1"));
    // The claimant's second edition, holding `pq`: a readable foreign origin
    // to any reader, being published.
    let e2 = edition(port, &signed);
    let e2_text = acked_addr(&op(port, Some(&signed), &insert(&e2, 1, "pq", true)));
    assert_eq!(e2_text, format!("{e2}.0.1.1"));
    let d = draft_with(port, &bare, "abc");

    let before = head_position(port);
    // (1) An ispan onto the stranger's draft: withheld, naming the draft. The
    //     claimant signs over the bytes it knows it is placing, and that
    //     decides nothing: the check composes no value the store would
    //     withhold, so the shot passes through and the store's gate answers,
    //     whatever is attached — (1′) and (2′) below.
    let mut known = values_of(port, Some(&signed), CLAIMANT_DOC1, 1, 1);
    known.push(b"x".to_vec());
    known.push(b"y".to_vec());
    let known: Vec<&[u8]> = known.iter().map(Vec::as_slice).collect();
    assert_withheld(
        &op_with_publish_values(
            port,
            &signed,
            &publish_frame(
                CLAIMANT_DOC1,
                Some((CLAIMANT_DOC1, 1)),
                None,
                &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(&s_draft, &s_text, 2)],
            ),
            &known,
        ),
        &s_draft,
    );
    // (2) A DANGLING ispan onto it: still withheld — existence is never asked
    //     about what the caller may not read.
    assert_withheld(
        &op(
            port,
            Some(&signed),
            &publish_frame(
                CLAIMANT_DOC1,
                Some((CLAIMANT_DOC1, 1)),
                None,
                &[ispan(&s_draft, &format!("{s_draft}.0.1.9"), 1)],
            ),
        ),
        &s_draft,
    );
    // (1′) The shot of (1) signed over a WRONG guess at the draft's second
    //      byte: the same answer — no verdict turns on a byte the caller may
    //      not read.
    let mut guess = values_of(port, Some(&signed), CLAIMANT_DOC1, 1, 1);
    guess.push(b"x".to_vec());
    guess.push(b"z".to_vec());
    let guess: Vec<&[u8]> = guess.iter().map(Vec::as_slice).collect();
    assert_withheld(
        &op_with_publish_values(
            port,
            &signed,
            &publish_frame(
                CLAIMANT_DOC1,
                Some((CLAIMANT_DOC1, 1)),
                None,
                &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(&s_draft, &s_text, 2)],
            ),
            &guess,
        ),
        &s_draft,
    );
    // (2′) An EXISTING ispan onto it, UNATTESTED: the check's own answer, the
    //      window composed by address and unread — existence is not told
    //      through the check either, nor is readability: a dangling ispan and
    //      an existing one onto the same origin answer alike here.
    for existing in [true, false] {
        let start = if existing { s_text.clone() } else { format!("{s_draft}.0.1.9") };
        let v = op_as_written(
            port,
            Some(&signed),
            &publish_frame(CLAIMANT_DOC1, Some((CLAIMANT_DOC1, 1)), None, &[ispan(&s_draft, &start, 2)]),
        );
        let rej = expect_resp(&v, "rejected");
        assert_eq!(
            (rej["code"].as_str(), rej["detail"].as_str(), rej["disposition"].as_str()),
            (Some("credential_refused"), Some("attestation_required"), Some("reorder")),
            "unattested, existing = {existing}: {v}"
        );
    }
    // (3) The stranger shooting doc 1, with an ispan onto the claimant's own
    //     draft it may not read: ownership answers first (slot 1).
    assert_not_owner(
        &op(
            port,
            Some(&stranger),
            &publish_frame(CLAIMANT_DOC1, None, None, &[ispan(&d, &format!("{d}.0.1.1"), 3)]),
        ),
        CLAIMANT_DOC1,
    );
    // (4) The stranger's shot on its OWN home from a bare session: the
    //     publish class's gate (slot 4), ahead of the store.
    assert_gated(&op(port, Some(&stranger), &publish_frame(&s_home, None, None, &[])));
    // (5) A dangling ispan onto a READABLE origin: existence, behind the gate.
    assert_refused(
        &op(
            port,
            Some(&signed),
            &publish_frame(
                CLAIMANT_DOC1,
                Some((CLAIMANT_DOC1, 1)),
                None,
                &[ispan(&e2, &format!("{e2}.0.1.9"), 1)],
            ),
        ),
        "dangling_source",
    );
    assert_eq!(head_position(port), before, "every refusal commits nothing");

    // (6) The readable window: placed, answering its origin — through the
    //     member and through the bare address alike.
    let m1 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((CLAIMANT_DOC1, 1)),
            None,
            &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(&e2, &e2_text, 2)],
        ),
    ));
    assert_eq!(m1, format!("{CLAIMANT_DOC1}.1"));
    assert_eq!(text(port, &m1, 2, 2), "pq");
    assert_eq!(image(port, &m1, 2, 2), vec![(e2_text.clone(), "2".to_string())], "a window keeps its origin's identity");
    assert_eq!(origins(port, &m1, 2, 2), vec![e2.clone()]);
    assert_eq!(origins(port, CLAIMANT_DOC1, 2, 2), vec![e2.clone()], "show_origin floats");
    // (7) Carried: the next shot re-supplies the window m1 arranges and
    //     lands — the base already arranging an ispan is the gate's own answer.
    let m2 = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(
            CLAIMANT_DOC1,
            Some((&m1, 3)),
            None,
            &[ispan(CLAIMANT_DOC1, ATOM, 1), ispan(&e2, &e2_text, 2)],
        ),
    ));
    assert_eq!(m2, format!("{CLAIMANT_DOC1}.2"));
    assert_eq!(text(port, CLAIMANT_DOC1, 2, 2), "pq");
    sd.shutdown();
}

/// PUB-2.9's `true` face on the shot — ONE code, `private_source_versionless`,
/// permanent, carrying nothing: a private document has no chain. Behind
/// registration (PUB-6.37): an unregistered document answers
/// `doc_not_registered`, an unregistered base or origin
/// `source_not_registered`. The draft stays the owner's to edit in place.
#[test]
fn a_shot_on_a_private_document_is_refused_with_one_code() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let d = draft_with(port, &bare, "abc");
    let d_text = format!("{d}.0.1.1");

    let before = head_position(port);
    assert_refused(
        &op(port, Some(&signed), &publish_frame(&d, None, None, &[ispan(&d, &d_text, 3)])),
        "private_source_versionless",
    );
    assert_refused(
        &op(port, Some(&signed), &publish_frame(&d, Some((&d, 3)), Some(&d), &[ispan(&d, &d_text, 3)])),
        "private_source_versionless",
    );
    // The shot is the publish class's input whatever the document's state:
    // from the bare session the daemon's gate answers first (slot 4).
    assert_gated(&op(port, Some(&bare), &publish_frame(&d, None, None, &[ispan(&d, &d_text, 3)])));
    // Registration ahead of everything.
    let ghost = format!("{CLAIMANT_ACCOUNT}.0.71");
    let v = op(port, Some(&signed), &publish_frame(&ghost, None, None, &[]));
    assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("doc_not_registered"), "{v}");
    let v = op(port, Some(&signed), &publish_frame(CLAIMANT_DOC1, Some((&ghost, 1)), None, &[]));
    assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("source_not_registered"), "{v}");
    let v = op(
        port,
        Some(&signed),
        &publish_frame(CLAIMANT_DOC1, None, None, &[ispan(&ghost, &format!("{ghost}.0.1.1"), 1)]),
    );
    assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("source_not_registered"), "{v}");
    assert_eq!(head_position(port), before, "a refused shot commits nothing");

    // The draft is still edited in place.
    expect_resp(&op(port, Some(&bare), &insert(&d, 4, "d", false)), "ack_addr");
    sd.shutdown();
}

/// PUB-2.34 — the birth version is this same composite with the base
/// absent: one commit, one feed entry, the member born with the draft's
/// text as fresh identity from the edition's first content ordinal. A shot
/// refused at its last check — behind the draft-native ispan it would have
/// re-minted — leaves NO residue: no commit, no feed entry, no member, and
/// no content mint (the next shot's identities start where they would
/// have). Once the member exists the birth shape is superseded. Beside it,
/// m1's FIRST ORDER VECTOR (SO-I7 (f), SO-I9 (a); round 7's
/// `m1-reorder-has-no-lane`, the code landed at `37f611a`): an unsigned
/// `publish` naming a missing source answers `attestation_required`, never
/// `dangling_source`.
#[test]
fn the_birth_version_is_one_commit_and_a_refused_shot_leaves_no_residue() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();

    let e = edition(port, &signed);
    assert_eq!(content_extent(port, None, &e), 0, "born empty");
    let d = draft_with(port, &bare, "abc");
    let d_text = format!("{d}.0.1.1");
    let member = format!("{e}.1");

    let before = head_position(port);
    let refused =
        publish_frame(&e, None, Some(&d), &[ispan(&d, &d_text, 3), ispan(&d, &format!("{d}.0.1.9"), 1)]);
    // Unattested, the check's (1) answers ahead of the composition, and so
    // ahead of the existence walk (the design record §4.5, ratified m1:
    // `attestation_required` BEFORE `dangling_source`).
    let v = op_as_written(port, Some(&signed), &refused);
    assert_eq!(verdict(&v), "credential_refused:attestation_required", "{v}");
    // Attested — by a member no frame verifies, since none composes over a
    // value M4 does not hold — the store's own existence walk refuses it.
    assert_refused(
        &op_as_written(port, Some(&signed), &with_unverifiable_attest(&refused)),
        "dangling_source",
    );
    assert_eq!(head_position(port), before, "no commit");
    assert!(changes_since(port, None, before).is_empty(), "no feed entry");
    let v = op(port, None, &format!(r#"{{"op":"retrieve_doc_v_span_set","doc":"{member}"}}"#));
    assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("doc_not_registered"), "no member: {v}");

    let minted = acked_addr(&op(
        port,
        Some(&signed),
        &publish_frame(&e, None, Some(&d), &[ispan(&d, &d_text, 3)]),
    ));
    assert_eq!(minted, member, "the chain's first member");
    let feed = changes_since(port, None, before);
    assert_eq!(feed.len(), 1, "one commit: {feed:?}");
    assert_eq!(feed[0]["op"].as_str(), Some("publish"));
    assert_eq!(feed[0]["docs"], serde_json::json!([member]));
    assert_eq!(content_extent(port, None, &member), 3);
    assert_eq!(text(port, &member, 1, 3), "abc");
    assert_eq!(
        image(port, &member, 1, 3),
        vec![(format!("{e}.0.1.1"), "3".to_string())],
        "fresh identity from the edition's FIRST ordinal: the refused shot minted nothing"
    );
    // The bare address floats to the member; the birth shape is now
    // superseded.
    assert_eq!(content_extent(port, None, &e), 3);
    assert_eq!(text(port, &e, 1, 3), "abc");
    assert_refused(
        &op(port, Some(&signed), &publish_frame(&e, None, Some(&d), &[ispan(&d, &d_text, 3)])),
        "base_superseded",
    );
    sd.shutdown();
}

/// A version may hold no words (PUB-1642).
///
/// A shot whose `ispans` is the empty list is acked as any other, in one
/// commit, and its member reads back empty to a guest: the birth version of
/// an edition born empty, and the version after one that held words, which
/// the bare address then floats to while the version before it reads as it
/// did. And so is a shot that names its change, where the change takes out
/// every position of the base and places none.
#[test]
fn a_version_may_be_published_with_no_words() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let empty = |doc: &str| {
        let v = op(port, None, &format!(r#"{{"op":"retrieve_doc_v_span_set","doc":"{doc}"}}"#));
        expect_resp(&v, "span_set")["set"] == serde_json::json!([])
    };

    // The birth version, of no words.
    let frame = publish_frame(&e, None, None, &[]);
    assert!(frame.contains(r#""ispans":[]"#), "the frame names no ispan: {frame}");
    let before = head_position(port);
    let birth = acked_addr(&op(port, Some(&signed), &frame));
    assert_eq!(birth, format!("{e}.1"), "the chain's first member");
    let entry = one_entry(port, before, "the birth version of no words");
    assert_eq!(
        (entry["op"].as_str(), &entry["docs"]),
        (Some("publish"), &serde_json::json!([birth]))
    );
    assert!(
        empty(&birth) && empty(&e),
        "the member reads back empty, and the bare address with it"
    );

    // A version that holds words, then one that holds none.
    let d = draft_with(port, &bare, "abc");
    let worded = shot(
        port,
        &signed,
        &e,
        Some((&birth, 0)),
        Some(&d),
        &[ispan(&d, &format!("{d}.0.1.1"), 3)],
    );
    assert_eq!(
        (worded.as_str(), text(port, &worded, 1, 3).as_str()),
        (format!("{e}.2").as_str(), "abc")
    );
    let emptied = shot(port, &signed, &e, Some((&worded, 3)), None, &[]);
    assert_eq!(emptied, format!("{e}.3"), "the chain's next member");
    assert!(empty(&emptied) && empty(&e), "it reads back empty, and the bare address floats to it");
    assert_eq!(text(port, &worded, 1, 3), "abc", "the version before it reads as it did");

    // The change form: every position of the base out, none in — off a base
    // that is no longer the head, so the member is that base's daughter.
    let frame = publish_frame_by_stretches(&e, (&worded, 3), None, &[(1, 3, 0)], &[]);
    let cleared = acked_addr(&op(port, Some(&signed), &frame));
    assert_eq!(cleared, format!("{worded}.1"));
    assert!(empty(&cleared), "a change that leaves nothing standing reads back empty");
    sd.shutdown();
}

/// THE KEPT PLACES ON THE WIRE (the link-sets design §5.7; wire.md §The
/// publish shot and head-float, the kept places; §Arrangement, `places`): a
/// shot carrying, beside its `ispans`, the place a draft-native ispan held in
/// the draft — composed from the draft's image as its owner — has the draft
/// RE-WINDOWED in the shot's one commit: the draft reads the same text and
/// images the member's fresh ispan where its own words were, its own `a`
/// before them at its own address; the member is minted; the record stands;
/// and the feed row is as the publication's spine left it, one row, the
/// member first and the draft beside it to its owner, its `attest` kept.
/// THE SIGNED FRAME IS UNCHANGED: the entry signature the suite's signer
/// made over the frame WITHOUT `places` verifies the frame WITH them — the
/// places lie outside the preimage. A place the draft no longer honours —
/// the ispan's words rearranged after the place was read — is refused
/// `kept_place_moved`, permanent, `site.index` the `ispans` entry and nothing
/// else, no detail, nothing committed and the draft as the rearrangement
/// left it. The shape is the codec's, ahead of every store: a list longer
/// than `ispans` is `malformed` with `site.index` the entry — while a place
/// beside any ispan of a published document's identity is admitted by the
/// codec and is the store's to judge through the correspondence records the
/// caller may read, wherever homed: a place on a window onto a third
/// document, which no record names, is refused `stray_place_unrecorded`,
/// permanent, `site.index` the entry, nothing committed; and a place on an
/// ispan of the edition's own identity recorded in ANOTHER draft of the
/// caller's finds that record and is refused `kept_place_moved` where this
/// draft does not arrange that draft's words at the place.
#[test]
fn a_shot_with_kept_places_re_windows_the_draft_on_the_wire_and_a_moved_place_is_refused() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "abc");
    let b = format!("{d}.0.1.2");
    // The client's reading: `b c` at ordinal 2 of the draft, one ispan.
    assert_eq!(image_as(port, Some(&bare), &d, 2, 2), vec![(b.clone(), "2".to_string())]);
    let placed = |frame: &str, places: Value| -> Value {
        let mut v: Value = serde_json::from_str(frame).expect("a frame");
        v["places"] = places;
        v
    };
    let place = |ordinal: u64| serde_json::json!([{"subspace": "1", "ordinal": ordinal.to_string()}]);

    // The signature over the frame without places, attached to the frame
    // with them.
    let unplaced = publish_frame(&e, None, Some(&d), &[ispan(&d, &b, 2)]);
    let attested: Value = serde_json::from_str(&attach_attest(port, &signed, &unplaced)).expect("a frame");
    let attest = attested["attest"].clone();
    assert!(attest.is_object(), "the suite's signer attested the shot: {attested}");
    let mut shot = placed(&unplaced, place(2));
    shot["attest"] = attest;
    let before = head_position(port);
    let member = acked_addr(&op_as_written(port, Some(&signed), &shot.to_string()));
    assert_eq!(member, format!("{e}.1"));
    // The draft: the same text, the member's fresh ispan where `b c` were.
    assert_eq!(text_as(port, Some(&bare), &d, 1, 3), "abc");
    assert_eq!(content_extent(port, Some(&bare), &d), 3);
    let fresh = image(port, &member, 1, 2);
    assert_eq!(fresh, vec![(format!("{e}.0.1.1"), "2".to_string())]);
    assert_eq!(image_as(port, Some(&bare), &d, 2, 2), fresh, "the draft arranges the member's identity at the place");
    assert_eq!(image_as(port, Some(&bare), &d, 1, 1), vec![(format!("{d}.0.1.1"), "1".to_string())], "the draft's own `a` at its own address");
    assert_eq!(text(port, &member, 1, 2), "bc");
    // The record, and the row as the spine left it.
    let record = read_link(port, Some(&bare), &format!("{d}.0.2.1"));
    assert_eq!(record["slots"][0][0]["start"].as_str(), Some(b.as_str()), "the record names the draft's ispan: {record}");
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([member, d]), "the member first, the draft beside it: {}", owners[0]);
    assert!(owners[0]["attest"].is_object(), "{}", owners[0]);

    // A moved place: a second draft `x y z`, `y` and `x` swapped after the
    // place of `y z` was read.
    let d2 = draft_with(port, &bare, "xyz");
    let yz = format!("{d2}.0.1.2");
    assert_eq!(image_as(port, Some(&bare), &d2, 2, 2), vec![(yz.clone(), "2".to_string())]);
    expect_resp(&op(port, Some(&bare), &rearrange_frame(&d2, [1, 2, 3], head_position(port))), "ack");
    assert_eq!(text_as(port, Some(&bare), &d2, 1, 3), "yxz");
    let stale = placed(&publish_frame(&e, Some((&member, 2)), Some(&d2), &[ispan(&d2, &yz, 2)]), place(2));
    let before = head_position(port);
    let v = op(port, Some(&signed), &stale.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("kept_place_moved"), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": d2, "index": 0}), "the ispans entry and the draft that no longer honours the place, and nothing else: {v}");
    assert!(rej.get("detail").is_none(), "no detail rides the code: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    assert!(changes_since(port, None, before).is_empty());
    assert_eq!(text_as(port, Some(&bare), &d2, 1, 3), "yxz", "the draft as the rearrangement left it");

    // The shape, refused at the codec with the entry, before any store: a
    // list longer than `ispans`.
    let d3 = draft_with(port, &bare, "q");
    let before = head_position(port);
    let windowed = publish_frame(&e, Some((&member, 2)), Some(&d2), &[ispan(&d3, &format!("{d3}.0.1.1"), 1), ispan(&d2, &yz, 2)]);
    let v = op_as_written(port, Some(&signed), &placed(&windowed, serde_json::json!([null, null, null])).to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"index": 2}), "longer than ispans: {v}");
    assert_eq!(head_position(port), before);
    // A place on a window onto a third document is admitted by the codec and
    // refused by the store: no correspondence record names `d3`'s own words
    // as its `to` — `stray_place_unrecorded`, permanent, the entry, nothing
    // committed.
    let v = op(port, Some(&signed), &placed(&windowed, serde_json::json!([{"subspace": "1", "ordinal": "1"}, null])).to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("stray_place_unrecorded"), "a place on a window onto another document, which no record names: {v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": d2, "index": 0}), "the ispans entry and the draft being re-windowed, and nothing else: {v}");
    assert!(rej.get("detail").is_none(), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    assert_eq!(text_as(port, Some(&bare), &d3, 1, 1), "q", "the third document as it stands");
    // A place on the edition's own ispan is a stray place: the store reads the
    // records wherever homed — E's `b c` is recorded in `d`, the caller's
    // own — and then asks `d2` for `d`'s words at the place, where `d2`
    // arranges its own `y x`: `kept_place_moved`, the entry.
    let both = publish_frame(&e, Some((&member, 2)), Some(&d2), &[ispan(&e, &format!("{e}.0.1.1"), 2), ispan(&d2, &yz, 2)]);
    let v = op(port, Some(&signed), &placed(&both, serde_json::json!([{"subspace": "1", "ordinal": "1"}, null])).to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("kept_place_moved"), "the record homed in `d` is found; `d2` does not arrange `d`'s words at the place: {v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": d2, "index": 0}), "the ispans entry and the draft, and nothing else: {v}");
    assert!(rej.get("detail").is_none(), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    sd.shutdown();
}

/// THE STRAY PLACES ON THE WIRE (the link-sets design §5.7, "AND THE STRAY
/// PLACES WITH THEM"; wire.md §The publish shot and head-float, the kept
/// places; lane F4): a draft published with `b c` at its place, then a raw
/// `reinstate` of the draft's own `b c` after them — the record's draft
/// words back in the draft as private text — and a second shot whose
/// `ispans` re-compose them BY REFERENCE to the record's published words,
/// E's own identity, with their kept place beside: the draft, read back as
/// its owner, holds the same text and images E's identity at the place,
/// its own words nowhere; the member holds the ispan by reference, twice;
/// no new record (the draft's second link address is empty); the feed row
/// one commit with its `attest` kept and the member FIRST with the draft
/// beside it in its `docs` to the owner — the row names the draft where
/// the commit wrote it, a record minted in it or a kept place re-windowing
/// it (F4's owed line; wire.md §The change feed), and a stray-only shot
/// re-windows it though it mints none — the member alone to a guest, the
/// `attest` kept on the reduced row; the owner's page under the draft
/// carries the commit; and the signature the suite's signer made over the
/// frame WITHOUT `places` verifies the frame with them. Then identity of E
/// minted from another draft's words — recorded in THAT draft, the
/// caller's own — re-composed from this draft with a place finds the record
/// wherever homed and is refused `kept_place_moved` where this draft does
/// not arrange the other's words at the place; and a place beside a window
/// onto the other draft's own private words, which no record names as its
/// `to`, is refused `stray_place_unrecorded`, permanent, `site.index` the
/// entry and nothing else, nothing committed.
#[test]
fn a_stray_ispan_re_composed_by_reference_to_its_record_is_re_windowed_on_the_wire_and_an_unrecorded_one_is_refused() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "abc");
    let b = format!("{d}.0.1.2");
    let fresh = format!("{e}.0.1.1");
    let placed = |frame: &str, places: Value| -> Value {
        let mut v: Value = serde_json::from_str(frame).expect("a frame");
        v["places"] = places;
        v
    };
    // E.1: `b c` with its place — the draft re-windowed, as S2 left it.
    let first = placed(&publish_frame(&e, None, Some(&d), &[ispan(&d, &b, 2)]), serde_json::json!([{"subspace": "1", "ordinal": "2"}]));
    let member = acked_addr(&op(port, Some(&signed), &first.to_string()));
    assert_eq!(member, format!("{e}.1"));
    assert_eq!(image_as(port, Some(&bare), &d, 2, 2), vec![(fresh.clone(), "2".to_string())]);
    // The stray act: the draft's own `b c`, reinstated after them.
    expect_resp(&op(port, Some(&bare), &reinstate_frame(&d, 4, &[(&d, &b, 2)], head_position(port))), "ack");
    assert_eq!(text_as(port, Some(&bare), &d, 1, 5), "abcbc");
    assert_eq!(image_as(port, Some(&bare), &d, 4, 2), vec![(b.clone(), "2".to_string())], "the record's draft words, private text again");
    // The second shot: the head's `b c` by reference, then the stray ispan
    // re-composed by reference to the record's `to`, its place beside it —
    // the signature over the frame without places, attached to the frame
    // with them.
    let unplaced = publish_frame(&e, Some((&member, 2)), Some(&d), &[ispan(&e, &fresh, 2), ispan(&e, &fresh, 2)]);
    let attested: Value = serde_json::from_str(&attach_attest(port, &signed, &unplaced)).expect("a frame");
    let attest = attested["attest"].clone();
    assert!(attest.is_object(), "the suite's signer attested the shot: {attested}");
    let mut shot = placed(&unplaced, serde_json::json!([null, {"subspace": "1", "ordinal": "4"}]));
    shot["attest"] = attest;
    let before = head_position(port);
    let second = acked_addr(&op_as_written(port, Some(&signed), &shot.to_string()));
    assert_eq!(second, format!("{e}.2"));
    assert_eq!(text_as(port, Some(&bare), &d, 1, 5), "abcbc", "the draft reads the same text");
    assert_eq!(content_extent(port, Some(&bare), &d), 5);
    assert_eq!(image_as(port, Some(&bare), &d, 4, 2), vec![(fresh.clone(), "2".to_string())], "E's identity at the place");
    assert_eq!(image_as(port, Some(&bare), &d, 2, 2), vec![(fresh.clone(), "2".to_string())], "and where S2 put it");
    assert_eq!(text(port, &second, 1, 4), "bcbc");
    // `image` answers every placement, so one read over the member's whole
    // extent shows the ispan by reference at each place.
    assert_eq!(image(port, &second, 1, 4), vec![(fresh.clone(), "2".to_string()), (fresh.clone(), "2".to_string())], "the member holds the ispan by reference, twice");
    let record = read_link(port, Some(&bare), &format!("{d}.0.2.1"));
    assert_eq!(record["slots"][0][0]["start"].as_str(), Some(b.as_str()), "the S1 record stands: {record}");
    let none = read_link(port, Some(&bare), &format!("{d}.0.2.2"));
    assert!(none["link"].is_null(), "no new record: {none}");
    // The row: ONE commit, its `attest` kept — the member first and the
    // draft beside it to the owner: the feed names the staging draft where
    // the commit wrote it — "minted a correspondence record in it or
    // re-windowed it at a kept place" (§The change feed) — and a stray-only
    // shot mints none yet re-windows the draft's content, so the owner's
    // pages of the draft carry the commit that moved it. The guest's row is
    // reduced to the member, its `attest` kept (the exemption: the first
    // document is the member, which the reduction keeps).
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([second, d]), "the member first, the re-windowed draft beside it: {}", owners[0]);
    assert!(owners[0]["attest"].is_object(), "{}", owners[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests.len(), 1, "one commit: {guests:?}");
    assert_eq!(guests[0]["docs"], serde_json::json!([second]), "reduced to the member for a guest: {}", guests[0]);
    assert_eq!(guests[0]["attest"], owners[0]["attest"], "the reduced row keeps its attest");
    let (st, body) = http(port, "GET", &format!("/changes?since={before}&under={d}"), Some(&signed), b"");
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let under = json(&body)["changes"].as_array().expect("changes").clone();
    assert_eq!(under.len(), 1, "the owner's page under the draft carries the re-window: {under:?}");
    assert_eq!(under[0]["at"], owners[0]["at"]);
    let (st, body) = http(port, "GET", &format!("/changes?since={before}&under={d}"), None, b"");
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    assert!(json(&body)["changes"].as_array().expect("changes").is_empty(), "a guest's page under the draft is empty");
    // Recorded elsewhere: `x y` minted into E from a second draft — recorded
    // there, not in `d` — re-composed from `d` with a place: the record is
    // found wherever homed, and `d` arranges its own `a` at the place.
    let d2 = draft_with(port, &bare, "xy");
    let x = format!("{d2}.0.1.1");
    let third = acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&second, 4)), Some(&d2), &[ispan(&e, &fresh, 2), ispan(&e, &fresh, 2), ispan(&d2, &x, 2)])));
    assert_eq!(third, format!("{e}.3"));
    let xy = format!("{e}.0.1.3");
    assert_eq!(image(port, &third, 5, 2), vec![(xy.clone(), "2".to_string())]);
    let stale = placed(
        &publish_frame(&e, Some((&third, 6)), Some(&d), &[ispan(&e, &fresh, 2), ispan(&e, &fresh, 2), ispan(&e, &xy, 2)]),
        serde_json::json!([null, null, {"subspace": "1", "ordinal": "1"}]),
    );
    let before = head_position(port);
    let v = op(port, Some(&signed), &stale.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("kept_place_moved"), "`d2`'s record is found; `d` does not arrange `d2`'s words at the place: {v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": d, "index": 2}), "the entry and the draft: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // Unrecorded: a place beside a window onto `d2`'s own private words,
    // which no record names as its `to`.
    let window = placed(
        &publish_frame(&e, Some((&third, 6)), Some(&d), &[ispan(&e, &fresh, 2), ispan(&e, &fresh, 2), ispan(&d2, &x, 2)]),
        serde_json::json!([null, null, {"subspace": "1", "ordinal": "1"}]),
    );
    let v = op(port, Some(&signed), &window.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("stray_place_unrecorded"), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": d, "index": 2}), "the ispans entry and the draft being re-windowed, and nothing else: {v}");
    assert!(rej.get("detail").is_none(), "no detail rides the code: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    assert!(changes_since(port, None, before).is_empty());
    sd.shutdown();
}

/// THE HEAL ON THE WIRE (skep #747; the link-sets design §5.5, the
/// counterpart first; §5.7 (viii), every named draft re-windowed): A holds
/// D's `x y` by identity and publishes the family, D named `also`, no place
/// sent beside D's ispan in either list — A re-windowed for its own words,
/// D's record homed in D, A still imaging D's identity for D's words and D
/// as it stands. A's next shot names D `also` again and sends those words
/// re-composed to E's identity with A's place beside them in `places` and
/// D's place beside them in `also_places`, and the commit reads D's record
/// wherever homed and re-windows BOTH drafts there: each reads the same
/// text and images E's identity, no record is written in either draft,
/// nothing is minted, and the publish row names the member, A — the
/// rendering draft — and then D, the `also` draft the commit re-windowed
/// though nothing was re-inserted in it (H5), to its owner; the member
/// alone to a guest.
#[test]
fn a_rendering_drafts_next_shot_heals_an_also_drafts_identity_through_its_record_on_the_wire() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "xy");
    let d_xy = format!("{d}.0.1.1");
    let a_draft = draft_with(port, &bare, "abc");
    let a_abc = format!("{a_draft}.0.1.1");
    expect_resp(&op(port, Some(&bare), &copy_frame(&a_draft, 4, &d, 1, 2, None)), "ack");
    assert_eq!(image_as(port, Some(&bare), &a_draft, 1, 5), vec![(a_abc.clone(), "3".to_string()), (d_xy.clone(), "2".to_string())], "the premise: A holds D's words by identity");
    // The family shot, A's own ispan at its place; D's ispan, `also`, with none.
    let mut family: Value = serde_json::from_str(&publish_family(&e, None, &a_draft, &[&d], &[ispan(&a_draft, &a_abc, 3), ispan(&d, &d_xy, 2)])).expect("a frame");
    family["places"] = serde_json::json!([{"subspace": "1", "ordinal": "1"}]);
    let e1 = acked_addr(&op(port, Some(&signed), &family.to_string()));
    assert_eq!(e1, format!("{e}.1"));
    assert_eq!(text(port, &e1, 1, 5), "abcxy");
    let fresh = format!("{e}.0.1.1");
    assert_eq!(
        image_as(port, Some(&bare), &a_draft, 1, 5),
        vec![(fresh.clone(), "3".to_string()), (d_xy.clone(), "2".to_string())],
        "#747's state: A re-windowed for its own words, D's old identity standing for D's"
    );
    let record_in_d = read_link(port, Some(&bare), &format!("{d}.0.2.1"));
    assert_eq!(record_in_d["slots"][1][0]["start"].as_str(), Some(format!("{e}.0.1.4").as_str()), "D's record, homed in D: {record_in_d}");
    assert_eq!(image_as(port, Some(&bare), &d, 1, 2), vec![(d_xy.clone(), "2".to_string())], "#747's state: D as it stands, no list placed its ispan");
    // A's next shot, D named `also` again: E's words by reference, D's words
    // re-composed to E's identity with A's place beside them in `places`
    // and D's place beside them in `also_places` — nothing re-inserted in
    // either draft.
    let before = head_position(port);
    let mut healing: Value = serde_json::from_str(&publish_family(&e, Some((&e1, 5)), &a_draft, &[&d], &[ispan(&e, &fresh, 3), ispan(&e, &format!("{e}.0.1.4"), 2)])).expect("a frame");
    healing["places"] = serde_json::json!([null, {"subspace": "1", "ordinal": "4"}]);
    healing["also_places"] = serde_json::json!([{"draft": d, "places": [null, {"subspace": "1", "ordinal": "1"}]}]);
    let e2 = acked_addr(&op(port, Some(&signed), &healing.to_string()));
    assert_eq!(e2, format!("{e}.2"));
    assert_eq!(text_as(port, Some(&bare), &a_draft, 1, 5), "abcxy", "A reads the same text");
    assert_eq!(image_as(port, Some(&bare), &a_draft, 1, 5), vec![(fresh.clone(), "5".to_string())], "A images E's identity throughout: healed through D's record");
    assert_eq!(text_as(port, Some(&bare), &d, 1, 2), "xy", "D reads the same text");
    assert_eq!(image_as(port, Some(&bare), &d, 1, 2), vec![(format!("{e}.0.1.4"), "2".to_string())], "D images E's identity where its own words were: healed in the same commit, through its own record");
    assert_eq!(text(port, &e2, 1, 5), "abcxy");
    assert_eq!(image(port, &e2, 1, 5), vec![(fresh, "5".to_string())], "the member holds the words by reference, nothing minted");
    assert!(read_link(port, Some(&bare), &format!("{a_draft}.0.2.2")).is_null(), "no new record in A");
    assert!(read_link(port, Some(&bare), &format!("{d}.0.2.2")).is_null(), "no new record in D");
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([e2, a_draft, d]), "the member, the rendering draft, then the `also` draft the commit re-windowed though it re-inserted nothing in it (H5): {}", owners[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([e2]), "reduced to the member for a guest: {}", guests[0]);
    sd.shutdown();
}

// ── THE PUBLICATION's DEPOSITS AND ITS SIGNED BODY (the link-sets design §5.7; lane S3) ──

/// `frame` with the members of `extra` set beside the shot's own.
fn with_members(frame: &str, extra: Value) -> String {
    let mut v: Value = serde_json::from_str(frame).expect("a JSON frame");
    for (k, val) in extra.as_object().expect("an object of members") {
        v[k] = val.clone();
    }
    v.to_string()
}

/// The board every deposit cell stands on: the claimant's signed session S
/// and bare session B; `E`, an empty published edition; `D`, a private
/// draft holding `abc`; `N`, a private notes document holding the original
/// `L` (homed in `N`, `from` the draft's text, a ghost type); `SET`, a
/// second published edition holding the link `R` (homed in it, signed).
struct DepositBoard {
    signed: String,
    bare: String,
    e: String,
    d: String,
    d_text: String,
    n: String,
    l: String,
    set: String,
    r: String,
}

fn deposit_board(port: u16) -> DepositBoard {
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "abc");
    let d_text = format!("{d}.0.1.1");
    let n = owner_draft(port, &bare);
    let l = acked_addr(&op(port, Some(&bare), &link_frame(&n, &addrs_slot(&[&d_text]), &addrs_slot(&[]), &ghost_ty(&n, 1))));
    assert_eq!(l, format!("{n}.0.2.1"));
    let set = edition(port, &signed);
    let r = acked_addr(&op(port, Some(&signed), &link_frame(&set, &addrs_slot(&[&set]), &addrs_slot(&[]), &ghost_ty(&set, 1))));
    assert_eq!(r, format!("{set}.0.2.1"));
    DepositBoard { signed, bare, e, d, d_text, n, l, set, r }
}

impl DepositBoard {
    /// The drafted shot of `D`'s three bytes into `E`, as a birth version.
    fn shot(&self) -> String {
        publish_frame(&self.e, None, Some(&self.d), &[ispan(&self.d, &self.d_text, 3)])
    }

    /// One accepted link: homed in the member, `from` the member's own three
    /// positions (the draft's new words, by the member-position form), `to`
    /// `SET`, typed a ghost type of `E`'s, the original `L` named.
    fn copy_entry(&self) -> Value {
        serde_json::json!({
            "home": "member",
            "from": {"member": [{"ordinal": "1", "width": "3"}]},
            "to": {"addrs": [self.set]},
            "ty": {"addrs": [format!("{}.0.3.6.1", self.e)]},
            "old": self.l,
        })
    }

    /// The shot carrying the copy, `R`'s retraction and the read-with.
    fn full(&self) -> String {
        with_members(&self.shot(), serde_json::json!({"links": [self.copy_entry()], "retract": [self.r], "read_with": [self.set]}))
    }
}

/// The first span of slot `k` of a link value: `(start, width's last component)`.
fn slot_span(link: &Value, k: usize) -> (String, String) {
    let span = &link["slots"][k][0];
    let width = span["width"].as_str().expect("a width").rsplit('.').next().expect("a component").to_string();
    (span["start"].as_str().expect("a start").to_string(), width)
}

/// Assert a deposit refusal: the code, permanent, `site.index` the entry and
/// nothing else in the site, the detail as given.
fn assert_deposit_refused(v: &Value, code: &str, index: u64, detail: Option<&str>) {
    let rej = expect_resp(v, "rejected");
    assert_eq!(rej["code"].as_str(), Some(code), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"index": index}), "the entry, and nothing else: {v}");
    assert_eq!(rej["detail"].as_str(), detail, "{v}");
}

/// THE ONE COMMIT (the link-sets design §5.7, THE COMPOSITE's DEPOSITS): a
/// signed publication carrying a `links` entry with its original, a
/// `retract` and a `read_with` lands the member, the correspondence record,
/// the public copy in the member's own link subspace — its `from` the fresh
/// ispan the member-position end resolved to, its `to` and type as given —
/// the original's supersession claim in `N`, the retraction tuple in
/// `SET` and the read-with in `SET`, in ONE commit (one feed entry); the
/// original stands, superseded, not retracted; `R` is gone from the active
/// view; and the row's `docs` name the member FIRST, then `D`, then every
/// other home the commit touched in address order — `N` (the claim's home)
/// and `SET` — for the owner, reduced to the member and `SET` for a guest,
/// the `attest` kept on both pages. Then THE PIN at the wire: `SET`'s links
/// rise in the plan's order — the retraction, then the read-with.
#[test]
fn a_publication_lands_its_copy_claim_retraction_and_read_with_in_one_commit_and_names_every_home() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let before = head_position(port);
    let member = acked_addr(&op(port, Some(&b.signed), &b.full()));
    assert_eq!(member, format!("{}.1", b.e));
    assert_eq!(text(port, &member, 1, 3), "abc");
    let entries = changes_since(port, Some(&b.signed), before);
    assert_eq!(entries.len(), 1, "one commit: {entries:?}");
    // The copy, in the member's own subspace: `from` the fresh ispan the
    // member's positions resolved to, `to` SET's unit span, the type as given.
    let fresh = image(port, &member, 1, 3);
    assert_eq!(fresh.len(), 1, "one fresh ispan: {fresh:?}");
    let copy = read_link(port, None, &format!("{member}.0.2.1"));
    assert!(!copy.is_null(), "the copy is the member's first link");
    assert_eq!(slot_span(&copy, 0), (fresh[0].0.clone(), "3".to_string()), "`from` the member's fresh ispan: {copy}");
    assert_eq!(slot_span(&copy, 1).0, b.set, "`to` the set: {copy}");
    assert_eq!(slot_span(&copy, 2).0, format!("{}.0.3.6.1", b.e), "typed as given: {copy}");
    // The claim in N: `from` L, `to` the copy, the supersedes class; L stands.
    let claim = read_link(port, Some(&b.bare), &format!("{}.0.2.2", b.n));
    assert_eq!(slot_span(&claim, 0).0, b.l, "{claim}");
    assert_eq!(slot_span(&claim, 1).0, format!("{member}.0.2.1"), "{claim}");
    assert_eq!(slot_span(&claim, 2).0, T_SUPERSEDES, "{claim}");
    assert!(!read_link(port, Some(&b.bare), &b.l).is_null(), "the original stands, superseded");
    // The retraction tuple in SET, then the read-with: the addresses rising
    // in the plan's order (THE PIN).
    let retraction = read_link(port, None, &format!("{}.0.2.2", b.set));
    assert_eq!(slot_span(&retraction, 2).0, T_RETRACTION, "{retraction}");
    assert_eq!(slot_span(&retraction, 1).0, b.r, "`to` R: {retraction}");
    let read_with = read_link(port, None, &format!("{}.0.2.3", b.set));
    assert_eq!(slot_span(&read_with, 2).0, T_READ_WITH, "{read_with}");
    assert_eq!(slot_span(&read_with, 0).0, b.e, "`from` the edition: {read_with}");
    assert_eq!(slot_span(&read_with, 1).0, b.set, "`to` the set: {read_with}");
    let active = find_links_ftt_home(port, None, &b.set);
    assert!(!active.contains(&b.r), "R is retracted: {active:?}");
    assert!(active.contains(&format!("{}.0.2.3", b.set)), "the read-with is active: {active:?}");
    // The row: the member first, D, then N and SET in address order; the
    // guest's reduced to what it may read, its attest kept.
    let mut others = vec![b.n.clone(), b.set.clone()];
    others.sort_by_key(|a| a.split('.').map(|c| c.parse::<u64>().unwrap()).collect::<Vec<_>>());
    let mut want = vec![member.clone(), b.d.clone()];
    want.extend(others);
    assert_eq!(entries[0]["docs"], serde_json::json!(want), "{}", entries[0]);
    assert!(entries[0]["attest"].is_object(), "{}", entries[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([member, b.set]), "reduced for the guest: {}", guests[0]);
    assert_eq!(guests[0]["attest"], entries[0]["attest"], "the exemption keeps the attest");
    sd.shutdown();
}

/// THE SIGNED BODY (the signed-ops record's D25 delta): the deposit rows are
/// IN the preimage — a signature made over the shot's body alone, the rows
/// left out, is refused `attestation_invalid:signature`, nothing committed;
/// and a body naming a deposit the plan SKIPS — a `retract` of a link
/// already retracted — is refused the same way, where the signer that reads
/// the skip as the board does lands the publication with no row for it, the
/// feed row then naming no home for the skipped entry.
#[test]
fn a_body_missing_the_deposit_rows_or_naming_a_skipped_one_is_refused_for_its_signature() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let before = head_position(port);
    // The rows left out: the shot alone's attest, moved onto the frame with
    // its links.
    let signed_shot: Value = serde_json::from_str(&attach_attest(port, &b.signed, &b.shot())).expect("a frame");
    let mut frame: Value = serde_json::from_str(&with_members(&b.shot(), serde_json::json!({"links": [b.copy_entry()]}))).expect("a frame");
    frame["attest"] = signed_shot["attest"].clone();
    let v = op_as_written(port, Some(&b.signed), &frame.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("credential_refused"), Some("attestation_invalid:signature")), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // A skipped deposit: R retracted first, then a publication retracting it
    // again — signed over the row, refused; signed as the board reads the
    // skip, landed with no row and no home for it.
    expect_resp(&op(port, Some(&b.signed), &nullify_frame(&b.set, &b.r)), "ack_addr");
    let before = head_position(port);
    let skipped = with_members(&b.shot(), serde_json::json!({"retract": [b.r]}));
    let v = op_unskipped(port, &b.signed, &skipped);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("credential_refused"), Some("attestation_invalid:signature")), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    let member = acked_addr(&op(port, Some(&b.signed), &skipped));
    let owners = changes_since(port, Some(&b.signed), before);
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0]["docs"], serde_json::json!([member, b.d]), "the skipped entry names no home: {}", owners[0]);
    assert!(read_link(port, None, &format!("{}.0.2.3", b.set)).is_null(), "no second retraction in SET");
    sd.shutdown();
}

/// THE MINT FORM on the wire: `account` with `mint` and `claim`, no `doc` —
/// the commit mints a published edition `E′` under the account, its first
/// member `E′.1` holding the draft's words (the ack's address), the edition
/// claim homed in `E′` `to` the draft (`edition_claims` lists it, active),
/// and the read-with from `E′` in `SET`; the row names the member, then the
/// edition, then the draft, then `SET`. A stranger's mint under the
/// claimant's account is `not_owner` naming the account. And THE CLAIM AT
/// THE DOCUMENT FORM WHERE A MEMBER STANDS (skep #692): once `E` holds a
/// first version, a shot off it carrying `claim: true` is `claim_refused`,
/// `member_stands`, `site.addr` the edition — the shot's own table ahead,
/// the plan's step behind — nothing committed.
#[test]
fn the_mint_form_mints_the_edition_its_member_the_claim_and_the_read_with_in_one_commit() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let mint = format!(
        r#"{{"op":"publish","account":"{CLAIMANT_ACCOUNT}","mint":true,"claim":true,"draft":"{}","ispans":[{}],"read_with":["{}"]}}"#,
        b.d,
        ispan(&b.d, &b.d_text, 3),
        b.set
    );
    let before = head_position(port);
    let member = acked_addr(&op(port, Some(&b.signed), &mint));
    let edition = member.strip_suffix(".1").expect("the edition's first member").to_string();
    assert!(edition.starts_with(&format!("{CLAIMANT_ACCOUNT}.0.")), "minted under the account: {member}");
    assert_ne!(edition, b.e, "a fresh edition");
    assert_eq!(doc_entry(port, None, &edition)["published"], serde_json::json!(true), "born published");
    assert_eq!(text(port, &member, 1, 3), "abc");
    let claims = op(port, Some(&b.bare), &format!(r#"{{"op":"edition_claims","target":"{}"}}"#, b.d));
    let rows = expect_resp(&claims, "edition_claims")["claims"].as_array().expect("claims").clone();
    assert_eq!(rows.len(), 1, "the one claim: {claims}");
    assert_eq!((rows[0]["home"].as_str(), rows[0]["active"].as_bool()), (Some(edition.as_str()), Some(true)), "{claims}");
    let read_with = read_link(port, None, &format!("{}.0.2.2", b.set));
    assert_eq!(slot_span(&read_with, 0).0, edition, "`from` the minted edition: {read_with}");
    let owners = changes_since(port, Some(&b.signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([member, edition, b.d, b.set]), "{}", owners[0]);
    // A stranger's mint under the claimant's account.
    let boot = open_session(port, 0);
    let before = head_position(port);
    assert_not_owner(&op(port, Some(&boot), &mint), CLAIMANT_ACCOUNT);
    assert_eq!(head_position(port), before);
    // The claim at the document form where a member stands: a first version
    // lands in `E` from a fresh draft (the deposit board's `D` is published
    // already, its words fenced); then a shot off that member carrying
    // `claim: true` is refused naming the edition, nothing committed.
    let d2 = draft_with(port, &b.bare, "xyz");
    let e1 = acked_addr(&op(port, Some(&b.signed), &publish_frame(&b.e, None, Some(&d2), &[ispan(&d2, &format!("{d2}.0.1.1"), 3)])));
    assert_eq!(e1, format!("{}.1", b.e));
    let before = head_position(port);
    let claiming = with_members(&publish_frame(&b.e, Some((&e1, 3)), Some(&d2), &[]), serde_json::json!({"claim": true}));
    let v = op(port, Some(&b.signed), &claiming);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["disposition"].as_str(), rej["detail"].as_str()), (Some("claim_refused"), Some("permanent"), Some("member_stands")), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": b.e}), "the edition, and nothing else: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    sd.shutdown();
}

/// THE CLAIM AT A FIRST VERSION INTO AN EMPTY EDITION (skep #692; the
/// owner's publication-redesign decision 2 (i)): a published document with
/// no version in it takes its first version from a staging draft by the
/// DOCUMENT form — `doc` the edition, no mint — with `claim: true`, and the
/// one commit writes the edition claim homed in the edition exactly as the
/// mint form writes it: `edition_claims` of the draft lists it, active, its
/// home the edition; the link is typed `3.14`, `from` the edition, `to` the
/// draft; the feed's one row names the member, the draft, then the edition
/// among the homes the deposits touched. A second publication claiming into
/// the same edition, a member standing, is `claim_refused` with
/// `member_stands` and `site.addr` the edition, nothing committed; `claim`
/// at the document form with no `draft` is `malformed` naming `draft`, at
/// the codec.
#[test]
fn a_first_version_into_an_empty_edition_carries_its_claim() {
    let (_dir, sd, port, signed, bare) = claimant_sessions();
    let e = edition(port, &signed);
    let d = draft_with(port, &bare, "abc");
    let before = head_position(port);
    let first = with_members(&publish_frame(&e, None, Some(&d), &[ispan(&d, &format!("{d}.0.1.1"), 3)]), serde_json::json!({"claim": true}));
    let member = acked_addr(&op(port, Some(&signed), &first));
    assert_eq!(member, format!("{e}.1"), "the edition's first member");
    assert_eq!(text(port, &member, 1, 3), "abc");
    // The claim: listed by the draft, homed in the edition, active — the
    // mint form's record, in the edition `doc` named.
    let claims = op(port, Some(&bare), &format!(r#"{{"op":"edition_claims","target":"{d}"}}"#));
    let rows = expect_resp(&claims, "edition_claims")["claims"].as_array().expect("claims").clone();
    assert_eq!(rows.len(), 1, "the one claim: {claims}");
    assert_eq!((rows[0]["home"].as_str(), rows[0]["active"].as_bool()), (Some(e.as_str()), Some(true)), "{claims}");
    let claim = read_link(port, None, &format!("{e}.0.2.1"));
    assert_eq!(slot_span(&claim, 2).0, T_EDITION, "typed the edition class: {claim}");
    assert_eq!(slot_span(&claim, 0).0, e, "`from` the edition: {claim}");
    assert_eq!(slot_span(&claim, 1).0, d, "`to` the draft: {claim}");
    // One commit; its row names the member, the draft, then the edition.
    let owners = changes_since(port, Some(&signed), before);
    assert_eq!(owners.len(), 1, "one commit: {owners:?}");
    assert_eq!(owners[0]["docs"], serde_json::json!([member, d, e]), "{}", owners[0]);
    // A member stands: a second publication claiming into E — from a fresh
    // draft, off the member, so the shot's own table and the twin fence are
    // passed — is refused naming the edition, nothing committed.
    let d2 = draft_with(port, &bare, "xyz");
    let before = head_position(port);
    let second = with_members(&publish_frame(&e, Some((&member, 3)), Some(&d2), &[ispan(&d2, &format!("{d2}.0.1.1"), 3)]), serde_json::json!({"claim": true}));
    let v = op(port, Some(&signed), &second);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["disposition"].as_str(), rej["detail"].as_str()), (Some("claim_refused"), Some("permanent"), Some("member_stands")), "{v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": e}), "the edition, and nothing else: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    assert!(changes_since(port, None, before).is_empty());
    // The same shot without its claim lands as the second member.
    assert_eq!(acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&member, 3)), Some(&d2), &[ispan(&d2, &format!("{d2}.0.1.1"), 3)]))), format!("{e}.2"));
    // `claim` with no `draft`: the codec's refusal, naming the member owed.
    let v = op_as_written(port, Some(&signed), &with_members(&publish_frame(&e, Some((&member, 3)), None, &[]), serde_json::json!({"claim": true})));
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "{v}");
    assert!(rej["detail"].as_str().is_some_and(|d| d.contains("'draft'")), "{v}");
    sd.shutdown();
}

/// THE TOKENS over the wire, each with `site.index` the entry in its own
/// list, permanent, nothing committed, in the plan's order: a `links` entry
/// homed in a private draft is `link_home_refused`; one naming an absent
/// original `old_refused` with `absent`; a second entry naming one original
/// `duplicate_original` at the second; one typed the read-with
/// `read_with_in_links`; a `retract` of an absent link `retract_refused`
/// with `absent`, of the claimant's own credential link `not_retraction`
/// (the `nullify` class's cell, the daemon's own); a `read_with` naming a
/// private draft `read_with_refused` with `not_published`, an unregistered
/// document `not_registered`. The plan runs behind the shot's own table:
/// the same entries on a shot whose base is outside the chain answer
/// `base_not_in_chain`.
#[test]
fn each_refused_deposit_names_its_entry_and_commits_nothing() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let d2 = owner_draft(port, &b.bare);
    let before = head_position(port);
    let entry = |home: &str, old: Option<&str>, ty: &str| {
        let mut e = b.copy_entry();
        e["home"] = serde_json::json!(home);
        e["ty"] = serde_json::json!({"addrs": [ty]});
        match old {
            Some(old) => e["old"] = serde_json::json!(old),
            None => {
                e.as_object_mut().unwrap().remove("old");
            }
        }
        e
    };
    let ghost = format!("{}.0.3.6.1", b.e);
    let cells: Vec<(Value, &str, u64, Option<&str>)> = vec![
        (serde_json::json!({"links": [entry(&d2, None, &ghost)]}), "link_home_refused", 0, None),
        (serde_json::json!({"links": [entry("member", Some(&format!("{}.0.2.9", b.n)), &ghost)]}), "old_refused", 0, Some("absent")),
        (serde_json::json!({"links": [entry("member", Some(&b.l), &ghost), entry("member", Some(&b.l), &ghost)]}), "duplicate_original", 1, None),
        (serde_json::json!({"links": [entry("member", None, T_READ_WITH)]}), "read_with_in_links", 0, None),
        (serde_json::json!({"retract": [format!("{}.0.2.9", b.set)]}), "retract_refused", 0, Some("absent")),
        (serde_json::json!({"retract": [b.r, format!("{CLAIMANT_DOC1}.0.2.1")]}), "retract_refused", 1, Some("not_retraction")),
        (serde_json::json!({"read_with": [d2]}), "read_with_refused", 0, Some("not_published")),
        (serde_json::json!({"read_with": [b.set, "1.0.1.0.99"]}), "read_with_refused", 1, Some("not_registered")),
    ];
    for (members, code, index, detail) in cells {
        let v = op(port, Some(&b.signed), &with_members(&b.shot(), members.clone()));
        assert_deposit_refused(&v, code, index, detail);
        assert_eq!(head_position(port), before, "{code}: nothing committed");
    }
    // Behind the shot's own table.
    let stale = with_members(&publish_frame(&b.e, Some((&b.set, 0)), Some(&b.d), &[ispan(&b.d, &b.d_text, 3)]), serde_json::json!({"read_with": [d2]}));
    assert_refused(&op(port, Some(&b.signed), &stale), "base_not_in_chain");
    assert_eq!(head_position(port), before);
    sd.shutdown();
}

/// THE PRIVATE RIDER on the wire (the link-sets design §5.7 (vi′); skep
/// #894): `L` accepted into `E.1` — its copy there, its claim in `N` — then
/// a second publication retracting the copy with `originals` naming `L`
/// lands ONE commit (one feed entry) after which the copy and `L` are both
/// off the active view, `L`'s retraction tuple is `N`'s next link, typed the
/// retraction class and `to` `L`, and the row's `docs` name `N`, the
/// original's home, among the homes for the owner and not for a guest; a
/// signature over the shot's rows with the retraction's alone — the rider in
/// no row — is what lands it. THE REFUSALS, each `original_refused` with
/// `site.index` the entry and its cause as `detail`, nothing committed: an
/// absent address `absent`; `R`, homed in the published `SET`, `public`; `L`
/// with no mark of the request's `retract` list claimed onto it `unclaimed`
/// — the one case the panel never composes, and the cell that keeps the
/// rider from retracting any private link.
#[test]
fn a_publication_ends_a_retracted_marks_original_through_the_rider_and_refuses_an_unclaimed_one() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    // L accepted: the copy E.1's first link, the claim N's second.
    let member = acked_addr(&op(port, Some(&b.signed), &with_members(&b.shot(), serde_json::json!({"links": [b.copy_entry()]}))));
    assert_eq!(member, format!("{}.1", b.e));
    let copy = format!("{member}.0.2.1");
    assert_eq!(slot_span(&read_link(port, Some(&b.bare), &format!("{}.0.2.2", b.n)), 1).0, copy, "the premise: the claim L → the copy");
    let before = head_position(port);
    // The refusals, ahead of the take-off.
    let off_head = |members: Value| with_members(&records_less_shot(port, &b, &member), members);
    for (members, index, detail) in [
        (serde_json::json!({"retract": [copy], "originals": [{"old": format!("{}.0.2.9", b.n)}]}), 0, "absent"),
        (serde_json::json!({"retract": [copy], "originals": [{"old": b.r}]}), 0, "public"),
        (serde_json::json!({"originals": [{"old": b.l}]}), 0, "unclaimed"),
        (serde_json::json!({"retract": [copy], "originals": [{"old": b.l}, {"old": b.l}]}), 1, "duplicate"),
    ] {
        let v = op(port, Some(&b.signed), &off_head(members));
        assert_deposit_refused(&v, "original_refused", index, Some(detail));
        assert_eq!(head_position(port), before, "{detail}: nothing committed");
    }
    // The take-off: the copy retracted, L ended with it.
    let v = op(port, Some(&b.signed), &off_head(serde_json::json!({"retract": [copy], "originals": [{"old": b.l}]})));
    let second = acked_addr(&v);
    assert_eq!(second, format!("{}.2", b.e));
    let entries = changes_since(port, Some(&b.signed), before);
    assert_eq!(entries.len(), 1, "one commit: {entries:?}");
    let active_in_n = find_links_ftt_home(port, Some(&b.bare), &b.n);
    assert!(!active_in_n.contains(&b.l), "L is off the active view: {active_in_n:?}");
    let retraction = read_link(port, Some(&b.bare), &format!("{}.0.2.3", b.n));
    assert_eq!(slot_span(&retraction, 2).0, T_RETRACTION, "L's retraction tuple, N's next link: {retraction}");
    assert_eq!(slot_span(&retraction, 1).0, b.l, "`to` L: {retraction}");
    assert!(read_link(port, Some(&b.bare), &format!("{}.0.2.4", b.n)).is_null(), "and nothing past it");
    let active_in_e1 = find_links_ftt_home(port, None, &member);
    assert!(!active_in_e1.contains(&copy), "the copy is retracted: {active_in_e1:?}");
    // The row: the member, then E.1 (the copy's home) and N (the original's)
    // in address order; the guest sees no N.
    let mut others = vec![member.clone(), b.n.clone()];
    others.sort_by_key(|a| a.split('.').map(|c| c.parse::<u64>().unwrap()).collect::<Vec<_>>());
    let mut want = vec![second.clone()];
    want.extend(others);
    assert_eq!(entries[0]["docs"], serde_json::json!(want), "{}", entries[0]);
    let guests = changes_since(port, None, before);
    assert_eq!(guests[0]["docs"], serde_json::json!([second, member]), "reduced for the guest: {}", guests[0]);
    sd.shutdown();
}

// ───────────────────────── the ops items (lane S4) ─────────────────────────

/// THE HOLD's RELEASE on every path (`write_pool.rs`'s shape): a worker
/// parked at the guard's hold is one the daemon's stop joins, so a claim
/// that armed the hold releases it before its daemon drops.
struct Released;

impl Drop for Released {
    fn drop(&mut self) {
        skepd::Daemon::release_the_write_guard();
    }
}

/// Sends one `POST /op` as `token` and DROPS the connection without reading
/// its answer: the frame is on the daemon's socket whole, and its client is
/// gone (wire.md §Transport, a frame received is applied).
fn send_and_drop(port: u16, token: &str, frame: &str) {
    use std::io::Write as _;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect to skepd");
    let head = format!(
        "POST /op HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\
         Skepd-Session: {token}\r\nContent-Type: application/json\r\n\r\n",
        frame.len()
    );
    stream.write_all(head.as_bytes()).expect("the request head");
    stream.write_all(frame.as_bytes()).expect("the request body");
    stream.flush().expect("flushed");
}

/// A records-less publish off `member`, which holds `abc` as one fresh ispan:
/// the next member of `E` with the same words, placed by reference, naming
/// no draft and so minting no record.
fn records_less_shot(port: u16, b: &DepositBoard, member: &str) -> String {
    let fresh_start = image(port, member, 1, 3)[0].0.clone();
    publish_frame(&b.e, Some((member, 3)), None, &[ispan(&b.e, &fresh_start, 3)])
}

/// Whether `doc` — a member among them — is registered: `doc_metadata`
/// answers it rather than refusing.
fn registered(port: u16, doc: &str) -> bool {
    doc_entry(port, None, doc).get("code").is_none()
}

/// The hold's shape for the pending-frame cells: the guard armed, one
/// writer parked at it holding the serialization lock — THE LARGE COMMIT
/// the design holds the applier with — then `frame` sent under `token` and
/// its connection dropped, then the re-ask of `frame` on a thread, each
/// given its moment to be received and to park at the lock; the guard
/// released, the parked writer joined and the re-ask's answer returned.
fn pending_then_re_ask(sd: &skepd::Skepd, b: &DepositBoard, frame: &str) -> Value {
    let port = sd.port();
    skepd::Daemon::hold_the_write_guard();
    let _released = Released;
    let parked = {
        let bare = b.bare.clone();
        std::thread::spawn(move || op(port, Some(&bare), &create_frame(CLAIMANT_ACCOUNT, None)))
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    send_and_drop(port, &b.signed, frame);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let re_ask = {
        let (token, frame) = (b.signed.clone(), frame.to_string());
        std::thread::spawn(move || op_as_written(port, Some(&token), &frame))
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    skepd::Daemon::release_the_write_guard();
    expect_resp(&parked.join().expect("the parked writer"), "ack_addr");
    re_ask.join().expect("the re-ask")
}

/// THE PRICE AHEAD OF THE LOCK over the wire (the link-sets design §5.7, W8
/// (1)): the claimant holding forty link-holding homes and more, the
/// draft fragmented into eighteen content ispans by seventeen inserts at its
/// first position — its list two levels tall — and a shot of 7,500 ispans of
/// it, every one carrying a kept place, beside a `read_with` list at the
/// entries' hold and the
/// windows placed by reference that bring the price to its edge. Each term
/// is the price's own: the homes' entries; the 7,500 places, none touching
/// another, at the bound on what the commit reads at them; a fence stab an
/// ispan of the draft; and a lookup a window. With the windows that reach the
/// budget exactly the price admits, and with ONE more it is one read past
/// `MAX_PUBLICATION_READS` — inside it without the windows' term, past it
/// with it: refused `publication_over_budget`, permanent, no `site`, its
/// `detail` the five terms, the total and the budget, WITH EVERY
/// WRITE PERMIT HELD: the refusal stands ahead of the pool, so ahead of both
/// locks and of the admission (the frame is sent unsigned, and the price
/// answers before the signature is asked for); nothing committed. THE PRICE
/// READ answers the same frame's figures under its own name, the refusal's
/// own and with the permits still held, writing nothing. Every one of the
/// 7,500 ispans placed, with no `read_with` and no window beside it, is priced
/// at its places and passes, the admission then answering for the unsigned
/// frame; and an ordinary one-ispan shot off the fragmented draft lands.
#[test]
fn a_publication_priced_past_the_reads_budget_is_refused_ahead_of_the_write_pool_and_commits_nothing() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    for _ in 0..17 {
        expect_resp(&op(port, Some(&b.bare), &insert(&b.d, 1, "x", false)), "ack_addr");
    }
    // Forty more homes of the claimant's, a link in each.
    for _ in 0..40 {
        let home = owner_draft(port, &b.bare);
        expect_resp(&op(port, Some(&b.bare), &link_frame(&home, &addrs_slot(&[&b.d_text]), &addrs_slot(&[]), &ghost_ty(&home, 1))), "ack_addr");
    }
    let own: Vec<String> = (0..7_500).map(|_| ispan(&b.d, &b.d_text, 1)).collect();
    let placed_ispans = own.len() as u64;
    // The shot: the draft's 7,500 ispans, then `windows` ispans of the set's
    // own words, placed by reference.
    let shot = |windows: usize| -> String {
        let window = ispan(&b.set, &format!("{}.0.1.1", b.set), 1);
        let ispans: Vec<String> = own.iter().cloned().chain(std::iter::repeat_n(window, windows)).collect();
        publish_frame(&b.e, None, Some(&b.d), &ispans)
    };
    // A kept place beside each of the draft's ispans, each at the draft's
    // first position: one piece apiece, no place touching another.
    let placed = |frame: &str| -> String {
        let mut v: Value = serde_json::from_str(frame).expect("a frame");
        v["places"] = Value::Array(vec![serde_json::json!({"subspace": "1", "ordinal": "1"}); own.len()]);
        v.to_string()
    };
    let priced = |frame: &str| -> Value {
        let mut v: Value = serde_json::from_str(frame).expect("a frame");
        v["op"] = Value::from("publish_cost");
        op(port, Some(&b.signed), &v.to_string())
    };
    // The 7,500 places in a list of two levels, each apart from the one
    // before it: a step an entry, its place and three a piece, a descent a
    // place, and the record's one fold, a kept stretch between each two.
    let all = placed(&shot(0));
    let cost = priced(&all);
    let steps = expect_resp(&cost, "publish_cost")["rewindow"].as_u64().expect("rewindow");
    assert_eq!(steps, 81 * placed_ispans + placed_ispans.div_ceil(7) + 19, "{cost}");
    assert_eq!(steps, 608_591, "{cost}");
    // The claimant's link-holding homes, as the board counts them, the
    // `read_with` list that brings the homes' entries as near their own
    // hold as whole lists come, and the windows that fill the reads'
    // budget exactly beside them.
    let (budget, hold) = (skep_links::MAX_PUBLICATION_READS as u64, skep_links::MAX_PUBLICATION_ENTRY_READS as u64);
    let homes = expect_resp(&cost, "publish_cost")["homes"].as_u64().expect("homes");
    assert!((40..=4096).contains(&homes), "the homes the cell stands on: {homes}");
    let entries = hold / homes;
    let at_budget = (budget - steps - placed_ispans - homes * entries) as usize;
    assert!(entries <= 4096 && own.len() + at_budget < 65_536, "a list and a shot the wire carries: {entries} entries, {at_budget} windows");
    let beside = |frame: &str| with_members(frame, serde_json::json!({"read_with": vec![b.set.clone(); entries as usize]}));
    let over = beside(&placed(&shot(at_budget + 1)));
    let before = head_position(port);
    let mut held = Vec::new();
    while let Some(permit) = sd.daemon().try_hold_write_permit() {
        held.push(permit);
    }
    assert!(!held.is_empty(), "the pool's permits, every one held");
    let v = op_as_written(port, Some(&b.signed), &over);
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert!(rej.get("site").is_none(), "no site: {v}");
    let by_reference = at_budget as u64 + 1;
    assert_eq!(
        rej["detail"].as_str(),
        Some(
            format!(
                "{} in-lock reads priced over the budget of {budget}: {homes} link-holding homes × {entries} links, originals, read-with and supersede entries + {steps} re-window steps + {placed_ispans} re-inserted ispans + {by_reference} ispans placed by reference; narrow the request",
                budget + 1
            )
            .as_str()
        ),
        "{v}"
    );
    assert!(homes * entries + steps + placed_ispans <= budget && homes * entries <= hold, "inside the budget without the ispans placed by reference, the entries inside their hold: the windows' term is what passes it");
    // The price read: the refusal's own figures for the same members, with
    // every permit still held — it takes none — and nothing written.
    let cost = priced(&over);
    let cost = expect_resp(&cost, "publish_cost");
    assert_eq!(
        (cost["homes"].as_u64(), cost["entries"].as_u64(), cost["rewindow"].as_u64(), cost["fence"].as_u64(), cost["by_reference"].as_u64(), cost["read_budget"].as_u64()),
        (Some(homes), Some(entries), Some(steps), Some(placed_ispans), Some(by_reference), Some(budget)),
        "{cost}"
    );
    assert_eq!(cost["as_of"].as_u64(), Some(before), "read at the head: {cost}");
    drop(held);
    assert_eq!(head_position(port), before, "nothing committed");
    // At the budget the price admits; the unsigned frame then meets the
    // admission, never the price.
    let v = op_as_written(port, Some(&b.signed), &beside(&placed(&shot(at_budget))));
    let rej = expect_resp(&v, "rejected");
    assert_ne!(rej["code"].as_str(), Some("publication_over_budget"), "at the budget the price admits: {v}");
    assert_eq!(head_position(port), before);
    // Every ispan placed, no list and no window beside it: the 7,500 places
    // and as many fence stabs, and the price admits.
    let v = op_as_written(port, Some(&b.signed), &all);
    let rej = expect_resp(&v, "rejected");
    assert_ne!(rej["code"].as_str(), Some("publication_over_budget"), "every ispan placed: priced at its places, and the price admits: {v}");
    assert_eq!(head_position(port), before);
    // No place: nothing re-windowed, and the price admits the same 7,500 ispans.
    let whole = shot(0);
    assert_eq!(expect_resp(&priced(&whole), "publish_cost")["rewindow"].as_u64(), Some(0));
    let v = op_as_written(port, Some(&b.signed), &whole);
    let rej = expect_resp(&v, "rejected");
    assert_ne!(rej["code"].as_str(), Some("publication_over_budget"), "no place carried: nothing is re-windowed, and the price admits: {v}");
    assert_eq!(head_position(port), before);
    // An ordinary shot off the fragmented draft, no place carried, lands.
    let member = acked_addr(&op(port, Some(&b.signed), &publish_frame(&b.e, None, Some(&b.d), &[ispan(&b.d, &b.d_text, 1)])));
    assert_eq!(member, format!("{}.1", b.e));
    sd.shutdown();
}

/// THE STAGED BYTES PRICED AHEAD OF THE LOCK over the wire (the link-sets
/// design §5.6, M6; lane F4): a shot of 4096 ispans, one per byte of a
/// 4096-byte burst in the draft, and seven hundred `links` entries whose `from`
/// names the member's 4096 positions in the member-position form — each up
/// to 4096 stored spans for 36 bytes of body, which the price bounds by the
/// ispans — prices past `MAX_TXN_BYTES` with the reads inside their budget,
/// and is refused `publication_over_budget`, permanent, no `site`, its
/// `detail` the bytes and the transaction budget and no word of the reads,
/// WITH EVERY WRITE PERMIT HELD: ahead of the pool, both locks and the
/// admission (the frame is sent unsigned); nothing committed. One such
/// entry prices inside both budgets and passes the step, the unsigned frame
/// then meeting the admission.
#[test]
fn a_publication_priced_past_the_transaction_budget_is_refused_ahead_of_the_write_pool_and_commits_nothing() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    // Four thousand and ninety-six bytes after `a b c`, one ispan of the
    // draft from `{d}.0.1.4`; the shot names each as an ispan of its own.
    let burst: String = "x".repeat(4096);
    expect_resp(&op(port, Some(&b.bare), &insert(&b.d, 4, &burst, false)), "ack_addr");
    let ispans: Vec<String> = (0..4096u64).map(|i| ispan(&b.d, &format!("{}.0.1.{}", b.d, 4 + i), 1)).collect();
    let wide = |count: usize| {
        let entries: Vec<Value> = (0..count)
            .map(|_| serde_json::json!({"home": "member", "from": {"member": [{"ordinal": "1", "width": "4096"}]}, "to": {"addrs": []}, "ty": {"addrs": [format!("{}.0.3.6.1", b.e)]}}))
            .collect();
        with_members(&publish_frame(&b.e, None, Some(&b.d), &ispans), serde_json::json!({"links": entries}))
    };
    let before = head_position(port);
    let mut held = Vec::new();
    while let Some(permit) = sd.daemon().try_hold_write_permit() {
        held.push(permit);
    }
    assert!(!held.is_empty(), "the pool's permits, every one held");
    let v = op_as_written(port, Some(&b.signed), &wide(700));
    let rej = expect_resp(&v, "rejected");
    assert_eq!(rej["code"].as_str(), Some("publication_over_budget"), "{v}");
    assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{v}");
    assert!(rej.get("site").is_none(), "no site: {v}");
    let detail = rej["detail"].as_str().expect("the price's detail");
    let budget = skep_links::ReadPrice::BYTE_BUDGET;
    assert!(detail.ends_with(&format!(" bytes would be staged against the transaction budget of {budget}; narrow the request")), "{detail}");
    assert!(!detail.contains("in-lock reads"), "the bytes, not the reads: {detail}");
    let bytes: u64 = detail.split(' ').next().and_then(|n| n.parse().ok()).expect("the bytes lead the detail");
    assert!(bytes > budget && bytes < 2 * budget, "{bytes} against {budget}");
    drop(held);
    assert_eq!(head_position(port), before, "nothing committed");
    // One wide entry: inside both budgets; the unsigned frame then meets the
    // admission, never the price.
    let v = op_as_written(port, Some(&b.signed), &wide(1));
    let rej = expect_resp(&v, "rejected");
    assert_ne!(rej["code"].as_str(), Some("publication_over_budget"), "inside the budgets the price admits: {v}");
    assert_eq!(head_position(port), before);
    sd.shutdown();
}

/// THE PENDING FRAME (a) (the link-sets design §5.7, W8 (2)): the applier
/// held with a large commit, a records-less publish sent under an `id` and
/// its connection dropped before its answer, the same frame re-asked under
/// the same `id` on the same session while the first still waits — the
/// re-ask WAITS and is answered the acknowledgment: the one member the frame
/// landed, by reference to the words `E.1` holds, and ONE version — no
/// daughter under `E.1` and no third member — one publish row on the feed.
/// A second execution queued behind the first would land `E.1.1`.
#[test]
fn a_re_ask_under_a_pending_records_less_frames_id_waits_and_lands_one_version() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let member1 = acked_addr(&op(port, Some(&b.signed), &b.shot()));
    let frame = with_members(&records_less_shot(port, &b, &member1), serde_json::json!({"id": "pending-a"}));
    let signed = attach_attest(port, &b.signed, &frame);
    let before = head_position(port);
    let answer = pending_then_re_ask(&sd, &b, &signed);
    let member2 = acked_addr(&answer);
    assert_eq!(member2, format!("{}.2", b.e), "the re-ask is answered the acknowledgment of the one version: {answer}");
    assert_eq!(text(port, &member2, 1, 3), "abc");
    assert!(!registered(port, &format!("{}.1.1", b.e)), "no daughter: the frame ran once");
    assert!(!registered(port, &format!("{}.3", b.e)), "no third member");
    let rows = changes_since(port, Some(&b.signed), before);
    assert_eq!(rows.iter().filter(|r| r["op"].as_str() == Some("publish")).count(), 1, "one publish commit: {rows:?}");
    sd.shutdown();
}

/// THE PENDING FRAME (b): the same with links — S3's deposit board's full
/// publication, its copy, claim, retraction and read-with — re-asked while
/// the first frame waits: the acknowledgment read, never `old_refused` for
/// the original the first frame's own commit made public (no race face);
/// the copy in the member once, the claim in `N` once, one publish row.
#[test]
fn a_re_ask_under_a_pending_publications_id_is_answered_its_acknowledgment_and_never_a_race_face() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let frame = with_members(&b.full(), serde_json::json!({"id": "pending-b"}));
    let signed = attach_attest(port, &b.signed, &frame);
    let before = head_position(port);
    let answer = pending_then_re_ask(&sd, &b, &signed);
    let member = acked_addr(&answer);
    assert_eq!(member, format!("{}.1", b.e), "the acknowledgment, not old_refused: {answer}");
    assert!(!read_link(port, None, &format!("{member}.0.2.1")).is_null(), "the copy, the member's first link");
    assert!(read_link(port, None, &format!("{member}.0.2.2")).is_null(), "…and its only one");
    assert!(!read_link(port, Some(&b.bare), &format!("{}.0.2.2", b.n)).is_null(), "the claim in N");
    assert!(read_link(port, Some(&b.bare), &format!("{}.0.2.3", b.n)).is_null(), "one claim, not two");
    assert!(!registered(port, &format!("{}.2", b.e)), "one version");
    let rows = changes_since(port, Some(&b.signed), before);
    assert_eq!(rows.iter().filter(|r| r["op"].as_str() == Some("publish")).count(), 1, "one publish commit: {rows:?}");
    sd.shutdown();
}

/// THE PENDING FRAME (c), THE ONE GAP: a `500` injected AFTER the commit —
/// the checkpoint thread held and the byte bound at one, so the
/// publication's own commit runs the backstop's checkpoint inline past its
/// install, armed to panic — answers `500 internal_panic` with the version
/// committed and its acknowledgment never memoized. THE READ BEFORE ANY
/// RE-SEND finds it: the trunk head is the member holding the request's
/// ispans, so the landed test passes and the client re-sends nothing. The
/// hazard the read prevents, pinned as the wire states it: a blind re-send
/// under the same `id` re-executes and lands a daughter.
#[test]
fn a_publication_answered_500_after_its_commit_stands_and_the_read_precedes_any_re_send() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let signed = landed_behind_a_500(&sd, &b, serde_json::json!({"id": "lost-c"}));
    // The hazard: a blind re-send under the same id, with no memo to answer
    // it, re-executes — off a base the trunk has moved past, a daughter.
    let again = op_as_written(port, Some(&b.signed), &signed);
    assert_eq!(acked_addr(&again), format!("{}.1.1", b.e), "the wire's gap: a retry after a 500 may re-execute");
    sd.daemon().release_the_checkpoint_thread();
    sd.shutdown();
}

/// THE SAME `500` UNDER `require_head`: the landed shot's own commit moved
/// the head past its base, so the blind re-send — the same frame, the same
/// `id`, no memo to answer it — is refused `head_moved` naming the version
/// the `500` hid, nothing committed and no daughter minted. The shot sent
/// once stands once, however often it is sent.
#[test]
fn a_publication_under_require_head_answered_500_lands_once_however_often_it_is_sent() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let signed = landed_behind_a_500(&sd, &b, serde_json::json!({"id": "lost-c", "require_head": true}));
    let before = head_position(port);
    for sending in ["the second", "the third"] {
        let again = op_as_written(port, Some(&b.signed), &signed);
        assert_head_moved(&again, &format!("{}.2", b.e), sending);
        assert_eq!(head_position(port), before, "{sending}: nothing committed");
    }
    assert!(!registered(port, &format!("{}.1.1", b.e)) && !registered(port, &format!("{}.3", b.e)), "one version");
    sd.daemon().release_the_checkpoint_thread();
    sd.shutdown();
}

/// A records-less shot off `E.1` with `extra`'s members, landed as `E.2`
/// behind a `500`: the checkpoint thread held and the byte bound at one, so
/// the publication's own commit runs the backstop's checkpoint inline past
/// its install, armed to panic. Answers the frame as it was signed and sent,
/// its commit read back and never memoized; the checkpoint thread is the
/// caller's to release.
fn landed_behind_a_500(sd: &skepd::Skepd, b: &DepositBoard, extra: Value) -> String {
    use skep_kernel::Step;

    let port = sd.port();
    let member1 = acked_addr(&op(port, Some(&b.signed), &b.shot()));
    let frame = with_members(&records_less_shot(port, b, &member1), extra);
    let signed = attach_attest(port, &b.signed, &frame);
    sd.daemon().hold_the_checkpoint_thread();
    sd.daemon().set_checkpoint_bytes_bound(1);
    // The first crossing sets the due flag; the publication's crossing then
    // runs the backstop inline, which panics past the commit's install.
    expect_resp(&op(port, Some(&b.bare), &create_frame(CLAIMANT_ACCOUNT, None)), "ack_addr");
    let before = head_position(port);
    sd.daemon().panic_at_the_next_kernel_step(Step::CheckpointCreate);
    let (st, body) = http(port, "POST", "/op", Some(&b.signed), signed.as_bytes());
    assert_eq!(st, 500, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body)["error"].as_str(), Some("internal_panic"), "{}", String::from_utf8_lossy(&body));
    // THE READ: the version stands, the commit recorded, nothing to re-send.
    let member2 = format!("{}.2", b.e);
    assert!(head_position(port) > before, "committed past the position before it");
    assert_eq!(text(port, &member2, 1, 3), "abc", "the version the 500 hid stands");
    assert!(!registered(port, &format!("{}.1.1", b.e)) && !registered(port, &format!("{}.3", b.e)), "one version");
    signed
}

/// Assert the moved head's refusal under `require_head`: its own code,
/// permanent, `site.addr` the trunk's head and nothing else in the site, no
/// `detail`.
fn assert_head_moved(v: &Value, head: &str, what: &str) {
    let rej = expect_resp(v, "rejected");
    assert_eq!((rej["op"].as_str(), rej["code"].as_str(), rej["disposition"].as_str()), (Some("publish"), Some("head_moved"), Some("permanent")), "{what}: {v}");
    assert_eq!(rej["site"], serde_json::json!({"addr": head}), "{what}: the head alone: {v}");
    assert!(rej.get("detail").is_none(), "{what}: {v}");
}

/// THE POSITION-FENCED READ (the link-sets design §5.7, W7 (3)): three
/// publications deposit links homed in `SET` — two, three, one — after the
/// board's own `R` at ordinal 1; the client, holding the middle commit's
/// position and the home, finds that commit's deposits over `read_link`
/// alone: the frontier by a galloping probe — `read_link` past it answers
/// `link_value` with a null `link` and no `at` — then a binary search over
/// the ordinals' `at` for the first at or past the position and the first
/// past it, `O(log n)` reads in all; the ispan found is exactly the middle
/// commit's, ordinals 4 through 6, in its declared order.
#[test]
fn a_commits_deposits_in_a_home_are_the_contiguous_ordinals_a_binary_search_over_read_links_at_finds() {
    use std::cell::Cell;

    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let member1 = acked_addr(&op(port, Some(&b.signed), &b.shot()));
    let entry = |k: u32| serde_json::json!({"home": b.set, "from": {"addrs": [b.e]}, "to": {"addrs": []}, "ty": {"addrs": [format!("{}.0.3.6.{k}", b.e)]}});
    let mut member = member1;
    let mut ats = Vec::new();
    for (commit, count) in [2u32, 3, 1].into_iter().enumerate() {
        let links: Vec<Value> = (1..=count).map(|n| entry(10 * commit as u32 + n)).collect();
        let v = op(port, Some(&b.signed), &with_members(&records_less_shot(port, &b, &member), serde_json::json!({"links": links})));
        member = acked_addr(&v);
        ats.push(acked_at(&v));
    }
    assert!(ats[0] < ats[1] && ats[1] < ats[2]);
    // The client's reads, counted: `read_link` at SET's ordinal `k`.
    let reads = Cell::new(0u32);
    let at_of = |k: u32| -> Option<u64> {
        reads.set(reads.get() + 1);
        let v = sole(expect_resp(&op(port, None, &read_link_frame(&format!("{}.0.2.{k}", b.set))), "link_value"));
        if v["link"].is_null() {
            assert!(v["at"].is_null(), "past the frontier: a null link and no at: {v}");
            return None;
        }
        Some(v["at"].as_u64().expect("a link's at"))
    };
    // The frontier: gallop to the first null, then the search between.
    let mut probe = 1u32;
    while at_of(probe).is_some() {
        probe *= 2;
    }
    let (mut lo, mut hi) = (probe / 2, probe);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if at_of(mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let frontier = lo;
    assert_eq!(frontier, 7, "R, then two, three and one deposits");
    let lower_bound = |target: u64, strict: bool| -> u32 {
        let (mut lo, mut hi) = (1u32, frontier + 1);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = at_of(mid).expect("inside the frontier");
            if if strict { at > target } else { at >= target } {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    };
    let (first, past) = (lower_bound(ats[1], false), lower_bound(ats[1], true));
    assert_eq!((first, past), (4, 7), "the middle commit's deposits are SET's ordinals 4 through 6");
    for (i, k) in (first..past).enumerate() {
        let link = read_link(port, None, &format!("{}.0.2.{k}", b.set));
        assert_eq!(slot_span(&link, 2).0, format!("{}.0.3.6.{}", b.e, 11 + i as u32), "in the declared order");
    }
    let log2 = (frontier + 1).next_power_of_two().trailing_zeros();
    assert!(reads.get() <= 5 * log2, "{} reads over a frontier of {frontier}: past 5·⌈log₂⌉", reads.get());
    sd.shutdown();
}

/// THE MEMO AHEAD OF THE ADMISSION (ruling 4): a publication that accepted
/// an original, retried under the same `id` on the same session after its
/// ack, is answered its acknowledgment — the same member, the same position
/// — and never re-judged: its own commit superseded the original it names,
/// which the admission's plan refuses `old_refused` with `superseded` for
/// the same entry sent under a fresh `id` on a shot staged off the member
/// it minted (the shot's own table standing ahead of the plan, a birth
/// shape would answer `base_superseded` first).
#[test]
fn a_retry_of_a_committed_publication_replays_its_ack_ahead_of_the_admission() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let frame = with_members(&b.full(), serde_json::json!({"id": "pub-1"}));
    let first = op(port, Some(&b.signed), &frame);
    let member = acked_addr(&first);
    let before = head_position(port);
    let again = op(port, Some(&b.signed), &frame);
    assert_eq!(again, first, "the committed publication's ack, replayed");
    assert_eq!(head_position(port), before, "a replayed ack commits nothing");
    let fresh_start = image(port, &member, 1, 3)[0].0.clone();
    let staged_off_member = publish_frame(&b.e, Some((&member, 3)), None, &[ispan(&b.e, &fresh_start, 3)]);
    let fresh = op(port, Some(&b.signed), &with_members(&staged_off_member, serde_json::json!({"links": [b.copy_entry()], "id": "pub-2"})));
    assert_deposit_refused(&fresh, "old_refused", 0, Some("superseded"));
    assert_eq!(head_position(port), before);
    assert_eq!(text(port, &member, 1, 3), "abc");
    sd.shutdown();
}

/// THE MEMO UNDER `require_head`: a shot whose own commit moved the head
/// past its base, sent again under the same `id` on the same session, is
/// answered its acknowledgment — the same member, the same position — and is
/// not judged again; the same shot under a fresh `id` is judged, and refused
/// `head_moved` naming the member the first sending minted.
#[test]
fn a_repeat_under_require_head_replays_its_ack_though_its_own_commit_moved_the_head() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let member1 = acked_addr(&op(port, Some(&b.signed), &b.full()));
    let shot = records_less_shot(port, &b, &member1);
    let under = |id: &str| with_members(&shot, serde_json::json!({"require_head": true, "id": id}));
    let first = op(port, Some(&b.signed), &under("next-1"));
    let member2 = acked_addr(&first);
    assert_eq!(member2, format!("{}.2", b.e), "off the head: the trunk's next member");
    let before = head_position(port);
    assert_eq!(op(port, Some(&b.signed), &under("next-1")), first, "the committed publication's ack, replayed");
    assert_head_moved(&op(port, Some(&b.signed), &under("next-2")), &member2, "under a fresh id");
    assert_eq!(op(port, Some(&b.signed), &under("next-1")), first, "and the first id's ack again");
    assert_eq!(head_position(port), before, "one commit");
    assert!(!registered(port, &format!("{member1}.1")), "no daughter");
    sd.shutdown();
}

/// THE FLAG WITH NO BASE: `require_head: true` in a frame naming no `base` is
/// the codec's refusal at either form — `malformed`, the op `unparseable`,
/// the member named — and nothing is committed; the same frames without the
/// flag land. A base at the mint form is the store's own refusal, with the
/// flag as without it.
#[test]
fn require_head_beside_no_base_is_refused_at_the_door_at_either_form() {
    let (_dir, sd, port) = claimed_board();
    let b = deposit_board(port);
    let mint = |shot: &str| {
        let mut v: Value = serde_json::from_str(shot).expect("a frame");
        v.as_object_mut().expect("an object").remove("doc");
        with_members(&v.to_string(), serde_json::json!({"mint": true, "account": CLAIMANT_ACCOUNT}))
    };
    let forms = [(b.shot(), "the document form"), (mint(&publish_frame(&b.e, None, None, &[])), "the mint form")];
    let before = head_position(port);
    for (frame, name) in &forms {
        let v = op_as_written(port, Some(&b.signed), &with_members(frame, serde_json::json!({"require_head": true})));
        let rej = expect_resp(&v, "rejected");
        assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "{name}: {v}");
        assert!(rej["detail"].as_str().is_some_and(|d| d.contains("'require_head'")), "{name}: {v}");
        assert!(rej["site"].get("index").is_none(), "{name}: no entry at fault: {v}");
    }
    let based = mint(&publish_frame(&b.e, Some((&b.e, 0)), None, &[]));
    for flag in [true, false] {
        let v = op(port, Some(&b.signed), &with_members(&based, serde_json::json!({"require_head": flag})));
        assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("base_not_in_chain"), "a base at the mint form, the flag {flag}: {v}");
    }
    assert_eq!(head_position(port), before, "nothing committed");
    for (frame, name) in &forms {
        let v = op(port, Some(&b.signed), &with_members(frame, serde_json::json!({"require_head": false})));
        assert!(acked_addr(&v).ends_with(".1"), "{name}: the flag unset, the first member: {v}");
    }
    sd.shutdown();
}

// ───────── the merge bridge lane, brief A: the daughters a publication supersedes ─────────

/// The board the merge cells stand on (skep #805): the claimant's signed
/// session S and bare session B; the edition `E` holding `E.1` ("abc", from
/// `D1`), the head `E.2` ("def", from `D2`), and the daughter `E.1.1`
/// ("ghi", from `D3`, shot off `E.1` after the head had moved); `D4`
/// ("jkl"), the draft the merged version is published from; `SET`, a second
/// published edition.
struct MergeBoard {
    signed: String,
    bare: String,
    e: String,
    e1: String,
    e2: String,
    e11: String,
    d4: String,
    set: String,
}

fn merge_board(port: u16) -> MergeBoard {
    let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
    let bare = open_session(port, CLAIMANT_PRINCIPAL);
    let e = edition(port, &signed);
    let text_ispan = |d: &str| ispan(d, &format!("{d}.0.1.1"), 3);
    let d1 = draft_with(port, &bare, "abc");
    let e1 = acked_addr(&op(port, Some(&signed), &publish_frame(&e, None, Some(&d1), &[text_ispan(&d1)])));
    assert_eq!(e1, format!("{e}.1"));
    let d2 = draft_with(port, &bare, "def");
    let e2 = acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&e1, 3)), Some(&d2), &[text_ispan(&d2)])));
    assert_eq!(e2, format!("{e}.2"), "the head");
    let d3 = draft_with(port, &bare, "ghi");
    let e11 = acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&e1, 3)), Some(&d3), &[text_ispan(&d3)])));
    assert_eq!(e11, format!("{e}.1.1"), "the daughter: the base the trunk moved past");
    let d4 = draft_with(port, &bare, "jkl");
    let set = edition(port, &signed);
    MergeBoard { signed, bare, e, e1, e2, e11, d4, set }
}

impl MergeBoard {
    /// The merged version's shot: off the head `E.2`, the words of `D4`.
    fn shot(&self) -> String {
        publish_frame(&self.e, Some((&self.e2, 3)), Some(&self.d4), &[ispan(&self.d4, &format!("{}.0.1.1", self.d4), 3)])
    }

    /// The shot naming `daughters` superseded.
    fn merge(&self, daughters: &[&str]) -> String {
        with_members(&self.shot(), serde_json::json!({"supersede": daughters}))
    }

    /// A second daughter of `E.1`, `E.1.2`, holding `text` from a fresh draft.
    fn second_daughter(&self, port: u16, text: &str) -> String {
        let d = draft_with(port, &self.bare, text);
        let e12 = acked_addr(&op(port, Some(&self.signed), &publish_frame(&self.e, Some((&self.e1, 3)), Some(&d), &[ispan(&d, &format!("{d}.0.1.1"), 3)])));
        assert_eq!(e12, format!("{}.1.2", self.e));
        e12
    }
}

/// The rows `in_claims{y, view: active}` answers as `token`, each
/// `(claim, new, home)`.
fn claim_rows(port: u16, token: Option<&str>, y: &str) -> Vec<(String, String, String)> {
    let v = op(port, token, &format!(r#"{{"op":"in_claims","view":"active","y":"{y}"}}"#));
    expect_resp(&v, "claims")["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| {
            (
                c["claim"].as_str().expect("claim").to_string(),
                c["new"].as_str().expect("new").to_string(),
                c["home"].as_str().expect("home").to_string(),
            )
        })
        .collect()
}

/// THE CLAIM RIDES THE SHOT (the merge bridge lane, brief A; skep #805): a
/// publication off the head naming the daughter `E.1.1` lands the member
/// `E.3` and, in ONE commit (one feed entry), the supersession claim in
/// `E`'s own link subspace — typed the supersedes class, `from` the daughter,
/// `to` the member the commit minted — which `in_claims{y: E.1.1, view:
/// active}` answers to every class with `new` the member and `home` the
/// edition (before the shot the daughter had no claim; a version member is a
/// key of the claim index), `out_claims{x: E.3}` answers from the member's
/// side, the base is named by no claim, and the feed row names the member,
/// the draft, then the edition — the claim's home.
#[test]
fn a_publication_naming_a_daughter_lands_the_member_and_its_claim_in_one_commit() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    assert!(claim_rows(port, None, &b.e11).is_empty(), "no claim names the daughter yet");
    let before = head_position(port);
    let member = acked_addr(&op(port, Some(&b.signed), &b.merge(&[&b.e11])));
    assert_eq!(member, format!("{}.3", b.e), "the trunk's next member");
    assert_eq!(text(port, &member, 1, 3), "jkl");
    let entries = changes_since(port, Some(&b.signed), before);
    assert_eq!(entries.len(), 1, "one commit: {entries:?}");
    let claim = format!("{}.0.2.1", b.e);
    let link = read_link(port, None, &claim);
    assert_eq!(slot_span(&link, 0).0, b.e11, "`from` the daughter: {link}");
    assert_eq!(slot_span(&link, 1).0, member, "`to` the member this commit minted: {link}");
    assert_eq!(slot_span(&link, 2).0, T_SUPERSEDES, "the supersedes class: {link}");
    let row = (claim.clone(), member.clone(), b.e.clone());
    assert_eq!(claim_rows(port, None, &b.e11), vec![row.clone()], "the guest reads the claim at the daughter");
    assert_eq!(claim_rows(port, Some(&b.bare), &b.e11), vec![row], "and so does the owner");
    assert_eq!(claims_out(port, None, &member, "active"), vec![claim.clone()], "and from the member's side");
    assert!(claim_rows(port, None, &b.e2).is_empty(), "the base is named by no claim");
    assert_eq!(entries[0]["docs"], serde_json::json!([member, b.d4, b.e]), "the member, the draft, then the claim's home: {}", entries[0]);
    assert!(entries[0]["attest"].is_object(), "{}", entries[0]);
    sd.shutdown();
}

/// TWO DAUGHTERS: two claims, at consecutive ordinals of `E`'s link subspace
/// in the request's declared order — `E.1.2` named first, then `E.1.1` —
/// each daughter answering its own, the member answering both.
#[test]
fn two_daughters_land_two_claims_in_the_declared_order() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let e12 = b.second_daughter(port, "mno");
    let member = acked_addr(&op(port, Some(&b.signed), &b.merge(&[&e12, &b.e11])));
    assert_eq!(member, format!("{}.3", b.e));
    let (first, second) = (format!("{}.0.2.1", b.e), format!("{}.0.2.2", b.e));
    assert_eq!(slot_span(&read_link(port, None, &first), 0).0, e12, "the first entry's claim first");
    assert_eq!(slot_span(&read_link(port, None, &second), 0).0, b.e11, "the second's second");
    assert_eq!(claim_rows(port, None, &e12), vec![(first, member.clone(), b.e.clone())]);
    assert_eq!(claim_rows(port, None, &b.e11), vec![(second, member.clone(), b.e.clone())]);
    assert_eq!(claims_out(port, None, &member, "active").len(), 2, "the member took both in");
    sd.shutdown();
}

/// A DAUGHTER ALREADY CLAIMED by the caller is SKIPPED, never refused: once
/// `E.3` took `E.1.1` in, a publication off `E.3` naming `E.1.1` again lands
/// `E.4` with no second claim — the signer that reads the skip as the board
/// does (through `in_claims` at the daughter) signs no group for it, and the
/// feed row names no home for the entry — while the same request signed
/// over the skipped entry's group is refused `attestation_invalid:signature`,
/// nothing committed.
#[test]
fn a_daughter_already_claimed_by_the_caller_is_skipped_and_the_publication_lands() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let e3 = acked_addr(&op(port, Some(&b.signed), &b.merge(&[&b.e11])));
    let claim = format!("{}.0.2.1", b.e);
    let d5 = draft_with(port, &b.bare, "pqr");
    let again = with_members(
        &publish_frame(&b.e, Some((&e3, 3)), Some(&d5), &[ispan(&d5, &format!("{d5}.0.1.1"), 3)]),
        serde_json::json!({"supersede": [b.e11]}),
    );
    let before = head_position(port);
    // Signed over the skipped entry's group: refused for its signature.
    let v = op_unskipped(port, &b.signed, &again);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("credential_refused"), Some("attestation_invalid:signature")), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    // Signed as the board reads the skip: landed, one claim still, no home
    // named for the entry.
    let e4 = acked_addr(&op(port, Some(&b.signed), &again));
    assert_eq!(e4, format!("{}.4", b.e));
    assert_eq!(claim_rows(port, None, &b.e11), vec![(claim, e3, b.e.clone())], "the one claim, the first publication's");
    assert!(read_link(port, None, &format!("{}.0.2.2", b.e)).is_null(), "no second claim in E");
    let owners = changes_since(port, Some(&b.signed), before);
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0]["docs"], serde_json::json!([e4, d5]), "the skipped entry names no home: {}", owners[0]);
    sd.shutdown();
}

/// THE REFUSALS over the wire, each `supersede_refused`, permanent,
/// `site.index` the entry and `detail` the cause, nothing committed: the
/// trunk itself, another edition and a member never minted `not_member`;
/// the shot's base `base`; a repeat `duplicate` at the second; every entry
/// at the mint form `not_member`; and `claim: true` beside a daughter where
/// a member stands is the claim's own refusal, `claim_refused`, ahead of the
/// plan — the two never land together.
#[test]
fn each_refused_daughter_names_its_entry_and_commits_nothing() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let before = head_position(port);
    let cells: Vec<(Vec<String>, u64, &str)> = vec![
        (vec![b.e.clone()], 0, "not_member"),
        (vec![b.set.clone()], 0, "not_member"),
        (vec![format!("{}.9", b.e)], 0, "not_member"),
        (vec![b.e11.clone(), b.e2.clone()], 1, "base"),
        (vec![b.e11.clone(), b.e11.clone()], 1, "duplicate"),
    ];
    for (daughters, index, detail) in cells {
        let refs: Vec<&str> = daughters.iter().map(String::as_str).collect();
        let v = op(port, Some(&b.signed), &b.merge(&refs));
        assert_deposit_refused(&v, "supersede_refused", index, Some(detail));
        assert_eq!(head_position(port), before, "{detail}: nothing committed");
    }
    // The mint form has no chain before the commit (the draft it is shot
    // from is minted first, so the baseline is read after it).
    let d = draft_with(port, &b.bare, "stu");
    let before = head_position(port);
    let mint = format!(
        r#"{{"op":"publish","account":"{CLAIMANT_ACCOUNT}","mint":true,"draft":"{d}","ispans":[{}],"supersede":["{}"]}}"#,
        ispan(&d, &format!("{d}.0.1.1"), 3),
        b.e11
    );
    assert_deposit_refused(&op(port, Some(&b.signed), &mint), "supersede_refused", 0, Some("not_member"));
    assert_eq!(head_position(port), before);
    // The edition claim beside a daughter: a member stands, so the claim's
    // own refusal speaks first.
    let both = with_members(&b.shot(), serde_json::json!({"claim": true, "supersede": [b.e11]}));
    let v = op(port, Some(&b.signed), &both);
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("claim_refused"), Some("member_stands")), "{v}");
    assert_eq!(head_position(port), before);
    assert!(claim_rows(port, None, &b.e11).is_empty(), "no claim landed");
    sd.shutdown();
}

/// THE SIGNED BODY: the claim's group is IN the preimage — the shot alone's
/// signature, moved onto the frame naming a daughter, is refused
/// `attestation_invalid:signature`, nothing committed (a body carrying a
/// skipped entry's group is the skip cell's).
#[test]
fn a_body_missing_the_claims_group_is_refused_for_its_signature() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let before = head_position(port);
    let signed_shot: Value = serde_json::from_str(&attach_attest(port, &b.signed, &b.shot())).expect("a frame");
    let mut frame: Value = serde_json::from_str(&b.merge(&[&b.e11])).expect("a frame");
    frame["attest"] = signed_shot["attest"].clone();
    let v = op_as_written(port, Some(&b.signed), &frame.to_string());
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("credential_refused"), Some("attestation_invalid:signature")), "{v}");
    assert_eq!(head_position(port), before, "nothing committed");
    assert!(claim_rows(port, None, &b.e11).is_empty());
    sd.shutdown();
}

/// THE RACE (skep #806): a merged version signed off the head `E.2`, sent
/// after another shot moved the head to `E.3`, would land as the BASE's
/// DAUGHTER `E.2.1` (the shot's own rule) with a claim naming that side
/// version for good — so it is refused whole, `supersede_refused`,
/// permanent, `detail` `head_moved`, `site.index` 0 and `site.addr` the
/// head `E.3`, nothing committed and no claim at the daughter. The refusal
/// is the plan's, which the daemon composes the signed body with, so it
/// speaks AHEAD OF THE SIGNATURE CHECK: the merge frame carrying the shot
/// alone's signature, which no merge body verifies against, is answered
/// the same and never `attestation_invalid:signature`. The same shot with
/// no `supersede` then lands as the base's daughter `E.2.1` — the address
/// the refused requests never minted.
#[test]
fn a_head_moved_under_a_shot_naming_a_daughter_is_refused_ahead_of_the_signature() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let signed_merge = attach_attest(port, &b.signed, &b.merge(&[&b.e11]));
    assert!(signed_merge.contains("\"attest\""), "signed before the head moves");
    let signed_shot: Value = serde_json::from_str(&attach_attest(port, &b.signed, &b.shot())).expect("a frame");
    let mut missigned: Value = serde_json::from_str(&b.merge(&[&b.e11])).expect("a frame");
    missigned["attest"] = signed_shot["attest"].clone();
    // The head moves: another shot off E.2, from another draft.
    let d5 = draft_with(port, &b.bare, "vwx");
    let e3 = acked_addr(&op(port, Some(&b.signed), &publish_frame(&b.e, Some((&b.e2, 3)), Some(&d5), &[ispan(&d5, &format!("{d5}.0.1.1"), 3)])));
    assert_eq!(e3, format!("{}.3", b.e));
    let before = head_position(port);
    for (frame, name) in [(signed_merge, "signed over the merge"), (missigned.to_string(), "carrying the shot alone's signature")] {
        let v = op_as_written(port, Some(&b.signed), &frame);
        let rej = expect_resp(&v, "rejected");
        assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("supersede_refused"), Some("head_moved")), "{name}: {v}");
        assert_eq!(rej["disposition"].as_str(), Some("permanent"), "{name}: {v}");
        assert_eq!(rej["site"], serde_json::json!({"addr": e3, "index": 0}), "{name}: the first entry and the head: {v}");
        assert_eq!(head_position(port), before, "{name}: nothing committed");
    }
    assert!(claim_rows(port, None, &b.e11).is_empty(), "no claim names the daughter");
    let landed = acked_addr(&op(port, Some(&b.signed), &b.shot()));
    assert_eq!(landed, format!("{}.2.1", b.e), "the shot alone: the base's daughter, never minted before");
    assert!(claim_rows(port, None, &b.e11).is_empty(), "and it carries no claim");
    sd.shutdown();
}

/// THE TRUNK'S NEXT MEMBER OR NOTHING, AHEAD OF THE SIGNATURE: a shot with
/// no deposit under `require_head`, signed off the head `E.2` and sent after
/// another shot moved the head to `E.3`, is refused `head_moved` naming
/// `E.3`, nothing committed. The refusal is the plan's, so it speaks ahead
/// of the signature check: the frame carrying another shot's signature is
/// answered the same, where without the flag it is
/// `attestation_invalid:signature`. The flag is outside the signed body, so
/// the frame signed with it lands with it left out, as the base's daughter
/// `E.2.1`. Its draft's words are then published, so sent again it meets the
/// twin fence, which stands ahead of the plan, with the flag as without it.
#[test]
fn a_base_the_trunk_moved_past_is_refused_ahead_of_the_signature_under_require_head() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    let asked = with_members(&b.shot(), serde_json::json!({"require_head": true}));
    let signed = attach_attest(port, &b.signed, &asked);
    assert!(signed.contains("\"attest\""), "signed before the head moves");
    // The head moves: another shot off E.2, from another draft, whose
    // signature no body of the first shot verifies against.
    let d5 = draft_with(port, &b.bare, "vwx");
    let mover = attach_attest(port, &b.signed, &publish_frame(&b.e, Some((&b.e2, 3)), Some(&d5), &[ispan(&d5, &format!("{d5}.0.1.1"), 3)]));
    let e3 = acked_addr(&op_as_written(port, Some(&b.signed), &mover));
    assert_eq!(e3, format!("{}.3", b.e));
    let anothers: Value = serde_json::from_str(&mover).expect("a frame");
    let missigned = |frame: &str| with_members(frame, serde_json::json!({"attest": anothers["attest"]}));
    let without = |frame: &str| {
        let mut v: Value = serde_json::from_str(frame).expect("a frame");
        v.as_object_mut().expect("an object").remove("require_head").expect("the flag");
        v.to_string()
    };
    let before = head_position(port);
    assert_head_moved(&op_as_written(port, Some(&b.signed), &signed), &e3, "rightly signed");
    assert_head_moved(&op_as_written(port, Some(&b.signed), &missigned(&asked)), &e3, "carrying another shot's signature");
    let v = op_as_written(port, Some(&b.signed), &missigned(&b.shot()));
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["detail"].as_str()), (Some("credential_refused"), Some("attestation_invalid:signature")), "without the flag the signature is judged: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    let landed = acked_addr(&op_as_written(port, Some(&b.signed), &without(&signed)));
    assert_eq!(landed, format!("{}.2.1", b.e), "the flag left out, the same signature: the base's daughter");
    let before = head_position(port);
    for (frame, name) in [(signed.clone(), "with the flag"), (without(&signed), "without it")] {
        let v = op_as_written(port, Some(&b.signed), &frame);
        assert_eq!(expect_resp(&v, "rejected")["code"].as_str(), Some("already_published"), "{name}, its draft's words published: {v}");
    }
    assert_eq!(head_position(port), before, "nothing committed");
    sd.shutdown();
}

/// BESIDE A COPY, A RETRACTION AND A READ-WITH in one publication every
/// deposit lands, in the documented order inside `E`'s home — the copy, the
/// retraction, then the supersession claim — the read-with in `SET`; and
/// the row names every home: the member, the draft, then `E` and `SET` in
/// address order. (The edition claim never lands beside a daughter: it is a
/// first version's, and a daughter exists only once a member stands — the
/// refusal cell above.)
#[test]
fn beside_a_copy_a_retraction_and_a_read_with_every_deposit_lands_in_the_documented_order() {
    let (_dir, sd, port) = claimed_board();
    let b = merge_board(port);
    // A link R in E, to retract through the publication.
    let r = acked_addr(&op(port, Some(&b.signed), &link_frame(&b.e, &addrs_slot(&[&b.e]), &addrs_slot(&[]), &ghost_ty(&b.e, 1))));
    assert_eq!(r, format!("{}.0.2.1", b.e));
    let copy = serde_json::json!({"home": b.e, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": [format!("{}.0.3.6.2", b.e)]}});
    let frame = with_members(&b.shot(), serde_json::json!({"links": [copy], "retract": [r], "read_with": [b.set], "supersede": [b.e11]}));
    let before = head_position(port);
    let member = acked_addr(&op(port, Some(&b.signed), &frame));
    assert_eq!(member, format!("{}.3", b.e));
    let (copy, retraction, claim) = (format!("{}.0.2.2", b.e), format!("{}.0.2.3", b.e), format!("{}.0.2.4", b.e));
    assert_eq!(slot_span(&read_link(port, None, &copy), 2).0, format!("{}.0.3.6.2", b.e), "the copy first");
    let retraction_link = read_link(port, None, &retraction);
    assert_eq!(slot_span(&retraction_link, 2).0, T_RETRACTION, "{retraction_link}");
    assert_eq!(slot_span(&retraction_link, 1).0, r, "the retraction of R second: {retraction_link}");
    let claim_link = read_link(port, None, &claim);
    assert_eq!(slot_span(&claim_link, 2).0, T_SUPERSEDES, "{claim_link}");
    assert_eq!((slot_span(&claim_link, 0).0, slot_span(&claim_link, 1).0), (b.e11.clone(), member.clone()), "the claim last: {claim_link}");
    assert_eq!(slot_span(&read_link(port, None, &format!("{}.0.2.1", b.set)), 2).0, T_READ_WITH, "the read-with in SET");
    assert_eq!(claim_rows(port, None, &b.e11), vec![(claim, member.clone(), b.e.clone())]);
    let active = find_links_ftt_home(port, None, &b.e);
    assert!(!active.contains(&r), "R is retracted: {active:?}");
    let entries = changes_since(port, Some(&b.signed), before);
    assert_eq!(entries.len(), 1, "one commit: {entries:?}");
    let mut others = vec![b.e.clone(), b.set.clone()];
    others.sort_by_key(|a| a.split('.').map(|c| c.parse::<u64>().unwrap()).collect::<Vec<_>>());
    let mut want = vec![member, b.d4.clone()];
    want.extend(others);
    assert_eq!(entries[0]["docs"], serde_json::json!(want), "{}", entries[0]);
    sd.shutdown();
}

// ── the shot that names its change ─────────────────────────────────────────

/// A second edition of the claimant's whose first member arranges `count`
/// ispans, none I-adjacent to the next: the edition's own words at every
/// second address, placed by a birth shot. Answers the edition and the
/// member.
fn fragmented_edition(port: u16, signed: &str, count: u64) -> (String, String) {
    let e = common::edition_with(port, signed, &"x".repeat(2 * count as usize + 2));
    let ispans: Vec<String> = (1..=count).map(|k| ispan(&e, &format!("{e}.0.1.{}", 2 * k), 1)).collect();
    let first = acked_addr(&op(port, Some(signed), &publish_frame(&e, None, None, &ispans)));
    assert_eq!(first, format!("{e}.1"));
    (e, first)
}

/// The shot terms `doc_metadata` serves for `member`: `placed`, whether
/// `stretches` is null, and `chain_depth`.
fn served_terms(port: u16, member: &str) -> (Option<String>, bool, Option<u64>) {
    let v = doc_entry(port, None, member);
    (v["placed"].as_str().map(str::to_string), v["stretches"].is_null(), v["chain_depth"].as_u64())
}

/// A BIRTH AND A WHOLE ARRANGEMENT WITH ITS BASE TAKE THE STORE'S ISPAN CAP.
/// A shot's `ispans` is parsed to the store's own number for what one request
/// places, with a stretch list or without: a birth version of 65,535 ispans —
/// sixteen times what one wire list holds — is admitted, and so is a shot
/// that names that member as its base and sends its whole arrangement of
/// 65,536 ispans, the store's number exactly, carrying no `stretches` (a board
/// that refused a based shot with no list would refuse it; one that held
/// `ispans` to the wire's list refuses both `malformed`). That frame is well
/// inside the 8 MiB one request's body carries. Each member serves no
/// stretch list and stands at depth 0. One ispan past the store's number is
/// refused `malformed` with the count, the frame unparsed and nothing
/// committed: never split.
#[test]
fn a_birth_and_a_whole_arrangement_with_its_base_take_the_stores_ispan_cap() {
    let (_dir, sd, port, signed) = claimant_signed();
    let count = 65_535u64;
    let (e, first) = fragmented_edition(port, &signed, count);
    assert_eq!(content_extent(port, None, &first), count);
    assert_eq!(served_terms(port, &first), (Some("65535".into()), true, Some(0)), "the birth: its whole arrangement, no list");
    // The whole form with its base: every ispan of the base again, and one
    // word more — the store's number of ispans exactly.
    let mut ispans: Vec<String> = (1..=count).map(|k| ispan(&e, &format!("{e}.0.1.{}", 2 * k), 1)).collect();
    ispans.push(ispan(&e, &format!("{e}.0.1.1"), 1));
    assert_eq!(ispans.len(), 65_536);
    let whole = publish_frame(&e, Some((&first, count)), None, &ispans);
    assert!(whole.len() < 8 * 1024 * 1024, "the whole form at the store's number fits one request's body: {} bytes", whole.len());
    // The signer is handed the copied words, each an `x`: the edition's own
    // address now floats to a head of 65,535 ispans, more than one image
    // answer carries.
    let words: Vec<&[u8]> = vec![&b"x"[..]; count as usize + 1];
    let second = acked_addr(&op_with_publish_values(port, &signed, &whole, &words));
    assert_eq!(second, format!("{e}.2"));
    assert_eq!(content_extent(port, None, &second), count + 1);
    assert_eq!(served_terms(port, &second), (Some("65536".into()), true, Some(0)), "the whole form with its base: no list, depth 0");
    assert_eq!(doc_entry(port, None, &second)["shot_base"].as_str(), Some(first.as_str()));
    assert_eq!(
        image(port, &second, count - 1, 3),
        vec![
            (format!("{e}.0.1.{}", 2 * (count - 1)), "1".to_string()),
            (format!("{e}.0.1.{}", 2 * count), "1".to_string()),
            (format!("{e}.0.1.1"), "1".to_string()),
        ]
    );
    // One ispan past the store's number: the parse's refusal, with the count.
    let before = head_position(port);
    let over: Vec<String> = vec![ispan(&e, &format!("{e}.0.1.2"), 1); 65_537];
    let v = op_as_written(port, Some(&signed), &publish_frame(&e, Some((&second, count + 1)), None, &over));
    let rej = expect_resp(&v, "rejected");
    assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "{v}");
    assert!(rej["detail"].as_str().is_some_and(|d| d.contains("array has 65537 ispans, past the 65536-ispan cap on what one frame places")), "refused with the count: {v}");
    assert_eq!(head_position(port), before, "nothing committed");
    sd.shutdown();
}

/// A STRETCH LIST IS HELD BY THE REQUEST'S OWN ARITHMETIC, BEFORE ANY READ,
/// and each cap in its unit. Over a base of five positions: entries not
/// ascending, entries that overlap, a start at position 0, a start past
/// `base_extent + 1`, a reach past `base_extent`, counts short of the ispans
/// and counts past them are each refused `malformed`, the frame unparsed,
/// `site.index` the entry at fault; a list beside no base, and the empty
/// list, refused the same naming no entry; and a list of 4,097 entries
/// refused with its count before an entry is read. Each is refused the same
/// where its base and its ispans name documents that do not exist — no
/// registration is asked first — and none commits anything. A list at the
/// boundary — touching entries, a placement past the base's last position —
/// is admitted and lands.
#[test]
fn a_stretch_list_is_held_by_request_arithmetic_before_any_read_and_each_cap_in_its_unit() {
    let (_dir, sd, port, signed) = claimant_signed();
    let e = common::edition_with(port, &signed, "abcde");
    let first = acked_addr(&op(port, Some(&signed), &publish_frame(&e, Some((&e, 5)), None, &[ispan(&e, &format!("{e}.0.1.1"), 5)])));
    let word = |ordinal: u64| ispan(&e, &format!("{e}.0.1.{ordinal}"), 1);
    let stretch = |start: u64, width: u64, count: u64| format!(r#"{{"start":"{start}","width":"{width}","count":"{count}"}}"#);
    // A frame naming `stretches` over `base`, the list as written.
    let frame = |base: &str, stretches: &str, ispans: &[String]| {
        format!(r#"{{"op":"publish","doc":"{e}","base":"{base}","base_extent":"5","stretches":{stretches},"ispans":[{}]}}"#, ispans.join(","))
    };
    let nowhere = "1.0.1.0.4242.1";
    let ghost = [ispan("1.0.1.0.4243", "1.0.1.0.4243.0.1.1", 1)];
    let before = head_position(port);
    let cases: Vec<(&str, String, usize, Option<u64>, &str)> = vec![
        ("not ascending", format!("[{},{}]", stretch(4, 1, 1), stretch(2, 1, 0)), 1, Some(1), "ascending and apart"),
        ("overlapping", format!("[{},{}]", stretch(2, 3, 1), stretch(4, 1, 0)), 1, Some(1), "ascending and apart"),
        ("a start at position 0", format!("[{}]", stretch(0, 0, 1)), 1, Some(0), "starts at position 0"),
        ("a start past the extent's last boundary", format!("[{}]", stretch(7, 0, 1)), 1, Some(0), "starts past 'base_extent' + 1"),
        ("a reach past the extent", format!("[{}]", stretch(5, 2, 1)), 1, Some(0), "replaces positions past 'base_extent'"),
        ("counts short of the ispans", format!("[{},{}]", stretch(2, 1, 1), stretch(4, 1, 0)), 2, Some(1), "do not sum to the 2 ispans"),
        ("counts past the ispans", format!("[{}]", stretch(2, 1, 2)), 1, Some(0), "do not sum to the 1 ispans"),
        ("the empty list", "[]".to_string(), 1, None, "names no stretch"),
    ];
    for (what, stretches, ispans, index, says) in &cases {
        for (base, placed) in [(first.as_str(), vec![word(1); *ispans]), (nowhere, vec![ghost[0].clone(); *ispans])] {
            let v = op_as_written(port, Some(&signed), &frame(base, stretches, &placed));
            let rej = expect_resp(&v, "rejected");
            assert_eq!((rej["code"].as_str(), rej["op"].as_str()), (Some("malformed"), Some("unparseable")), "{what} over {base}: {v}");
            assert!(rej["detail"].as_str().is_some_and(|d| d.contains("field 'stretches'") && d.contains(says)), "{what} over {base}: {v}");
            assert_eq!(rej["site"]["index"].as_u64(), *index, "{what} over {base}: the entry at fault: {v}");
        }
    }
    // Beside no base.
    let v = op_as_written(port, Some(&signed), &format!(r#"{{"op":"publish","doc":"{e}","stretches":[{}],"ispans":[{}]}}"#, stretch(1, 0, 1), word(1)));
    let rej = expect_resp(&v, "rejected");
    assert!(rej["code"] == "malformed" && rej["detail"].as_str().is_some_and(|d| d.contains("carried without 'base'")), "{v}");
    // One wire list: 4,097 entries, refused with the count.
    let many: Vec<String> = (0..4_097).map(|_| stretch(1, 0, 0)).collect();
    let v = op_as_written(port, Some(&signed), &frame(&first, &format!("[{}]", many.join(",")), &[]));
    let rej = expect_resp(&v, "rejected");
    assert!(rej["code"] == "malformed" && rej["detail"].as_str().is_some_and(|d| d.contains("array has 4097 elements, past the 4096-element wire cap")), "{v}");
    assert_eq!(head_position(port), before, "no refusal committed anything");
    // The boundary: two entries that touch, and a placement past the base's
    // last position.
    let touching = format!("[{},{},{}]", stretch(2, 1, 1), stretch(3, 0, 1), stretch(6, 0, 1));
    let second = acked_addr(&op(port, Some(&signed), &frame(&first, &touching, &[word(5), word(4), word(1)])));
    assert_eq!(second, format!("{e}.2"));
    assert_eq!(text(port, &second, 1, 7), "aedcdea", "position 2 replaced, a word placed before 3, a word past the fifth");
    sd.shutdown();
}
