use super::*;

/// Leaf strictness: the dotted-decimal grammar admits exactly nonempty
/// runs of digits joined by single dots. Magnitude is unbounded in kind
/// — the carrier is a `BigUint` and a beyond-u64 component round-trips —
/// with only the wire ENCODING capped (see
/// [`tumbler_digit_and_depth_caps_admit_their_maximum`]).
#[test]
fn only_dot_joined_digit_runs_parse_as_tumblers() {
    let ok = p_tum(&Value::String("1.0.1".into())).map(|t| t.to_string());
    assert_eq!(ok.expect("'1.0.1' parses"), "1.0.1");
    // Beyond u64: parses through the BigUint path and renders back.
    let big = "18446744073709551616"; // 2^64
    let t = p_tum(&Value::String(big.into())).expect("a beyond-u64 component parses");
    assert_eq!(t.to_string(), big);
    for bad in ["", ".", "1..2", "1.", ".1", "1.-2", "1.+2", "1.a", "1 .2"] {
        assert!(p_tum(&Value::String(bad.into())).is_err(), "'{bad}' must not parse");
    }
}

/// A refusal names the offending text without copying it: the echoed
/// value is wire-supplied and bounded only by the request body, and it
/// is copied again by every field, element and region wrapper on the way
/// out, so an unbounded echo makes a malformed frame cost a multiple of
/// itself. The multi-byte case is the load-bearing one — the cut is on a
/// character boundary, and a byte-index slice would panic here.
#[test]
fn a_refusal_names_the_offending_text_without_copying_it() {
    let long = "é".repeat(4096); // not digits, and not ASCII
    let e = p_tum(&Value::String(long.clone())).expect_err("not a dotted decimal");
    assert!(e.0.len() < 300, "the refusal is bounded, not a copy of the input: {}", e.0.len());
    assert!(e.0.contains("ééé"), "and still shows what it refused: {e}");
    assert!(e.0.contains(&long.len().to_string()), "naming the length it elided: {e}");
    // Short values are shown whole, so ordinary diagnostics are intact.
    let e = p_tum(&Value::String("1.a".into())).expect_err("not a decimal natural");
    assert!(e.0.contains("'a'"), "a short value is named in full: {e}");
}

/// Both ends of both tumbler wire caps. A component's digit run and a
/// tumbler's depth each multiply against the whole link store on the
/// query path — M8 clones both operands' endpoints per overlap test —
/// so each is capped at the encoding, and each cap is checked at the
/// value it admits as well as the one past it: a `>` that became a `>=`
/// would refuse a tumbler the substrate can legitimately carry.
#[test]
fn tumbler_digit_and_depth_caps_admit_their_maximum() {
    let tum = |s: String| p_tum(&Value::String(s));
    // Magnitude: the longest admitted digit run parses and renders back
    // whole; one digit more is refused with the count named.
    let at_cap = "9".repeat(MAX_NAT_DIGITS);
    let t = tum(at_cap.clone()).expect("a component at the digit cap parses");
    assert_eq!(t.to_string(), at_cap, "and survives the round trip");
    let over = "9".repeat(MAX_NAT_DIGITS + 1);
    let e = tum(over).expect_err("one digit past the cap must not parse");
    assert!(e.0.contains("digit"), "the refusal names the digit cap: {e}");
    // The cap is per COMPONENT, so a tumbler of admitted components is
    // admitted whatever its total length.
    assert!(tum(format!("{at_cap}.{at_cap}")).is_ok(), "the cap is per component");

    // Depth: the same treatment on the other axis.
    let deep = vec!["1"; MAX_TUMBLER_COMPONENTS].join(".");
    assert_eq!(
        tum(deep).expect("a tumbler at the depth cap parses").len(),
        MAX_TUMBLER_COMPONENTS
    );
    let deeper = vec!["1"; MAX_TUMBLER_COMPONENTS + 1].join(".");
    let e = tum(deeper).expect_err("one component past the cap must not parse");
    assert!(e.0.contains("component"), "the refusal names the depth cap: {e}");
}

/// The digit cap is a DECIMAL NATURAL's, not a tumbler component's alone: a
/// natural field — a `delete`'s `width`, a V-position's `ordinal`, a shot
/// ispan's `width`, a `base_extent` — is parsed through the same
/// [`p_nat_str`], so it meets [`MAX_NAT_DIGITS`] at both ends, and the
/// refusal names a natural, never a component the field is not. What
/// [`JsonCodec::marshal_request`]'s precondition names per decimal natural is
/// this, at the frame.
#[test]
fn a_natural_field_meets_the_digit_cap_at_both_ends() {
    let at_cap = "9".repeat(MAX_NAT_DIGITS);
    let n = p_nat(&Value::String(at_cap.clone())).expect("a natural at the digit cap parses");
    assert_eq!(n.to_string(), at_cap, "and survives whole");
    let e = p_nat(&Value::String("9".repeat(MAX_NAT_DIGITS + 1)))
        .expect_err("one digit past the cap must not parse");
    assert!(e.0.contains("natural has") && e.0.contains("digit wire cap"), "{e}");
    let frame = |width: &str| {
        format!(
            r#"{{"op":"delete","doc":"1.0.1.0.1","p":{{"subspace":"1","ordinal":"1"}},"width":"{width}","as_of":7}}"#
        )
    };
    assert!(parse_request(frame(&at_cap).as_bytes()).is_ok(), "a width at the cap is a frame");
    // `Request` derives no Debug upstream, so unwrap the failure by hand.
    let e = match parse_request(frame(&"9".repeat(MAX_NAT_DIGITS + 1)).as_bytes()) {
        Err(e) => e,
        Ok(_) => panic!("a width one digit past the cap must not parse"),
    };
    assert!(e.0.contains("field 'width'") && e.0.contains("digit wire cap"), "{e}");
}

/// [`wire_address`] is BOTH steps that make a wire address: the capped
/// tumbler parse and M1's T4 refinement. Composing them once is the
/// point, so this pins that each step is present and that neither face
/// of the door can lose one — a caller that re-composed them itself
/// could keep the caps and drop T4, which admits an address no address
/// arithmetic in the system is defined on.
#[test]
fn the_address_door_is_the_capped_parse_and_the_t4_refinement_together() {
    assert_eq!(
        wire_address("1.0.1.0.1").expect("a T4-valid address").to_string(),
        "1.0.1.0.1"
    );
    // The T4 half: a tumbler `wire_tumbler` admits and `validate` does not.
    let not_t4 = "1.0.0.3";
    assert!(wire_tumbler(not_t4).is_ok(), "the tumbler half admits it");
    let e = wire_address(not_t4).expect_err("the T4 half refuses it");
    assert!(e.contains("T4-valid"), "the refusal names the clause: {e}");
    // The CAP half, on both axes, so neither is lost to the refinement.
    for over in
        ["9".repeat(MAX_NAT_DIGITS + 1), vec!["1"; MAX_TUMBLER_COMPONENTS + 1].join(".")]
    {
        let e = wire_address(&over).expect_err("past a wire cap");
        assert!(e.contains("wire cap"), "the refusal names the cap: {e}");
    }
    // The frame's face answers alike, being that door over a JSON string.
    assert!(p_addr(&Value::String(not_t4.into())).is_err());
    assert!(p_addr(&Value::Number(1.into())).is_err(), "and a non-string is refused");
}

/// Both ends of the id cap. The id is the one frame field this daemon
/// never interprets and M10 nonetheless RETAINS — the idempotency memo
/// is keyed by it — so its length is the second factor in a retention
/// bill nothing downstream bounds. The at-cap case is load-bearing: a
/// `>` that became a `>=` would refuse a key a client legitimately sent.
#[test]
fn the_idempotency_id_meets_its_cap_at_both_ends() {
    let frame = |id: &str| format!(r#"{{"op":"fork","id":"{id}"}}"#).into_bytes();
    let at_cap = "k".repeat(MAX_REQ_ID_BYTES);
    let req = parse_request(&frame(&at_cap)).expect("an id at the cap parses");
    assert_eq!(req.id.map(|ReqId(b)| b.len()), Some(MAX_REQ_ID_BYTES));
    let over = "k".repeat(MAX_REQ_ID_BYTES + 1);
    let e = parse_request(&frame(&over)).expect_err("one byte past the cap must not parse");
    assert!(e.0.contains("wire cap"), "the refusal names the cap: {e}");
}

/// Both ends of the wire-list cap, at [`p_list`] — the one door every
/// attacker-sized array on the request surface passes through. The
/// at-cap case is the load-bearing half: the cap IS M7's stored-slot
/// budget, so refusing at it would refuse a query exactly as large as a
/// slot that can be stored.
#[test]
fn a_wire_list_at_the_cap_parses_and_one_past_it_does_not() {
    let spans = |n: usize| {
        Value::Array(
            (0..n)
                .map(|_| {
                    obj(vec![
                        ("start", Value::String("1.1".into())),
                        ("width", Value::String("0.1".into())),
                    ])
                })
                .collect(),
        )
    };
    assert_eq!(
        p_list(&spans(MAX_WIRE_LIST), p_span).expect("a list at the cap parses").len(),
        MAX_WIRE_LIST
    );
    let e = p_list(&spans(MAX_WIRE_LIST + 1), p_span)
        .expect_err("one element past the cap must not parse");
    assert!(e.0.contains("wire cap"), "the refusal names the cap: {e}");
}

/// Both ends of the insert-value cap, counted in VALUES rather than
/// elements: one per-byte string mints one value per byte, so a single
/// element can cross the cap on its own and an element-count check
/// would not see it.
#[test]
fn insert_value_cap_counts_values_not_elements() {
    let forms = |n: usize| Value::Array(vec![Value::String("a".repeat(n))]);
    // Unwrap the failure by hand, so a parse that wrongly succeeds reports
    // its count rather than a cap's worth of per-value lengths.
    let refusal = |v: &Value| match p_values(v) {
        Err(e) => e,
        Ok(vals) => panic!("{} values must not parse", vals.len()),
    };
    assert_eq!(
        p_values(&forms(MAX_INSERT_VALUES))
            .unwrap_or_else(|e| panic!("at the cap: {e}"))
            .len(),
        MAX_INSERT_VALUES
    );
    let e = refusal(&forms(MAX_INSERT_VALUES + 1));
    assert!(e.0.contains("cap on one insert"), "the refusal names the cap: {e}");
    // Split across two elements, the accumulator still sees it — the
    // reason the room asked is measured against what is already there
    // rather than against one element in isolation.
    let split = Value::Array(vec![
        Value::String("a".repeat(MAX_INSERT_VALUES)),
        Value::String("b".into()),
    ]);
    assert!(p_values(&split).is_err(), "the total is what is capped, not one element");
}

/// The cap refuses BEFORE the mint, not after. An element's whole
/// contribution is added in one `extend`, so a check made afterwards has
/// already paid the peak — one 8 MiB per-byte string mints 8.4M [`Val`]s,
/// order 400 MB of live heap, for a frame that is then refused. What a
/// test can see is that nothing was minted.
#[test]
fn an_over_cap_element_mints_nothing() {
    let mut out: Vec<Val> = Vec::new();
    let big = Value::String("a".repeat(MAX_INSERT_VALUES + 1));
    assert!(p_val_form(&big, &mut out, 0, &INSERT_VALUES).is_err(), "one element past the cap is refused");
    assert!(out.is_empty(), "and mints nothing: the refusal precedes the mint");
    // Hex is measured on its ENCODED length, so neither the decode nor
    // the values are built.
    let mut out: Vec<Val> = Vec::new();
    let hex = obj(vec![("hex", Value::String("ab".repeat(MAX_INSERT_VALUES + 1)))]);
    assert!(p_val_form(&hex, &mut out, 0, &INSERT_VALUES).is_err(), "the hex form is capped too");
    assert!(out.is_empty());
    // Both ends against a partly-filled accumulator: the room asked is
    // the element's, measured against what is already there.
    let mut out: Vec<Val> =
        (0..MAX_INSERT_VALUES - 1).map(|_| Val::new(vec![b'a'])).collect();
    assert!(
        p_val_form(&Value::String("ab".into()), &mut out, 0, &INSERT_VALUES).is_err(),
        "two more values do not fit with one slot left"
    );
    assert_eq!(out.len(), MAX_INSERT_VALUES - 1, "and the refused element mints nothing");
    p_val_form(&Value::String("a".into()), &mut out, 0, &INSERT_VALUES)
        .expect("the element that exactly fills the cap is admitted");
    assert_eq!(out.len(), MAX_INSERT_VALUES);
}

/// Span parse edges — every span on the wire goes through M1's
/// `Span::new`, so no zero-width span and no ill-shaped object survives
/// the trust boundary (wire.md §Value encodings).
#[test]
fn no_zero_width_or_ill_shaped_span_parses() {
    let span = |s: &str| p_span(&serde_json::from_str::<Value>(s).expect("test JSON"));
    let ok = span(r#"{"start":"1.1","width":"0.5"}"#).expect("a depth-2 content span parses");
    assert_eq!(
        (ok.start().to_string(), ok.width().to_string()),
        ("1.1".to_string(), "0.5".to_string())
    );
    for bad in [
        r#"{"start":"1.1","width":"0.0"}"#, // zero width (T12)
        r#"{"start":"1.1","width":"0"}"#,   // zero width, another depth
        r#"{"start":"1.1","width":"0.0.1"}"#, // action point past #start
        r#"{"start":"1.1"}"#,               // missing width
        r#"{"width":"0.5"}"#,               // missing start
        r#"{"start":"1.1","width":"0.5","extra":1}"#, // unknown key
        r#"{"start":"1.1","width":"0.5x"}"#, // not a dotted decimal
        r#"["1.1","0.5"]"#,                 // not an object
        r#""1.1+0.5""#,                     // not an object
    ] {
        assert!(span(bad).is_err(), "{bad} must not parse as a span");
    }
}

/// "Non-negative" is the word the wire uses (wire.md §Value encodings)
/// and the word these parsers' own error messages use; a signed or
/// fractional number is neither a natural nor a bounded integer. The
/// failure this guards is not a refusal but a WRAP: the tempting fix
/// when a client sends a signed value is `as_i64() as u64`, under
/// which `-1` becomes 2^64-1 everywhere naturals and bounded integers
/// are read — a `delete` of 2^64-1 positions, a slot index no link
/// has, a principal that is the guest's own id.
#[test]
fn negative_and_fractional_numbers_are_not_integers() {
    let n = |s: &str| serde_json::from_str::<Value>(s).expect("test JSON");
    for bad in ["-1", "-7", "1.5", "-0.5", "1e3"] {
        assert!(p_u64(&n(bad)).is_err(), "{bad} is not a non-negative integer");
        assert!(p_usize(&n(bad)).is_err(), "{bad} is not a count");
        assert!(p_nat(&n(bad)).is_err(), "{bad} is not a natural");
    }
    assert_eq!(p_u64(&n("0")).expect("zero is non-negative"), 0);
    assert_eq!(p_nat(&n("7")).expect("the lenient integer form").to_string(), "7");
}

/// THE DOOR splits the presented `attest` from the request: on the
/// daemon's dispatch path `Request::attest` is EMPTY whatever the frame
/// carried, and the member rides beside it, unverified, for the check —
/// so no route can hand M10 a signature the check never saw.
#[test]
fn the_daemon_parse_splits_the_presented_attest_from_the_request() {
    let frame = format!(
        r#"{{"op":"insert","doc":"1.0.1.0.1","at":{{"subspace":"1","ordinal":"1"}},"values":["x"],"as_of":7,"attest":{{"alg":"{}","sig":"{}"}}}}"#,
        skep_identity::ALG_MLDSA65_ED25519,
        "ab".repeat(8)
    );
    let Ok(DaemonOp::Febe { request, presented }) = JsonCodec.parse_daemon(frame.as_bytes())
    else {
        panic!("an insert frame is an M10 request")
    };
    assert!(request.attest.is_none(), "no attest leaves the door inside the request");
    assert_eq!(
        presented.map(|a| a.sig().to_vec()),
        Some(vec![0xab; 8]),
        "it rides beside it"
    );
}

/// `marshal_request`'s `attest` clauses, both ways: on an op of the
/// checked set under a tag a `SIG_ALGS` row names, the member
/// round-trips — the tag lifted to its token and back, the blob byte for
/// byte; on an op OUTSIDE the checked set, marshaling succeeds and yields
/// a frame `parse` refuses by the unknown-field rule — outside the
/// precondition, and the parse side's to refuse (one check, one owner).
#[test]
fn an_attest_round_trips_on_the_checked_set_and_is_refused_off_it() {
    let doc = wire_address("1.0.1.0.1").expect("a document address");
    let attest = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    let insert = Request {
        id: None,
        op: Op::Insert {
            doc: doc.clone(),
            at: VPos::content(Nat::from(1u32)),
            values: vec![Val::new(vec![b'x'])],
            deposit: Deposit::Undeclared,
            as_of: Seq(7),
        },
        attest: Some(attest.clone()),
    };
    let back = parse_request(&JsonCodec.marshal_request(&insert))
        .unwrap_or_else(|e| panic!("an attest on the checked set parses back: {e}"));
    assert_eq!(back, insert, "and reproduces the request, the member included");
    let delete = Request {
        id: None,
        op: Op::Delete { doc, p: VPos::content(Nat::from(1u32)), width: Nat::from(1u32), as_of: Seq(7) },
        attest: Some(attest),
    };
    let e = parse_request(&JsonCodec.marshal_request(&delete))
        .expect_err("an attest off the checked set must not parse");
    assert!(e.0.contains("unknown field 'attest'"), "{e}");
}

/// The kernel caps every signature slot (`skep_kernel::MAX_SIG_BYTES`), and
/// the grammar meets the cap through the one constructor it lifts a blob
/// with: every width a `SIG_ALGS` row names parses — the cap refuses no
/// signature the table can name — and a blob one byte past the cap is the
/// grammar's refusal, carrying the kernel's own account, before the check
/// ever sees the member.
#[test]
fn every_width_the_table_names_fits_the_kernels_slot_and_one_past_its_cap_is_unparseable() {
    let frame = |token: &str, width: usize| {
        format!(
            r#"{{"op":"insert","doc":"1.0.1.0.1","at":{{"subspace":"1","ordinal":"1"}},"values":["x"],"as_of":7,"attest":{{"alg":"{token}","sig":"{}"}}}}"#,
            "ab".repeat(width)
        )
    };
    for row in skep_identity::SIG_ALGS {
        let request = parse_request(frame(row.token, row.sig_len()).as_bytes())
            .unwrap_or_else(|e| panic!("a {} blob of its row's width parses: {e}", row.token));
        assert_eq!(
            request.attest.map(|a| a.sig().len()),
            Some(row.sig_len()),
            "{}",
            row.token
        );
    }
    let past = skep_kernel::MAX_SIG_BYTES + 1;
    let e = match parse_request(frame(skep_identity::ALG_MLDSA65_ED25519, past).as_bytes()) {
        Err(e) => e,
        Ok(_) => panic!("a blob past the kernel's slot must not parse"),
    };
    assert!(
        e.0.contains(&format!("must be at most {} bytes", skep_kernel::MAX_SIG_BYTES)),
        "{e}"
    );
}

/// `"attest": null` is the member's ABSENCE on the checked set (`p_attest`'s
/// card: "missing, or `null`, which [`Fields::attest`] reads alike — never an
/// empty blob"): an `insert` carrying it parses with no attestation at either
/// door and re-marshals without the member. Its neighbour `deposit` reads an
/// explicit `null` the other way, as a parse fault, so the edit that brings
/// `attest` into line with it would answer every client that serializes an
/// unsigned write's member as `null` with `unparseable`.
#[test]
fn an_attest_of_null_is_the_members_absence() {
    let frame = br#"{"op":"insert","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"values":["x"],"as_of":7,"attest":null}"#;
    let request =
        parse_request(frame).unwrap_or_else(|e| panic!("`attest: null` parses as absence: {e}"));
    assert!(request.attest.is_none(), "null is no attestation");
    let Ok(DaemonOp::Febe { presented, .. }) = JsonCodec.parse_daemon(frame) else {
        panic!("an insert frame is an M10 request")
    };
    assert!(presented.is_none(), "and presents none at the daemon's door");
    let canonical = String::from_utf8(JsonCodec.marshal_request(&request)).expect("utf-8");
    assert!(!canonical.contains("attest"), "re-marshals without the member: {canonical}");
}

/// THE MEMBER-POSITION END AT THE PARSE: judged over the frame's one
/// prepared image, and refused in the words it was always refused in. Over
/// the edition's three positions and the draft's two, placed twice: a
/// canonical row parses to its spans as spelled; a row split where no ispan
/// parts, and a row over the second holding of a repeated identity, are
/// refused naming the row owed, whole; a span of no width, and one past the
/// positions, are refused as no span. A `ty` in the member form is refused
/// by its own rule only once the form has passed, so a `ty` whose row is
/// not canonical, or names no span, is answered by the form's refusal, as
/// before. And THE ROW OWED IS NAMED TO ONE LIST's SPANS: over one address
/// held at 4,096 positions the row owed for one span over all of them is
/// 4,096 spans and is named whole; held at one position more, the row
/// passes what any request's list carries, and the refusal names its first
/// 4,096 spans and says it runs on — such an end has no spelling to send.
#[test]
fn a_member_position_end_is_judged_over_one_image_and_its_owed_row_is_named_to_one_lists_spans() {
    let ispan = |start: &str, width: u32| Ispan::new(wire_address(start).expect("an address"), Nat::from(width)).expect("an ispan");
    let end = |image: &PositionImage, member: &str| p_end(&serde_json::from_str(&format!(r#"{{"member":{member}}}"#)).expect("json"), false, image);
    let refused = |image: &PositionImage, member: &str| end(image, member).expect_err("refused").0;
    let image = PositionImage::of(vec![ispan("1.0.1.0.64.0.1.1", 3), ispan("1.0.1.0.1.0.1.1", 2), ispan("1.0.1.0.1.0.1.1", 2)]);
    let spans = |pairs: &[(u64, u64)]| EndArg::Member(pairs.iter().map(|&(ordinal, width)| MemberSpan { ordinal, width }).collect());
    assert_eq!(end(&image, r#"[{"ordinal":"2","width":"3"}]"#).expect("canonical"), spans(&[(2, 3)]));
    assert_eq!(end(&image, r#"[{"ordinal":4,"width":2},{"ordinal":"1","width":"1"}]"#).expect("canonical, out of order"), spans(&[(4, 2), (1, 1)]));
    assert_eq!(end(&image, "[]").expect("the empty end"), spans(&[]));
    let owed = "member: not the canonical spelling — the lowest member positions holding each value, consecutive positions merged: ";
    assert_eq!(refused(&image, r#"[{"ordinal":"1","width":"1"},{"ordinal":"2","width":"2"}]"#), format!(r#"{owed}[{{"ordinal":"1","width":"3"}}]"#), "split where no ispan parts");
    assert_eq!(refused(&image, r#"[{"ordinal":"3","width":"5"}]"#), format!(r#"{owed}[{{"ordinal":"3","width":"3"}},{{"ordinal":"4","width":"2"}}]"#), "the draft's words a second time: their first positions");
    let no_span = "member: a span of the member's positions has a zero ordinal or width, or reaches past the positions the ispans place";
    for none in [r#"[{"ordinal":"1","width":"0"}]"#, r#"[{"ordinal":"0","width":"1"}]"#, r#"[{"ordinal":"7","width":"2"}]"#, r#"[{"ordinal":"18446744073709551615","width":"2"}]"#] {
        assert_eq!(refused(&image, none), no_span, "{none}");
    }
    // A `ty` in the member form: the form's own refusal first, then the
    // type slot's.
    let entry = |ty: &str| {
        let frame = format!(r#"{{"home":"member","from":{{"addrs":[]}},"to":{{"addrs":[]}},"ty":{{"member":{ty}}}}}"#);
        p_link_entry(&serde_json::from_str(&frame).expect("json"), false, &image).expect_err("no type slot takes the form").0
    };
    assert_eq!(entry(r#"[{"ordinal":"1","width":"3"}]"#), "ty: a type slot takes no member-position form");
    assert_eq!(entry(r#"[{"ordinal":"6","width":"2"}]"#), format!(r#"ty: {owed}[{{"ordinal":"4","width":"2"}}]"#));
    assert_eq!(entry(r#"[{"ordinal":"9","width":"1"}]"#), format!("ty: {no_span}"));
    // One address at every position, and one span over all of them.
    let one = r#"{"ordinal":"1","width":"1"}"#;
    let at_the_cap = PositionImage::of(vec![ispan("1.0.1.0.1.0.1.1", 1); MAX_WIRE_LIST]);
    assert_eq!(
        refused(&at_the_cap, &format!(r#"[{{"ordinal":"1","width":"{MAX_WIRE_LIST}"}}]"#)),
        format!("{owed}[{}]", vec![one; MAX_WIRE_LIST].join(",")),
        "a row of one list's spans is named whole"
    );
    let past_it = PositionImage::of(vec![ispan("1.0.1.0.1.0.1.1", 1); MAX_WIRE_LIST + 1]);
    assert_eq!(
        refused(&past_it, &format!(r#"[{{"ordinal":"1","width":"{}"}}]"#, MAX_WIRE_LIST + 1)),
        format!("{owed}[{}], the first {MAX_WIRE_LIST} spans of a row that runs on past what one list carries", vec![one; MAX_WIRE_LIST].join(",")),
        "a row past them is named to its first {MAX_WIRE_LIST} spans, and said to run on"
    );
}
