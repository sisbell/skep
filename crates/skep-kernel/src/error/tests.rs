use super::*;

/// THE FORMAT REFUSAL's LINE IS THE OPERATOR's: a journal written under
/// another format is refused with the segment found under it, the two stamps
/// and the one remedy a development board has — delete the data directory
/// and start over — in the operator's own terms, and no design document's id
/// rides the line. The remedy is one constant, which the checkpoint's own
/// refusal renders too, so the constant is pinned beside the rendered
/// sentence.
#[test]
fn the_format_refusal_names_the_remedy_and_no_design_id() {
    let refusal = OpenError::ForeignFormat {
        found: *b"SKJ3",
        expected: *b"SKJ4",
        segment: "seg-1.wal".into(),
    }
    .to_string();
    assert!(
        refusal.contains(
            "seg-1.wal opens with the stamp `SKJ3`, this build reads and writes `SKJ4` only"
        ),
        "the segment and the two stamps: {refusal}"
    );
    assert!(
        refusal.ends_with(
            "there is no migration path — every board is a development artifact: delete the \
             data directory and start over"
        ),
        "the remedy, in the operator's terms: {refusal}"
    );
    assert!(!refusal.contains("PUB-"), "a design document's id on the operator's line: {refusal}");
    assert!(!NO_MIGRATION_REMEDY.contains("PUB-"), "the shared remedy: {NO_MIGRATION_REMEDY}");
}

/// A COMMITTED RECORD THE SERIALIZER REFUSED IS SAID WITH THE REMEDY, AND
/// DAMAGE WITHOUT IT: `Corruption`'s line ends with the no-migration remedy
/// exactly where its account is the serializer's own refusal — a record
/// whose frame passed its checksum and its chain link and whose decode
/// refused it, which is another layout's record and no decay — and every
/// other account of the variant is said as it stands: a chain break, a
/// checksum, a damaged tail, and the condition that has no account at all.
#[test]
fn the_journals_refusal_names_the_remedy_only_where_the_serializer_refused_a_record() {
    let refused: Cause = bincode::deserialize::<u64>(&[0u8; 3]).expect_err("three bytes are no u64");
    let by_layout = OpenError::Corruption { at: Seq(1), cause: Some(refused) }.to_string();
    assert!(
        by_layout.starts_with("durable committed data cannot be read; position 1 names the damage: "),
        "the line opens as every line of the variant does: {by_layout}"
    );
    assert!(by_layout.ends_with(&format!("; {NO_MIGRATION_REMEDY}")), "the serializer's refusal of a record ends with the remedy: {by_layout}");
    let tail = DamagedTail {
        segment: "seg-1.wal".into(),
        byte: 400,
        head: Seq(7),
        bytes: 121,
        intact: 1,
        claimed: Some(Seq(8)),
        tell: DamagedTailTell::FrameDoesNotDecode { segment: "seg-1.wal".into(), byte: 400 },
    };
    let damage: [(&str, Option<Cause>); 4] = [
        ("a chain break", Some("chain break: the marker's chain is not the recomputation over its predecessor's".into())),
        ("a checksum", Some("a run of frames failing their CRC, bytes 96..212 of seg-1.wal".into())),
        ("a damaged tail", Some(Box::new(tail))),
        ("a position presented twice", None),
    ];
    for (what, cause) in damage {
        let line = OpenError::Corruption { at: Seq(9), cause }.to_string();
        assert!(line.starts_with("durable committed data cannot be read; position 9 names the damage"), "{what}: {line}");
        assert!(!line.contains("no migration path"), "{what}: damage names no remedy of a layout's: {line}");
    }
    // The checkpoint's line for an exhausted fallback ends with the same
    // remedy on the same account, and a history read's line never carries
    // it: a board whose open decoded every record above its base is served.
    let body: Cause = bincode::deserialize::<u64>(&[0u8; 3]).expect_err("three bytes are no u64");
    assert!(OpenError::BadCheckpoint { cause: Some(body) }.to_string().ends_with(NO_MIGRATION_REMEDY));
    let read: Cause = bincode::deserialize::<u64>(&[0u8; 3]).expect_err("three bytes are no u64");
    assert!(!HistoryError::Corruption { at: Seq(4), cause: Some(read) }.to_string().contains("no migration path"));
}

/// EVERY COORDINATE A REFUSAL NAMES IS SPELLED `position N`, the operator's
/// stream's one spelling, so a line naming the damage joins every other line
/// about that position — the open's and the history reads' alike.
#[test]
fn a_refusals_coordinate_is_spelled_as_the_stream_spells_a_position() {
    let open = OpenError::Corruption { at: Seq(41_207), cause: Some("chain break: …".into()) };
    assert_eq!(
        open.to_string(),
        "durable committed data cannot be read; position 41207 names the damage: chain break: …"
    );
    for (refusal, spelled) in [
        (HistoryError::BeyondHead { head: Seq(9) }, "the installed head, position 9"),
        (HistoryError::NotABoundary { nearest: Seq(7) }, "nearest at or below is position 7"),
        (HistoryError::Reclaimed { floor: Some(Seq(8)), cause: None }, "(position 8)"),
        (HistoryError::Corruption { at: Seq(4), cause: None }, "position 4 names the damage"),
    ] {
        let line = refusal.to_string();
        assert!(line.contains(spelled), "{spelled:?} missing from: {line}");
        assert!(!line.contains("coordinate"), "a coordinate spelled otherwise: {line}");
    }
}
