use std::panic::{catch_unwind, AssertUnwindSafe};

use super::*;
use tempfile::{tempdir, TempDir};

/// A stand-in world: the format is generic over `W`, so what a fixture
/// needs is something that serializes, not something that resembles one.
fn world() -> Vec<u64> {
    vec![10, 20, 30]
}

/// A stand-in chain head: a value with a shape, so a header that carried
/// the wrong thing here would not carry zeros by coincidence.
const CHAIN_HEAD: [u8; 32] = [0xC4; 32];

/// The module's `write` through a seam nothing has armed — what every
/// fixture here writes through, the seam's own claims naming `super::write`
/// with the seam they arm. Shadows the glob import on purpose, so the
/// fixtures read as the writes they are.
fn write<W: Serialize>(
    dir: &Path,
    seq: u64,
    world: &W,
    chain_head: &[u8; 32],
) -> Result<(), WriteFail> {
    super::write(dir, seq, world, chain_head, &Seam::default(), || ())
}

/// The retention of a landing with nothing needed past the count.
fn landed(count: usize, skipped: &[u64]) -> Retention {
    Retention {
        count,
        most: count + 1,
        skipped: skipped.to_vec(),
        unsure: vec![],
        needed_above: u64::MAX,
        reaches_genesis: false,
        segment_held_back: false,
        landed: true,
    }
}

/// A directory holding [`world`]'s checkpoint at `seq` alone, and that file.
#[track_caller]
fn one_checkpoint(seq: u64) -> (TempDir, PathBuf) {
    let dir = tempdir().unwrap();
    write(dir.path(), seq, &world(), &CHAIN_HEAD).expect("fixture checkpoint");
    let path = checkpoint_path(dir.path(), seq);
    (dir, path)
}

/// Rewrites the file at `path` through `edit`.
fn rewrite(path: &Path, edit: impl FnOnce(&mut Vec<u8>)) {
    let mut data = fs::read(path).unwrap();
    edit(&mut data);
    fs::write(path, &data).unwrap();
}

#[test]
fn checkpoint_header_layout_is_magic_seq_crc_body_len_chain_head_and_body_hash() {
    // A checkpoint file written by one build is read by the next, so the
    // layout is pinned here rather than left to whatever `write`'s six
    // appends and `load`'s `HEADER_LEN` split happen to agree on. A field
    // added to one without the other makes `body_len` disagree with the
    // body, which makes EVERY retained base unloadable — and recovery
    // then falls silently to genesis, or refuses with `BadCheckpoint`.
    let (dir, path) = one_checkpoint(7);
    let data = fs::read(path).unwrap();
    let body = codec().serialize(&world()).unwrap();

    let mut expected = Vec::new();
    expected.extend_from_slice(b"SKC4");
    expected.extend_from_slice(&7u64.to_le_bytes()); // seq
    expected.extend_from_slice(&crc32c::crc32c(&body).to_le_bytes()); // crc(body)
    expected.extend_from_slice(&(body.len() as u64).to_le_bytes()); // body_len
    expected.extend_from_slice(&CHAIN_HEAD); // chain_head
    expected.extend_from_slice(&<[u8; 32]>::from(Sha256::digest(&body))); // body_hash
    assert_eq!(expected.len(), HEADER_LEN, "the header is what `load` splits at");
    assert_eq!(HEADER_LEN, 88);
    assert_eq!(&data[..HEADER_LEN], expected.as_slice());
    assert_eq!(&data[HEADER_LEN..], body.as_slice());

    // …and the whole file loads back through the door every base walks
    // through, the chain head with it.
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].seq, 7);
    let loaded = listed[0].load::<Vec<u64>>().expect("the base loads");
    assert_eq!(loaded.world, world());
    assert_eq!(loaded.chain_head, CHAIN_HEAD);

    // A crash mid-write leaves a `.tmp`, which is not a base.
    fs::write(dir.path().join("checkpoint.tmp"), b"not a checkpoint").unwrap();
    assert_eq!(list(dir.path()).unwrap().len(), 1);
}

/// A checkpoint is serialized in ONE pass into a buffer sized by a hint — the
/// newest checkpoint's length — where bincode's `serialize` walks the world
/// twice, and the bytes do not depend on the hint. The three hints a
/// directory gives: none (no checkpoint yet), one SHORT of the body (the
/// world grew, as it does) and one PAST it (a world written smaller than the
/// last) — and under each the body on disk is the two-pass `serialize`'s
/// bytes exactly, under a header built from it. A fourth, which no process
/// can reserve — a header claiming every byte a `u64` counts — is dropped,
/// and the checkpoint lands.
#[test]
fn a_checkpoint_written_in_one_pass_is_the_two_pass_serializes_bytes_whatever_the_hint() {
    let dir = tempdir().unwrap();
    let small: Vec<u64> = (0..100).collect();
    let large: Vec<u64> = (0..100_000).collect();
    let two_pass = |world: &Vec<u64>| codec().serialize(world).unwrap();
    let the_file_holds = |seq: u64, world: &Vec<u64>| {
        let body = two_pass(world);
        let data = fs::read(checkpoint_path(dir.path(), seq)).unwrap();
        assert_eq!(&data[HEADER_LEN..], body.as_slice(), "seq {seq}: the body is the serialize's");
        let claimed = u64::from_le_bytes(data[BODY_LEN_AT..BODY_LEN_AT + 8].try_into().unwrap());
        assert_eq!(claimed, body.len() as u64, "seq {seq}: the header's length is the body's");
        let crc = u32::from_le_bytes(data[CRC_AT..CRC_AT + 4].try_into().unwrap());
        assert_eq!(crc, crc32c::crc32c(&body), "seq {seq}: the header's checksum is the body's");
        assert_eq!(&data[BODY_HASH_AT..BODY_HASH_AT + 32], &body_hash(&body), "seq {seq}: hash");
    };

    assert_eq!(newest_header(dir.path()), None, "no checkpoint yet: no hint");
    write(dir.path(), 1, &small, &CHAIN_HEAD).expect("the first checkpoint");
    the_file_holds(1, &small);

    let hint = newest_header(dir.path()).expect("the first is the newest").len;
    assert!(hint < two_pass(&large).len() as u64, "a hint short of the body");
    write(dir.path(), 2, &large, &CHAIN_HEAD).expect("a body past its hint");
    the_file_holds(2, &large);

    let hint = newest_header(dir.path()).expect("the second is the newest").len;
    assert!(hint > two_pass(&small).len() as u64, "a hint past the body");
    write(dir.path(), 3, &small, &CHAIN_HEAD).expect("a body short of its hint");
    the_file_holds(3, &small);

    let path = checkpoint_path(dir.path(), 3);
    rewrite(&path, |data| {
        data[BODY_LEN_AT..BODY_LEN_AT + 8].copy_from_slice(&u64::MAX.to_le_bytes())
    });
    assert_eq!(newest_header(dir.path()).map(|h| h.len), Some(u64::MAX), "the claim saturates");
    write(dir.path(), 4, &small, &CHAIN_HEAD).expect("a hint the process cannot grant is dropped");
    the_file_holds(4, &small);
}

/// A write that fails PAST the temp file's creation — here at the rename,
/// refused because a directory stands at the checkpoint's own name — leaves
/// no `checkpoint.tmp`: the temp file is removed before the failure is
/// answered, and the failure answered is the write's own, the rename's
/// refusal. The one the write's directory contract makes the kernel's
/// (M-I5 (f): a failed checkpoint leaves the journal whole and unreclaimed,
/// and keeps no room of its own on the volume).
#[test]
fn a_write_that_fails_past_the_temp_files_creation_removes_it() {
    let dir = tempdir().unwrap();
    fs::create_dir(checkpoint_path(dir.path(), 7)).unwrap();
    let refused = write(dir.path(), 7, &world(), &CHAIN_HEAD).expect_err("the rename is refused");
    assert!(matches!(refused, WriteFail::Io(_)), "the write's own failure: {refused:?}");
    assert!(!dir.path().join("checkpoint.tmp").exists(), "the temp file is gone");
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1, "the directory at the name is listed, as any name is");
    assert!(listed[0].load::<Vec<u64>>().is_err(), "…and is no base");
    // The failure answered names the rename, not the removal.
    let text = match refused {
        WriteFail::Io(e) => e.to_string(),
        WriteFail::Serialize(_) => unreachable!("the world serializes"),
        WriteFail::Landed(_) => unreachable!("the rename did not run, so no base landed"),
    };
    assert!(!text.contains("could not be removed"), "the removal succeeded: {text}");
    assert!(
        text.starts_with("checkpoint.tmp: rename to checkpoint.7: "),
        "the failure names the file and the act: {text}"
    );

    // The name cleared, the same write lands whole.
    fs::remove_dir(checkpoint_path(dir.path(), 7)).unwrap();
    write(dir.path(), 7, &world(), &CHAIN_HEAD).expect("the retry lands");
    assert!(!dir.path().join("checkpoint.tmp").exists());
    assert_eq!(list(dir.path()).unwrap()[0].load::<Vec<u64>>().unwrap().world, world());
}

/// A stray `checkpoint.tmp` — a crash's leftover — is the kernel's to remove
/// at the open: `remove_stray_tmp` answers its size and deletes it, answers
/// `None` where none stands, and leaves every base beside it untouched.
#[test]
fn a_stray_temp_file_is_removed_with_its_size_answered_and_the_bases_untouched() {
    let dir = tempdir().unwrap();
    assert_eq!(remove_stray_tmp(dir.path()).unwrap(), None, "nothing to remove");
    write(dir.path(), 3, &world(), &CHAIN_HEAD).expect("a base");
    let junk = b"\xFF\x00garbage, not a checkpoint";
    fs::write(dir.path().join("checkpoint.tmp"), junk).unwrap();
    assert_eq!(
        remove_stray_tmp(dir.path()).unwrap(),
        Some(junk.len() as u64),
        "the stray's size, as an operator line reports it"
    );
    assert!(!dir.path().join("checkpoint.tmp").exists(), "…and it is gone");
    assert_eq!(remove_stray_tmp(dir.path()).unwrap(), None, "once");
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].load::<Vec<u64>>().unwrap().world, world(), "the base stands");
}

#[test]
fn a_flipped_body_byte_refuses_the_base() {
    // The header checksum is what `load` validates before trusting a base,
    // because serde alone does not reliably detect bit-rot and a silently
    // wrong base would defeat the whole `BadCheckpoint` fallback chain —
    // so the account must say the CHECKSUM caught it, which is what tells
    // an operator to restore media rather than to roll a binary.
    let (dir, path) = one_checkpoint(3);
    rewrite(&path, |data| *data.last_mut().unwrap() ^= 0xFF);
    let refused = list(dir.path()).unwrap()[0]
        .load::<Vec<u64>>()
        .expect_err("a flipped body byte is not a base");
    assert!(refused.to_string().contains("checksum"), "got {refused}");
}

#[test]
fn a_body_hash_that_disagrees_with_the_body_refuses_the_base() {
    // The hash is the header's COMMITMENT to the body — what a published
    // head names a checkpoint by — and `load` holds the file to it after
    // the checksum: a header whose hash names another body is not a base,
    // whatever its checksum says.
    let (dir, path) = one_checkpoint(3);
    rewrite(&path, |data| data[BODY_HASH_AT] ^= 0xFF);
    let refused = list(dir.path()).unwrap()[0]
        .load::<Vec<u64>>()
        .expect_err("a header hashing another body is not a base");
    assert!(refused.to_string().contains("hash"), "got {refused}");
}

#[test]
fn a_body_carrying_bytes_past_its_world_is_not_a_base() {
    // Every check the header makes passes — length, checksum and hash are
    // fixed over the longer body — so what refuses is the decode, which takes
    // exactly what the encoder writes: a tolerant one would load the world
    // the first bytes spell, under a hash of bytes that are not its body.
    let dir = tempdir().unwrap();
    let mut body = codec().serialize(&world()).unwrap();
    body.push(0);
    let mut data = Vec::new();
    data.extend_from_slice(&MAGIC);
    data.extend_from_slice(&3u64.to_le_bytes()); // seq
    data.extend_from_slice(&crc32c::crc32c(&body).to_le_bytes()); // crc(body)
    data.extend_from_slice(&(body.len() as u64).to_le_bytes()); // body_len
    data.extend_from_slice(&CHAIN_HEAD); // chain_head
    data.extend_from_slice(&body_hash(&body)); // body_hash
    data.extend_from_slice(&body);
    fs::write(checkpoint_path(dir.path(), 3), &data).unwrap();
    let refused = list(dir.path()).unwrap()[0]
        .load::<Vec<u64>>()
        .expect_err("a body with bytes past its value is not a base");
    assert!(
        refused.downcast_ref::<bincode::ErrorKind>().is_some(),
        "the decode refused, not a header check: {refused}"
    );
}

#[test]
fn a_file_and_its_header_disagreeing_on_its_length_are_refused_before_the_body_is_read() {
    // The file's length and the header's `body_len` are two claims, and the
    // body's read is sized only once they agree — so neither side of a
    // disagreement sizes anything. A file extended past its body (a hole:
    // the length costs no disk) would otherwise be read whole before its
    // refusal, every time a history read selects it; a header claiming every
    // byte a `u64` counts would otherwise overflow the sum the agreement is
    // checked by.
    let (dir, path) = one_checkpoint(3);
    let honest = fs::read(&path).unwrap();
    let load_refusal = || {
        list(dir.path()).unwrap()[0]
            .load::<Vec<u64>>()
            .expect_err("a length the file and its header disagree on is not a base")
            .to_string()
    };

    let extended = 1u64 << 27;
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(extended)
        .unwrap();
    let refused = load_refusal();
    assert!(
        refused.contains(&format!("checkpoint file is {extended} bytes")),
        "got {refused}"
    );

    let mut overclaimed = honest;
    overclaimed[BODY_LEN_AT..BODY_LEN_AT + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(&path, &overclaimed).unwrap();
    let refused = load_refusal();
    assert!(
        refused.contains(&format!("its header claims {HEADER_LEN} + {}", u64::MAX)),
        "got {refused}"
    );
}

#[test]
fn a_foreign_stamp_is_refused_by_name_with_the_remedy() {
    // A checkpoint under another format names the stamp it found, the
    // stamp this build writes, and the ruled remedy — the sentence the
    // daemon prints through `BadCheckpoint` when the fallback chain is
    // exhausted. It is the FIRST check after the length, so an old-format
    // header's other fields are never read as this format's.
    let (dir, path) = one_checkpoint(3);
    rewrite(&path, |data| data[..4].copy_from_slice(b"SKC2"));
    let refused = list(dir.path()).unwrap()[0]
        .load::<Vec<u64>>()
        .expect_err("another format's checkpoint is not a base")
        .to_string();
    for named in ["`SKC2`", "`SKC4`", "not this build's format", "delete the data directory"] {
        assert!(refused.contains(named), "{named} missing from: {refused}");
    }
    // …and the refusal is TYPED, so a base the fallback chain passed over
    // while an older one stood in can carry its fact without the remedy —
    // the board opened, and deleting its directory is no act it owes.
    let typed = list(dir.path()).unwrap()[0].load::<Vec<u64>>().expect_err("still refused");
    let stamp = typed.downcast_ref::<ForeignStamp>().expect("the refusal is the foreign stamp's");
    assert!(stamp.fact().contains("`SKC2`"), "the fact names the stamp: {}", stamp.fact());
    assert!(!stamp.fact().contains("delete"), "the fact names no remedy: {}", stamp.fact());
}

#[test]
fn a_header_reads_without_its_body_under_the_checks_a_header_holds() {
    // `header` is what a published head names a base by, so it must cost
    // the header and never the world: it reads HEADER_LEN bytes and stops
    // — a file cut to its header answers the same, where `load`, which
    // verifies the body, refuses — and it holds those bytes to every check
    // that needs no body: this build's stamp, and a seq the name agrees
    // with.
    let (dir, path) = one_checkpoint(7);
    let data = fs::read(&path).unwrap();
    let written_hash = <[u8; 32]>::from(Sha256::digest(&data[HEADER_LEN..]));
    let header_of = |dir: &Path| list(dir).unwrap()[0].header();

    let header = header_of(dir.path()).expect("the header reads");
    let claimed = CheckpointHeader {
        seq: Seq(7),
        chain_head: CHAIN_HEAD,
        body_hash: written_hash,
        len: data.len() as u64,
    };
    assert_eq!(header, claimed, "the coordinate, the chain there, the body's hash, the length");
    assert_eq!(
        header.len,
        fs::metadata(&path).unwrap().len(),
        "the length the header claims is the file's, for a checkpoint that is a base"
    );

    // Cut to its header: nothing after it is read, so the answer is the
    // same — the length included, which is the HEADER's claim and not a
    // `stat` of the file — and the body `load` must verify is no longer
    // there.
    fs::write(&path, &data[..HEADER_LEN]).unwrap();
    let header = header_of(dir.path()).expect("the header reads without its body");
    assert_eq!(header, claimed);
    assert!(list(dir.path()).unwrap()[0].load::<Vec<u64>>().is_err());

    // One byte short of a header is not one.
    fs::write(&path, &data[..HEADER_LEN - 1]).unwrap();
    let refused = header_of(dir.path()).expect_err("short of its own header");
    assert!(refused.to_string().contains("shorter"), "got {refused}");

    // Another format's stamp is refused by name, as `load` refuses it.
    let mut foreign = data.clone();
    foreign[..4].copy_from_slice(b"SKC3");
    fs::write(&path, &foreign).unwrap();
    let refused = header_of(dir.path()).expect_err("another format's header");
    assert!(refused.to_string().contains("`SKC3`"), "got {refused}");

    // A whole, valid file under another checkpoint's name: the seq its
    // bytes claim is not the seq its name does.
    fs::write(&path, &data).unwrap();
    fs::rename(&path, checkpoint_path(dir.path(), 8)).unwrap();
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed[0].seq, 8);
    let refused = listed[0].header().expect_err("a misnamed header");
    assert!(
        refused.to_string().contains("claims position 7, its name claims position 8"),
        "got {refused}"
    );
}

#[test]
fn a_body_that_survives_its_checksum_and_will_not_decode_is_a_skew() {
    // The one refusal the checksum has already ruled rot out of: these ARE
    // the bytes that were written, and they still are not a `W`. That is a
    // binary on the wrong side of a `W` format change, and the
    // serializer's own account is the only thing that says so — where a
    // bare "this base does not load" sends an operator to their disk.
    //
    // `bool` is the cheapest certain wrong type: its decoder rejects any
    // byte but 0 and 1, and a `Vec`'s first byte is its length.
    let refusal_for = |len: usize| {
        let dir = tempdir().unwrap();
        write(dir.path(), 3, &vec![10u64; len], &CHAIN_HEAD).expect("fixture checkpoint");
        let refused = list(dir.path()).unwrap()[0]
            .load::<bool>()
            .expect_err("a body that is not a `bool` does not load as one");
        assert!(
            !refused.to_string().contains("checksum"),
            "the checksum passed; this is a skew, not rot: {refused}"
        );
        // …and the account IS the serializer's refusal, boxed once, so a
        // caller holding it reaches the serializer's own error.
        assert!(
            refused.downcast_ref::<bincode::ErrorKind>().is_some(),
            "the serializer's refusal travels as itself: {refused}"
        );
        refused.to_string()
    };
    // Two bodies rejected for two reasons, so what travels has to be the
    // SERIALIZER's account of these bytes: a sentence this module could
    // have written instead would be the same for both, and would leave an
    // operator with no more than "it did not load".
    assert_ne!(refusal_for(3), refusal_for(7));
}

/// The exhausted chain's line over an OLD-FORM base: a checkpoint under this
/// build's own stamp whose body this build cannot decode — its checksum and
/// hash intact — is a development board from before a layout change landed
/// under the no-stamp ruling, and the line appends the ruled remedy after the
/// serializer's words; where the base refused for DAMAGE the line carries the
/// damage account alone; and a base the chain passed over while genesis stood
/// in carries the fact alone, never the remedy (AUTH-2.86).
#[test]
fn an_old_form_base_driven_to_the_exhausted_chain_appends_the_ruled_remedy() {
    use crate::error::OpenError;
    use crate::replay::{select_base, Unreachable};

    // A body written as one type and loaded as another: the skew `load`
    // answers with the serializer's own refusal. `Vec<u64>` is a `WorldState`
    // in the kernel's own suite; a `bool` body is one byte where its count
    // wants eight.
    let dir = tempdir().unwrap();
    write(dir.path(), 3, &true, &CHAIN_HEAD).expect("fixture checkpoint");
    let skew = list(dir.path()).unwrap()[0].load::<Vec<u64>>().expect_err("a skew");
    assert!(refused_at_decode(&*skew), "the serializer's refusal is told apart");
    let damage: LoadRefused = "checkpoint body failed its header checksum".into();
    assert!(!refused_at_decode(&*damage), "a damage account is not");
    // Genesis unreachable: a segment list whose first segment opens above 1.
    fs::write(dir.path().join("seg-5.wal"), b"").unwrap();
    let segs = crate::journal::list_segments(dir.path()).unwrap();
    let checkpoints = list(dir.path()).unwrap();
    let Err(Unreachable { cause: Some(cause), .. }) =
        select_base::<Vec<u64>>(&checkpoints, &segs, None, &Vec::new())
    else {
        panic!("the chain is exhausted: the base refuses and genesis is gone");
    };
    let line = OpenError::BadCheckpoint { cause: Some(cause) }.to_string();
    let serializer = skew.to_string();
    assert!(
        line.contains(&format!("checkpoint.3: {serializer}; {NO_MIGRATION_REMEDY}")),
        "the serializer's words, then the ruled remedy: {line}"
    );

    // Damage: a body byte flipped, the checksum refusing — no remedy appended.
    let (damaged, path) = one_checkpoint(3);
    rewrite(&path, |data| data[HEADER_LEN] ^= 0xff);
    fs::write(damaged.path().join("seg-5.wal"), b"").unwrap();
    let segs = crate::journal::list_segments(damaged.path()).unwrap();
    let checkpoints = list(damaged.path()).unwrap();
    let Err(Unreachable { cause: Some(cause), .. }) =
        select_base::<Vec<u64>>(&checkpoints, &segs, None, &Vec::new())
    else {
        panic!("the chain is exhausted: the base refuses and genesis is gone");
    };
    let line = OpenError::BadCheckpoint { cause: Some(cause) }.to_string();
    assert!(line.contains("checkpoint.3: checkpoint body failed its header checksum"), "{line}");
    assert!(!line.contains(NO_MIGRATION_REMEDY), "damage names no migration remedy: {line}");

    // Genesis reachable: the old-form base is skipped, and its account is the
    // fact alone — the board opened whole.
    let genesis_stands = tempdir().unwrap();
    write(genesis_stands.path(), 3, &true, &CHAIN_HEAD).expect("fixture checkpoint");
    let checkpoints = list(genesis_stands.path()).unwrap();
    let base = select_base::<Vec<u64>>(&checkpoints, &[], None, &Vec::new())
        .unwrap_or_else(|_| panic!("genesis stands in"));
    assert_eq!(base.s_load(), 0);
    let [skipped] = base.skipped() else { panic!("one base passed over") };
    assert_eq!((skipped.seq, skipped.why.as_str()), (Seq(3), serializer.as_str()));
    assert!(!skipped.why.contains("delete the data directory"), "the fact alone: {}", skipped.why);
}

#[test]
fn a_base_that_cannot_be_read_says_so_rather_than_looking_damaged() {
    // Unreadable is not the same remedy as damaged, and the two were once
    // one silent refusal. A directory bearing a checkpoint's name is the
    // deterministic, privilege-free injection: `list` parses names and not
    // file types, which the `journal_path` caller contract already says.
    let dir = tempdir().unwrap();
    fs::create_dir(checkpoint_path(dir.path(), 5)).unwrap();
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1, "a name is a checkpoint, whatever the file type");
    let refused = listed[0]
        .load::<Vec<u64>>()
        .expect_err("a base that cannot be read does not load");
    // …and its account is the read's own failure, which names the remedy —
    // never a checksum's or a hash's, which would send an operator to restore
    // media that was never damaged.
    assert!(
        refused.downcast_ref::<io::Error>().is_some(),
        "the read's own failure travels, not a damage account: {refused}"
    );
    // …named on the file, so the operator knows which base, and the act.
    assert!(
        refused.to_string().starts_with("checkpoint.5: read: "),
        "the failure names the file and the act: {refused}"
    );
}

/// A refusal carried away from its file is NAMED on it — `checkpoint.{n}:
/// …`, the refusal itself the `source` beneath the name, so a reporter
/// walking the chain reaches the serializer's own account — save an I/O
/// failure, which names its file and act already and travels as itself,
/// named once.
#[test]
fn a_refusal_named_on_its_base_opens_on_the_file_and_keeps_its_account_beneath() {
    let (dir, _) = one_checkpoint(3);
    fs::create_dir(checkpoint_path(dir.path(), 5)).unwrap();
    let listed = list(dir.path()).unwrap();
    assert_eq!((listed[0].seq, listed[1].seq), (3, 5));

    let skew = listed[0].load::<bool>().expect_err("a body that is not a `bool`");
    let account = skew.to_string();
    let named = listed[0].named(skew);
    assert_eq!(named.to_string(), format!("checkpoint.3: {account}"), "the file, then the account");
    let beneath = std::error::Error::source(&*named).expect("the account beneath the name");
    assert!(
        beneath.downcast_ref::<bincode::ErrorKind>().is_some(),
        "the serializer's own refusal, under the name: {beneath}"
    );

    let unreadable = listed[1].load::<Vec<u64>>().expect_err("a directory is no base");
    let named = listed[1].named(unreadable);
    assert!(named.downcast_ref::<io::Error>().is_some(), "the I/O failure travels as itself");
    assert!(named.to_string().starts_with("checkpoint.5: read: "), "named once: {named}");
}

#[test]
fn only_the_name_the_writer_emits_is_a_checkpoint() {
    // `checkpoint.07` parses as 7 under a bare `u64::from_str`, so without
    // the round trip it is a second entry at one coordinate — and
    // `retain` counts entries, so a configured `N = 2` fallback chain
    // would silently hold one real base and one alias of it.
    let (dir, path) = one_checkpoint(7);
    fs::copy(&path, dir.path().join("checkpoint.07")).unwrap();
    fs::copy(&path, dir.path().join("checkpoint.+7")).unwrap();
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1, "only one spelling names a checkpoint");
    assert_eq!(listed[0].seq, 7);
}

#[test]
fn checkpoints_list_in_seq_order_across_a_digit_boundary() {
    // Every operation over `list`'s answer reads a position as an age:
    // `retain` deletes from the front as the oldest, `select_base` walks
    // from the back as the newest and reads the front as the floor. Name
    // order and seq order agree while seqs have one digit — and
    // `checkpoint.10` sorts BEFORE `checkpoint.9` by name.
    let seqs_in = |dir: &Path| -> Vec<u64> {
        list(dir).unwrap().iter().map(|cp| cp.seq).collect()
    };
    let dir = tempdir().unwrap();
    for seq in [10, 1, 100, 9, 99] {
        write(dir.path(), seq, &world(), &CHAIN_HEAD).expect("fixture checkpoint");
    }
    assert_eq!(seqs_in(dir.path()), vec![1, 9, 10, 99, 100]);
    let len = fs::metadata(checkpoint_path(dir.path(), 1)).unwrap().len();
    // …so retention keeps the numerically newest, names the floor from
    // them, and answers every base it removed with its length, oldest first.
    let retained = retain(dir.path(), &landed(2, &[])).unwrap();
    assert_eq!(retained.floor, Some(99));
    assert_eq!(retained.removed, vec![(1, len), (9, len), (10, len)]);
    assert_eq!(
        seqs_in(dir.path()),
        vec![99, 100],
        "retention kept other than the newest bases"
    );
}

/// RETENTION COUNTS THE BASES THAT LOAD: the names an open passed over are
/// not among the `keep` counted — the newest `keep` of the OTHERS stand, and
/// every skipped one goes, whatever its age — and the floor answered is the
/// oldest base kept. With nothing skipped the rule is the one above. A
/// skipped name no file carries any longer matches nothing and changes
/// nothing. Every removal is answered, skipped bases among them, by seq and
/// length — the evidence a skipped base's warning named, said as it goes.
#[test]
fn retain_passes_over_the_skipped_names_and_keeps_the_newest_bases_that_load() {
    let seqs_in = |dir: &Path| -> Vec<u64> { list(dir).unwrap().iter().map(|cp| cp.seq).collect() };
    let dir = tempdir().unwrap();
    for seq in [1, 9, 10, 99, 100] {
        write(dir.path(), seq, &world(), &CHAIN_HEAD).expect("fixture checkpoint");
    }
    let len = fs::metadata(checkpoint_path(dir.path(), 1)).unwrap().len();
    // The newest, 100, and an old one, 9, were passed over by the open: of
    // the loadable {1, 10, 99} the newest two stand, and the floor is 10 —
    // where counting by name would keep {99, 100} and reclaim below 99.
    let retained = retain(dir.path(), &landed(2, &[100, 9])).unwrap();
    assert_eq!(retained.floor, Some(10));
    assert_eq!(
        retained.removed,
        vec![(1, len), (9, len), (100, len)],
        "the excess and both skipped"
    );
    assert_eq!(seqs_in(dir.path()), vec![10, 99], "the loadable newest two, no skipped base");
    // A skipped name that stands no longer, and a window wider than the
    // bases: everything loadable stays, and the floor is the oldest of it.
    let retained = retain(dir.path(), &landed(4, &[100])).unwrap();
    assert_eq!(retained.floor, Some(10));
    assert_eq!(retained.removed, vec![], "nothing removed is nothing answered");
    assert_eq!(seqs_in(dir.path()), vec![10, 99]);
    // Every base skipped: nothing loadable remains, and the answer says so.
    let retained = retain(dir.path(), &landed(2, &[10, 99])).unwrap();
    assert_eq!(retained.floor, None);
    assert_eq!(retained.removed, vec![(10, len), (99, len)]);
    assert_eq!(seqs_in(dir.path()), Vec::<u64>::new());
}

/// Checks what stands after each kind of give-up, and down to which floor.
///
/// Of bases 1 to 5, or fewer. With something needed, the older base is the
/// newest at or below it whose name the disk holds, or an unsure one where no
/// other serves, and it stands past the count. Ahead of a landing the counted
/// make room for the new base in its stead, down to none. With nothing needed
/// the older base goes ahead of a landing or between two, but only past the
/// count: as many stand as are kept, where so many do. A base that was
/// skipped, or that landed above the newest sure one, is counted for nothing
/// until a landing, and left alone. The journal back to genesis stays ahead of
/// a landing while fewer than two sure bases would, unless it was held back,
/// and at one until two such bases have stood, though one alone be kept.
#[test]
fn retain_keeps_one_older_base_where_one_is_needed_and_makes_room_ahead_of_a_landing() {
    let ahead = |count| Retention { most: count, landed: false, ..landed(count, &[]) };
    let between = |count| Retention { landed: false, ..landed(count, &[]) };
    let needs = |needed_above, by| Retention { needed_above, ..by };
    let unsure = |seqs: &[u64], by| Retention { unsure: seqs.to_vec(), ..by };
    let whole = |by| Retention { reaches_genesis: true, ..by };
    let held = |by| Retention { segment_held_back: true, ..whole(by) };
    let cases: [(&str, &[u64], Retention, &[u64], Option<u64>); 32] = [
        ("landed, needed", &[1, 2, 3, 4], needs(1, landed(2, &[])), &[1, 3, 4], Some(1)),
        ("landed, newest at or below", &[1, 2, 4, 5], needs(3, landed(1, &[])), &[2, 5], Some(2)),
        ("landed, below all of them", &[2, 3, 4], needs(1, landed(1, &[])), &[2, 4], Some(2)),
        (
            "landed, genesis stands in",
            &[2, 3, 4],
            Retention { reaches_genesis: true, ..needs(1, landed(1, &[])) },
            &[4],
            Some(0),
        ),
        (
            "landed, the counted base's name is not sure",
            &[2, 3, 4],
            unsure(&[3], needs(3, landed(2, &[]))),
            &[2, 3, 4],
            Some(2),
        ),
        (
            "landed, none but an unsure one serves",
            &[2, 3, 4],
            unsure(&[2], needs(2, landed(1, &[]))),
            &[2, 4],
            Some(2),
        ),
        (
            "landed, and that one is counted",
            &[3, 4],
            unsure(&[3], needs(3, landed(2, &[]))),
            &[3, 4],
            Some(3),
        ),
        ("ahead, needed, two kept", &[1, 3, 4], needs(1, ahead(2)), &[1, 4], Some(1)),
        ("ahead, needed, one kept", &[1, 4], needs(1, ahead(1)), &[1], Some(1)),
        ("ahead, nothing needed", &[1, 3, 4], ahead(2), &[3, 4], Some(3)),
        ("ahead, the count short", &[1, 4], ahead(2), &[1, 4], Some(1)),
        ("ahead, the last that stands", &[1], ahead(1), &[1], Some(1)),
        ("ahead, the newest not sure", &[3, 4], unsure(&[4], ahead(1)), &[3, 4], Some(3)),
        ("ahead, the count short of it", &[2, 3, 4], unsure(&[4], ahead(2)), &[2, 3, 4], Some(2)),
        ("ahead, an older one not sure", &[2, 3, 4], unsure(&[3], ahead(2)), &[3, 4], Some(3)),
        (
            "ahead, one skipped",
            &[2, 3, 4],
            Retention { skipped: vec![4], ..ahead(1) },
            &[3, 4],
            Some(3),
        ),
        ("between, needed", &[1, 3, 4], needs(1, between(2)), &[1, 3, 4], Some(1)),
        ("between, nothing needed", &[1, 3, 4], between(2), &[3, 4], Some(3)),
        ("between, the count short", &[1, 4], between(2), &[1, 4], Some(1)),
        ("ahead, a lone base and genesis", &[4], whole(ahead(2)), &[4], Some(0)),
        ("between, a lone base and genesis", &[4], whole(between(2)), &[4], Some(0)),
        ("ahead, one kept, and genesis", &[3, 4], whole(ahead(1)), &[4], Some(0)),
        ("ahead, genesis, 4 not sure", &[3, 4], unsure(&[4], whole(ahead(2))), &[3, 4], Some(0)),
        ("ahead, genesis and two sure", &[3, 4], whole(ahead(2)), &[3, 4], Some(3)),
        ("ahead, genesis held back", &[4], held(ahead(2)), &[4], Some(4)),
        ("between, genesis held back", &[4], held(between(1)), &[4], Some(4)),
        ("landed, a lone base and genesis", &[4], whole(landed(2, &[])), &[4], Some(0)),
        ("landed, one kept, a lone base", &[4], whole(landed(1, &[])), &[4], Some(0)),
        ("landed, one kept of two", &[3, 4], whole(landed(1, &[])), &[4], Some(4)),
        ("landed, 3 passed over", &[3, 4], whole(landed(2, &[3])), &[4], Some(0)),
        ("landed, 3 not sure", &[3, 4], unsure(&[3], whole(landed(2, &[]))), &[3, 4], Some(0)),
        ("landed, two and genesis", &[3, 4], whole(landed(2, &[])), &[3, 4], Some(3)),
    ];
    for (name, standing, by, left, floor) in cases {
        let dir = tempdir().unwrap();
        for seq in standing {
            fs::write(checkpoint_path(dir.path(), *seq), b"a base").unwrap();
        }
        let past = by.passes(standing);
        let retained = retain(dir.path(), &by).unwrap();
        let stands: Vec<u64> = list(dir.path()).unwrap().iter().map(|cp| cp.seq).collect();
        assert_eq!((stands.as_slice(), retained.floor), (left, floor), "{name}");
        assert!(past || retained.removed.is_empty(), "{name}: asked for wherever something goes");
    }
}

/// A header read by seq — [`header_at`] — answers the file of that name
/// alone, under the checks a header passes without its body, and answers
/// `None` where no file stands or the header refuses: FAIL-QUIET, as the
/// newest read is, and never a listing.
#[test]
fn header_at_answers_one_base_by_its_seq_and_none_where_no_header_stands() {
    let (dir, path) = one_checkpoint(7);
    write(dir.path(), 12, &world(), &CHAIN_HEAD).expect("fixture checkpoint");
    let seven = header_at(dir.path(), 7).expect("the base at 7 answers its header");
    assert_eq!(seven.seq, Seq(7));
    assert_eq!(seven.chain_head, CHAIN_HEAD);
    assert_eq!(seven.len, fs::metadata(path).unwrap().len());
    assert_eq!(header_at(dir.path(), 12).map(|h| h.seq), Some(Seq(12)), "not only the newest");
    assert_eq!(header_at(dir.path(), 8), None, "no file of that name");
    assert_eq!(header_at(dir.path(), 0), None, "genesis is no checkpoint");
    // A header that refuses — a directory squatting on the name — is `None`,
    // not a failure; and a file too short to hold a header likewise.
    fs::create_dir(checkpoint_path(dir.path(), 5)).unwrap();
    assert_eq!(header_at(dir.path(), 5), None);
    fs::write(checkpoint_path(dir.path(), 6), b"SKC4 but short").unwrap();
    assert_eq!(header_at(dir.path(), 6), None);
    // The newest read and this one agree on the newest base.
    assert_eq!(newest_header(dir.path()), header_at(dir.path(), 12));
}

/// THE SEAM AT THE CHECKPOINT WRITE (`test-hooks`): each of its three steps,
/// armed to fail, answers `WriteFail::Io` of the kind armed, naming the
/// step, and leaves what the step's card says — nothing at the creation; no
/// base and no temp file at the sync, the temp file removed before the
/// failure is answered; the base ON DISK at the directory's sync after the
/// rename. Each arm fires ONCE: the same write, re-run with the step
/// unarmed, lands whole. And each of the three takes a panic arm, which
/// unwinds in the step's place and leaves what an unwind leaves — the `Err`
/// arm's removal not run: nothing at the creation, the WHOLE temp file at
/// the sync (header and body, the size the next open reports), the base at
/// the directory's sync — and fires once likewise, the write after it
/// landing over whatever was left.
#[test]
fn each_checkpoint_step_fires_its_arm_once_and_leaves_what_its_card_says() {
    let body_len = codec().serialize(&world()).unwrap().len() as u64;
    for step in [Step::CheckpointCreate, Step::CheckpointSync, Step::CheckpointDirSync] {
        let landed = step == Step::CheckpointDirSync;
        let seam = Seam::default();

        // The failure arm.
        let dir = tempdir().unwrap();
        let tmp = dir.path().join("checkpoint.tmp");
        let base = checkpoint_path(dir.path(), 7);
        seam.fail_the_next(step, io::ErrorKind::StorageFull);
        let refused = super::write(dir.path(), 7, &world(), &CHAIN_HEAD, &seam, || ())
            .expect_err("the armed step fails the write");
        // Before the rename the failure is `Io`; after it, `Landed` — the
        // one arm says the base is on disk.
        let e = match refused {
            WriteFail::Io(e) if !landed => e,
            WriteFail::Landed(e) if landed => e,
            other => {
                panic!("{step:?}: the failure's arm does not say where the rename stood: {other:?}")
            }
        };
        assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{step:?}: the kind armed");
        assert!(e.to_string().contains(&format!("{step:?}")), "{step:?}: names the step: {e}");
        // …named as the real step's failure is: the file, then the act — the
        // directory by its name, never its path.
        let named = match step {
            Step::CheckpointCreate => "checkpoint.tmp: create: ",
            Step::CheckpointSync => "checkpoint.tmp: fsync: ",
            _ => "the journal directory: sync: ",
        };
        assert!(e.to_string().starts_with(named), "{step:?}: names the file and the act: {e}");
        let path = dir.path().display().to_string();
        assert!(!e.to_string().contains(&path), "{step:?}: no byte of the path: {e}");
        assert!(!tmp.exists(), "{step:?}: no temp file survives a failure");
        assert_eq!(base.exists(), landed, "{step:?}: the base is on disk iff the rename ran");
        assert!(seam.armed_steps().is_empty(), "{step:?}: fired and disarmed");
        super::write(dir.path(), 7, &world(), &CHAIN_HEAD, &seam, || ())
            .expect("the step, unarmed, runs for real");
        assert!(!tmp.exists());
        assert_eq!(list(dir.path()).unwrap()[0].load::<Vec<u64>>().unwrap().world, world());

        // The panic arm.
        let dir = tempdir().unwrap();
        let tmp = dir.path().join("checkpoint.tmp");
        let base = checkpoint_path(dir.path(), 7);
        seam.panic_at_the_next(step);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            super::write(dir.path(), 7, &world(), &CHAIN_HEAD, &seam, || ())
        }));
        assert!(unwound.is_err(), "{step:?}: the armed step unwinds the write");
        match step {
            Step::CheckpointCreate => assert!(!tmp.exists() && !base.exists(), "nothing"),
            Step::CheckpointSync => {
                assert!(!base.exists(), "no base");
                assert_eq!(
                    fs::metadata(&tmp).expect("the unwind left the temp file").len(),
                    HEADER_LEN as u64 + body_len,
                    "…whole: the header and the body, as written"
                );
            }
            Step::CheckpointDirSync => assert!(!tmp.exists() && base.exists(), "the base"),
            Step::JournalAppend | Step::JournalBarrier | Step::JournalRepair | Step::TailKeep => {
                unreachable!("not a checkpoint step")
            }
        }
        assert!(seam.armed_steps().is_empty(), "{step:?}: fired and disarmed");
        super::write(dir.path(), 7, &world(), &CHAIN_HEAD, &seam, || ())
            .expect("the step, unarmed, runs for real over what the unwind left");
        assert!(!tmp.exists());
        assert_eq!(list(dir.path()).unwrap()[0].load::<Vec<u64>>().unwrap().world, world());
    }
}

/// Checks the note that says of a checkpoint that the disk may not hold its name.
///
/// It stands after a directory sync that failed, past any later call that
/// writes nothing under that name, and goes with the next one that ends well
/// or with the checkpoint. None is left by a write that ended well, or that
/// failed before the rename. Where it cannot be made no checkpoint lands.
#[test]
fn a_note_stands_beside_a_checkpoint_whose_name_the_disk_may_not_hold() {
    let dir = tempdir().unwrap();
    let write = |seq, fails: Option<Step>| {
        let seam = Seam::default();
        if let Some(step) = fails {
            seam.fail_the_next(step, io::ErrorKind::Other);
        }
        super::write(dir.path(), seq, &world(), &CHAIN_HEAD, &seam, || ())
    };
    let note = |seq| dir.path().join(format!("checkpoint.{seq}.unsafe"));
    write(1, None).unwrap();
    write(2, Some(Step::CheckpointSync)).unwrap_err();
    assert_eq!(noted(dir.path()).unwrap(), Vec::<u64>::new());
    assert!(matches!(write(2, Some(Step::CheckpointDirSync)), Err(WriteFail::Landed(_))));
    assert_eq!(fs::metadata(note(2)).unwrap().len(), 0, "an empty file");
    write(2, Some(Step::CheckpointSync)).unwrap_err();
    assert_eq!(noted(dir.path()).unwrap(), [2], "2 stands, and is no surer");
    let seqs: Vec<u64> = list(dir.path()).unwrap().iter().map(|cp| cp.seq).collect();
    assert_eq!(seqs, [1, 2], "a note is no checkpoint");
    write(2, None).unwrap();
    assert_eq!(noted(dir.path()).unwrap(), Vec::<u64>::new());

    write(3, Some(Step::CheckpointDirSync)).unwrap_err();
    fs::write(note(4), b"").unwrap(); // an end before the rename
    retain(dir.path(), &landed(1, &[3])).unwrap();
    assert_eq!(noted(dir.path()).unwrap(), Vec::<u64>::new(), "each goes with its checkpoint");

    fs::create_dir(note(5)).unwrap();
    let refused = write(5, None).unwrap_err();
    let WriteFail::Io(refused) = refused else { panic!("before the rename: {refused:?}") };
    assert!(refused.to_string().starts_with("checkpoint.5.unsafe: create: "), "{refused}");
    assert!(!checkpoint_path(dir.path(), 5).exists() && !tmp_path(dir.path()).exists());
}
