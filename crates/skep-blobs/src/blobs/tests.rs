use super::*;

/// An aside name has the shape `aside_name` spells.
///
/// It is the prefix, a hex name, `-`, a decimal count of at most twenty
/// digits, the most `u64::MAX` takes — and nothing else that begins with
/// the prefix.
#[test]
fn an_aside_name_is_exactly_what_aside_name_spells() {
    let hex = "ab".repeat(32);
    assert!(is_aside_name(&aside_name(&hex, 0)));
    assert!(is_aside_name(&aside_name(&hex, u64::MAX)));
    for near in [
        ".retired-".to_string(),
        ".retired-x".to_string(),
        format!(".retired-{hex}"),
        format!(".retired-{hex}-"),
        format!(".retired-{hex}-1x"),
        format!(".retired-{hex}-{}", "1".repeat(21)),
        format!(".retired-{}-1", hex.to_uppercase()),
        format!(".retired-{hex}-1/../x"),
        format!("retired-{hex}-1"),
    ] {
        assert!(!is_aside_name(&near), "{near}");
    }
}

/// A failure names its file within the data directory and keeps its kind.
///
/// A file, a directory and a partial are each named by their place under
/// the root, the root's own name first — never by the absolute path a
/// client's `blob_io` would carry, never by a partial's identifier — and
/// the error reads `{name}: {act}: {cause}`, its kind the OS's, so the
/// absence rule and a caller's match read it unchanged.
#[test]
fn a_failure_names_its_file_within_the_data_directory_and_keeps_its_kind() {
    let root = Path::new("/srv/board/blobs");
    let designation_dir = root.join("blake3");
    assert_eq!(label(&root.join("leases.log"), 2), "blobs/leases.log");
    assert_eq!(label(&designation_dir.join("ab"), 3), "blobs/blake3/ab");
    assert_eq!(dir_label(root, 1), "blobs/");
    assert_eq!(dir_label(&designation_dir, 2), "blobs/blake3/");
    assert_eq!(partial_label(&designation_dir), "a partial in blobs/blake3/");
    assert_eq!(label(Path::new("/leases.log"), 2), "leases.log", "no root component is named");
    let failed =
        named(io::Error::from(io::ErrorKind::PermissionDenied), label(&root.join("leases.log"), 2), "cut back");
    assert_eq!(failed.kind(), io::ErrorKind::PermissionDenied, "the kind kept");
    let text = failed.to_string();
    assert!(text.starts_with("blobs/leases.log: cut back: "), "{text}");
    assert!(!text.contains("/srv"), "no absolute path: {text}");
    let absent = named(io::Error::from(io::ErrorKind::NotFound), "blobs/uploads.log", "read");
    assert!(matches!(not_found_as_none::<()>(Err(absent)), Ok(None)), "a named absence is still an absence");
}

/// A full volume's cause is spelled in the stream's words, once.
///
/// The words are `Cause`'s (`operations.md` §1: `the volume is full`, the
/// OS's text beside it): the OS's `ENOSPC` named at a file reads `{file}:
/// {act}: the volume is full ({the OS's text})`, its kind kept; named
/// again around another act, the words stand once; every other cause is
/// the OS's text alone.
#[cfg(unix)]
#[test]
fn a_full_volumes_cause_reads_the_volume_is_full_once() {
    let enospc = || io::Error::from_raw_os_error(28);
    let full = named(enospc(), "blobs/leases.log", "append");
    assert_eq!(full.kind(), io::ErrorKind::StorageFull, "the kind kept");
    assert_eq!(full.to_string(), format!("blobs/leases.log: append: the volume is full ({})", enospc()));
    let again = named(full, "blobs/", "fsync");
    assert_eq!(again.to_string().matches("the volume is full").count(), 1, "said once: {again}");
    let other = named(io::Error::from_raw_os_error(30), "blobs/leases.log", "cut back");
    assert!(!other.to_string().contains("the volume is full"), "{other}");
}

/// A removal answers the bytes its unlink freed (`freed_by`).
///
/// It answers a file's length where the unlink takes its last name;
/// nothing where another name still holds the inode — an aside beside its
/// hash's name, a hard-link copy's second name — and its length once the
/// last goes; none where no file stands; and a removal of a file that
/// must stand fails where it does not.
#[cfg(unix)]
#[test]
fn a_removal_answers_the_bytes_its_unlink_freed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let alone = dir.path().join("alone");
    fs::write(&alone, b"12345").unwrap();
    assert_eq!(remove_if_present(&alone).unwrap(), Some(5), "its last name: its length");
    assert_eq!(remove_if_present(&alone).unwrap(), None, "nothing stands: none");
    let hash = dir.path().join("hash");
    let aside = dir.path().join("aside");
    fs::write(&hash, b"1234567").unwrap();
    fs::hard_link(&hash, &aside).unwrap();
    assert_eq!(remove_standing(&aside).unwrap(), 0, "another name holds the inode: nothing freed");
    assert_eq!(remove_standing(&hash).unwrap(), 7, "the last name: its length");
    assert_eq!(remove_standing(&hash).map_err(|e| e.kind()), Err(io::ErrorKind::NotFound));
}

/// One refusal is one line of bounded length (`Refused`, `PLANTED_NAMED`).
///
/// Every entry is counted; at most eight clauses name them — the root's
/// own entries first, then the partials, those of one directory and one
/// count of links one clause however many, then every other entry by
/// name, whatever order the walk met them in; the entries past them are
/// counted by kind; and the act for each kind among them all stands at
/// its end — a kind met only past the named clauses among them.
#[test]
fn a_refusal_names_eight_clauses_and_counts_the_rest_by_kind() {
    let inner = |name: String, found| Planted { at: At::Inner(format!("blobs/blake3/{name}")), found };
    let links = |n: usize| (0..n).rev().map(|i| inner(format!("{i:04}"), Found::SymbolicLink)).collect::<Vec<_>>();
    let mut planted = links(200);
    planted.push(inner("fifo".into(), Found::SpecialFile));
    for _ in 0..3 {
        planted.push(Planted { at: At::PartialIn("blobs/blake3/".into()), found: Found::Links(2) });
    }
    planted.push(Planted { at: At::Root("blobs/uploads.log".into()), found: Found::Links(2) });
    let text = Refused { root: "blobs/".into(), planted }.to_string();
    let named: Vec<String> = (0..6).map(|i| format!("blobs/blake3/{i:04} is a symbolic link")).collect();
    assert_eq!(
        text,
        format!(
            "blobs/ holds 205 entries the blob store never makes, and nothing was followed or written through \
             them: blobs/uploads.log has 2 links; 3 partials in blobs/blake3/ have 2 links; {}; and 194 more \
             symbolic links, 1 more special file. A second link is another name sharing the file — a hard-link \
             copy (cp -al, ln) makes one — and the store writes that file in place, so its next write would \
             change the copy too: give the copy bytes of its own (cp -a), or remove it. A symbolic link or a \
             special file stands where the store's own file belongs: remove it, and put back the store's file \
             from the board directory's copy (Restore). Then try again.",
            named.join("; ")
        )
    );
    let mut planted = links(8);
    planted.push(inner("zzzz".into(), Found::Links(3)));
    let past = Refused { root: "blobs/".into(), planted }.to_string();
    assert!(
        past.contains("is a symbolic link; and 1 more file with a second link. A second link is another name"),
        "the act of a kind met only past the named clauses: {past}"
    );
    let one = Refused { root: "blobs/".into(), planted: vec![inner("ab".into(), Found::SpecialFile)] };
    assert_eq!(
        one.to_string(),
        "blobs/ holds 1 entry the blob store never makes, and nothing was followed or written through it: \
         blobs/blake3/ab is a special file. A symbolic link or a special file stands where the store's own file \
         belongs: remove it, and put back the store's file from the board directory's copy (Restore). Then try \
         again.",
        "one entry, one clause, no count past it"
    );
}

/// The hard-link probe refuses a volume that makes none, leaving nothing.
///
/// In `probe_hard_link`, a link refused as a volume that makes none
/// refuses one — `EPERM`, `ENOTSUP`, `EOPNOTSUPP`, `ENOSYS` — answers the
/// volume's lack and the act that clears it, the OS's kind kept; any other
/// failure of the link is the act's own, its file named; either way the
/// probe leaves no name under the root, nor where it answers, as this
/// volume's link does.
#[cfg(unix)]
#[test]
fn the_hard_link_probe_refuses_a_volume_that_makes_none_and_leaves_nothing() {
    use rustix::io::Errno;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("blobs");
    fs::create_dir(&root).unwrap();
    let left = || fs::read_dir(&root).unwrap().count();
    for errno in [Errno::PERM, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
        let os = || io::Error::from_raw_os_error(errno.raw_os_error());
        let refused = probe_hard_link_by(&root, |_, _| Err(os())).expect_err("the volume refuses a link");
        assert_eq!(refused.kind(), os().kind(), "the kind kept");
        let text = refused.to_string().replace(&os().to_string(), "{error}");
        assert!(text.starts_with("blobs/: link: {error}: the volume under blobs/ makes no second name"), "{text}");
        assert_eq!(left(), 0, "{errno:?}: no name of the probe's left under the root");
    }
    let io = || io::Error::from_raw_os_error(Errno::IO.raw_os_error());
    let failed = probe_hard_link_by(&root, |_, _| Err(io())).expect_err("a failing device");
    assert_eq!(failed.to_string(), format!("blobs/.link-probe/b: link: {}", io()), "the act's own failure");
    assert_eq!(left(), 0, "no name of the probe's left under the root");
    probe_hard_link(&root).expect("this volume makes hard links");
    assert_eq!(left(), 0, "the probe leaves nothing");
}

/// The runbook quotes the hard-link probe's refusal whole.
///
/// Each refusal of a volume that makes no second name — `EPERM`, `ENOTSUP`,
/// `EOPNOTSUPP`, `ENOSYS` — stands in `RUNBOOK.md` on a line of its own,
/// after the daemon's `skepd: blob store: `, the OS's words as `{error}`.
#[cfg(unix)]
#[test]
fn runbook_quotes_the_hard_link_probes_refusal_whole() {
    use rustix::io::Errno;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("blobs");
    fs::create_dir(&root).unwrap();
    let runbook = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../RUNBOOK.md")).unwrap();
    for errno in [Errno::PERM, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
        let os = || io::Error::from_raw_os_error(errno.raw_os_error());
        let refused = probe_hard_link_by(&root, |_, _| Err(os())).expect_err("the volume refuses a link");
        let text = refused.to_string().replace(&os().to_string(), "{error}");
        assert!(runbook.contains(&format!("skepd: blob store: {text}\n")), "RUNBOOK.md quotes it whole: {text}");
    }
}
