//! The files at `<root>/<designation>/<hex>`, and the acts on their names.
//!
//! The module holds the spellings a designation and a hex name must have;
//! where a file lives for names that pass them ([`blob_path`], which answers
//! none for a malformed one); the aside name a replaced instance carries
//! until the deferred unlink, and a file the pruner renames aside until its
//! unlink; the listings of the directories that hold those names and open's
//! sweep of the asides ([`sweep_asides`]); open's walk that holds every
//! entry it acts on to what the store makes — no link followed, no file it
//! writes shared, no special file read ([`refuse_links_and_special_files`])
//! — and its probe of the one capability of the volume no other act of the
//! open exercises, a second name for a file ([`probe_hard_link`]); the
//! owner-only modes every directory and file the store makes is born with
//! ([`dir_builder`], [`file_options`]); the removals, each answering the
//! bytes its unlink freed ([`freed_by`]): of a name another remover may have
//! taken first ([`remove_if_present`]) and of one that stands
//! ([`remove_standing`]); the absence rule — not found is none, any other
//! failure an answer ([`not_found_as_none`]) — which every read of a name
//! that answers an absence keeps, save the `is_file` and `is_dir` checks of
//! the finish, the inspection and the pull, which read any failure as
//! absence; the directory fsync every install order under the root ends in
//! (a rename is durable only at its directory's fsync — `media.md` Op
//! inventory 1; the register M-I5 (a)); and the host's two reads at the
//! root ([`free_space`], [`capacity`]): the volume's free space, which the
//! floor is held against at every creation and chunk, and its capacity,
//! which the default per-account limit is a share of, read once at the
//! start. The order that installs a file is the store's (`store.rs`); the
//! logs' is `jsonl.rs`'s.
//!
//! **A failure at a file names its file and its act** ([`named`],
//! [`label`], [`dir_label`]). An I/O error the store answers there reads
//! `{file}: {act}: {cause}` — `blobs/leases.log: cut back: Read-only file
//! system (os error 30)` — its kind kept, the file named as it stands
//! within the data directory (the root's own name first) and never by an
//! absolute path, and a partial by its directory alone, its file name being
//! an upload's identifier (`operations.md` §1.1 row 2's form, the change
//! feed's own: a refused open names its file, the kind kept; the act added,
//! since the store reads, cuts, renames and syncs at its open, and the act
//! is what tells one refusal from another). The store's own refusals at a
//! file — a stopped log, a torn stream, a short partial, a planted entry —
//! name the file in words of their own; the OS's refusal of entropy at a
//! creation or a pull names no file; and the operator's two doors name what
//! they were handed as it was handed in — a source, a root or a board
//! directory that does not stand, a hex the bytes do not hash to. The cause
//! is the OS's, a full volume's spelled first in the operator stream's own
//! words — `the volume is full (No space left on device (os error 28))`
//! ([`Cause`]; `operations.md` §1) — so one search finds every act that
//! failed for room. The operator reads it whole on the daemon's refused
//! start (`skepd: blob store: {e}`), in the open's line for a file it could
//! not remove (`Opened::removal_failed`), in the pruner's line and from the
//! pull; a client reads it in `blob_io`'s detail.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirEntry, FileType};
use std::io;
use std::path::{Component, Path, PathBuf};

/// The prefix of an aside name, `.retired-<hex>-<n>`.
///
/// An aside is the second name a replaced instance carries from the
/// finish's link until the deferred unlink, or the name a file the pruner
/// renames aside carries until its unlink. The leading dot keeps it apart
/// from any hex name, as the partial's is. Nothing names an aside — no
/// lease, no cell — so every reader of a designation directory's blobs or
/// partials passes over one, and the pruner's pass and open's sweep
/// ([`sweep_asides`]) remove it.
const ASIDE_PREFIX: &str = ".retired-";

/// Returns the aside name of `hex` at serial `n`.
///
/// `n` is the serial of the aside names this store makes, a replace's and
/// a rename aside's alike.
pub(crate) fn aside_name(hex: &str, n: u64) -> String {
    format!("{ASIDE_PREFIX}{hex}-{n}")
}

/// Returns whether a directory entry's name is an aside's.
///
/// It has the shape [`aside_name`] spells — the prefix, a hex name, `-`,
/// and a count in at most twenty decimal digits.
pub(crate) fn is_aside_name(name: &str) -> bool {
    name.strip_prefix(ASIDE_PREFIX).and_then(|rest| rest.rsplit_once('-')).is_some_and(|(hex, n)| {
        hex_ok(hex) && !n.is_empty() && n.len() <= 20 && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Returns whether `designation` is a designation's spelling.
///
/// The spelling is 1 to 32 bytes of lowercase letters, digits and `-` — no
/// `/` and no `.`, so no path climbs out of the root by it, and no
/// uppercase, so one designation has one spelling on a volume that folds
/// case. A designation names a directory under the root and a hex a file
/// inside one, so the two never share a listing — though a short hex
/// (`beef`) spells a designation too.
pub(crate) fn designation_ok(designation: &str) -> bool {
    !designation.is_empty()
        && designation.len() <= 32
        && designation.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns whether `hex` is a hex name's spelling.
///
/// The spelling is lowercase hex, an even length between 2 and 128.
pub(crate) fn hex_ok(hex: &str) -> bool {
    hex.len() >= 2
        && hex.len() <= 128
        && hex.len().is_multiple_of(2)
        && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns the last `n` components of `path`, joined by `/`.
///
/// For an entry `n − 1` below the root they begin with the root's own name:
/// the name a line gives it, as it stands within the data directory. The
/// root and prefix components of an absolute path are never among them.
fn within(path: &Path, n: usize) -> String {
    let parts: Vec<String> = path
        .components()
        .filter(|c| !matches!(c, Component::RootDir | Component::Prefix(_)))
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts[parts.len().saturating_sub(n)..].join("/")
}

/// Returns a file's name as a line gives it.
///
/// `path`, an entry `n − 1` below the root, goes by its last `n` components
/// — `label(log, 2)` is `blobs/leases.log`, `label(blob, 3)` is
/// `blobs/blake3/<hex>`.
pub(crate) fn label(path: &Path, n: usize) -> String {
    within(path, n)
}

/// Returns a directory's name as a line gives it.
///
/// Its trailing `/` marks it one: `dir_label(root, 1)` is `blobs/`,
/// `dir_label(designation_dir, 2)` is `blobs/blake3/`.
pub(crate) fn dir_label(dir: &Path, n: usize) -> String {
    format!("{}/", within(dir, n))
}

/// Returns a partial's name as a line gives it: `a partial in blobs/blake3/`.
///
/// It goes by its designation directory `dir` alone: its file name spells
/// an upload's identifier, which no line carries (`operations.md` §1's
/// never list; the D9 vector), and a client's `blob_io` detail is a line of
/// the same text.
pub(crate) fn partial_label(dir: &Path) -> String {
    format!("a partial in {}", dir_label(dir, 2))
}

/// Returns the failure of `act` at `name`, as the store answers it.
///
/// It reads `{name}: {act}: {cause}`, the cause as [`Cause`] spells `e`,
/// `e`'s kind kept, so a caller's match on the kind — the absence rule's
/// `NotFound` among them — reads it unchanged.
pub(crate) fn named(e: io::Error, name: impl fmt::Display, act: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{name}: {act}: {}", Cause(&e)))
}

/// An I/O failure's cause as a line says it.
///
/// It is the OS's text, a full volume's spelled first in the operator
/// stream's own words — `the volume is full (No space left on device (os
/// error 28))` (`operations.md` §1: a cause the OS gives as `StorageFull`
/// reads `the volume is full`, the OS's text beside it) — so one search
/// finds every act that failed for room, the store's beside the journal's
/// and the change feed's. An error the store has already named carries its
/// cause so spelled, and reads as it stands.
pub(crate) struct Cause<'a>(pub(crate) &'a io::Error);

impl fmt::Display for Cause<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An OS error, or a bare kind, carries no text of the store's; a named
        // one (`io::Error::new`) does, its cause spelled when it was named.
        if self.0.kind() == io::ErrorKind::StorageFull && self.0.get_ref().is_none() {
            write!(f, "the volume is full ({})", self.0)
        } else {
            write!(f, "{}", self.0)
        }
    }
}

/// Returns every directory under `root`, by name, in name order.
///
/// It answers them whatever the names; a reader of designations alone
/// passes over the rest.
///
/// # Errors
///
/// The root's listing failing, named (`list`).
pub(crate) fn dirs_under(root: &Path) -> io::Result<Vec<String>> {
    let listed = |e| named(e, dir_label(root, 1), "list");
    let mut out = Vec::new();
    for entry in fs::read_dir(root).map_err(listed)? {
        let entry = entry.map_err(listed)?;
        if entry.file_type().map_err(listed)?.is_dir() {
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    out.sort();
    Ok(out)
}

/// Returns the names in `<root>/<designation>/` that `keep` accepts.
///
/// `keep` is handed each name and its entry's kind; the names come in name
/// order — none where the designation is malformed or its directory
/// absent.
///
/// # Errors
///
/// The directory's listing failing, save for its absence, named (`list`).
pub(crate) fn names_in(
    root: &Path,
    designation: &str,
    keep: impl Fn(&str, FileType) -> bool,
) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    if !designation_ok(designation) {
        return Ok(out);
    }
    let dir = root.join(designation);
    let listed = |e| named(e, dir_label(&dir, 2), "list");
    let Some(entries) = not_found_as_none(fs::read_dir(&dir)).map_err(listed)? else {
        return Ok(out);
    };
    for entry in entries {
        let entry = entry.map_err(listed)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if keep(&name, entry.file_type().map_err(listed)?) {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

/// What open's sweep of the asides did ([`sweep_asides`]).
///
/// The figures are the open's account's ([`Opened`](crate::Opened)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Swept {
    /// Asides removed.
    pub removed: usize,
    /// Asides left, their removal failed, for the next open.
    ///
    /// The pruner's pass also removes one under a designation this build
    /// pins, where it judges files.
    pub left: usize,
    /// The bytes the removals freed.
    pub freed: u64,
    /// The first removal that failed, in the store's words, where one did.
    ///
    /// A directory's fsync after a removal is among them.
    pub failed: Option<String>,
}

/// Removes, at open, every aside in every designation directory under `root`.
///
/// Each directory is fsynced where one went. The asides are the second
/// names a replace left that its deferred unlink never took — a crash's
/// between the finish's answer and that unlink, or a finish's that failed
/// past its link — and the files the pruner renamed aside that a crash or
/// a failure kept from their unlink. Nothing names an aside, so nothing is
/// lost. Answers the count removed and the bytes their unlinks freed — an
/// aside that shares its inode with its hash's name, a crash's between a
/// replace's link and its rename, frees none — for the open's account
/// ([`Swept`]).
///
/// **An aside the volume will not remove stops nothing.** Where its
/// removal fails, the aside is left where it stands — for the next open,
/// and for the pruner's pass under a designation this build pins — and the
/// sweep goes on, as it does past a directory's fsync after its removals
/// that fails. It counts each failed removal as an aside left, a name gone
/// before its removal among them, and keeps the first failure's words, each
/// named (`remove`, `fsync`); an fsync's failure counts no aside, each
/// having gone.
///
/// # Errors
///
/// A listing failing, named (`list`): with nothing to walk, nothing is
/// judged.
pub(crate) fn sweep_asides(root: &Path) -> io::Result<Swept> {
    let mut swept = Swept::default();
    for dir_name in dirs_under(root)? {
        let asides = names_in(root, &dir_name, |name, _| is_aside_name(name))?;
        let dir = root.join(&dir_name);
        let mut removed = 0;
        for name in &asides {
            let aside = dir.join(name);
            match remove_standing(&aside) {
                Ok(freed) => {
                    swept.freed += freed;
                    removed += 1;
                }
                Err(e) => {
                    swept.failed.get_or_insert_with(|| named(e, label(&aside, 3), "remove").to_string());
                    swept.left += 1;
                }
            }
        }
        if removed > 0 {
            if let Err(e) = fsync_dir(&dir) {
                swept.failed.get_or_insert_with(|| named(e, dir_label(&dir, 2), "fsync").to_string());
            }
        }
        swept.removed += removed;
    }
    Ok(swept)
}

/// Checks that nothing open acts on is followed or shared.
///
/// Every entry under `root`, and every entry in each designation directory
/// there, is a directory or a regular file — the two kinds this store makes
/// — and every regular file has one link, save a file at a hex name and an
/// aside. Open cuts the logs at their torn tails and the partials past their
/// records, and rewrites the logs through their compaction twins; while it
/// serves, the store appends to the logs, writes the partials, and creates,
/// renames over and unlinks names in the designation directories. Through a
/// symbolic link each of those acts lands outside the root; through a
/// second hard link the cuts and writes land in a file that is also another
/// name's — the journal's, beside `blobs/` on the board's one volume; and on
/// a FIFO open's read of a log never ends. No build of this store makes any
/// of them, so one standing here was planted — a compromise's, which the
/// remediation that keeps the files leaves (`media.md` §Recovery, "a
/// compromise's remediation discards every media store but the files"), or
/// a copy's that was not the board's own — and it fails the open, named,
/// before any act. The board directory is one volume (§Recovery, the
/// deployment list's item (2)), so no link here is the operator's. A file
/// at a hex name and an aside are held to their kind and never to their
/// count of links: no act writes either in place — each is renamed onto,
/// linked, unlinked or read — and a replace gives the replaced instance its
/// aside as a second link, which a crash between that link and the rename
/// leaves standing beside the hash. Every other regular file the store
/// makes — a log, a twin, a partial — it writes in place. The walk enters
/// the directories whose names a designation can spell, the ones every
/// other walk of the store enters (`names_in`).
///
/// # Errors
///
/// **One refusal counts every entry, and is one line of bounded length**,
/// as `InvalidData`: the walk reads the whole tree first, so a tree holding
/// several — a hard-link copy gives every log and partial a second link at
/// once — costs the operator one refused start and not one per entry; and
/// the refusal says what made each kind and the act that clears it
/// ([`Refused`]). It names the entries in at most [`PLANTED_NAMED`] clauses
/// and counts the rest by kind, so a tree of thousands — one linked back
/// from another disk holds a symbolic link at every hex name — still
/// refuses in one line whose acts end it, whole under a log collector's
/// line limit. A partial is named by its directory alone, its file name
/// being an upload's identifier, so the partials of one directory and one
/// count of links are one clause, counted. An entry gone between its
/// listing and the read of its links — an inspection beside a serving
/// daemon, whose finishes rename partials away — is passed over; any other
/// failure of a listing or a stat is answered, named (`list`, `stat`).
pub(crate) fn refuse_links_and_special_files(root: &Path) -> io::Result<()> {
    let listed = |e| named(e, dir_label(root, 1), "list");
    let mut planted = Vec::new();
    for entry in fs::read_dir(root).map_err(listed)? {
        let entry = entry.map_err(listed)?;
        // Under the root the store makes the designation directories, and
        // the two logs and their twins, each written in place.
        planted.extend(planted_at(&entry, At::Root(label(&entry.path(), 2)), true)?);
        if entry.file_type().map_err(listed)?.is_dir() && designation_ok(&entry.file_name().to_string_lossy()) {
            let dir = entry.path();
            let listed = |e| named(e, dir_label(&dir, 2), "list");
            let Some(inner) = not_found_as_none(fs::read_dir(&dir)).map_err(listed)? else {
                continue;
            };
            for inner in inner {
                let inner = inner.map_err(listed)?;
                let file_name = inner.file_name().to_string_lossy().into_owned();
                let written_in_place = !(hex_ok(&file_name) || is_aside_name(&file_name));
                let at = if file_name.starts_with(".upload-") {
                    At::PartialIn(dir_label(&dir, 2))
                } else {
                    At::Inner(label(&inner.path(), 3))
                };
                planted.extend(planted_at(&inner, at, written_in_place)?);
            }
        }
    }
    if planted.is_empty() {
        return Ok(());
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, Refused { root: dir_label(root, 1), planted }.to_string()))
}

/// What stands at a name the store makes, other than what it makes there.
///
/// The variants are ordered as the refusal orders the clauses of one name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Found {
    /// A symbolic link, which the store never makes and never follows.
    SymbolicLink,
    /// A FIFO, a socket or a device.
    ///
    /// The store never makes one and never reads one.
    SpecialFile,
    /// A file the store writes in place, sharing its inode with another name.
    ///
    /// It holds this many links in all.
    Links(u64),
}

impl Found {
    /// Returns the kind it counts as among the entries past the named ones.
    ///
    /// The named ones are those a refusal names; the kind is its place in
    /// [`KINDS`].
    fn kind(self) -> usize {
        match self {
            Found::SymbolicLink => 0,
            Found::SpecialFile => 1,
            Found::Links(_) => 2,
        }
    }
}

/// The kinds a refusal counts the entries past its named clauses by.
///
/// Each is spelled as one and as many: `and 193 more symbolic links`.
const KINDS: [(&str, &str); 3] = [
    ("symbolic link", "symbolic links"),
    ("special file", "special files"),
    ("file with a second link", "files with a second link"),
];

/// Where a refused entry stands, as a line names it.
///
/// The variants are ordered as the refusal names them: the root's own
/// entries first, the logs and their twins among them; then the partials,
/// one name per directory; then every other entry in a designation
/// directory, by name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    /// An entry under the root, by its place: `blobs/uploads.log`.
    Root(String),
    /// A partial, by its designation directory alone: `blobs/blake3/`.
    ///
    /// Its file name is an upload's identifier, which no line carries.
    PartialIn(String),
    /// Any other entry in a designation directory, by its place.
    ///
    /// Its place reads `blobs/blake3/<hex>`.
    Inner(String),
}

/// One entry, as a line names it.
///
/// A partial reads `a partial in {dir}` ([`partial_label`]'s words), every
/// other entry its place.
impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            At::Root(name) | At::Inner(name) => f.write_str(name),
            At::PartialIn(dir) => write!(f, "a partial in {dir}"),
        }
    }
}

/// One entry the walk refuses: where it stands, and what stands there.
struct Planted {
    at: At,
    found: Found,
}

/// The most names one of the open's refusals lists: eight, interim.
///
/// The walk's refusal names its entries in at most this many clauses and
/// counts the rest by kind; the refusal of an upload log naming functions
/// this build does not compute (`store.rs`) names at most this many of them
/// and counts the rest. Each is one line whose acts end it, however many a
/// tree or a log holds — a line of one clause per entry over ten thousand
/// passes the 16 KiB a container's log driver splits a line at (journald's
/// 48 KiB not long after), its act landing in a record of its own, the
/// `skepd: ` prefix far above it.
pub(crate) const PLANTED_NAMED: usize = 8;

/// The walk's one refusal.
///
/// It says how many entries the walk found, at most [`PLANTED_NAMED`]
/// clauses naming them — one per place and kind, the partials of one
/// directory and one count of links one clause, counted — in [`At`]'s order
/// and the entries past them counted by kind, then the cause and the act
/// for each kind among them all.
struct Refused {
    root: String,
    planted: Vec<Planted>,
}

/// A refusal's clause: the `count` entries at `at` that `found` stands at.
///
/// It reads `blobs/leases.log is a symbolic link`, or `3 partials in
/// blobs/blake3/ have 2 links`.
struct Clause<'a> {
    at: &'a At,
    found: Found,
    count: usize,
}

impl fmt::Display for Clause<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = self.count == 1;
        match (self.at, one) {
            (at, true) => write!(f, "{at}")?,
            (At::PartialIn(dir), false) => write!(f, "{} partials in {dir}", self.count)?,
            // Two names one place: a directory's names that differ in bytes
            // no UTF-8 spells, read lossily alike.
            (At::Root(name) | At::Inner(name), false) => write!(f, "{} entries named {name}", self.count)?,
        }
        match (self.found, one) {
            (Found::SymbolicLink, true) => f.write_str(" is a symbolic link"),
            (Found::SymbolicLink, false) => f.write_str(" are symbolic links"),
            (Found::SpecialFile, true) => f.write_str(" is a special file"),
            (Found::SpecialFile, false) => f.write_str(" are special files"),
            (Found::Links(n), true) => write!(f, " has {n} links"),
            (Found::Links(n), false) => write!(f, " have {n} links"),
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.planted.len();
        let (entries, them) = if n == 1 { ("entry", "it") } else { ("entries", "them") };
        write!(
            f,
            "{} holds {n} {entries} the blob store never makes, and nothing was followed or written through {them}: ",
            self.root
        )?;
        let mut clauses: BTreeMap<(&At, Found), usize> = BTreeMap::new();
        for planted in &self.planted {
            *clauses.entry((&planted.at, planted.found)).or_default() += 1;
        }
        let mut more = [0usize; KINDS.len()];
        for (i, ((at, found), count)) in clauses.into_iter().enumerate() {
            if i >= PLANTED_NAMED {
                more[found.kind()] += count;
                continue;
            }
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{}", Clause { at, found, count })?;
        }
        let counted: Vec<String> = more
            .iter()
            .zip(KINDS)
            .filter(|(m, _)| **m > 0)
            .map(|(m, (one, many))| format!("{m} more {}", if *m == 1 { one } else { many }))
            .collect();
        if !counted.is_empty() {
            write!(f, "; and {}", counted.join(", "))?;
        }
        f.write_str(".")?;
        if self.planted.iter().any(|p| matches!(p.found, Found::Links(_))) {
            f.write_str(
                " A second link is another name sharing the file — a hard-link copy (cp -al, ln) makes one — and \
                 the store writes that file in place, so its next write would change the copy too: give the copy \
                 bytes of its own (cp -a), or remove it.",
            )?;
        }
        if self.planted.iter().any(|p| !matches!(p.found, Found::Links(_))) {
            f.write_str(
                " A symbolic link or a special file stands where the store's own file belongs: remove it, and put \
                 back the store's file from the board directory's copy (Restore).",
            )?;
        }
        f.write_str(" Then try again.")
    }
}

/// Returns the entry's refusal, if it is not what the store makes at `at`.
///
/// The store makes a directory, or a regular file — one with a single link
/// where the store writes it in place (`written_in_place`). Its kind is
/// read without following it; a file gone before its links are read is
/// none.
///
/// # Errors
///
/// The read of its kind or of its links failing, save that absence, named
/// (`stat`).
fn planted_at(entry: &DirEntry, at: At, written_in_place: bool) -> io::Result<Option<Planted>> {
    let stat = |e| named(e, &at, "stat");
    let kind = entry.file_type().map_err(stat)?;
    let found = if kind.is_dir() {
        None
    } else if kind.is_symlink() {
        Some(Found::SymbolicLink)
    } else if !kind.is_file() {
        Some(Found::SpecialFile)
    } else if written_in_place {
        let Some(meta) = not_found_as_none(entry.metadata()).map_err(stat)? else {
            return Ok(None);
        };
        let n = link_count(&meta);
        (n > 1).then_some(Found::Links(n))
    } else {
        None
    };
    Ok(found.map(|found| Planted { at, found }))
}

/// Returns a regular file's count of links.
///
/// On a non-unix target it is one, the count unread; v1 targets unix.
fn link_count(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::nlink(meta)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        1
    }
}

/// The directory the hard-link probe makes and removes under the root.
///
/// It is `.link-probe`: its leading dot no designation spells
/// ([`designation_ok`]), so open's walk passes over what it holds; and the
/// open that makes it removes it before it answers, or fails — one whose
/// probe file cannot be made, or whose removal fails, leaves it to the next
/// open — so no store that serves has one standing.
const LINK_PROBE: &str = ".link-probe";

/// Probes the volume at open for a second name for a file, a hard link.
///
/// It is the one capability of the volume the store needs that no other act
/// of the open exercises — a second name for a file, which a replace gives
/// the replaced instance before its rename (the finish's aside,
/// `store.rs`), so every re-PUT of a file the board holds takes one. On a
/// volume that makes none — FAT, exFAT, a share that refuses them — the
/// store would serve every new upload and fail every re-PUT at its install,
/// the client's `blob_io` then telling a file already here from a fresh one
/// (`media.md` Op inventory 1, "no answer of the upload says whether the
/// file was already here"). So the open makes one, inside a directory of
/// its own ([`LINK_PROBE`]). A probe a kill cut short, or a failed open
/// left, is removed first, by the same names, and the probe's own after its
/// link, so an open that succeeds answers with none standing; one whose
/// probe file cannot be made fails, its probe directory left for the next
/// open to remove.
///
/// # Errors
///
/// The open refuses where the volume refuses the link ([`makes_no_link`]),
/// naming the volume's lack and the act that clears it, the OS's kind kept;
/// any other failure of the probe is the act's own, its file and its cause
/// named; a probe that cannot be removed fails the open, named — an I/O
/// failure is no absence.
pub(crate) fn probe_hard_link(root: &Path) -> io::Result<()> {
    probe_hard_link_by(root, |name, second| fs::hard_link(name, second))
}

/// Runs [`probe_hard_link`], its second name made by `link`.
///
/// `link` is the act the unit suite fails in its place.
///
/// # Errors
///
/// As [`probe_hard_link`]'s, a failure of `link` among them.
fn probe_hard_link_by(root: &Path, link: impl FnOnce(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    let dir = root.join(LINK_PROBE);
    let names = [dir.join("a"), dir.join("b")];
    clear_probe(&dir, &names)?;
    dir_builder().create(&dir).map_err(|e| named(e, dir_label(&dir, 2), "create"))?;
    let [name, second] = &names;
    file_options().write(true).create_new(true).open(name).map_err(|e| named(e, label(name, 3), "create"))?;
    let linked = link(name, second).map_err(|e| {
        if !makes_no_link(&e) {
            return named(e, label(second, 3), "link");
        }
        let at = dir_label(root, 1);
        io::Error::new(
            e.kind(),
            format!(
                "{at}: link: {}: the volume under {at} makes no second name for a file (a hard link), which a \
                 re-PUT of a file the board holds needs; put the data directory on a filesystem that makes hard \
                 links — APFS, HFS+, ext4, XFS, btrfs, ZFS; not FAT or exFAT, nor a share that refuses them — and \
                 start again",
                Cause(&e)
            ),
        )
    });
    // The probe's names go whatever the link answered: where it was refused,
    // the refusal is the open's answer, and a name this removal could not
    // take the next open's to remove.
    let cleared = clear_probe(&dir, &names);
    linked.and(cleared)
}

/// Removes the probe's two names and its directory where they stand.
///
/// They are a kill's or a failed open's leftovers before the probe, the
/// probe's own after it.
///
/// # Errors
///
/// Any failure but absence, its file named (`remove`).
fn clear_probe(dir: &Path, names: &[PathBuf; 2]) -> io::Result<()> {
    for name in names {
        not_found_as_none(fs::remove_file(name)).map_err(|e| named(e, label(name, 3), "remove"))?;
    }
    not_found_as_none(fs::remove_dir(dir)).map_err(|e| named(e, dir_label(dir, 2), "remove"))?;
    Ok(())
}

/// Returns whether a link's failure is the volume's refusal of hard links.
///
/// The refusals are `EPERM`, Linux's answer from a filesystem that makes
/// none (FAT, exFAT); `ENOTSUP` or `EOPNOTSUPP`, macOS's and a network
/// share's; `ENOSYS`. Every other failure — a full volume, a failing device
/// — is the act's own.
fn makes_no_link(e: &io::Error) -> bool {
    use rustix::io::Errno;
    Errno::from_io_error(e).is_some_and(|n| [Errno::PERM, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&n))
}

/// Reads `result` by the absence rule: not found is none.
///
/// The rule is spelled here, and by hand in `Store::rename_aside`'s match:
/// `Ok(Some(value))` where the name stands, and `Ok(None)` where nothing
/// does (`NotFound`).
///
/// # Errors
///
/// Every other failure is answered — an I/O failure is no absence (the
/// register M-I5 (c)).
pub(crate) fn not_found_as_none<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removes the file at `path`, where one stands.
///
/// Answers `Ok(Some(freed))` where a file went, the bytes its unlink freed
/// ([`freed_by`]); `Ok(None)` where none stood — a name another remover took
/// first (the pruner's pass, open's sweep, the deferred unlink) leaves
/// nothing to do.
///
/// # Errors
///
/// Any other failure, the OS's alone: the caller names the file
/// ([`named`]), a partial by its directory.
pub(crate) fn remove_if_present(path: &Path) -> io::Result<Option<u64>> {
    let Some(meta) = not_found_as_none(fs::symlink_metadata(path))? else {
        return Ok(None);
    };
    Ok(not_found_as_none(fs::remove_file(path))?.map(|()| freed_by(&meta)))
}

/// Removes the file at `path`, which stands.
///
/// These are open's own removals, which nothing races. Answers the bytes
/// its unlink freed ([`freed_by`]).
///
/// # Errors
///
/// Any failure, the OS's alone, the caller naming the file ([`named`]): a
/// name gone here is a failure like any other.
pub(crate) fn remove_standing(path: &Path) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    fs::remove_file(path)?;
    Ok(freed_by(&meta))
}

/// Returns the bytes an unlink frees, read off the file's metadata before it.
///
/// They are its length where the unlink takes its last name, and nothing
/// where another name still holds it — a replaced instance's aside sharing
/// an inode with its hash's name, a hard-link copy's second name — so a
/// removal's figure is what the volume regains, and an act that unlinked
/// files and freed nothing says so.
fn freed_by(meta: &fs::Metadata) -> u64 {
    if link_count(meta) > 1 {
        0
    } else {
        meta.len()
    }
}

/// A directory's mode, owner-only: `0700`, beside a file's `0600`.
///
/// They are set at creation, so the process umask cannot loosen them: the
/// deposited bytes are the depositors' own, owner-only from the first
/// grain. Every directory and file the store makes is born with them,
/// through [`dir_builder`] and [`file_options`], its one way to make either;
/// a rename carries a file's mode onto its new name, and a directory or a
/// file that already stands keeps the mode it has. A pin, moved by a design
/// decision and set by no operator: the service units' umask, `077`, is a
/// second guard beside it (`RUNBOOK.md` §9), and `tests/it/modes.rs` holds
/// every entry the store makes to these exact bits. On a non-unix target no
/// mode is set; v1 targets unix.
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// A file's mode, owner-only: `DIR_MODE`'s card says why.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// Returns a builder for a directory the store makes, born owner-only.
///
/// Its mode is `DIR_MODE`; the caller says whether it makes the parents
/// too.
pub(crate) fn dir_builder() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, DIR_MODE);
    builder
}

/// Returns the open options of a file the store makes, born owner-only.
///
/// Its mode is `FILE_MODE`; the caller says how it opens.
pub(crate) fn file_options() -> fs::OpenOptions {
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, FILE_MODE);
    opts
}

/// Fsyncs a directory, so entry changes inside it are durable.
///
/// The changes are creations, removals and renames (the kernel's own
/// discipline, `journal/segment.rs`). On a non-unix target this is a no-op;
/// v1 targets unix.
///
/// # Errors
///
/// The directory's open or sync failing, the OS's alone: the caller names
/// the directory by its depth ([`named`]).
pub(crate) fn fsync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Returns the volume's free space at the root `path`, in bytes.
///
/// It is what the floor reads: the blocks available to an unprivileged
/// writer times the fragment size. Bytes alone: the volume's inodes
/// (`f_favail`) are not read, and on a volume of many small deposits — each
/// one file and one inode, however few its bytes — they run out first,
/// every write then refused as the volume full while this figure says there
/// is room (`RUNBOOK.md` §1).
///
/// # Errors
///
/// The `statvfs` read failing, named (`statvfs`).
pub(crate) fn free_space(path: &Path) -> io::Result<u64> {
    let v = rustix::fs::statvfs(path).map_err(|e| named(e.into(), dir_label(path, 1), "statvfs"))?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize))
}

/// Returns the volume's capacity at the root `path`, in bytes.
///
/// It is the same `statvfs` read as [`free_space`]'s, its total blocks
/// times the fragment size: what the daemon's default per-account limit is
/// a share of, read once at its start.
///
/// # Errors
///
/// The `statvfs` read failing, named (`statvfs`).
pub(crate) fn capacity(path: &Path) -> io::Result<u64> {
    let v = rustix::fs::statvfs(path).map_err(|e| named(e.into(), dir_label(path, 1), "statvfs"))?;
    Ok(v.f_blocks.saturating_mul(v.f_frsize))
}

/// Returns the path of a blob of `designation` and `hex` under `root`.
///
/// `None` where either name is malformed — the name check a caller's names
/// pass before they become a blob's path
/// ([`Store::blob_path`](crate::Store::blob_path)).
pub(crate) fn blob_path(root: &Path, designation: &str, hex: &str) -> Option<PathBuf> {
    (designation_ok(designation) && hex_ok(hex)).then(|| root.join(designation).join(hex))
}

#[cfg(test)]
mod tests;
