//! Checkpoint files (§6): serialized worlds a recovery starts from.
//!
//! A checkpoint is a serialized `W` @ `Seq` — a recoverable prefix-fold
//! cache, written temp → fsync → atomic-rename, with a header checksum over
//! the serialized `W` bytes. That checksum is what load validates before
//! trusting a base (serde deserialization alone does not reliably detect
//! bit-rot, and a silently-wrong base would defeat the `BadCheckpoint`
//! fallback chain).
//!
//! Layout (`SKC4`): `[magic 4][seq u64 LE][crc32c(body) u32 LE][body_len u64
//! LE][chain_head 32][body_hash 32][body]`, at `checkpoint.<S>`; the fixed
//! temp name `checkpoint.tmp` is no base — recovery removes it (a crash
//! mid-checkpoint leaves at most a `.tmp` the next open deletes, and a failed
//! write deletes its own, best-effort, before answering — §6; the name is one
//! of those the kernel owns in its directory, so the file is the kernel's to
//! delete). An empty `checkpoint.<S>.unsafe` beside one says that the disk may
//! not hold its name ([`note_name`]). `chain_head` is the commit chain's value
//! at `seq` — the marker that held it may be reclaimed, and this is where a
//! replay above the base continues the chain from; `body_hash` is SHA-256 over
//! the body, meaningful because the body is canonical under `SKC4` —
//! [`crate::WorldState`]'s canonical-encoding obligation, which the engine
//! discharges with every serialized slice iterating in key order (the encoding
//! report's option (i)) — so two writes of one world, on two processes or two
//! machines, yield one byte string, and a published head can name a checkpoint
//! by `(seq, chain_head, body_hash)`. The CRC is the first, cheap bit-rot
//! check of the body that `load` runs, before its hash and its decode.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bincode::Options;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{at_file, stamp_text, Cause, JOURNAL_DIR, NO_MIGRATION_REMEDY};
use crate::journal::{codec, file_options, fsync_dir};
use crate::{Seam, Seq, Step};

// The trailing numeral is the checkpoint's format stamp, which moves with the
// journal's (`SKJ4`, the chain's salt): the header carries `chain_head` and
// `body_hash` and the body is canonical, the layout `SKC3`'s, but
// `chain_head` is a value under the salted preimage, which no `SKC3`
// header's is; and M7's slice carries no sealed type config, so a body that
// carries one is not this format's. Five changes stand under the same stamps,
// each a format event by the marker doc's own definition: the chain's
// preimage hashes the signature slot's digest and M5's slice holds a fourth
// field (the shot terms); M4's slice holds the stretch entry (each
// content entry a tagged value or stretch) and the engine's record its fifth
// variant; M5's slice writes its run-lists as one table of the nodes
// they are held as, each shared node once, and every list as the id of its
// root, where it wrote each list as its runs — the body moves, the journal's
// records do not; and M5's slice leads with the origins its runs name, each
// once, and writes a run that fits two machine words as its origin's place
// among them and the two words, in its node table and among its recorded
// spans, where it wrote each as its whole addresses — the body moves again,
// and the journal's records, which carry whole ispans, do not; and every
// tumbler and every natural a slice or a record holds is written in the one
// spelling M1 defines (`skep_address::written`), seven bits a byte and a
// tumbler its count of components then each, where each was a count of
// 32-bit digits and its digits behind an eight-byte length — the body and
// every record move, and with them every chain value and every body hash.
// No served board exists and dev boards regenerate, so the
// golden fixture is regenerated under the stamps (`tests/golden/`). A
// checkpoint under another stamp is refused at `load` naming the stamp
// found; one written under this stamp before any of the five fails at the
// body's decode — a skipped base whose account `refused_at_decode` tells
// from damage — or at the chain, as corruption; and a journal written
// before the fifth passes its checksums and its chain and is refused at the
// first record the fold decodes, by the same account, its line ending with
// the remedy the body's does.
const MAGIC: [u8; 4] = *b"SKC4";
/// The checkpoint's format stamp, as a caller above the kernel names it.
///
/// That caller is the daemon's version line, which says at every open which
/// formats the build reads: `MAGIC`'s four bytes, `SKC4`, read as ASCII the
/// way `load`'s refusal spells the stamp it found. One value with the
/// header's stamp, defined from it; re-exported at the crate root beside the
/// journal's.
pub const CHECKPOINT_FORMAT: [u8; 4] = MAGIC;
/// The header's fields, at the offsets [`parse_header`] reads them at.
///
/// One spelling of each offset for the parse; `write` lays the fields down in
/// this order without naming the offsets, and the layout test pins the two
/// together.
const SEQ_AT: usize = 4;
const CRC_AT: usize = 12;
const BODY_LEN_AT: usize = 16;
const CHAIN_HEAD_AT: usize = 24;
const BODY_HASH_AT: usize = 56;
const HEADER_LEN: usize = 88;

/// The refusal a file too short to hold [`HEADER_LEN`] bytes answers with.
///
/// The same whichever reader met it.
const SHORT_OF_HEADER: &str = "checkpoint is shorter than its own header";

/// Returns SHA-256 over a checkpoint body — the header's `body_hash`.
fn body_hash(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// Returns the `N`-byte field at offset `AT` of a header.
///
/// The window is checked against [`HEADER_LEN`] when this is compiled, for
/// every field any reader names, so no read of a header can fail on its
/// bounds — the array type fixes the header's length, and this fixes each
/// field inside it.
fn field<const AT: usize, const N: usize>(header: &[u8; HEADER_LEN]) -> [u8; N] {
    const { assert!(AT + N <= HEADER_LEN, "a header field lies past HEADER_LEN") };
    std::array::from_fn(|i| header[AT + i])
}

/// A checkpoint header as [`fn@write`] lays it down.
///
/// It is read under every check a header can pass without its body
/// ([`parse_header`], the only site that makes one): this build's stamp, and
/// a seq agreeing with the file's name. The body's own checks — its length,
/// checksum and hash — are [`CheckpointMeta::load`]'s, which alone reads the
/// body. Private to this module: what a header claims leaves it as a
/// [`CheckpointHeader`] — the body's length inside the file's — and the
/// checksum, which exists only to check the body, never leaves it.
#[derive(Debug)]
struct Header {
    /// CRC32C over the body, as written.
    crc: u32,
    /// The body's length in bytes, as written.
    body_len: u64,
    /// The commit chain's value at this checkpoint's seq.
    chain_head: [u8; 32],
    /// SHA-256 over the body, the header's commitment to it.
    ///
    /// A party holding the file verifies the body by it.
    body_hash: [u8; 32],
}

/// What a checkpoint's `SKC4` header claims, read without its body.
///
/// The coordinate the checkpoint embodies, the commit chain's value there,
/// and SHA-256 over its canonical body — the three a published head names a
/// base by ([`crate::Kernel::newest_checkpoint`]) — and the file's length,
/// the figure a caller sizes a floor or a byte bound by. Only this crate
/// makes one, and outside its unit tests only under every check a header can
/// pass without its body: this build's stamp, and a seq the file's name
/// agrees with. The body is not verified — its checksum and hash need the
/// body — and `body_hash` is what a party holding the file verifies it by.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckpointHeader {
    /// The coordinate the checkpoint embodies.
    ///
    /// Its file name and its header agree on it.
    pub seq: Seq,
    /// The commit chain's value at `seq`.
    pub chain_head: [u8; 32],
    /// SHA-256 over the checkpoint's canonical body.
    pub body_hash: [u8; 32],
    /// The file's length in bytes as the header claims it.
    ///
    /// The fixed header plus the `body_len` it carries — parsed from what the
    /// file holds, no field of the layout spent on it, so every `SKC4`
    /// checkpoint answers it. The length `load` holds the file to, so for
    /// every checkpoint that is a base it *is* the file's size; a header whose
    /// claim the file contradicts is no base, and `load` refuses it before a
    /// byte of its body is read. Saturating at `u64::MAX` for a claim no file
    /// could hold.
    pub len: u64,
}

/// The refusal of a checkpoint under another format stamp.
///
/// The stamp found, against the one this build reads and writes. Its
/// [`fmt::Display`] is the whole refusal, the remedy last
/// ([`NO_MIGRATION_REMEDY`]) — what an exhausted fallback chain says through
/// [`crate::OpenError::BadCheckpoint`]'s cause, where no base stands in and
/// the board cannot open (PUB-1.2). Typed, rather than a sentence, for the
/// one reader that must say less: [`ForeignStamp::fact`] is the refusal
/// without the remedy, which a base the chain passed over while an older one
/// stood in carries ([`crate::SkippedBase`]'s `why`) — the board opened
/// whole, and the remedy for a board that cannot open would have its
/// operator delete one that can.
#[derive(Debug)]
pub(crate) struct ForeignStamp {
    found: [u8; 4],
}

impl ForeignStamp {
    /// Returns the refusal's fact, without the remedy.
    ///
    /// The fact is the stamp found and the one this build reads.
    pub(crate) fn fact(&self) -> String {
        format!(
            "checkpoint is not this build's format: it opens with the stamp `{}`, this build \
             reads and writes `{}` only",
            stamp_text(&self.found),
            stamp_text(&MAGIC)
        )
    }
}

impl fmt::Display for ForeignStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}; {NO_MIGRATION_REMEDY}", self.fact())
    }
}

impl std::error::Error for ForeignStamp {}

/// Parses a checkpoint header: the one parse, for every reader of one.
///
/// [`CheckpointMeta::load`] and [`CheckpointMeta::header`] read through it
/// alike. The name-versus-header cross-check compares two independent
/// sources, which is what makes it a check rather than a tautology: the seq
/// comes from the directory, the header from the bytes.
///
/// # Errors
///
/// In the order that makes each check mean something: the stamp first, so
/// another format's header has none of its other fields read as this
/// format's — refused by name with the remedy ([`ForeignStamp`]) — then the
/// seq against `named_seq`, the directory entry's claim, refused naming both.
fn parse_header(named_seq: u64, bytes: &[u8; HEADER_LEN]) -> Result<Header, LoadRefused> {
    let stamp: [u8; 4] = field::<0, 4>(bytes);
    if stamp != MAGIC {
        return Err(Box::new(ForeignStamp { found: stamp }));
    }
    let seq = u64::from_le_bytes(field::<SEQ_AT, 8>(bytes));
    if seq != named_seq {
        // Both seqs spelled as the operator's stream spells every one,
        // `position N`: this sentence rides a skipped base's warning.
        return Err(format!(
            "checkpoint header claims position {seq}, its name claims position {named_seq}"
        )
        .into());
    }
    Ok(Header {
        crc: u32::from_le_bytes(field::<CRC_AT, 4>(bytes)),
        body_len: u64::from_le_bytes(field::<BODY_LEN_AT, 8>(bytes)),
        chain_head: field::<CHAIN_HEAD_AT, 32>(bytes),
        body_hash: field::<BODY_HASH_AT, 32>(bytes),
    })
}

/// What a loaded checkpoint hands back.
///
/// The world, and the commit chain's value at the coordinate the world
/// embodies, which the scan above it continues from.
#[derive(Debug)]
pub(crate) struct Loaded<W> {
    pub world: W,
    pub chain_head: [u8; 32],
}

/// Why a checkpoint could not stand in as a base (§6).
///
/// Every refusal is skipped the same way — the caller falls to the
/// next-older retained base — so this carries no taxonomy to branch on, only
/// the account that says which remedy, at the one point where that matters:
/// the whole fallback chain exhausted, with nothing else left to tell an
/// operator. One kind *is* told apart there, by the type the account travels
/// as rather than by a variant: the serializer's refusal of a body under this
/// build's own stamp ([`refused_at_decode`]).
pub(crate) type LoadRefused = Cause;

/// Returns whether `refused` is the serializer's refusal of the body.
///
/// `refused` is a [`LoadRefused`], named on its file or not, and the refusal
/// asked about is of a checkpoint body under *this* build's own stamp: the
/// header's stamp was this build's, the file's length agreed with the header,
/// the body passed its checksum and its hash, and the bytes still did not
/// decode as `W`. [`CheckpointMeta::load`] lets that one refusal travel as
/// the serializer's own error, unboxed into the account, so it is the one
/// kind a reader can tell from `at_file`'s I/O failures, the header's
/// refusals ([`ForeignStamp`], a seq or a length that disagrees) and the
/// damage accounts (a checksum, a hash, a short file), none of which is the
/// serializer's; a base that decoded and could not seed travels as
/// `RebuildError`. Read along the `source` chain, since a named refusal
/// ([`RefusedBase`]) carries the account beneath its name.
///
/// The same question is asked of a committed record's refusal at the fold,
/// whose account is the serializer's own error where the record's decode
/// refused bytes that passed their frame's checksum and their chain link
/// ([`crate::OpenError::Corruption`] reads it so, condition 8).
///
/// What it means for the exhausted fallback chain, where
/// [`crate::OpenError::BadCheckpoint`] reads it: a newest base this build's
/// stamp decodes nothing of was written by a build that wrote the same stamp
/// over another body layout — a development board written before a layout
/// change made under that stamp — whose one remedy is `NO_MIGRATION_REMEDY`,
/// never a restore of media that was never damaged.
pub(crate) fn refused_at_decode(refused: &(dyn std::error::Error + 'static)) -> bool {
    let mut layer = Some(refused);
    while let Some(account) = layer {
        if account.is::<bincode::ErrorKind>() {
            return true;
        }
        layer = account.source();
    }
    false
}

/// A checkpoint's refusal named on its file: `checkpoint.{seq}: {refusal}`.
///
/// It is the shape every I/O failure on a journal file already has
/// ([`at_file`]), made by [`CheckpointMeta::named`] alone. The refusal is
/// this error's `source`, so a reporter walking the chain reaches the
/// serializer's or the seed's own account beneath the name.
#[derive(Debug)]
struct RefusedBase {
    name: String,
    refused: LoadRefused,
}

impl fmt::Display for RefusedBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.refused)
    }
}

impl std::error::Error for RefusedBase {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.refused)
    }
}

/// One checkpoint on disk: the coordinate its name claims, and where it is.
///
/// A slice of these must be ascending by `seq`, as [`list`] produces it: every
/// operation over one reads a position in the slice as an age. [`retain`]
/// deletes from the front as the oldest, [`crate::replay::select_base`] walks
/// from the back as the newest and reads the front as the oldest base still
/// derivable ([`crate::replay::Unreachable`]'s floor). An unordered slice makes
/// all three wrong, and one of them deletes files.
pub(crate) struct CheckpointMeta {
    pub seq: u64,
    path: PathBuf,
}

/// Reads the [`HEADER_LEN`] bytes a checkpoint file opens with, and no more.
///
/// The one read of a header, for [`CheckpointMeta::load`] and
/// [`CheckpointMeta::header`] alike; `name` is the file's name in the
/// directory.
///
/// # Errors
///
/// A file too short to hold one answers [`SHORT_OF_HEADER`] whichever reader
/// met it, and one that cannot be read names itself.
fn read_header(file: &mut File, name: &str) -> Result<[u8; HEADER_LEN], LoadRefused> {
    let mut bytes = [0u8; HEADER_LEN];
    file.read_exact(&mut bytes).map_err(|e| -> LoadRefused {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            SHORT_OF_HEADER.into()
        } else {
            at_file(name, "read")(e).into()
        }
    })?;
    Ok(bytes)
}

impl CheckpointMeta {
    /// Returns the file's name in the journal directory, `checkpoint.{seq}`.
    ///
    /// The words a refusal names it by.
    fn name(&self) -> String {
        checkpoint_name(self.seq)
    }

    /// Returns `refused`, this checkpoint's own refusal, named on its file.
    ///
    /// The name is for a reader that carries the refusal away from the file it
    /// was met at — the exhausted fallback chain's cause, which the operator
    /// reads as `the newest refused: checkpoint.{n}: …` ([`RefusedBase`]). An
    /// I/O failure travels as it is: [`at_file`] named it at the operation
    /// that failed, and its kind travels with it.
    pub(crate) fn named(&self, refused: LoadRefused) -> LoadRefused {
        if refused.downcast_ref::<io::Error>().is_some() {
            return refused;
        }
        Box::new(RefusedBase { name: self.name(), refused })
    }

    /// Loads and validates this checkpoint as a base.
    ///
    /// The caller falls back to the next-older retained checkpoint, then
    /// genesis-while-reachable (§6/§7) — every refusal alike, which is why the
    /// account travels as one type rather than as a taxonomy nobody branches
    /// on.
    ///
    /// The body is read only once the file's length and the header's
    /// `body_len` — two claims, from the directory and from the bytes — agree,
    /// and the read is sized by that agreed figure and held to it: a file
    /// extended past its body, or a header claiming more than the file holds,
    /// sizes nothing, so the cost of a base refused for either is its header.
    ///
    /// Its header is the one [`fn@write`] appends, field for field, read
    /// through [`parse_header`] — the parse [`CheckpointMeta::header`] shares;
    /// see [`fn@write`] for what a drifted half costs, which is every retained
    /// base at once, each refused with an account that reads as damage.
    ///
    /// # Errors
    ///
    /// Says why it cannot stand in as a base, in the order the checks run:
    /// unreadable, short of its own header, a foreign format stamp, a header
    /// seq disagreeing with the name, a file whose length disagrees with its
    /// header's `body_len`, a body larger than this process can reserve, a
    /// body that reads short of that length (the file shrank beneath the read),
    /// a body failing its checksum or its hash, or a body that will not decode
    /// as `W`.
    ///
    /// Two of those an operator most needs named. A foreign stamp is a
    /// checkpoint written under another format, and the account names the
    /// stamp found, the stamp expected and the remedy
    /// ([`NO_MIGRATION_REMEDY`]) — the same sentence the journal's own refusal
    /// renders, so when the fallback chain is exhausted the daemon prints it
    /// through `BadCheckpoint`'s cause. A body that will not decode: the
    /// header checksum and hash have passed by then, so the bytes *are* the
    /// bytes that were written and the refusal is not rot — it is a
    /// writer/reader skew, a binary on the wrong side of a `W` format change
    /// or a body another layout wrote under this stamp, and
    /// [`crate::OpenError::BadCheckpoint`]'s line names [`NO_MIGRATION_REMEDY`]
    /// after it ([`refused_at_decode`]) rather than a restore of the media.
    pub(crate) fn load<W: DeserializeOwned>(&self) -> Result<Loaded<W>, LoadRefused> {
        let (header, body) = self.read_whole()?;
        // The serializer's refusal becomes the account in place:
        // `bincode::Error` is already a `Box<ErrorKind>`, so it unsizes into
        // `LoadRefused` here. `?` alone would compile and box that box again,
        // leaving a cause no caller could downcast to the serializer's
        // `ErrorKind`.
        let world = codec()
            .deserialize(&body)
            .map_err(|skew| -> LoadRefused { skew })?;
        Ok(Loaded {
            world,
            chain_head: header.chain_head,
        })
    }

    /// Reads this checkpoint's body whole, held to its header, undecoded.
    ///
    /// # Errors
    ///
    /// Every refusal of [`CheckpointMeta::load`]'s but the body that will not
    /// decode.
    fn read_whole(&self) -> Result<(Header, Vec<u8>), LoadRefused> {
        let name = self.name();
        let mut file = File::open(&self.path).map_err(at_file(&name, "read"))?;
        let header = parse_header(self.seq, &read_header(&mut file, &name)?)?;
        // The file's length and the header's `body_len` are both claims; the
        // read is sized only once they agree, so a file extended past its body
        // sizes nothing. Checked, since a header claiming near `u64::MAX`
        // would otherwise overflow the sum: a panic in a checked build, and in
        // a release one a wrap back onto a length that matches.
        let file_len = file.metadata().map_err(at_file(&name, "read"))?.len();
        if (HEADER_LEN as u64).checked_add(header.body_len) != Some(file_len) {
            return Err(format!(
                "checkpoint file is {file_len} bytes, its header claims {HEADER_LEN} + {}",
                header.body_len
            )
            .into());
        }
        // Reserved fallibly: a header and a length that agree on more than this
        // process can hold refuse as the base they cannot be, rather than abort
        // the process the way an infallible reservation would.
        let mut body = Vec::new();
        body.try_reserve_exact(usize::try_from(header.body_len)?)?;
        // `take` holds the read to the agreed figure even if the file grows
        // beneath it; a file that shrank beneath it reads short, refused below.
        file.take(header.body_len).read_to_end(&mut body).map_err(at_file(&name, "read"))?;
        if body.len() as u64 != header.body_len {
            return Err(format!(
                "checkpoint body is {} bytes, its header claims {}",
                body.len(),
                header.body_len
            )
            .into());
        }
        if crc32c::crc32c(&body) != header.crc {
            return Err(
                "checkpoint body failed its header checksum (bit-rot or a torn write)".into(),
            );
        }
        if body_hash(&body) != header.body_hash {
            return Err("checkpoint body failed its header hash (bit-rot or a torn write)".into());
        }
        Ok((header, body))
    }

    /// Returns the commit chain's value here, once the file has read whole.
    ///
    /// The body is held to its header by every check [`CheckpointMeta::load`]
    /// makes of it but the decode, and read in parts, so that a body the size
    /// of the world is not held in memory beside it. `None` where it does not
    /// read whole.
    pub(crate) fn chain_read_whole(&self) -> Option<[u8; 32]> {
        let mut file = File::open(&self.path).ok()?;
        let header = parse_header(self.seq, &read_header(&mut file, &self.name()).ok()?).ok()?;
        let mut part = vec![0; PART_LEN];
        let (mut len, mut crc, mut hash) = (0u64, 0u32, Sha256::new());
        loop {
            let read = match file.read(&mut part) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                read => read.ok()?,
            };
            if read == 0 {
                break;
            }
            len += read as u64;
            crc = crc32c::crc32c_append(crc, &part[..read]);
            hash.update(&part[..read]);
        }
        let hash: [u8; 32] = hash.finalize().into();
        ((len, crc, hash) == (header.body_len, header.crc, header.body_hash))
            .then_some(header.chain_head)
    }

    /// Returns what this checkpoint's header claims ([`CheckpointHeader`]).
    ///
    /// The header is read alone — [`HEADER_LEN`] bytes, and nothing after
    /// them — under every check a header can pass without its body
    /// ([`parse_header`]): this build's stamp, and a seq agreeing with the
    /// file's name. So it costs one short read whatever the world's size,
    /// where [`CheckpointMeta::load`] reads and hashes the whole serialized
    /// world. The body is not verified: its checksum and hash need the body,
    /// and `body_hash` is what a party holding the file verifies it by.
    ///
    /// # Errors
    ///
    /// A file that cannot be opened or read, or one short of its header
    /// ([`SHORT_OF_HEADER`]); then the two checks above, in [`parse_header`]'s
    /// order.
    pub(crate) fn header(&self) -> Result<CheckpointHeader, LoadRefused> {
        let name = self.name();
        let mut file = File::open(&self.path).map_err(at_file(&name, "read"))?;
        let header = parse_header(self.seq, &read_header(&mut file, &name)?)?;
        Ok(CheckpointHeader {
            seq: Seq(self.seq),
            chain_head: header.chain_head,
            body_hash: header.body_hash,
            len: (HEADER_LEN as u64).saturating_add(header.body_len),
        })
    }
}

/// How much of a body is read at a time where it is not kept.
const PART_LEN: usize = 256 * 1024;

/// The fixed temp name a checkpoint is built through.
const TMP_NAME: &str = "checkpoint.tmp";

/// Returns where the fixed temp name stands in `dir`.
fn tmp_path(dir: &Path) -> PathBuf {
    dir.join(TMP_NAME)
}

/// Removes a stray `checkpoint.tmp` from `dir`, answering its length in bytes.
///
/// The file is a checkpoint a crash or a failed write left half-written under
/// the fixed temp name; `None` answers where none stood. The open's act,
/// under the flock ([`crate::Kernel::open`]): the file is no base ([`list`]
/// skips the name) and keeps its room on the volume, which after a write the
/// volume's room failed is the room the next checkpoint needs; the name is
/// one of those the kernel owns in its directory, so the deletion is the
/// kernel's.
///
/// # Errors
///
/// A file that is there and cannot be looked at or removed, or a directory
/// that cannot be synced after it, fails the open as the I/O condition it
/// is.
pub(crate) fn remove_stray_tmp(dir: &Path) -> io::Result<Option<u64>> {
    let tmp = tmp_path(dir);
    let len = match fs::metadata(&tmp) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(at_file(TMP_NAME, "stat")(e)),
    };
    fs::remove_file(&tmp).map_err(at_file(TMP_NAME, "remove"))?;
    fsync_dir(dir)?;
    Ok(Some(len))
}

/// Returns the one file name the checkpoint embodying `Seq ≤ seq` has.
///
/// It is `checkpoint.<seq>` (§6). Stated as a pair with
/// [`parse_checkpoint_name`], which reads it back by re-emitting it, because
/// the format and the parse are one agreement: a change to either that the
/// other does not match makes every retained base invisible, and recovery
/// then falls all the way down its fallback chain without a word of them:
/// to genesis where it is reachable, and to `BadCheckpoint` with no cause
/// where it is not.
fn checkpoint_name(seq: u64) -> String {
    format!("checkpoint.{seq}")
}

/// Returns where the checkpoint embodying `Seq ≤ seq` lives (§6).
fn checkpoint_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(checkpoint_name(seq))
}

/// Returns the name of the note beside the checkpoint at `seq`.
///
/// It is `checkpoint.<seq>.unsafe`, an empty file. **It stands while the disk
/// may not hold that checkpoint's name**: made before the rename that gives
/// the name and removed once the directory's sync after it ended well, so it
/// is left by a sync that failed and by an end between the two. No later sync
/// makes the name good, whatever it answers, and only the note tells a later
/// open of it. The note is not synced: a loss of power that takes it has
/// taken the system's memory too, and the names an open then finds are the
/// disk's.
fn note_name(seq: u64) -> String {
    format!("{}.unsafe", checkpoint_name(seq))
}

/// Returns the seqs in `dir` that a note stands for, ascending.
///
/// Whether a checkpoint of that name stands is not asked: an end before the
/// rename leaves the note alone.
///
/// # Errors
///
/// As [`list`]'s.
pub(crate) fn noted(dir: &Path) -> io::Result<Vec<u64>> {
    let mut noted = Vec::new();
    for entry in fs::read_dir(dir).map_err(at_file(JOURNAL_DIR, "list"))? {
        let name = entry.map_err(at_file(JOURNAL_DIR, "list"))?.file_name();
        let base = name.to_str().and_then(|name| name.strip_suffix(".unsafe"));
        noted.extend(base.and_then(parse_checkpoint_name));
    }
    noted.sort_unstable();
    Ok(noted)
}

/// Reads back the seq [`checkpoint_name`] wrote — only the spelling it writes.
///
/// `u64::from_str` accepts a leading `+` and any number of leading zeros, so
/// the round trip is what keeps `checkpoint.07` from counting as a second
/// base beside `checkpoint.7`, where [`retain`] counts entries and a
/// configured fallback chain of `N` would silently hold fewer. `None` for any
/// other name — `checkpoint.tmp` among them, which is why a crash mid-write
/// leaves at most a file no listing reads as a base, which the next open
/// removes ([`remove_stray_tmp`]).
fn parse_checkpoint_name(name: &str) -> Option<u64> {
    let seq: u64 = name.strip_prefix("checkpoint.")?.parse().ok()?;
    (name == checkpoint_name(seq)).then_some(seq)
}

/// Returns what the newest checkpoint in `dir` claims, by its header alone.
///
/// The header is read through [`CheckpointMeta::header`] — or `None` where
/// none stands, the directory cannot be listed, or the header refuses.
/// Fail-quiet, for the two readers that must never fail over it:
/// [`crate::Kernel::newest_checkpoint`], whose head writer writes
/// `base: null` instead, and [`fn@write`], which sizes a buffer by the
/// length. [`list`] is ascending by seq (§6), so the last entry is the
/// newest.
pub(crate) fn newest_header(dir: &Path) -> Option<CheckpointHeader> {
    list(dir).ok()?.pop()?.header().ok()
}

/// Returns all checkpoints in `dir`, ascending by seq.
///
/// `checkpoint.tmp` and foreign names fail the name parse and are skipped.
///
/// # Errors
///
/// A directory that cannot be listed, or an entry of it that cannot be read,
/// named `the journal directory: list`.
pub(crate) fn list(dir: &Path) -> io::Result<Vec<CheckpointMeta>> {
    let mut checkpoints = Vec::new();
    for entry in fs::read_dir(dir).map_err(at_file(JOURNAL_DIR, "list"))? {
        let entry = entry.map_err(at_file(JOURNAL_DIR, "list"))?;
        let name = entry.file_name();
        let Some(seq) = name.to_str().and_then(parse_checkpoint_name) else {
            continue;
        };
        checkpoints.push(CheckpointMeta {
            seq,
            path: entry.path(),
        });
    }
    checkpoints.sort_by_key(|cp| cp.seq);
    Ok(checkpoints)
}

/// Returns what the checkpoint at `seq` in `dir` claims, by its header alone.
///
/// The header is read through [`CheckpointMeta::header`] — or `None` where
/// no file of that name stands, or its header refuses. Fail-quiet, as
/// [`newest_header`] is, for its two readers:
/// [`crate::Kernel::checkpoint_header`], which a caller sizes by and must
/// never fail over, and the history reads' base selection
/// (`Kernel::base_at_or_below`), which stands on a base the kernel holds only
/// while its file answers the header it was held against — there a `None`
/// sends the read to the directory, whose own read of the file answers the
/// failure as itself (SP-14). The file is named directly from the seq
/// ([`checkpoint_path`]), with no listing: the name and the header are then
/// the two sources the header parse cross-checks, as they are for a listed
/// entry.
pub(crate) fn header_at(dir: &Path, seq: u64) -> Option<CheckpointHeader> {
    named_at(dir, seq).header().ok()
}

/// Returns the checkpoint at `seq` in `dir` by its name, whether or not it stands.
pub(crate) fn named_at(dir: &Path, seq: u64) -> CheckpointMeta {
    CheckpointMeta { seq, path: checkpoint_path(dir, seq) }
}

/// Which checkpoints are to stand, and which names say nothing of it.
///
/// It is what [`retain`] is asked, by a landing once its own base has its
/// name, or ahead of one and between two, where an earlier landing kept a
/// base for the embedder ([`crate::Kernel::ask_before_giving_up`]).
pub(crate) struct Retention {
    /// How many of the newest bases are kept, `retain_checkpoints`.
    pub(crate) count: usize,
    /// How many bases may stand in all, the older one of an embedder among them.
    ///
    /// Past it the oldest of the counted go, never the older one: with the
    /// journal above that, it stands in for each of them.
    pub(crate) most: usize,
    /// The checkpoints the open passed over ([`crate::Recovery`]'s `skipped`).
    ///
    /// Less any a later checkpoint has written over. None is ever counted.
    pub(crate) skipped: Vec<u64>,
    /// The bases whose name the disk may not hold ([`noted`]).
    pub(crate) unsure: Vec<u64>,
    /// The position the embedder still needs the journal above.
    pub(crate) needed_above: u64,
    /// Whether the journal reaches back to genesis.
    pub(crate) reaches_genesis: bool,
    /// Whether the last landing held its oldest segment back for the embedder.
    ///
    /// It would have given that up otherwise. Of one that merely stands,
    /// closed since or left by a landing cut short, this is `false`, and so
    /// it is of one that the landing kept as a start of the board's own.
    pub(crate) segment_held_back: bool,
    /// Whether a base has just landed, whose name the disk holds.
    ///
    /// Only then does everything go that is not kept. Without it what stands
    /// above the last base that landed so is left alone.
    pub(crate) landed: bool,
}

impl Retention {
    /// Returns the bases counted of `standing`, ascending.
    ///
    /// They are the newest `count` at the last landing whose base's name the
    /// disk holds: of the bases up to the newest that is not unsure. So ahead
    /// of a landing and between two, no fewer are counted than are kept where
    /// so many stand. A base that landed since, its name unsure, is none of
    /// them, since no landing has given up anything on the strength of it.
    fn counted(&self, standing: &[u64]) -> Vec<u64> {
        let mut bases: Vec<u64> =
            standing.iter().filter(|seq| !self.left_alone(standing, seq)).copied().collect();
        bases.retain(|seq| !self.skipped.contains(seq));
        bases.split_off(bases.len().saturating_sub(self.count))
    }

    /// Returns whether `seq` of `standing` is none of this give-up's.
    ///
    /// No base has just landed, and it is a base the open passed over or one
    /// above the newest whose name the disk holds: it may be all that an open
    /// can read, or nothing that one can, and the next landing's own says.
    fn left_alone(&self, standing: &[u64], seq: &u64) -> bool {
        let last_sure = standing.iter().rev().find(|seq| !self.doubtful(seq));
        !self.landed && (self.skipped.contains(seq) || Some(seq) > last_sure)
    }

    /// Returns whether anything of `standing` lies past what the count keeps.
    ///
    /// What is left alone is not past it.
    pub(crate) fn passes(&self, standing: &[u64]) -> bool {
        let counted = self.counted(standing);
        standing.iter().any(|seq| !counted.contains(seq) && !self.left_alone(standing, seq))
    }

    /// Returns the oldest and the newest base the count keeps of `standing`.
    pub(crate) fn span(&self, standing: &[u64]) -> Option<(u64, u64)> {
        let counted = self.counted(standing);
        Some((*counted.first()?, *counted.last()?))
    }

    /// Returns whether `seq` is a base that nothing may go on the strength of.
    pub(crate) fn doubtful(&self, seq: &u64) -> bool {
        self.skipped.contains(seq) || self.unsure.contains(seq)
    }

    /// Returns which bases of `standing` stay and which go, `standing` ascending.
    ///
    /// There stay the counted, and one older where one is needed ([`retain`]).
    pub(crate) fn plan(&self, standing: &[u64]) -> Plan {
        let mut counted = self.counted(standing);
        let mut older = None;
        let mut genesis_stands_in = false;
        let serves = counted.iter().find(|seq| !self.doubtful(seq)).copied();
        if !counted.is_empty() && serves.is_none_or(|oldest| self.needed_above < oldest) {
            let below = serves.unwrap_or(u64::MAX);
            let loads = || {
                standing.iter().filter(|seq| !self.skipped.contains(seq) && **seq < below).copied()
            };
            let reaches = |seq: &u64| *seq <= self.needed_above;
            older = loads().rev().find(|seq| reaches(seq) && !self.unsure.contains(seq));
            if older.is_none() {
                genesis_stands_in = self.reaches_genesis;
                if !self.reaches_genesis {
                    older = loads().rev().find(reaches).or_else(|| loads().next());
                }
            }
            // An unsure base may be the one that serves and a counted one too.
            older = older.filter(|seq| !counted.contains(seq));
        }
        if older.is_some() {
            let over = (counted.len() + 1).saturating_sub(self.most);
            counted.drain(..over.min(counted.len()));
        }
        let (stays, goes): (Vec<u64>, Vec<u64>) = standing.iter().partition(|seq| {
            counted.contains(seq) || older == Some(**seq) || self.left_alone(standing, seq)
        });
        // A landing's own base stands by now, and the one before it does until
        // this give-up, though one alone be kept: two have stood then.
        let starts = if self.landed { standing } else { &stays };
        let sure = starts.iter().filter(|seq| !self.doubtful(seq)).count();
        let genesis_is_a_start = self.reaches_genesis && !self.segment_held_back && sure < 2;
        Plan {
            stays,
            goes,
            by_count: counted.first().copied().or(older),
            older,
            genesis_stands_in,
            genesis_is_a_start,
        }
    }
}

/// Which bases a [`Retention`] keeps, and which it lets go.
pub(crate) struct Plan {
    /// Every base that is to stay, ascending.
    pub(crate) stays: Vec<u64>,
    /// Every base that is to go, ascending, which is the order they go in.
    pub(crate) goes: Vec<u64>,
    /// The oldest of those kept by the count.
    by_count: Option<u64>,
    /// The one kept past it, where one is needed.
    pub(crate) older: Option<u64>,
    /// Whether genesis is what an embedder's need stands on.
    genesis_stands_in: bool,
    /// Whether genesis stays as a start of the board's own ([`retain`]).
    pub(crate) genesis_is_a_start: bool,
}

/// Keeps the newest bases, and one older where one is needed; deletes the rest.
///
/// It fsyncs the directory so the unlinks are durable, and answers what it
/// kept and what it took ([`Retained`]): the floor — the oldest kept seq, the
/// `BadCheckpoint` fallback base, and the journal-reclamation floor where
/// the configuration reclaims the journal at all (`Reclaim`, §6) — or
/// `None` when no checkpoint remains, and each checkpoint it removed, by its
/// seq and its length read before the removal, which a landing reports
/// beside the journal bytes it reclaimed
/// ([`crate::Kernel::last_removed_checkpoints`]). Retention alone: whether
/// the journal below the floor it answers stands is the caller's reclamation
/// policy, applied after this returns.
///
/// **Retention counts the bases that load.** [`Retention::skipped`] names
/// the checkpoints the open passed over, and none of them is counted: a
/// landing removes every one as excess, whatever its age, and the newest
/// `count` of the others are kept. So, with `count` at two, the first
/// landing after an open that skipped `B` and loaded from `A` keeps `A`
/// beside the new base and removes `B`, where counting by name alone would
/// keep `B`, delete `A` — the one base that loaded — and reclaim the journal
/// below the base that did not, leaving the board on one loadable base with
/// genesis gone. No rename aside and no new file name: the diagnosis a kept
/// damaged file would offer is already in the open's report, which carries
/// why each skipped base refused. A base that loaded is counted, so with
/// nothing skipped this keeps the newest `count` by seq.
///
/// **One older base where one is needed.** `needed_above` is the position
/// the kernel's embedder still needs the journal above
/// ([`crate::Kernel::ask_before_giving_up`]): every position past it is to
/// stay readable, and a read of one stands on a base at or below it. Where
/// that position lies below the oldest of the counted, one base more is kept,
/// and never a second, each being a whole copy of the world: the newest that
/// loads at or below it. Where none lies there, genesis is that base while
/// the journal reaches back to it (`reaches_genesis`), and the floor is then
/// 0; where it does not, the oldest base that loads is as far back as
/// anything can be read, and is the one kept. The bases between go. A base
/// whose name the disk may not hold ([`Retention::unsure`]) serves a need
/// only where neither another at or below it does nor genesis: a loss of
/// power can take it.
///
/// **Genesis is a start too.** While the journal reaches back to it the board
/// opens from it with no base at all. So the floor is 0 as well until two
/// bases have stood whose names the disk holds: one bit turned in a lone base
/// would lose the board. A board's first landing so gives up no segment,
/// however many are closed by then, and neither does one beside bases that
/// the open passed over alone. The landing that finds another sure base beside
/// its own gives that journal up, where one alone is kept too. Ahead of a
/// landing and between two it stays where fewer than two such bases would.
/// Only what a landing would have given up and held back for the embedder
/// goes before that ([`Retention::segment_held_back`]).
///
/// The note beside a checkpoint ([`note_name`]) goes with it, and one that
/// an end before the rename left beside none.
///
/// # Errors
///
/// A directory that cannot be listed ([`list`]), a checkpoint whose length
/// cannot be read or whose removal is refused, named
/// `checkpoint.{seq}: remove`, or a directory that cannot be synced.
pub(crate) fn retain(dir: &Path, by: &Retention) -> io::Result<Retained> {
    let standing: Vec<u64> = list(dir)?.iter().map(|cp| cp.seq).collect();
    let Plan { stays, goes, by_count, older, genesis_stands_in, genesis_is_a_start } =
        by.plan(&standing);
    let mut removed = Vec::new();
    for seq in goes {
        let cp = named_at(dir, seq);
        let len = fs::metadata(&cp.path).map_err(at_file(cp.name(), "remove"))?.len();
        fs::remove_file(&cp.path).map_err(at_file(cp.name(), "remove"))?;
        removed.push((seq, len));
    }
    for seq in noted(dir)?.into_iter().filter(|seq| !stays.contains(seq)) {
        // One that stays makes a later base of that name count as unsure.
        let _ = fs::remove_file(dir.join(note_name(seq)));
    }
    fsync_dir(dir)?;
    let needed = if genesis_stands_in { Some(0) } else { stays.first().copied() };
    let floor = if genesis_is_a_start { Some(0) } else { needed };
    Ok(Retained { floor, needed, by_count, older, genesis_is_a_start, removed })
}

/// What [`retain`] answers: the floor, what it was held to, and what it removed.
pub(crate) struct Retained {
    /// The position nothing at or above which is given up.
    ///
    /// It is the oldest standing seq, or 0 where genesis stands in for an
    /// older base or is a start of the board's own; `None` when no checkpoint
    /// remains. It is the journal-reclamation floor, where the journal is
    /// reclaimed.
    pub(crate) floor: Option<u64>,
    /// The floor as it is where genesis is no start of the board's own.
    ///
    /// Between it and `by_count` lies what is kept for the embedder.
    pub(crate) needed: Option<u64>,
    /// The oldest of the bases the count keeps: the floor with nothing needed.
    pub(crate) by_count: Option<u64>,
    /// The one base kept past the count, where one was needed.
    pub(crate) older: Option<u64>,
    /// Whether the journal back to genesis stays as a start of the board's own.
    pub(crate) genesis_is_a_start: bool,
    /// Each checkpoint removed, oldest first, as its seq and its file's length.
    ///
    /// The length is in bytes, read before the removal.
    pub(crate) removed: Vec<(u64, u64)>,
}

/// What a checkpoint write refused.
///
/// The three are different answers for the caller — a serializer refuses the
/// same way until `W` itself changes, an I/O failure up to the rename is
/// retryable and left no base, one after it left a base — so the distinction
/// travels rather than being flattened here.
#[derive(Debug)]
pub(crate) enum WriteFail {
    /// `W`'s own serializer refused.
    ///
    /// It carries its own account of what it could not encode. Nothing was
    /// written, not even the temp file: the encode precedes the temp file's
    /// creation.
    Serialize(Cause),
    /// A file operation up to and including the rename failed.
    ///
    /// It is named by its file and its act — `checkpoint.tmp: create`,
    /// `write`, `fsync`, or `rename to checkpoint.{seq}`, or
    /// `checkpoint.{seq}.unsafe: create` — its kind kept. No
    /// `checkpoint.tmp` survives it save one whose removal failed: the rename
    /// is what publishes a checkpoint, so a failure up to it leaves no base,
    /// and the temp file is removed before this is answered — best-effort,
    /// its own failure folded into the account (§6).
    Io(io::Error),
    /// The directory's fsync after the rename failed.
    ///
    /// The base is on disk, whole, under its own name — the rename published
    /// it — and what the step would have settled is whether its directory
    /// entry is durable. The caller's step after a landed base
    /// ([`crate::LandedStep`]'s first).
    Landed(io::Error),
}

impl From<io::Error> for WriteFail {
    fn from(e: io::Error) -> Self {
        WriteFail::Io(e)
    }
}

/// Persists a checkpoint embodying all records with `Seq ≤ seq`.
///
/// It serializes `world` under [`codec`], then temp → fsync → atomic-rename
/// → dir fsync (§6). Only authoritative state need survive the round trip —
/// a world may `#[serde(skip)]` its derived hints and reseed them through
/// [`crate::WorldState::rebuild_derived`] at load (§6/§7). `chain_head` is
/// the commit chain's value at `seq` — the installed root's: what the
/// transaction that installed it carried in its marker, or what recovery
/// derived for the committed head — and rides the header so a replay above
/// this base continues the chain from it.
///
/// Stated as a pair with [`parse_header`], which reads the header this builds
/// at [`HEADER_LEN`] for both [`CheckpointMeta::load`] and
/// [`CheckpointMeta::header`], because the layout and the parse are one
/// agreement: a field appended here without that constant moving with it
/// panics a debug build's write and, in a release build, leaves `body_len`
/// disagreeing with the body, and every retained base is then unloadable —
/// recovery passes each over, said only in its report ([`crate::Recovery`]'s
/// `skipped`), and falls to genesis where it is reachable, and refuses with
/// `BadCheckpoint` where it is not. The layout test is what pins the two
/// together.
///
/// **Caller obligation.** This builds through the fixed `checkpoint.tmp` in
/// `dir`, so calls against one directory must be serialized by the caller.
/// Two concurrent ones interleave into that single file and rename the
/// mixture into place: `load`'s header checksum catches it, so nothing wrong
/// is ever served, but the base is then useless — and under the documented
/// `N = 1` retention it is the only one. [`crate::Kernel::checkpoint`]'s
/// checkpoint mutex is the one place that obligation is discharged.
///
/// **One pass over the world.** The body is serialized with the codec's
/// `serialize_into` into a buffer, never with its `serialize`: bincode 1's
/// `serialize` walks the value twice, once to size the buffer it then fills,
/// and `serialize_into` repeats that size pass only under a byte limit, which
/// [`codec`] sets none of. In the size pass's place the buffer is sized by a
/// hint: the length the newest checkpoint in `dir` claims, read off its
/// header alone ([`newest_header`] — one directory listing and one short
/// read, fail-quiet: none before the first, and the buffer then grows as any
/// `Vec` does), which the next body outgrows by no more than the world has
/// grown since that checkpoint. A hint, never a promise: a length the
/// process cannot reserve is dropped, and the header is built from the
/// finished body — its checksum, its hash, its length — so the hint is no
/// part of the bytes.
///
/// **The name.** Before the rename a note is made beside it, and removed once
/// the directory's sync has ended well ([`note_name`]).
///
/// **Room.** `make_room` runs once the body is encoded and before the temp
/// file is made: what the caller may give up ahead of this base goes there,
/// so that it does not stand in the base's room, and stays where the world
/// refuses to serialize.
///
/// **The seam** (`test-hooks`): three of the steps below are the write-fault
/// seam's ([`Step`]) — the temp file's creation, its fsync, and the
/// directory's fsync after the rename — each hooked through `seam` before it
/// runs, after every step before it has completed: an armed failure answers
/// in the step's place, named as the real step's failure is named, and
/// travels out of the kind armed, as [`WriteFail::Io`] for the two before the
/// rename, the temp file's removal running for a failure inside the window as
/// for any, and as [`WriteFail::Landed`] for the directory's fsync, the base
/// on disk. `seam` is the kernel's, handed by [`crate::Kernel::checkpoint`];
/// in a build without the feature its hook is a no-op.
///
/// # Errors
///
/// [`WriteFail::Serialize`] where `W`'s serializer refuses, before the temp
/// file is created; [`WriteFail::Io`] where a file operation up to and
/// including the rename fails, the note's creation among them;
/// [`WriteFail::Landed`] where the directory's fsync after it fails.
///
/// A failure past the temp file's creation and up to its rename — the
/// write, the sync or the rename itself — removes the temp file before it is
/// answered: a half-written checkpoint under the fixed name is no base and
/// would keep its room on the volume, and after a write the volume's room
/// failed that is exactly the room the next attempt needs. Best-effort: the
/// removal's own failure is folded into the account beside the write's and
/// never masks it. A crash in the same window leaves the file for the next
/// open to remove ([`remove_stray_tmp`]).
///
/// # Panics
///
/// An armed panic at one of the seam's three steps (`test-hooks`) unwinds
/// there, and runs no removal. Panics in a debug build if the header it lays
/// down is not [`HEADER_LEN`] bytes long.
pub(crate) fn write<W: Serialize>(
    dir: &Path,
    seq: u64,
    world: &W,
    chain_head: &[u8; 32],
    seam: &Seam,
    make_room: impl FnOnce(),
) -> Result<(), WriteFail> {
    let hint = newest_header(dir).map_or(0, |header| header.len);
    let mut body = Vec::new();
    // Reserved fallibly: a hint the process cannot grant — a header claiming
    // more than any volume holds — is dropped, never a capacity panic in
    // place of a checkpoint.
    let _ = body.try_reserve_exact(usize::try_from(hint).unwrap_or(usize::MAX));
    codec().serialize_into(&mut body, world).map_err(|e| WriteFail::Serialize(e))?;
    make_room();
    let (tmp, note) = (tmp_path(dir), dir.join(note_name(seq)));
    // The temp file is born owner-only (`journal::file_options`), and the
    // rename below carries its mode onto `checkpoint.<seq>`: a base is the
    // world whole, owner-only from its first byte.
    let mut f = seam
        .before(Step::CheckpointCreate)
        .and_then(|()| file_options().write(true).create(true).truncate(true).open(&tmp))
        .map_err(at_file(TMP_NAME, "create"))?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&seq.to_le_bytes());
    header.extend_from_slice(&crc32c::crc32c(&body).to_le_bytes());
    header.extend_from_slice(&(body.len() as u64).to_le_bytes());
    header.extend_from_slice(chain_head);
    header.extend_from_slice(&body_hash(&body));
    debug_assert_eq!(header.len(), HEADER_LEN);
    // The window the temp file exists in: its creation above succeeded, and
    // the rename below is what publishes it. A failure inside answers with
    // the file removed, best-effort.
    let published = (|| -> io::Result<()> {
        f.write_all(&header)
            .and_then(|()| f.write_all(&body))
            .map_err(at_file(TMP_NAME, "write"))?;
        seam.before(Step::CheckpointSync)
            .and_then(|()| f.sync_all())
            .map_err(at_file(TMP_NAME, "fsync"))?;
        drop(f);
        file_options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&note)
            .map_err(at_file(note_name(seq), "create"))?;
        fs::rename(&tmp, checkpoint_path(dir, seq))
            .map_err(at_file(TMP_NAME, format!("rename to {}", checkpoint_name(seq))))
    })();
    if let Err(failed) = published {
        let removal = match fs::remove_file(&tmp) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        // The note stays beside a base that stood there before this call.
        if !checkpoint_path(dir, seq).exists() {
            let _ = fs::remove_file(&note);
        }
        return Err(WriteFail::Io(match removal {
            Ok(()) => failed,
            Err(not_removed) => io::Error::new(
                failed.kind(),
                format!("{failed}; and checkpoint.tmp could not be removed after it: {not_removed}"),
            ),
        }));
    }
    // Past the rename: the base is on disk whatever follows, which is what
    // a failure from here answers over (`WriteFail::Landed`'s card). The
    // seam's failure is named as the directory's own sync names its own.
    seam.before(Step::CheckpointDirSync)
        .map_err(at_file(JOURNAL_DIR, "sync"))
        .and_then(|()| fsync_dir(dir))
        .map_err(WriteFail::Landed)?;
    // A note that stays costs a later landing a base it could have relied on,
    // and nothing else.
    let _ = fs::remove_file(note);
    Ok(())
}

#[cfg(test)]
mod tests;
