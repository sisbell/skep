//! What one reading of a file gives, and the arms that leave a path out.
//!
//! **One reading.** A file is read once, a buffer at a time, and that reading
//! gives all that an import asks of its bytes ([`Reading`]): the hash and the
//! size its cell would carry, by which every later use of the file is held to
//! this reading (TREE-RECORD-1021); of a repository's file git's id too, for
//! the compare with git's own ids alone (TREE-RECORD-1022); whether it is text
//! or binary, where its lines end, how many e-mail addresses stand in it,
//! whether it is the pointer that Git LFS puts in a file's place, and what the
//! check for secrets finds in it. Nothing here holds a file whole, and nothing
//! opens one a second time.
//!
//! **Every file is looked through for secrets**, a binary too, by its bytes as
//! they stand (PUB-2850); a text in UTF-16 is read as the letters it is. The
//! addresses and the lines are asked of a text alone.
//!
//! **Text or binary.** A file with a NUL in its first 8,000 bytes is binary,
//! as git has it (TREE-RECORD-1077); one that opens with a UTF-16 byte-order
//! mark is text all the same, though it holds a NUL (TREE-RECORD-1078). A
//! binary goes by the media upload whatever its size, but where the person
//! names its path to be taken a byte a value (TREE-RECORD-1081).
//!
//! **The arms.** What an import leaves out it leaves out by one of five arms,
//! and a path that two of them take stands under the first (TREE-RECORD-1068):
//! its name, its kind, an `--exclude` pattern, an ignore file, and a binary
//! past the board's cap. [`Why`] is the reason a person is told; the arm it
//! stands under is all that a record says of it, and no number ([`Arms`],
//! TREE-RECORD-1072, TREE-RECORD-1075).

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read};

use sha1::Sha1;
use sha2::{Digest, Sha256};
use skep_cell::{Cell, HASH_BYTES};

use super::ignore::{folders_above, PatternFault, Patterns};
use super::shown;
use crate::hex;
use crate::leak_gate::{FileLook, Finds, Own};
use crate::media::MAX_FILE_BYTES;
use crate::store::STORE_NAME;
use crate::tree::plan::addresses::Addresses;
use crate::tree::record::FOLDER;
use crate::tree::typed::pattern_of;
use crate::tree::state::NameFault;

/// How many of a file's first bytes the binary test looks for a NUL in.
///
/// It is git's own number.
pub const BINARY_FIRST_BYTES: usize = 8000;

/// The bytes read of a file at a time.
pub(super) const BUFFER: usize = 64 << 10;

/// Which hash a repository names its objects by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// SHA-1, git's first.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl Format {
    /// Returns the format git calls `name`, where there is one.
    pub fn of(name: &str) -> Option<Format> {
        [Format::Sha1, Format::Sha256].into_iter().find(|format| format.name() == name)
    }

    /// Returns what git calls it.
    pub fn name(self) -> &'static str {
        match self {
            Format::Sha1 => "sha1",
            Format::Sha256 => "sha256",
        }
    }
}

/// Git's id of a file, worked out as its bytes come.
enum Id {
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Id {
    /// Begins the id of a file of `size` bytes: git's hash is over the word
    /// `blob`, the size in decimal and a NUL, and then the file.
    fn of(format: Format, size: u64) -> Id {
        let mut id = match format {
            Format::Sha1 => Id::Sha1(Sha1::new()),
            Format::Sha256 => Id::Sha256(Sha256::new()),
        };
        id.update(format!("blob {size}\0").as_bytes());
        id
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Id::Sha1(hash) => hash.update(bytes),
            Id::Sha256(hash) => hash.update(bytes),
        }
    }

    /// Returns the id, in hexadecimal as git writes it.
    fn end(self) -> String {
        match self {
            Id::Sha1(hash) => hex::encode(&hash.finalize()),
            Id::Sha256(hash) => hex::encode(&hash.finalize()),
        }
    }
}

/// Returns git's id of a file that holds `bytes`.
pub fn blob_id(format: Format, bytes: &[u8]) -> String {
    let mut id = Id::of(format, bytes.len() as u64);
    id.update(bytes);
    id.end()
}

/// What a file's bytes are, by its first ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Text, in no stated encoding.
    Text,
    /// Text that opens with a UTF-16 mark: `0A00` ends its lines, or `000A`.
    Utf16,
    /// A binary.
    Binary,
}

/// The lengths of a text's lines, each with its break.
///
/// A plan cuts a record at a line's end, and holds no file to find one: this
/// is what it keeps of each, about a byte a line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lines {
    /// Each length in turn, seven bits a byte and the low ones first; every
    /// byte but a length's last has its top bit set.
    lengths: Vec<u8>,
}

impl Lines {
    fn push(&mut self, mut length: u64) {
        while length > 0x7f {
            self.lengths.push(length as u8 | 0x80);
            length >>= 7;
        }
        self.lengths.push(length as u8);
    }

    /// Returns the lengths in turn, whose sum is the file's size.
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.lengths.split_inclusive(|byte| byte & 0x80 == 0).map(|length| length.iter().rev().fold(0, |sum, byte| sum << 7 | u64::from(byte & 0x7f)))
    }
}

/// What one reading of a file gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// Git's id of the file, in the format asked for; `None` where none was, as
    /// of a folder with no repository.
    pub id: Option<String>,
    /// The file's hash and size, as a cell holds them.
    pub cell: Cell,
    /// What its bytes are.
    pub form: Form,
    /// Where its lines end; nothing for a binary read as one.
    pub lines: Lines,
    /// How many e-mail addresses stand in it; none are looked for in a binary
    /// read as one.
    pub addresses: u64,
    /// What the check for secrets found in it.
    pub finds: Finds,
    /// Whether it is the pointer that Git LFS stores in a file's place
    /// (TREE-RECORD-1881).
    pub lfs: bool,
}

impl Reading {
    /// Returns the reading of a file of which nothing is known but its hash and
    /// its size: it has no lines, and nothing was found in it, since nobody
    /// looked.
    pub(in crate::tree) fn known(cell: Cell) -> Reading {
        Reading { id: None, cell, form: Form::Text, lines: Lines::default(), addresses: 0, finds: Finds::default(), lfs: false }
    }

    /// Returns the file's size in bytes.
    pub fn size(&self) -> u64 {
        self.cell.size
    }

    /// Reads a file of `size` bytes to its end, once.
    ///
    /// `format` is that of git's id of it, where one is wanted. `by_byte` says
    /// that the person has the file taken a byte a value whatever it is, so its
    /// lines and its addresses are looked for too. `own` is what the check for
    /// secrets compares its bytes with, and `whole` says that the file is known
    /// by its name to be a secret as a whole, so that all it holds is kept
    /// (`Finds::whole`). The answer is `None` where the bytes are more or fewer
    /// than `size`: the file was written between the look that gave its size
    /// and this.
    ///
    /// # Errors
    ///
    /// The source's own, where it cannot be read to its end.
    pub fn of(mut source: impl Read, size: u64, format: Option<Format>, by_byte: bool, own: Own<'_>, whole: bool) -> io::Result<Option<Reading>> {
        let (mut id, mut hash) = (format.map(|format| Id::of(format, size)), blake3::Hasher::new());
        let (mut form, mut breaks) = (Form::Text, Breaks::default());
        let mut addresses = Addresses::default();
        let mut secrets = if whole { FileLook::new(own).keeping() } else { FileLook::new(own) };
        let (mut read, mut lfs) = (0u64, false);
        let mut buffer = vec![0; BUFFER];
        loop {
            // Whole buffers, so that the opening bytes are judged together.
            let taken = filled(&mut source, &mut buffer)?;
            let bytes = &buffer[..taken];
            if read == 0 {
                form = form_of(bytes);
                breaks.utf16 = (form == Form::Utf16).then(|| bytes[0] == 0xff);
                lfs = is_lfs_pointer(bytes);
            }
            read += taken as u64;
            if let Some(id) = &mut id {
                id.update(bytes);
            }
            hash.update(bytes);
            // Whatever the file is: what is published of a binary is its bytes.
            secrets.part(bytes);
            if by_byte || form != Form::Binary {
                breaks.take(bytes);
                addresses.take(bytes);
            }
            if taken < BUFFER || read > size {
                break;
            }
        }
        if read != size {
            return Ok(None);
        }
        let hash: [u8; HASH_BYTES] = *hash.finalize().as_bytes();
        Ok(Some(Reading { id: id.map(Id::end), cell: Cell { hash, size }, form, lines: breaks.end(), addresses: addresses.count(), finds: secrets.end(), lfs }))
    }
}

/// Reads `source` until `buffer` is full or the source ends; how much it read.
fn filled(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut held = 0;
    while held < buffer.len() {
        match source.read(&mut buffer[held..]) {
            Ok(0) => break,
            Ok(read) => held += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(held)
}

/// Returns what a file is by its opening bytes, a buffer of them.
fn form_of(opening: &[u8]) -> Form {
    if opening.starts_with(b"\xff\xfe") || opening.starts_with(b"\xfe\xff") {
        Form::Utf16
    } else if opening[..opening.len().min(BINARY_FIRST_BYTES)].contains(&0) {
        Form::Binary
    } else {
        Form::Text
    }
}

/// The most bytes of a pointer of Git LFS's, by its own specification.
const LFS_BYTES: usize = 1024;

/// Returns whether `bytes`, all that a file holds, are the pointer that Git LFS
/// stores in a file's place: its version first, and an id and a size after it.
fn is_lfs_pointer(bytes: &[u8]) -> bool {
    let has = |key: &[u8], value: fn(&[u8]) -> bool| bytes.split(|b| *b == b'\n').any(|line| line.strip_prefix(key).is_some_and(value));
    bytes.len() < LFS_BYTES
        && bytes.starts_with(b"version https://git-lfs.github.com/spec/v")
        && has(b"oid sha256:", |id| id.len() == 64 && id.iter().all(u8::is_ascii_hexdigit))
        && has(b"size ", |size| !size.is_empty() && size.iter().all(u8::is_ascii_digit))
}

/// Returns whether a file whose first bytes are `opening` is a text, by the test
/// an import classes one by (TREE-RECORD-1077, TREE-RECORD-1078).
pub fn is_text(opening: &[u8]) -> bool {
    form_of(opening) != Form::Binary
}

/// Returns whether a text whose first bytes are `opening` opens with a UTF-16 mark.
pub fn is_utf16(opening: &[u8]) -> bool {
    form_of(opening) == Form::Utf16
}

/// The lines of a text, found as its bytes come.
#[derive(Default)]
struct Breaks {
    lines: Lines,
    /// The bytes of the line under way.
    open: u64,
    /// For a text in UTF-16, whether the low byte of a unit comes first.
    utf16: Option<bool>,
    /// The first byte of a UTF-16 unit whose second has not come.
    half: Option<u8>,
}

impl Breaks {
    fn take(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.open += 1;
            let ends = match self.utf16 {
                None => *byte == b'\n',
                Some(low_first) => match self.half.take() {
                    None => {
                        self.half = Some(*byte);
                        false
                    }
                    Some(first) => [first, *byte] == if low_first { [b'\n', 0] } else { [0, b'\n'] },
                },
            };
            if ends {
                self.lines.push(std::mem::take(&mut self.open));
            }
        }
    }

    fn end(mut self) -> Lines {
        if self.open > 0 {
            self.lines.push(self.open);
        }
        self.lines
    }
}

/// What a person says of what comes in: the options an act states and is held
/// to (TREE-RECORD-1738).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The `--exclude` patterns as they were given, in order.
    exclude: Vec<Vec<u8>>,
    /// The same, read.
    patterns: Patterns,
    /// The paths `--per-byte` names, in order.
    per_byte: BTreeSet<Vec<u8>>,
    /// The most bytes one file may have to go by the upload.
    per_file_cap: u64,
}

impl Default for Rule {
    /// The rule of a person who said nothing: no pattern, no path, and the
    /// board's own cap (MEDIA-1169).
    fn default() -> Rule {
        Rule { exclude: Vec::new(), patterns: Patterns::default(), per_byte: BTreeSet::new(), per_file_cap: MAX_FILE_BYTES }
    }
}

impl Rule {
    /// Makes the rule of an act.
    ///
    /// # Errors
    ///
    /// Those of [`Patterns::given`], for a pattern that would leave out
    /// nothing.
    pub fn new(exclude: Vec<Vec<u8>>, per_byte: Vec<Vec<u8>>, per_file_cap: u64) -> Result<Rule, PatternFault> {
        let patterns = Patterns::given(&exclude)?;
        Ok(Rule { exclude, patterns, per_byte: per_byte.into_iter().collect(), per_file_cap })
    }

    /// Returns the `--exclude` patterns as they were given, in order.
    pub fn exclude(&self) -> &[Vec<u8>] {
        &self.exclude
    }

    /// Returns the paths taken a byte a value whatever they hold.
    pub fn per_byte(&self) -> &BTreeSet<Vec<u8>> {
        &self.per_byte
    }

    /// Returns the most bytes one file may have to go by the upload.
    pub fn per_file_cap(&self) -> u64 {
        self.per_file_cap
    }

    /// Returns the rule that takes in the folder at `prefix`, a path from the root of
    /// its repository, what this one takes from that folder: for a line that reads the
    /// whole repository. `None` where one of its patterns cannot be spelled so.
    pub(in crate::tree) fn from_the_root(&self, prefix: &[u8]) -> Option<Rule> {
        if prefix.is_empty() {
            return Some(self.clone());
        }
        let folder = pattern_of(prefix, true);
        let from_there = |pattern: &Vec<u8>| {
            let (sign, own) = pattern.strip_prefix(b"!").map_or((&b""[..], &pattern[..]), |own| (b"!", own));
            // One with a slash ahead of its end is held to the folder it is given in;
            // any other takes a name in every folder beneath.
            let held = own[..own.len().saturating_sub(1)].contains(&b'/');
            let between: &[u8] = if held { b"" } else { b"**/" };
            [sign, &folder, between, own.strip_prefix(b"/").unwrap_or(own)].concat()
        };
        let per_byte = self.per_byte.iter().map(|path| [prefix, b"/", path].concat()).collect();
        Rule::new(self.exclude.iter().map(from_there).collect(), per_byte, self.per_file_cap).ok()
    }

    /// Returns the `--exclude` pattern that leaves `path` out, by its own
    /// name and not by its folders'.
    pub(super) fn excludes(&self, path: &[u8], folder: bool) -> Option<Why> {
        let pattern = self.patterns.deciding(path, folder).filter(|pattern| !pattern.takes_back)?;
        Some(Why::Excluded { pattern: self.exclude[pattern.line - 1].clone() })
    }

    /// Returns the `--exclude` patterns that match none of `paths`, each given
    /// with whether it is a folder, and none of the folders above them.
    pub fn unmet<'p>(&self, paths: impl IntoIterator<Item = (&'p [u8], bool)>) -> Vec<Vec<u8>> {
        let mut met = BTreeSet::new();
        let mut asked = BTreeSet::new();
        for (path, folder) in paths {
            for (path, folder) in folders_above(path).filter(|above| !above.is_empty()).map(|above| (above, true)).chain([(path, folder)]) {
                if met.len() < self.exclude.len() && asked.insert((path, folder)) {
                    met.extend(self.patterns.matching(path, folder));
                }
            }
        }
        let unmet = |(n, _): &(usize, &Vec<u8>)| !met.contains(&(n + 1));
        self.exclude.iter().enumerate().filter(unmet).map(|(_, pattern)| pattern.clone()).collect()
    }

    /// Returns whether the file at `path` goes by the upload, and the reason
    /// it is left out where its size bars it.
    ///
    /// A text goes by none, and is of any size.
    pub(super) fn upload(&self, path: &[u8], reading: &Reading) -> Result<bool, Why> {
        if reading.form != Form::Binary || self.per_byte.contains(path) {
            Ok(false)
        } else if reading.size() > self.per_file_cap {
            Err(Why::PastCap { size: reading.size(), cap: self.per_file_cap })
        } else {
            Ok(true)
        }
    }
}

/// The arms that leave a path out, in the order they are asked
/// (TREE-RECORD-1068).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arm {
    /// Its name is one no state may hold, or it stands under a folder of a key store's
    /// name.
    Path,
    /// It is of a kind no tree holds.
    Kind,
    /// An `--exclude` pattern takes it.
    Exclude,
    /// An ignore file leaves it out.
    Ignore,
    /// It is a binary the board would not take.
    Binary,
}

/// What of a symlink's target no checkout can write (TREE-RECORD-1063).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetFault {
    /// It is empty.
    Empty,
    /// It holds a NUL.
    Nul,
    /// It is longer than 4,095 bytes, the most a system writes.
    Long,
}

/// The most bytes of a symlink's target that a checkout can write.
pub(super) const TARGET_BYTES: usize = 4095;

impl TargetFault {
    /// Returns what of `target` no checkout can write, where anything is.
    pub(super) fn of(target: &[u8]) -> Option<TargetFault> {
        if target.is_empty() {
            Some(TargetFault::Empty)
        } else if target.contains(&0) {
            Some(TargetFault::Nul)
        } else {
            (target.len() > TARGET_BYTES).then_some(TargetFault::Long)
        }
    }
}

/// The line of an ignore file that left a path out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredBy {
    /// The file, from the top of the folder read, `../` for each folder it
    /// stands above it, or as git names it.
    pub file: Vec<u8>,
    /// Its line, from 1.
    pub line: usize,
    /// The pattern on it.
    pub pattern: Vec<u8>,
}

/// Why a path is left out.
///
/// It is told to the person alone: a record says which arms left anything out,
/// and no name (TREE-RECORD-1075).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// It is a `.skep-folder`, which holds what skep itself put there
    /// (TREE-RECORD-1059). It is under no arm (TREE-RECORD-1070).
    Skeps,
    /// It is a folder called `.skep`, as the one in which a person's keys stand
    /// (TREE-RECORD-1059). The project may have put it there, so it is under an
    /// arm, and told of (TREE-RECORD-1064).
    KeyStore,
    /// Its name is one git would not check out.
    Name(NameFault),
    /// It is a gitlink: another repository's commit.
    Gitlink,
    /// It is a repository of its own, which this one does not track.
    Nested,
    /// It is a git directory under another name than `.git`, or stands in one
    /// (TREE-RECORD-1058).
    GitDirectory,
    /// It is a folder that an export made, or stands in one: its files are
    /// another tree's (TREE-RECORD-1864).
    Exported,
    /// It is a folder with a record of skep's that does not read, or stands in
    /// one, so whether an export made it is not known.
    RecordUnread,
    /// It is a folder that holds nothing.
    EmptyFolder,
    /// It is neither a file, a symlink nor a folder, but this.
    Special(&'static str),
    /// It is the file in which Finder keeps how a folder is shown, which a Mac puts there
    /// by itself: of a folder, where no commit holds it.
    Finders,
    /// It is a symlink whose target no checkout can write.
    Target(TargetFault),
    /// This `--exclude` pattern takes it.
    Excluded {
        /// The pattern, as given.
        pattern: Vec<u8>,
    },
    /// This line of an ignore file takes it.
    Ignored(IgnoredBy),
    /// Git leaves it out, by its own ignore rules.
    Git,
    /// It is a binary longer than the board's cap for one file.
    PastCap {
        /// Its size in bytes.
        size: u64,
        /// The cap.
        cap: u64,
    },
}

impl Why {
    /// Returns why the folder at `path` stays out whole, with all beneath it, by
    /// what it is called alone (TREE-RECORD-1059); `None` for any other name.
    pub(super) fn by_a_folders_name(path: &[u8]) -> Option<Why> {
        let name = path.rsplit(|b| *b == b'/').next();
        [(FOLDER, Why::Skeps), (STORE_NAME, Why::KeyStore)].into_iter().find(|(own, _)| name == Some(own.as_bytes())).map(|(_, why)| why)
    }

    /// Returns the arm the path stands under; `None` for what no statement
    /// tells of.
    pub fn arm(&self) -> Option<Arm> {
        Some(match self {
            Why::Skeps => return None,
            Why::KeyStore | Why::Name(_) => Arm::Path,
            Why::Gitlink | Why::Nested | Why::GitDirectory | Why::Exported | Why::RecordUnread | Why::EmptyFolder | Why::Special(_) | Why::Finders | Why::Target(_) => Arm::Kind,
            Why::Excluded { .. } => Arm::Exclude,
            Why::Ignored(_) | Why::Git => Arm::Ignore,
            Why::PastCap { .. } => Arm::Binary,
        })
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Skeps => f.write_str("is skep's own folder"),
            Why::KeyStore => f.write_str("is called as the folder is that a person's keys stand in, and nothing under that name comes in"),
            Why::Name(fault) => write!(f, "its name {fault}"),
            Why::Gitlink => f.write_str("is a submodule, another repository's commit"),
            Why::Nested => f.write_str("is a repository of its own, which this one does not track"),
            Why::GitDirectory => f.write_str("is a git directory, whose store and settings are no files of the project"),
            Why::Exported => f.write_str("an export made this folder, so its files are another tree's; what git tracks in it comes in"),
            Why::RecordUnread => f.write_str("this folder's `.skep-folder` says what it is a copy of, and does not read, so whether an export made it is not known: with that `.skep-folder` moved out of it, it comes in"),
            Why::EmptyFolder => f.write_str("is a folder that holds nothing"),
            Why::Special(kind) => write!(f, "is {kind}, and no file"),
            Why::Finders => f.write_str("is Finder's own file, which a Mac puts into a folder by itself and which may name what stands there"),
            Why::Target(TargetFault::Empty) => f.write_str("is a symlink with an empty target"),
            Why::Target(TargetFault::Nul) => f.write_str("is a symlink whose target holds a NUL"),
            Why::Target(TargetFault::Long) => write!(f, "is a symlink whose target is past {TARGET_BYTES} bytes"),
            Why::Excluded { pattern } => write!(f, "--exclude {}", shown(pattern)),
            Why::Ignored(IgnoredBy { file, line, pattern }) => write!(f, "{}:{line}: {}", shown(file), shown(pattern)),
            Why::Git => f.write_str("git's own ignore rules leave it out"),
            Why::PastCap { size, cap } => write!(f, "is a binary of {size} bytes, past the {cap} one file may have"),
        }
    }
}

/// A path that does not come in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// The path from the top of what was read, as its bytes.
    pub path: Vec<u8>,
    /// Whether a folder is left out here, whole.
    pub folder: bool,
    /// Why.
    pub why: Why,
}

/// Which arms left anything out: all that a record says of what was left out
/// (TREE-RECORD-1072).
///
/// It gives no number: a folder left out whole is one path, so none would tell
/// how much a state lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Arms {
    /// Whether [`Arm::Path`] did.
    pub path: bool,
    /// Whether [`Arm::Kind`] did.
    pub kind: bool,
    /// Whether [`Arm::Exclude`] did.
    pub exclude: bool,
    /// Whether [`Arm::Ignore`] did.
    pub ignore: bool,
    /// Whether [`Arm::Binary`] did.
    pub binary: bool,
}

impl Arms {
    /// Returns the arms that `left_out` stand under.
    pub fn of<'l>(left_out: impl IntoIterator<Item = &'l LeftOut>) -> Arms {
        left_out.into_iter().filter_map(|left| left.why.arm()).collect()
    }

    /// Returns each that left anything out, in the order they are asked.
    pub fn iter(self) -> impl Iterator<Item = Arm> {
        [(self.path, Arm::Path), (self.kind, Arm::Kind), (self.exclude, Arm::Exclude), (self.ignore, Arm::Ignore), (self.binary, Arm::Binary)].into_iter().filter(|(did, _)| *did).map(|(_, arm)| arm)
    }

    /// Returns whether none did.
    pub fn is_empty(self) -> bool {
        self.iter().next().is_none()
    }
}

impl FromIterator<Arm> for Arms {
    fn from_iter<I: IntoIterator<Item = Arm>>(arms: I) -> Arms {
        let mut all = Arms::default();
        for arm in arms {
            *match arm {
                Arm::Path => &mut all.path,
                Arm::Kind => &mut all.kind,
                Arm::Exclude => &mut all.exclude,
                Arm::Ignore => &mut all.ignore,
                Arm::Binary => &mut all.binary,
            } = true;
        }
        all
    }
}
