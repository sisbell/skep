//! A change that was handed in, as anybody reads it.
//!
//! A seal is one version of the change's edition, a public document of the change's
//! maker. [`read`] takes the address of such a version and gives what the seal says
//! ([`says`] has its form) with its title and its summary; [`files`] lays that over the
//! state beneath, and gives each file as the change would make it, byte for byte
//! (CHANGE-SETS-1018). Neither asks for an account: a reader over a board's guest does.
//!
//! **A seal is what its own publication put there** (CHANGE-SETS-1015). A version still
//! takes additions from its owner behind the words that it was published with. How many
//! those were the board says itself, and nothing past them is read. Nor is anything of an
//! older seal: each version names its own words, by their places in it.
//!
//! **What was read has a digest** ([`look`], CHANGE-SETS-1481). A judge says yes to a seal
//! as they read it, and the board could show it to somebody else otherwise. So one read
//! gives each file as it was and as it would be, and with them the digest of those very
//! bytes, which the module `digest` spells. Every reader who shows a seal, writes it out
//! or judges it goes by that one read.
//!
//! **What is not known stops it** (CODE-ORGANIZATION-1128): [`NoSeal::Unknown`] names
//! what was met, and no file is given.
//!
//! **Each file is held to what its maker read** (CHANGE-SETS-1576). A seal gives the SHA-256
//! of each file as it was and as it is to be, but for one of the first form
//! ([`Form`](says::Form)). Where the board gives another text, or the seal a false SHA-256,
//! [`NoSeal::Another`] names every such file, and there is neither a file nor a digest.
//!
//! **A seal can bring files in and take some out.** All of it is read here, and its digest
//! made. But no build yet shows, writes out, judges or lands one. So [`at`], by which each
//! command finds the seal that it was given, tells such a one apart ([`At::WithPaths`]).
//!
//! **Found from the project** ([`of_the_project`]). One link of the type for-tree leads
//! from a change's edition to its project. It counts only where the change's own maker
//! wrote it, in a public document of theirs (CHANGE-SETS-1376), so a stranger's link leads
//! nobody to a change.

use std::fmt;

use serde_json::Value;

use crate::address::{account_of, document_of};
use crate::board::answers::{at_document, delivery_values, paged_image, testimony, whole_image, Image};
use crate::board::frames::{self, T_FOR_TREE};
use crate::board::parts::{cut, positions, read_parts};
use crate::halt::Halt;
use crate::hex;
use crate::media::MAX_FILE_BYTES;
use crate::publication::StoredIspan;
use crate::sheet::shown;
use crate::tree::read::{home_of, too_large, Asked, FileRead, Found, Reader, Refusal};
use crate::tree::state::order;
use crate::unsealed::one_document;
use crate::verify::word::{Place as Filled, Publication};

mod digest;
pub mod says;

#[cfg(test)]
mod tests;

use says::{Edited, Fault, File, Gone, New, Part, Place, Says};

/// The address of the statement's own position, ahead of all others.
const STATEMENT: u64 = 1;

/// A seal as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The version that is the seal, which names it (SOURCE-CLIENT-1722).
    pub version: String,
    /// The change's edition.
    pub edition: String,
    /// What it says.
    pub says: Says,
    /// The change's title.
    pub title: Vec<u8>,
    /// Its summary.
    pub summary: Vec<u8>,
    /// The position of the board at which it was published, where the board says it.
    pub at: Option<u64>,
    /// When that was, in milliseconds since the Unix epoch, by the board's word.
    pub time: Option<u64>,
    /// The version that this one was published over, with how many places of it the board
    /// says were copied; `None` where the board records none.
    base: Option<(String, u64)>,
    /// The statement as the version holds it.
    statement: Vec<u8>,
    /// Every byte that the seal's own publication put behind its statement.
    page: Vec<u8>,
}

/// Why an address gives no seal.
#[derive(Debug, Clone, PartialEq)]
pub enum NoSeal {
    /// It is no version of a public document.
    NoVersion,
    /// It is one that does not say that it is a seal.
    NoSeal,
    /// It says that it is one, and this build does not know all of it: what was met.
    Unknown(Fault),
    /// Files of it have another text than the one whose SHA-256 it gives.
    Another(Another),
}

/// The files of a seal whose text is another than the seal's maker read, or was to hand in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Another {
    /// Each by its path, with the side that is another; one is told of its text beneath alone
    /// where that is another, since what is laid over it then is too.
    pub files: Vec<(String, Which)>,
}

/// A side of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// As it was in the state beneath.
    Before,
    /// As it would be.
    After,
}

impl Which {
    /// Returns the word by which a document spells it.
    pub fn word(self) -> &'static str {
        match self {
            Which::Before => "as_it_was",
            Which::After => "as_it_would_be",
        }
    }
}

impl fmt::Display for Another {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |(path, which): &(String, Which)| format!("{} {}", shown(path.as_bytes()), if *which == Which::Before { "as it was before the change" } else { "as the change would make it" });
        let files = self.files.iter().map(one).collect::<Vec<_>>().join(", ");
        write!(f, "its files are not those whose SHA-256 it gives: {files}. Either the board gives another text than the one that the change's maker read, or the seal gives a false SHA-256, and nothing tells the two apart. A new seal, which the maker makes by `skep seal`, mends the second alone")
    }
}

impl fmt::Display for NoSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoSeal::NoVersion => f.write_str("it is no version of a public document"),
            NoSeal::NoSeal => f.write_str("it does not say that it is a seal"),
            NoSeal::Unknown(fault) => write!(f, "{fault}"),
            NoSeal::Another(another) => write!(f, "{another}"),
        }
    }
}

impl NoSeal {
    fn unknown(met: impl Into<String>, says: &Says) -> NoSeal {
        NoSeal::Unknown(Fault::Unknown { met: met.into(), by: Some(says.by.clone()) })
    }
}

/// A file as a sealed change would make it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// Its path, from the project's root.
    pub path: String,
    /// Its own document; `None` of one that the change brings in.
    pub file: Option<String>,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether it may be run.
    pub executable: bool,
}

/// One side of a file: its bytes, and whether it may be run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether it may be run.
    pub executable: bool,
}

/// A file as it was in the state beneath a sealed change, and as the change would make it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Both {
    /// Its path, from the project's root.
    pub path: String,
    /// Its own document; `None` of one that the change brings in.
    pub file: Option<String>,
    /// As it was; `None` of one that the change brings in.
    pub before: Option<Side>,
    /// As the change would make it; `None` of one that it takes out.
    pub after: Option<Side>,
}

/// An edited file of a seal, with what the seal says of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OfAnEdit<'l> {
    pub(crate) says: &'l Edited,
    pub(crate) before: &'l Side,
    pub(crate) after: &'l Side,
}

/// All that was read of a seal, by one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// Each file that it changes, in the order of its statement.
    pub files: Vec<Both>,
    /// The digest of all of it, in 64 lowercase hexadecimal digits: of the seal, and of
    /// the very bytes that stand in `files` (CHANGE-SETS-1479).
    pub digest: String,
    /// The address at each place of the seal.
    pub(crate) places: Image,
}

impl Look {
    /// Returns the files that `sealed`, whose look this is, alters, each with what it says of
    /// them. Those that it brings in or takes out are none of these: whoever asks has asked
    /// for them first ([`Says::paths`]).
    pub(crate) fn edits<'l>(&'l self, sealed: &'l Sealed) -> impl Iterator<Item = OfAnEdit<'l>> {
        self.files.iter().zip(&sealed.says.files).filter_map(|(both, says)| Some(OfAnEdit { says: says.edited()?, before: both.before.as_ref()?, after: both.after.as_ref()? }))
    }
}

/// Returns the address of the version number `n` of `edition`.
pub(crate) fn version(edition: &str, n: u64) -> String {
    format!("{edition}.{n}")
}

/// Returns which version of `edition` the address `member` is.
pub(crate) fn number_of(edition: &str, member: &str) -> Option<u64> {
    member.strip_prefix(edition)?.strip_prefix('.')?.parse().ok()
}

/// Reads the newest version of the public document `edition`, by its address: `None`
/// where nothing public stands there.
///
/// **Cost.** One `doc_metadata`.
///
/// # Errors
///
/// What fails of a read.
pub fn newest(reader: &Reader<'_>, edition: &str) -> Result<Option<String>, Refusal> {
    let Some(entry) = reader.metadata(edition)? else { return Ok(None) };
    Ok(entry["head"].as_str().filter(|_| entry["published"] == true).map(str::to_string))
}

/// Reads the seal at `address`, a version's.
///
/// **Cost.** One `doc_metadata`, and one `retrieve_v` for each 131,072 positions of it.
///
/// # Errors
///
/// The inner one is [`NoSeal`]; the outer one what fails of a read.
pub fn read(reader: &Reader<'_>, address: &str) -> Result<Result<Sealed, NoSeal>, Refusal> {
    let edition = document_of(address).filter(|edition| number_of(edition, address).is_some());
    let Some(edition) = edition else { return Ok(Err(NoSeal::NoVersion)) };
    let Some(entry) = reader.metadata(address)? else { return Ok(Err(NoSeal::NoVersion)) };
    if entry["published"] != true {
        return Ok(Err(NoSeal::NoVersion));
    }
    // A version that no publication made has no such count, and one that names what it
    // replaces is made by no build that seals.
    let placed = entry["placed"].as_str().and_then(|count| count.parse::<u64>().ok()).filter(|count| *count >= STATEMENT && entry["stretches"].is_null());
    let Some(placed) = placed else { return Ok(Err(NoSeal::NoSeal)) };
    let first = values(reader, address, 1)?;
    let says = match first.first().map(|value| Says::of(value)) {
        Some(Ok(says)) => says,
        Some(Err(Fault::NoSeal)) | None => return Ok(Err(NoSeal::NoSeal)),
        Some(Err(fault)) => return Ok(Err(NoSeal::Unknown(fault))),
    };
    if account_of(address).as_deref() != Some(says.maker.as_str()) {
        return Ok(Err(NoSeal::unknown("it names another maker than the account that it stands under", &says)));
    }
    let base = match (&entry["shot_base"], entry["base_extent"].as_str().and_then(|extent| extent.parse().ok())) {
        (Value::Null, _) => None,
        (Value::String(base), Some(extent)) => Some((base.clone(), extent)),
        _ => return Ok(Err(NoSeal::unknown("a base that does not read", &says))),
    };
    let all = values(reader, address, placed)?;
    if first.first() != all.first() {
        return Ok(Err(NoSeal::unknown("a statement that the board gave otherwise when it was asked again", &says)));
    }
    if all.len() as u64 != placed {
        return Ok(Err(NoSeal::unknown("a place that is none of its own words", &says)));
    }
    Ok(composed(address, edition, says, base, all).map(|sealed| Sealed { at: entry["at"].as_u64(), time: testimony(&entry).map(|testimony| testimony.time), ..sealed }))
}

/// Puts a seal together of what stands at each place that its publication filled, the
/// statement first, which gives `says`.
fn composed(address: &str, edition: String, says: Says, base: Option<(String, u64)>, all: Vec<Vec<u8>>) -> Result<Sealed, NoSeal> {
    let placed = all.len() as u64;
    let mut all = all.into_iter();
    let statement = all.next().unwrap_or_default();
    let mut page = Vec::with_capacity(all.len());
    for value in all {
        let [byte] = value[..] else { return Err(NoSeal::unknown("a value among its words that is no word", &says)) };
        page.push(byte);
    }
    let own = |place: &Place| place.is_within(STATEMENT + 1, placed);
    let news = says.files.iter().flat_map(File::parts).filter_map(Part::on_the_page);
    if ![&says.title, &says.summary].into_iter().chain(news).all(own) {
        return Err(NoSeal::unknown("a place that is none of its own words", &says));
    }
    let (title, summary) = (on(&page, says.title).to_vec(), on(&page, says.summary).to_vec());
    Ok(Sealed { version: address.to_string(), edition, says, title, summary, at: None, time: None, base, statement, page })
}

/// Reads the seal at `address` out of what its signature covers, with the address at each
/// place, and asks the board for nothing: `quoted` gives the words that the page quotes, by
/// their addresses, or `None` where they were not read.
///
/// # Errors
///
/// As [`read`]'s inner one.
pub(super) fn of_signed(address: &str, covers: &Publication, quoted: &mut dyn FnMut(&StoredIspan) -> Option<Vec<Vec<u8>>>) -> Result<(Sealed, Image), NoSeal> {
    let edition = document_of(address).filter(|edition| number_of(edition, address).is_some()).ok_or(NoSeal::NoVersion)?;
    // One that names what it replaces is made by no build that seals.
    let first = match covers.places.first() {
        Some(Filled::Words { at: STATEMENT, values, .. }) if covers.replaced.is_none() => values.first(),
        _ => None,
    };
    let says = match first.map(|value| Says::of(value)) {
        Some(Ok(says)) => says,
        Some(Err(Fault::NoSeal)) | None => return Err(NoSeal::NoSeal),
        Some(Err(fault)) => return Err(NoSeal::Unknown(fault)),
    };
    if account_of(address).as_deref() != Some(says.maker.as_str()) {
        return Err(NoSeal::unknown("it names another maker than the account that it stands under", &says));
    }
    let (mut all, mut pieces) = (Vec::new(), Vec::new());
    for place in &covers.places {
        match place {
            Filled::Words { chain, first, values, .. } => {
                pieces.push((chain.clone(), *first, values.len() as u64));
                all.extend(values.iter().cloned());
            }
            Filled::Quoted { from, width, .. } => {
                let span = from.rsplit_once('.').and_then(|(chain, first)| Some(StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: *width }));
                let read = span.and_then(|span| Some((quoted(&span).filter(|words| words.len() as u64 == *width)?, span)));
                let Some((words, span)) = read else { return Err(NoSeal::unknown("words that it quotes and that were not read", &says)) };
                pieces.push((span.chain, span.first, span.width));
                all.extend(words);
            }
        }
    }
    let places = Image::tiled(pieces).filter(|places| places.extent() == all.len() as u64).ok_or_else(|| NoSeal::unknown("a place of its own that has no address", &says))?;
    Ok((composed(address, edition, says, covers.base.clone(), all)?, places))
}

/// What stands at an address that somebody gave for a seal or for a change.
#[derive(Debug, Clone, PartialEq)]
pub enum At {
    /// A seal.
    Seal(Box<Sealed>),
    /// A seal that brings files in or takes some out, which no build yet shows, writes out,
    /// judges or lands: [`Says::paths`] names them (SOURCE-CLIENT-1845). Or the page of a
    /// change whose newest seal is one.
    WithPaths(Box<Sealed>),
    /// The page of a change, or something on it that is no seal: its newest one, by its
    /// address (SOURCE-CLIENT-1722).
    OfAChange {
        /// The newest seal.
        newest: String,
    },
    /// A version that says that it is a seal, or the newest one of a page that does, by its
    /// address, and holds something that this build does not know.
    NotKnown {
        /// The version.
        version: String,
        /// What was met.
        met: Fault,
    },
    /// Something public that belongs to no change.
    Public,
    /// A private document that the reader may read, by its own address.
    Private,
    /// Nothing that the reader may read. That a private document of somebody else's stands
    /// there is told by no other answer than this.
    Nothing,
}

/// Finds what stands at `address`, whatever it is the address of.
///
/// **Cost.** [`read`]'s, and where that gives no seal one `doc_metadata` and the reads of
/// the page's newest version.
///
/// # Errors
///
/// What fails of a read. That the board keeps something back is no failure.
pub fn at(reader: &Reader<'_>, address: &str) -> Result<At, Refusal> {
    match read(reader, address) {
        Ok(Ok(sealed)) if sealed.says.paths().is_empty() => return Ok(At::Seal(Box::new(sealed))),
        Ok(Ok(sealed)) => return Ok(At::WithPaths(Box::new(sealed))),
        Ok(Err(NoSeal::Unknown(met))) => return Ok(At::NotKnown { version: address.to_string(), met }),
        Ok(Err(NoSeal::NoSeal | NoSeal::NoVersion | NoSeal::Another(_))) | Err(Refusal::Withheld { .. }) => {}
        Err(refusal) => return Err(refusal),
    }
    let Some(document) = document_of(address) else { return Ok(At::Nothing) };
    let entry = match reader.metadata(&document) {
        Ok(Some(entry)) => entry,
        Ok(None) | Err(Refusal::Withheld { .. }) => return Ok(At::Nothing),
        Err(refusal) => return Err(refusal),
    };
    if entry["published"] != true {
        return Ok(if document == address { At::Private } else { At::Nothing });
    }
    let Some(newest) = entry["head"].as_str() else { return Ok(At::Public) };
    Ok(match read(reader, newest)? {
        Ok(sealed) if sealed.says.paths().is_empty() => At::OfAChange { newest: sealed.version },
        Ok(sealed) => At::WithPaths(Box::new(sealed)),
        Err(NoSeal::Unknown(met)) => At::NotKnown { version: newest.to_string(), met },
        Err(NoSeal::NoSeal | NoSeal::NoVersion | NoSeal::Another(_)) => At::Public,
    })
}

/// Reads the first `count` values of the version at `address`.
pub(super) fn values(reader: &Reader<'_>, address: &str, count: u64) -> Result<Vec<Vec<u8>>, Refusal> {
    let mut values = Vec::new();
    read_parts::<Refusal, Refusal>(
        cut(&[count], |_| 0),
        |part| frames::retrieve_v(address, part[0].into + 1, positions(part)),
        |_| address.to_string(),
        |frame| reader.op(frame),
        too_large,
        |_, answer| Ok(delivery_values(answer).map(|more| values.extend(more)).is_some()),
    )?;
    Ok(values)
}

/// Returns the words of `page`, which stands behind the statement, at `place`.
pub(crate) fn on(page: &[u8], place: Place) -> &[u8] {
    let from = (place.at - STATEMENT - 1) as usize;
    &page[from..from + place.width as usize]
}

impl Sealed {
    /// Returns every byte that its publication put behind the statement.
    #[cfg(feature = "merge")]
    pub(crate) fn page(&self) -> &[u8] {
        &self.page
    }

    /// Returns a seal of `says` over `page`, for a test of what goes by one.
    #[cfg(all(test, feature = "merge"))]
    pub(crate) fn for_a_test(version: &str, says: Says, page: &[u8]) -> Sealed {
        let edition = document_of(version).unwrap_or_default();
        Sealed { version: version.to_string(), edition, title: Vec::new(), summary: Vec::new(), at: None, time: None, base: None, statement: says.value().into_bytes(), says, page: page.to_vec() }
    }

    /// Returns what it does that no build takes in yet, with the build that wrote it, as a
    /// sentence: each file that it brings in and each that it takes out. Nothing where there is
    /// neither.
    pub fn of_its_paths(&self) -> String {
        let paths = self.says.paths();
        if paths.is_empty() { String::new() } else { format!("The seal {} was written by {}, and {}.", self.version, says::clipped(&self.says.by), paths.said()) }
    }

    /// Returns the address of the seal that this one took the place of; `None` for a change's
    /// first.
    pub fn before(&self) -> Option<String> {
        number_of(&self.edition, &self.version).and_then(|n| n.checked_sub(1)).filter(|n| *n > 0).map(|n| version(&self.edition, n))
    }

    /// Returns whether this seal is of the same change as `other`, and was handed in later.
    pub fn is_later_than(&self, other: &Sealed) -> bool {
        self.edition == other.edition && number_of(&self.edition, &self.version) > number_of(&other.edition, &other.version)
    }

    /// Returns the project that the change is of, by the state that it is over.
    pub fn project(&self) -> Option<&str> {
        home_of(&self.says.state)
    }
}

/// Puts together the bytes of a file out of its `parts`, `beneath` being the bytes of the
/// version that the state holds, `page` the seal's own words, and `public` those of each
/// part that another document published, in order; `None` where a part is not there.
pub(crate) fn put_together(parts: &[Part], beneath: &[u8], page: &[u8], public: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut public = public.iter();
    for part in parts {
        match part {
            Part::Kept(place) => bytes.extend_from_slice(beneath.get(place.at.checked_sub(1)? as usize..place.at.checked_add(place.width)? as usize - 1)?),
            Part::New(place) | Part::Imported(place) if place.is_within(STATEMENT + 1, page.len() as u64 + STATEMENT) => bytes.extend_from_slice(on(page, *place)),
            Part::New(_) | Part::Imported(_) => return None,
            Part::Public { width, .. } => bytes.extend_from_slice(public.next().filter(|words| words.len() as u64 == *width)?),
        }
    }
    Some(bytes)
}

/// Returns where the words of a part stand that another document published.
pub(crate) fn published(part: &Part) -> Option<StoredIspan> {
    let Part::Public { address, width } = part else { return None };
    let (chain, first) = address.rsplit_once('.')?;
    Some(StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: *width })
}

/// Gives each file that `sealed` changes or brings in as the change would make it, by path.
/// Those that it takes out its statement alone names.
///
/// **Cost.** The reads of the state beneath; the bytes of the version of each file; and one
/// `retrieve_i` for a file that takes in words which another document published.
///
/// # Errors
///
/// The inner one is [`NoSeal::Unknown`], where what the seal says does not lie over that
/// state, and [`NoSeal::Another`]; the outer one what fails of a read.
pub fn files(reader: &mut Reader<'_>, sealed: &Sealed) -> Result<Result<Vec<Laid>, NoSeal>, Refusal> {
    let laid = |Both { path, file, after, .. }| after.map(|Side { bytes, executable }| Laid { path, file, bytes, executable });
    Ok(both(reader, sealed)?.map(|(_, files)| files.into_iter().filter_map(laid).collect()))
}

/// Gives the state beneath `sealed`, and each file that it changes, as it was and as the
/// change would make it, with the digest of all that was read (CHANGE-SETS-1018,
/// CHANGE-SETS-1481).
///
/// The digest is made of the bytes that are handed back, and of no second read. Where any
/// of it is not read there is none (CHANGE-SETS-1482).
///
/// **Cost.** [`files`]', and one `image` for each 4,096 stretches of the seal.
///
/// # Errors
///
/// As [`files`]'.
pub fn look(reader: &mut Reader<'_>, sealed: &Sealed) -> Result<Result<(Found, Look), NoSeal>, Refusal> {
    let places = match places(reader, sealed)? {
        Ok(places) => places,
        Err(no) => return Ok(Err(no)),
    };
    let (found, files) = match both(reader, sealed)? {
        Ok(both) => both,
        Err(no) => return Ok(Err(no)),
    };
    Ok(digested(sealed, &found, places, files).map(|look| (found, look)))
}

/// Reads the address at each place of `sealed`.
pub(super) fn places(reader: &Reader<'_>, sealed: &Sealed) -> Result<Result<Image, NoSeal>, Refusal> {
    Ok(places_of(reader, &sealed.version, sealed.page.len() as u64 + STATEMENT)?.ok_or_else(|| NoSeal::unknown("a place of its own that has no address", &sealed.says)))
}

/// Makes the digest of what was read of `sealed`: the address at each of its places, and its
/// `files`, each as it was in `found` and as it would be.
///
/// # Errors
///
/// [`NoSeal::Unknown`] where a file that it calls new would take the place of another.
pub(super) fn digested(sealed: &Sealed, found: &Found, places: Image, files: Vec<Both>) -> Result<Look, NoSeal> {
    fn side(side: &Option<Side>) -> Option<digest::Side<'_>> {
        side.as_ref().map(|side| digest::Side { bytes: &side.bytes, executable: side.executable })
    }
    let read = digest::Read {
        seal: &sealed.version,
        base: sealed.base.as_ref().map(|(base, extent)| (base.as_str(), *extent)),
        places: &places,
        statement: &sealed.statement,
        page: &sealed.page,
        files: files.iter().map(|file| digest::File { path: &file.path, before: side(&file.before), after: side(&file.after) }).collect(),
        stands: found.state.names().iter().map(|entry| entry.path()).collect(),
    };
    let digest = digest::of(&read).map_err(|digest::Taken(path)| NoSeal::unknown(format!("a new file at `{path}`, where the state beneath has another"), &sealed.says))?;
    Ok(Look { files, digest, places })
}

/// Reads the address at each of the first `count` positions of the version `version`; `None`
/// where not each of them has one.
///
/// **Cost.** One `image` for each 4,096 stretches.
pub(super) fn places_of(reader: &Reader<'_>, version: &str, count: u64) -> Result<Option<Image>, Refusal> {
    if count == 0 {
        return Ok(Image::tiled(None));
    }
    let answer = paged_image(&frames::image(version, 1, count), |frame, at| match at {
        None => reader.op(frame),
        Some(at) => at_document(reader.op_at(at, frame)?).map_err(|refused| Refusal::Halt(Halt::Refused(refused)))?.ok_or(Refusal::SessionEnded),
    })?;
    Ok(whole_image(&answer).filter(|image| image.extent() == count))
}

/// Reads the state beneath `sealed`, and each file that it changes, as it was and as it
/// would be.
fn both(reader: &mut Reader<'_>, sealed: &Sealed) -> Result<Result<(Found, Vec<Both>), NoSeal>, Refusal> {
    let found = reader.at_address(&sealed.says.state)?;
    let files = laid(reader, sealed, &found, &mut |reader, spans| {
        let slots: Vec<&[StoredIspan]> = spans.iter().map(std::slice::from_ref).collect();
        reader.words(&sealed.version, 0, &slots)
    })?;
    Ok(files.map(|files| (found, files)))
}

/// Gives the words at each of some spans, whatever document published them.
pub(super) type Words<'w> = dyn FnMut(&Reader<'_>, &[StoredIspan]) -> Result<Vec<Vec<u8>>, Refusal> + 'w;

/// Lays `sealed` over the state `found`, which is the one that it names: each file as it was
/// and as it would be, held to the SHA-256 that the seal gives of it. `public` gives the words
/// that another document published.
pub(super) fn laid(reader: &Reader<'_>, sealed: &Sealed, found: &Found, public: &mut Words<'_>) -> Result<Result<Vec<Both>, NoSeal>, Refusal> {
    let says = &sealed.says;
    let names = found.state.names();
    let stands = |path: &str, file: &str, version: &str| names.of(file).filter(|named| named.path == path && named.version.as_deref() == Some(version));
    let (mut files, mut others) = (Vec::with_capacity(says.files.len()), Vec::new());
    for file in &says.files {
        let (named, before) = match file {
            File::New(_) => (None, None),
            File::Edited(Edited { path, file, version, .. }) => {
                let Some(named) = stands(path, file, version) else { return Ok(Err(not_so(says))) };
                let FileRead::Whole(bytes) = reader.text_at(version, MAX_FILE_BYTES)?.came.read else {
                    return Ok(Err(NoSeal::unknown("a file whose version beneath is no text", says)));
                };
                (Some(named), Some(bytes))
            }
            // It need be no text: nothing is laid over it.
            File::Gone(Gone { path, file, version, .. }) => {
                let Some(named) = stands(path, file, version) else { return Ok(Err(not_so(says))) };
                (Some(named), Some(reader.bytes(found, path, MAX_FILE_BYTES)?.bytes))
            }
        };
        let after = match file {
            File::Gone(_) => None,
            File::Edited(Edited { executable, parts, .. }) | File::New(New { executable, parts, .. }) => {
                // A part can be named any number of times over.
                if parts.iter().fold(0u64, |sum, part| sum.saturating_add(part.width())) > MAX_FILE_BYTES {
                    return Ok(Err(NoSeal::unknown("a file that would be longer than any may be", says)));
                }
                let spans: Vec<StoredIspan> = parts.iter().filter_map(published).collect();
                let public = if spans.is_empty() { Vec::new() } else { public(reader, &spans)? };
                let Some(bytes) = put_together(parts, before.as_deref().unwrap_or_default(), &sealed.page, &public) else {
                    return Ok(Err(NoSeal::unknown("a part of a file that is not there", says)));
                };
                Some(Side { bytes, executable: *executable })
            }
        };
        let (path, before) = (file.path().to_string(), before.map(|bytes| Side { bytes, executable: named.is_some_and(|named| named.executable.is_some()) }));
        others.extend(is_another(file, before.as_ref(), after.as_ref()).map(|which| (path.clone(), which)));
        files.push(Both { path, file: file.beneath().map(|(document, _)| document.to_string()), before, after });
    }
    Ok(if others.is_empty() { Ok(files) } else { Err(NoSeal::Another(Another { files: others })) })
}

fn not_so(says: &Says) -> NoSeal {
    NoSeal::unknown("a file that the state beneath does not have so, as far as the board shows it", says)
}

/// Returns which side of a file is another than the seal gives by its SHA-256, the one beneath
/// first; `None` where neither is, and of a seal that gives none.
fn is_another(file: &File, before: Option<&Side>, after: Option<&Side>) -> Option<Which> {
    let (was, is) = match file {
        File::Edited(Edited { sha256, .. }) => {
            let sums = sha256.as_ref()?;
            (Some(&sums.before), Some(&sums.after))
        }
        File::New(new) => (None, Some(&new.sha256)),
        File::Gone(gone) => (Some(&gone.sha256), None),
    };
    let differs = |side: Option<&Side>, sum: Option<&String>| side.zip(sum).is_some_and(|(side, sum)| sha256(&side.bytes) != *sum);
    if differs(before, was) { Some(Which::Before) } else { differs(after, is).then_some(Which::After) }
}

/// Returns the SHA-256 of `bytes` as a seal gives it: 64 lowercase hexadecimal digits.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(&crate::tree::known::sha256(bytes))
}

/// Finds the changes of the project `tree` that were handed in: the edition of each, in
/// the order in which their links were written.
///
/// Only the link that a change's own maker wrote leads to it (CHANGE-SETS-1376).
///
/// **Cost.** One query for each 4,096 links, and one `doc_metadata` for each document that
/// holds one of them.
///
/// # Errors
///
/// What fails of a read.
pub fn of_the_project(reader: &Reader<'_>, tree: &str) -> Result<Vec<String>, Refusal> {
    let mut links = reader.every(Asked { to: Some(tree), ty: &[T_FOR_TREE], ..Asked::default() }, |link, value| {
        let whose = |address: &str| account_of(address);
        value.typed_exactly(T_FOR_TREE) && value.to_exactly(tree) && home_of(link).and_then(whose).is_some_and(|account| one_document(&value.from).and_then(|from| whose(&from)) == Some(account))
    })?;
    links.sort_by(|(a, one), (b, other)| one.at.cmp(&other.at).then_with(|| order(a, b)));
    let (mut editions, mut public) = (Vec::<String>::new(), std::collections::BTreeMap::<String, bool>::new());
    for (link, value) in &links {
        let (Some(home), Some(edition)) = (home_of(link), one_document(&value.from)) else { continue };
        if !public.contains_key(home) {
            let is_public = reader.metadata(home)?.is_some_and(|entry| entry["published"] == true);
            public.insert(home.to_string(), is_public);
        }
        if public[home] && !editions.contains(&edition) {
            editions.push(edition);
        }
    }
    Ok(editions)
}
