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
//! **What is not known stops it** (CODE-ORGANIZATION-1128): [`NoSeal::Unknown`] names
//! what was met, and no file is given.
//!
//! **Found from the project** ([`of_the_project`]). One link of the type for-tree leads
//! from a change's edition to its project. It counts only where the change's own maker
//! wrote it, in a public document of theirs (CHANGE-SETS-1376), so a stranger's link leads
//! nobody to a change.

use crate::address::{account_of, document_of};
use crate::board::answers::delivery_values;
use crate::board::frames::{self, T_FOR_TREE};
use crate::board::parts::{cut, positions, read_parts};
use crate::media::MAX_FILE_BYTES;
use crate::publication::StoredIspan;
use crate::tree::read::{home_of, too_large, Asked, FileRead, Reader, Refusal};
use crate::tree::state::order;
use crate::unsealed::one_document;

pub mod says;

#[cfg(test)]
mod tests;

use says::{Fault, Part, Place, Says};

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
    /// Its own document.
    pub file: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether it may be run.
    pub executable: bool,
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
    let mut page = Vec::with_capacity(placed as usize);
    for value in values(reader, address, placed)?.into_iter().skip(STATEMENT as usize) {
        let [byte] = value[..] else { return Ok(Err(NoSeal::unknown("a value among its words that is no word", &says))) };
        page.push(byte);
    }
    let own = |place: &Place| place.is_within(STATEMENT + 1, placed);
    let news = says.files.iter().flat_map(|file| &file.parts).filter_map(|part| if let Part::New(place) = part { Some(place) } else { None });
    if page.len() as u64 != placed - STATEMENT || ![&says.title, &says.summary].into_iter().chain(news).all(own) {
        return Ok(Err(NoSeal::unknown("a place that is none of its own words", &says)));
    }
    let (title, summary) = (on(&page, says.title).to_vec(), on(&page, says.summary).to_vec());
    Ok(Ok(Sealed { version: address.to_string(), edition, says, title, summary, page }))
}

/// Reads the first `count` values of the version at `address`.
fn values(reader: &Reader<'_>, address: &str, count: u64) -> Result<Vec<Vec<u8>>, Refusal> {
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
            Part::Kept(place) => bytes.extend_from_slice(beneath.get((place.at - 1) as usize..(place.at - 1 + place.width) as usize)?),
            Part::New(place) if place.is_within(STATEMENT + 1, page.len() as u64 + STATEMENT) => bytes.extend_from_slice(on(page, *place)),
            Part::New(_) => return None,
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

/// Gives each file that `sealed` changes as the change would make it, by path.
///
/// **Cost.** The reads of the state beneath; the text of the version of each file; and one
/// `retrieve_i` for a file that takes in words which another document published.
///
/// # Errors
///
/// The inner one is [`NoSeal::Unknown`], where what the seal says does not lie over that
/// state; the outer one what fails of a read.
pub fn files(reader: &mut Reader<'_>, sealed: &Sealed) -> Result<Result<Vec<Laid>, NoSeal>, Refusal> {
    let says = &sealed.says;
    let found = reader.at_address(&says.state)?;
    let names = found.state.names();
    let mut laid = Vec::with_capacity(says.files.len());
    for file in &says.files {
        if names.of(&file.file).is_none_or(|named| named.path != file.path || named.version.as_deref() != Some(file.version.as_str())) {
            return Ok(Err(NoSeal::unknown("a file that the state beneath does not have so", says)));
        }
        let FileRead::Whole(beneath) = reader.text_at(&file.version, MAX_FILE_BYTES)?.came.read else {
            return Ok(Err(NoSeal::unknown("a file whose version beneath is no text", says)));
        };
        let public: Vec<StoredIspan> = file.parts.iter().filter_map(published).collect();
        let slots: Vec<&[StoredIspan]> = public.iter().map(std::slice::from_ref).collect();
        let public = if slots.is_empty() { Vec::new() } else { reader.words(&sealed.version, 0, &slots)? };
        let Some(bytes) = put_together(&file.parts, &beneath, &sealed.page, &public) else {
            return Ok(Err(NoSeal::unknown("a part of a file that is not there", says)));
        };
        laid.push(Laid { path: file.path.clone(), file: file.file.clone(), bytes, executable: file.executable });
    }
    Ok(Ok(laid))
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
