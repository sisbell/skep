//! Files taken out of a project, in a change of it.
//!
//! **What a path is to the change** ([`weigh`]) is asked of the state that the change is
//! over, with what it brings in and takes out laid over it (SOURCE-CLIENT-1509). Nothing is
//! read for it, and no folder is asked:
//!
//! - a file of the project is taken out by an entry in the change's document, which gives its
//!   document and its path. Where the change had edited it, those edits go out of the change
//!   with it, and so does each place of it that a move left out. The entry names the draft
//!   that holds the edits still (SOURCE-CLIENT-1852, SOURCE-CLIENT-1855). Where a move had
//!   left this very removal out, since the file was edited meanwhile, it is the maker's word
//!   that the file goes all the same, and the document names it as left out no more;
//! - a file that the change itself brought in is *let go*: its entry goes, and none says that
//!   it was there (SOURCE-CLIENT-1851, SOURCE-CLIENT-1863). Its words stand in the account's
//!   staging draft, from which no act by hand lets them out
//!   ([`unsealed`](crate::unsealed), SOURCE-CLIENT-1844). Where the change takes another file
//!   out at that path, it goes on doing so;
//! - a file that the change takes out already is held, and nothing is written for it.
//!
//! **One write** ([`put`]), whatever the line names (SOURCE-CLIENT-1524): of the document
//! alone. No draft is touched, so one restore of the document brings all of it back
//! ([`back`]).
//!
//! **Another run of the same change** may write between. The write is made against what was
//! read of the document (CODE-ORGANIZATION-1126), and where that has moved each path is asked
//! for again: one that is out by then is held, and one at which something else stands ends the
//! line, with nothing taken out ([`Why::Overtaken`]).
//!
//! **A lost answer.** The write is asked for once more under its `id`. Where the word on it is
//! lost for good the document is read: it says just what was written, or the write is made
//! again against what stands.

use super::document::{Added, Document, Fault, File, Removed, What};
use super::paths::{laid, Clash};
use super::{back, read, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::board::{Board, Token};
use crate::tree::names::Entry;
use crate::tree::read::{Found, Reader, Refusal};

/// What an `rm` of a path comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Goes {
    /// The project's file there is taken out.
    Out(Out),
    /// The change brought the file in itself, and lets it go.
    LetGo {
        /// The entry that goes.
        added: Added,
        /// The file that the change takes out at the same path, and goes on taking out.
        stays: Option<Removed>,
    },
    /// The change takes the file out already.
    Held(Out),
    /// It stops the line.
    Not(Stops),
}

/// A file of the project that a change takes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    /// The entry, as the change's document has it or is to have it.
    pub removed: Removed,
    /// The version that the state beneath the change has.
    pub version: Option<String>,
    /// How many places of it that a move left out go with it.
    pub places: usize,
    /// Whether a move had left this very removal out, since the file was edited meanwhile: it
    /// is settled by this.
    pub was_left_out: bool,
}

/// Why a path is not taken out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stops {
    /// A symlink stands there, which leads to this.
    Symlink(Vec<u8>),
    /// A folder does, with so many paths beneath it.
    Folder(usize),
    /// Nothing does in the change, and a later state of the project has this document there.
    Later(String),
    /// Nothing does.
    Nothing,
}

/// Says what an `rm` of `path` comes to in the change `kept`: `over` is the state that it is
/// over with the change laid over it ([`laid`]), `found` that state by itself, and `later` the
/// project's current one, where that is another.
pub fn weigh(kept: &Kept, found: &Found, over: &Found, later: Option<&Found>, path: &str) -> Goes {
    let (names, document) = (over.state.names(), kept.document());
    let left = |file: &str| document.left_whole(file).filter(|left| left.what == What::Removed);
    let out = |removed: Removed, places: usize| Out { was_left_out: left(&removed.file).is_some(), version: found.state.names().of(&removed.file).and_then(|file| file.version.clone()), removed, places };
    let removed = document.removed.iter().find(|removed| removed.path == path);
    match names.at(path) {
        Some(Entry::Symlink(symlink)) => return Goes::Not(Stops::Symlink(symlink.target.clone())),
        Some(Entry::File(file)) => {
            return match document.added.iter().find(|added| added.draft == file.document) {
                Some(added) => Goes::LetGo { added: added.clone(), stays: removed.cloned() },
                None => {
                    let edited = document.files.iter().find(|own| own.file == file.document).map(|own: &File| own.draft.clone()).or_else(|| left(&file.document)?.draft.clone());
                    let places = document.places.iter().filter(|place| place.file == file.document).count();
                    Goes::Out(out(Removed { file: file.document.clone(), path: path.to_string(), draft: edited }, places))
                }
            }
        }
        None => {}
    }
    if let Some(removed) = removed {
        return Goes::Held(out(removed.clone(), 0));
    }
    let beneath = names.iter().filter(|entry| path.is_empty() || entry.path().strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))).count();
    if beneath > 0 {
        return Goes::Not(Stops::Folder(beneath));
    }
    Goes::Not(match later.and_then(|later| later.state.names().at(path)) {
        Some(Entry::File(file)) => Stops::Later(file.document.clone()),
        _ => Stops::Nothing,
    })
}

/// Files that are out of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// Each path of the line with what became of it: [`Goes::Out`] or [`Goes::LetGo`] where
    /// this run did it, and [`Goes::Held`] where it was done by then.
    pub paths: Vec<(String, Goes)>,
    /// The paths that another run let go meanwhile.
    pub gone: Vec<String>,
    /// The position that the change's document is put back to, and that of the write, where
    /// both are known: between them nothing else was written in it.
    pub back: Option<(u64, u64)>,
}

/// Why nothing is known to have been taken out.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    /// The change was not read, or holds something that this build does not know.
    Unread(Unread),
    /// The change is over another state by now than the one that the paths were looked for
    /// in.
    AnotherState,
    /// Another run has done something else at this path.
    Overtaken(String),
    /// By now the change does not go with the state that it is over.
    Clashes(Vec<Clash>),
    /// The write was not made.
    Unwritten(Unwritten),
    /// It may have gone in: why no answer says so.
    NotKnown(String),
    /// Other runs wrote in the change first, as often as it was tried.
    Moving,
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Why {
        Why::Unread(Unread::Refused(refusal))
    }
}

impl From<Fault> for Why {
    fn from(fault: Fault) -> Why {
        Why::Unread(Unread::Unknown(fault))
    }
}

/// What was sent and got no answer.
struct Lost {
    why: String,
    /// What the document says where the write went in, and nothing behind it did.
    next: Document,
    before: u64,
    paths: Vec<(String, Goes)>,
}

/// Takes each of `paths` out of the change at `change`, over the state `found`: all of them,
/// or none. `paths` are as [`weigh`] gave them, none of them [`Goes::Not`] and none twice.
///
/// **Cost.** One read and one write of the change's document, both again where that moved.
///
/// # Errors
///
/// [`Why`], with nothing taken out but where [`Why::NotKnown`] says so.
///
/// **Precondition.** `reader` reads under `token`, and the change is of the account whose
/// session that is.
pub fn put(board: &Board, token: &Token, reader: &Reader<'_>, change: &str, found: &Found, paths: &[(String, Goes)]) -> Result<Put, Why> {
    let mut lost: Option<Lost> = None;
    let made = tries(board, token, reader, change, found, paths, &mut lost);
    // Whatever is met behind a write with no answer, it does not say that this one never
    // landed.
    made.map_err(|why| lost.map_or(why, |lost| Why::NotKnown(lost.why)))
}

fn tries(board: &Board, token: &Token, reader: &Reader<'_>, change: &str, found: &Found, paths: &[(String, Goes)], lost: &mut Option<Lost>) -> Result<Put, Why> {
    for _ in 0..TRIES {
        let kept = read(reader, change).map_err(Why::Unread)?;
        if let Some(own) = lost.take_if(|lost| lost.next == *kept.document()) {
            let at = back::written_at(reader, &kept).ok().flatten();
            return Ok(Put { paths: own.paths, gone: Vec::new(), back: at.map(|at| (own.before, at)) });
        }
        if kept.document().state != found.acted.snapshot {
            return Err(Why::AnotherState);
        }
        let over = laid(kept.document(), found).map_err(Why::Clashes)?;
        let (mut now, mut gone) = (Vec::new(), Vec::new());
        for (path, asked) in paths {
            let goes = weigh(&kept, found, &over, None, path);
            match (asked, &goes) {
                (Goes::Out(own), Goes::Out(out) | Goes::Held(out)) | (Goes::Held(own), Goes::Held(out)) if own.removed.file == out.removed.file => now.push((path.clone(), goes)),
                (Goes::LetGo { added: own, .. }, Goes::LetGo { added, .. }) if own.draft == added.draft => now.push((path.clone(), goes)),
                (Goes::LetGo { stays: None, .. }, Goes::Not(Stops::Nothing)) | (Goes::LetGo { stays: Some(_), .. }, Goes::Held(_)) => gone.push(path.clone()),
                _ => return Err(Why::Overtaken(path.clone())),
            }
        }
        let next = without(kept.document(), &now);
        if next == *kept.document() {
            // What this run sent went in, and somebody has written behind it since.
            return Ok(match lost.take() {
                Some(own) => Put { paths: own.paths, gone: Vec::new(), back: None },
                None => Put { paths: now, gone, back: None },
            });
        }
        match kept.replaced_by(board, token, next.clone()) {
            Ok(after) => return Ok(Put { paths: now, gone, back: Some((kept.as_of, after.as_of)) }),
            Err(NotEntered::Moved) => {}
            Err(NotEntered::Fault(fault)) => return Err(fault.into()),
            Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => *lost = Some(Lost { why, next, before: kept.as_of, paths: now }),
            Err(NotEntered::Unwritten(why)) => return Err(Why::Unwritten(why)),
        }
    }
    Err(Why::Moving)
}

/// Returns `document` with what `paths` say taken out.
fn without(document: &Document, paths: &[(String, Goes)]) -> Document {
    let mut next = document.clone();
    for (_, goes) in paths {
        match goes {
            Goes::Out(Out { removed, .. }) => {
                next.files.retain(|own| own.file != removed.file);
                next.places.retain(|place| place.file != removed.file);
                next.left.retain(|left| left.key() != removed.file);
                next.removed.push(removed.clone());
            }
            Goes::LetGo { added, .. } => next.added.retain(|own| own.draft != added.draft),
            Goes::Held(_) | Goes::Not(_) => {}
        }
    }
    next
}
