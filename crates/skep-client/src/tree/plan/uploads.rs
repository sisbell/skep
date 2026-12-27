//! What an import would send by the media upload, and what that leaves of an
//! account's room.
//!
//! Each distinct content is sent once and counted once, whatever paths hold
//! it. One that the board holds already under a lease is not sent again
//! (TREE-RECORD-1694), and neither is one that this tree's own record or a
//! finished look of the same source names: it is there for good, and asks for
//! no room and no place (TREE-RECORD-1666, TREE-RECORD-1670).
//!
//! **The sum is the most it can come to.** A file that another cell of the
//! account's names adds nothing to what it uses, and no read says which files
//! those are. So the sum may be too high, and what it is held to goes by that:
//! an import is refused where its files could not fit whatever the account
//! holds already, and is only warned of between that line and the room there
//! is.

use std::collections::{BTreeMap, BTreeSet};

use crate::media::upload::Deposits;
use crate::tree::source::{Content, Entry};

/// A stored file, by its hash and its size, as a cell gives them.
pub type Stored = ([u8; 32], u64);

/// What goes by the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uploads {
    /// How many files that come in go by it.
    pub files: u64,
    /// How many contents they hold, each counted once.
    pub contents: u64,
    /// The bytes that would be sent: each content once, less those that the
    /// board holds under a lease and those that a record names.
    pub sum: u64,
    /// The bytes of the contents it holds under a lease.
    pub held: u64,
    /// The bytes of the contents that a record of this source's names.
    pub placed: u64,
    /// The files whose content is still to be sent, by their paths in order.
    pub to_send: Vec<String>,
    /// What the account has room for.
    pub room: Room,
}

/// What an account has room for, set beside what would be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// The board was not asked, or did not say.
    NotAsked,
    /// The account has no limit.
    NoLimit,
    /// All of it fits, and this many bytes are left after it.
    Left(u64),
    /// It may not fit: the account has this room, which is less than the sum.
    /// Whether it is enough turns on which files its own cells name.
    Doubtful(u64),
}

/// Files that no account at this limit could send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PastLimit {
    /// The bytes that would be sent.
    pub sum: u64,
    /// The bytes the account has sent that no cell of its own names yet.
    pub pending: u64,
    /// The most an account may use.
    pub limit: u64,
}

impl Uploads {
    /// Sums what goes by the upload among `entries`, against what the board
    /// says of the account, where it was asked, and against what `stored` says
    /// that a record of this source's names already.
    ///
    /// # Errors
    ///
    /// [`PastLimit`] where the sum and what is pending pass the account's
    /// limit.
    pub fn of(entries: &[Entry], deposits: Option<&Deposits>, stored: &BTreeSet<Stored>) -> Result<Uploads, PastLimit> {
        let cells = entries.iter().filter_map(|entry| match &entry.content {
            Content::File { upload: true, reading, .. } => Some((entry, &reading.cell)),
            _ => None,
        });
        let mut files = 0;
        // By content: whether a record names it, or a lease holds it.
        let mut contents: BTreeMap<Stored, (bool, bool)> = BTreeMap::new();
        let mut to_send = Vec::new();
        for (entry, cell) in cells {
            files += 1;
            let key = (cell.hash, cell.size);
            let (placed, leased) = *contents.entry(key).or_insert_with(|| (stored.contains(&key), deposits.is_some_and(|deposits| deposits.find(cell).is_some())));
            if !placed && !leased {
                to_send.push(entry.path.clone());
            }
        }
        let (mut sum, mut held, mut placed) = (0u64, 0u64, 0u64);
        for ((_, size), (named, leased)) in &contents {
            let side = if *named {
                &mut placed
            } else if *leased {
                &mut held
            } else {
                &mut sum
            };
            *side = side.saturating_add(*size);
        }
        let room = match deposits {
            None => Room::NotAsked,
            Some(deposits) => match (deposits.per_account, deposits.room()) {
                (Some(limit), Some(room)) => {
                    // What is not sent cannot be past a limit.
                    if sum > 0 && sum.saturating_add(deposits.pending) > limit {
                        return Err(PastLimit { sum, pending: deposits.pending, limit });
                    }
                    if sum > room { Room::Doubtful(room) } else { Room::Left(room - sum) }
                }
                _ => Room::NoLimit,
            },
        };
        Ok(Uploads { files, contents: contents.len() as u64, sum, held, placed, to_send, room })
    }
}
