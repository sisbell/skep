//! What an import would send by the media upload, and what that leaves of an
//! account's room.
//!
//! Each distinct content is sent once and counted once, whatever paths hold
//! it, and one the board holds already under a lease is not sent again
//! (TREE-1150, TREE-1384).
//!
//! **The sum is the most it can come to.** A file that the account's own cells
//! name adds nothing to what it uses, and no read says which files those are.
//! So the sum may be too high, and what it is held to goes by that: an import
//! is refused where its files could not fit whatever the account holds
//! already, and is only warned of between that line and the room there is.

use std::collections::BTreeMap;

use crate::media::upload::Deposits;
use crate::tree::source::{Content, Entry};

/// What goes by the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uploads {
    /// How many files that come in go by it.
    pub files: u64,
    /// How many contents they hold, each counted once.
    pub contents: u64,
    /// The bytes that would be sent: each content once, less those the board
    /// holds under a lease.
    pub sum: u64,
    /// The bytes of the contents it holds so.
    pub held: u64,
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
    /// says of the account, where it was asked.
    ///
    /// # Errors
    ///
    /// [`PastLimit`] where the sum and what is pending pass the account's
    /// limit.
    pub fn of(entries: &[Entry], deposits: Option<&Deposits>) -> Result<Uploads, PastLimit> {
        let cells = entries.iter().filter_map(|entry| match &entry.content {
            Content::File { upload: true, reading, .. } => Some(&reading.cell),
            _ => None,
        });
        let mut files = 0;
        let mut contents = BTreeMap::new();
        for cell in cells {
            files += 1;
            contents.insert((cell.hash, cell.size), cell);
        }
        let (mut sum, mut held) = (0u64, 0u64);
        for cell in contents.values() {
            let leased = deposits.is_some_and(|deposits| deposits.find(cell).is_some());
            let side = if leased { &mut held } else { &mut sum };
            *side = side.saturating_add(cell.size);
        }
        let room = match deposits {
            None => Room::NotAsked,
            Some(deposits) => match (deposits.per_account, deposits.room()) {
                (Some(limit), Some(room)) => {
                    if sum.saturating_add(deposits.pending) > limit {
                        return Err(PastLimit { sum, pending: deposits.pending, limit });
                    }
                    if sum > room { Room::Doubtful(room) } else { Room::Left(room - sum) }
                }
                _ => Room::NoLimit,
            },
        };
        Ok(Uploads { files, contents: contents.len() as u64, sum, held, room })
    }
}
