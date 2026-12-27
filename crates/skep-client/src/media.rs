//! A file a board keeps whole: sent, found again, and fetched back.
//!
//! A board keeps a picture, a font or any other file that is not text in a
//! store of files beside its journal, and a document holds a cell in its
//! place, about a hundred bytes that give the file's hash and its length
//! (`skep_cell`). This module moves such a file. [`upload`] sends one and
//! answers its cell; [`fetch`](mod@fetch) brings one back and holds every byte
//! to a cell. It writes nothing into a document: placing the cell is the
//! caller's.
//!
//! **Asked before a byte is sent.** A board may be closed to uploads. A
//! [`Sender`](upload::Sender) is made by reading the board's own word on it,
//! and none is made at a board that takes none (MEDIA-1151). What the account
//! may still send is [`Deposits::room`](upload::Deposits::room), and the most
//! one file may weigh is [`MAX_FILE_BYTES`].
//!
//! **The hash is this client's.** The hash of a file sent is taken from the
//! bytes as they are read, and the board's answer is compared with it and
//! never taken in its place (MEDIA-1239, MEDIA-1240). The hash of a file
//! fetched is held to the cell's, since no answer vouches for its own bytes
//! (MEDIA-1447).
//!
//! **What is waited on.** A board that is busy says so by name, and is asked
//! again within the bounds of a [`Patience`]; every other refusal is answered
//! to the caller as itself.
//!
//! The module knows nothing of a file tree: what a file is called and which
//! state holds it are the `tree` module's.

use std::thread;
use std::time::Duration;

use crate::board::{guest_closed, AuthedStream, Token};
use crate::dial::Response;
use crate::halt::Halt;

pub mod fetch;
pub mod upload;

#[cfg(test)]
mod tests;

/// The most bytes one file may hold: 64 MiB, a board's cap for one file.
///
/// No request answers the cap in force, so it is held here. A board's limits
/// record may set a lower one, which this client learns from the refusal
/// alone (wire.md §Media, "The limits").
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The most bytes read of an answer that is a document and no file.
const MAX_WORD_BYTES: usize = 64 * 1024;

/// How long a file's sending or its fetch waits on a busy board.
///
/// It holds too how often a line may break under a send.
///
/// The figures of [`Patience::default`] are chosen and measure nothing. A
/// place in a board's pool can be held for the ten minutes one transfer may
/// take, so no short wait is sure to end in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patience {
    /// The first pause before a busy board is asked again.
    ///
    /// Each later one is twice the one before it.
    pub pause: Duration,
    /// The longest one pause grows to.
    pub longest_pause: Duration,
    /// What the pauses of one file may come to together.
    ///
    /// Past it the act ends by the name of what it waited on.
    pub pauses: Duration,
    /// How many times running the line may break with nothing moved.
    ///
    /// What moves is the board's offset. The last of them ends the send as the
    /// fault it was.
    pub breaks: u32,
    /// How many times running a board that says it is busy is asked again;
    /// `None` for as often as the pauses let.
    ///
    /// An upload that another request holds is waited for by the pauses alone:
    /// that is this client's own, whose line has just broken.
    pub asks: Option<u32>,
}

impl Patience {
    /// Returns the patience of an act that asks a busy board again the same few
    /// times at every request of its own (SOURCE-CLIENT-1387).
    pub fn of_an_act() -> Patience {
        Patience { asks: Some(crate::board::PAUSES.len() as u32), ..Patience::default() }
    }
}

impl Default for Patience {
    fn default() -> Patience {
        Patience { pause: Duration::from_millis(200), longest_pause: Duration::from_secs(5), pauses: Duration::from_secs(120), breaks: 5, asks: None }
    }
}

/// The pauses one file has had, against its [`Patience`].
struct Wait {
    patience: Patience,
    next: Duration,
    left: Duration,
    /// How many times running the board has said that it is busy.
    busy: u32,
}

impl Wait {
    fn new(patience: Patience) -> Wait {
        Wait { patience, next: patience.pause, left: patience.pauses, busy: 0 }
    }

    /// Pauses before a board that said it is busy is asked again, and returns
    /// whether it did.
    fn pause_busy(&mut self) -> bool {
        if self.patience.asks.is_some_and(|asks| self.busy >= asks) {
            return false;
        }
        self.busy += 1;
        self.pause()
    }

    /// Is told that the board answered, and not that it is busy.
    fn answered(&mut self) {
        self.busy = 0;
    }

    /// Pauses before the board is asked again, and returns whether it did.
    ///
    /// It does not where the pauses have come to all they may.
    fn pause(&mut self) -> bool {
        // A pause of nothing would leave the bound unspent for ever.
        let pause = self.next.max(Duration::from_millis(1)).min(self.left);
        if pause.is_zero() {
            return false;
        }
        thread::sleep(pause);
        self.left -= pause;
        self.next = (pause * 2).min(self.patience.longest_pause);
        true
    }
}

/// What a streamed exchange answered where the answer is a document.
enum Word {
    /// The answer, whole.
    Said(Response),
    /// The session the request rode has ended.
    SessionEnded,
}

/// Reads a streamed exchange's answer whole, the death signal first.
///
/// # Errors
///
/// [`Halt::Dial`] where the answer does not arrive whole; and where the death
/// signal rode an answer to a request that presented no token, which is a
/// fault of the board's.
fn word(token: Option<&Token>, answer: AuthedStream) -> Result<Word, Halt> {
    match answer {
        AuthedStream::Closed(_) => ended(token).map(|()| Word::SessionEnded),
        AuthedStream::Response(resp) => Ok(Word::Said(resp.whole(MAX_WORD_BYTES)?)),
    }
}

/// Tells a session that has ended from a guest's request.
///
/// The death signal is one no guest's request can meet.
///
/// # Errors
///
/// The fault of the board's, where no token rode.
fn ended(token: Option<&Token>) -> Result<(), Halt> {
    token.map(|_| ()).ok_or_else(guest_closed)
}
