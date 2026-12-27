//! A file fetched from a board and held to its cell.
//!
//! The fetch is asked by the permanent address of the cell that names the
//! file (MEDIA-1415), under a token or as a guest, and streamed into what the
//! caller hands it. No answer vouches for its own bytes (MEDIA-1447), so the
//! length and the hash are held to the cell the caller has.
//!
//! **The file is good only after the last byte.** What was written before a
//! fault is no file: a caller that writes to a disk writes beside the place
//! the file is for, and moves it there once [`Fetcher::fetch`] returns. A body
//! that breaks off is not asked again here, since the caller's writer cannot
//! be put back; a board that has no place free for a fetch is asked again,
//! nothing having been written.
//!
//! **A fetch comes to an end** (SP-17). A board cuts a transfer ten minutes
//! after it began to answer, so a fetch waits for no more than the file's own
//! first wait, all the pauses at a busy board, those ten minutes and a little:
//! no file that the board itself brings to its end is given up for it, and a
//! board that sends a byte now and then holds nobody for longer. What ran out
//! of time says nothing of the file ([`FetchFault::OutOfTime`]).

use std::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use skep_address::Address;
use skep_cell::Cell;

use super::{word, Patience, Wait, Word};
use crate::board::{json_of, transport_refused, AuthedStream, Board, Rejection, Token};
use crate::dial::{first_wait, DialError, Method, RequestHead, StreamedResponse};
use crate::halt::Halt;

/// How often a file is asked for in all by whoever can put its writer back,
/// where the line broke under it, or fell silent ([`FetchFault::is_the_line`]).
pub const TRIES: usize = 3;

/// How long a board may take over one transfer once it answers: the ten minutes
/// after which it cuts one (wire.md §Media), and half a minute for how late it
/// may notice.
const TRANSFER: Duration = Duration::from_secs(630);

/// What a fetch waits past all that an honest board may take.
const MARGIN: Duration = Duration::from_secs(15);

/// How long the refusal of a fetch may take to arrive, a document of a few
/// words.
pub const REFUSAL: Duration = Duration::from_secs(30);

/// Why a fetch gave no file.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FetchFault {
    /// The cell is not the reader's to read.
    Withheld,
    /// The board has no value at the address.
    NoValue,
    /// The value there is no cell.
    NotACell,
    /// The value there names a media kind under no schema the board reads.
    UnknownSchema,
    /// The cell is a blind document's, whose owner keeps the file.
    BlindCell,
    /// The board no longer has the file.
    Missing,
    /// What the board has under the file's name is not the file.
    Damaged,
    /// The board was still busy with other fetches when the wait was over.
    StillBusy,
    /// The session has ended.
    SessionEnded,
    /// The answer declares another length than the cell's.
    ///
    /// Nothing of it was read or written.
    OtherLength {
        /// The length declared.
        declared: u64,
        /// The cell's.
        size: u64,
    },
    /// The body ended, or its line broke, short of the cell's size.
    TooFew {
        /// The bytes that came.
        came: u64,
        /// The cell's size.
        size: u64,
    },
    /// Nothing more came of the body within a read's wait.
    Silent {
        /// The bytes that came.
        came: u64,
        /// The cell's size.
        size: u64,
    },
    /// The time that the whole fetch is given ran out, or that for the answer's
    /// head: nothing is known of the file by it.
    OutOfTime {
        /// The cell's size.
        size: u64,
        /// How long it was waited for.
        waited: Duration,
    },
    /// The body goes on past the cell's size.
    TooMany {
        /// The cell's size.
        size: u64,
    },
    /// The bytes are as many as the cell says, and are other bytes.
    OtherBytes,
    /// What the caller handed the fetch to write into failed.
    Unwritten(String),
    /// The fetch failed, or the board refused it for a cause of its own.
    Halt(Halt),
}

impl From<Halt> for FetchFault {
    fn from(halt: Halt) -> FetchFault {
        FetchFault::Halt(halt)
    }
}

impl FetchFault {
    /// Returns whether it is the line that failed under the body, which says
    /// nothing of the file: the same fetch, made anew, may bring it.
    pub fn is_the_line(&self) -> bool {
        matches!(self, FetchFault::TooFew { .. } | FetchFault::Silent { .. })
    }
}

impl fmt::Display for FetchFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchFault::Withheld => f.write_str("the file is not yours to read"),
            FetchFault::NoValue => f.write_str("the board has nothing at the address"),
            FetchFault::NotACell => f.write_str("what is at the address names no file"),
            FetchFault::UnknownSchema => f.write_str("what is at the address names a file in a form the board does not read"),
            FetchFault::BlindCell => f.write_str("the file is kept by its owner, and the board has none of it"),
            FetchFault::Missing => f.write_str("the board no longer has the file"),
            FetchFault::Damaged => f.write_str("the board's copy of the file is damaged"),
            FetchFault::StillBusy => f.write_str("the board is serving as many files as it does at once, and still was when the wait was over"),
            FetchFault::SessionEnded => f.write_str("the session has ended"),
            FetchFault::OtherLength { declared, size } => write!(f, "the board answers {declared} bytes, and the file is {size}"),
            FetchFault::TooFew { came, size } => write!(f, "the answer broke off after {came} of the file's {size} bytes"),
            FetchFault::Silent { came, size } => write!(f, "nothing more came after {came} of the file's {size} bytes"),
            FetchFault::OutOfTime { size, waited } => write!(f, "the file's {size} bytes were waited for for {} seconds, and did not come whole", waited.as_secs()),
            FetchFault::TooMany { size } => write!(f, "the answer goes on past the file's {size} bytes"),
            FetchFault::OtherBytes => f.write_str("the board answered other bytes than the file's"),
            FetchFault::Unwritten(error) => write!(f, "the file could not be written: {error}"),
            FetchFault::Halt(halt) => write!(f, "{halt}"),
        }
    }
}

impl std::error::Error for FetchFault {}

/// What fetches files from one board, under one session or as a guest.
pub struct Fetcher<'a> {
    board: &'a Board,
    token: Option<&'a Token>,
    patience: Patience,
    /// The longest a fetch and a refusal of one may take, where a suite gives
    /// it.
    most: Option<Duration>,
}

impl<'a> Fetcher<'a> {
    /// Returns a fetcher from `board`.
    ///
    /// It reads as `token`'s session or, with none, as a guest.
    pub fn new(board: &'a Board, token: Option<&'a Token>) -> Fetcher<'a> {
        Fetcher { board, token, patience: Patience::default(), most: None }
    }

    /// Returns the fetcher under other bounds on its waits.
    pub fn with_patience(mut self, patience: Patience) -> Fetcher<'a> {
        self.patience = patience;
        self
    }

    /// Returns the fetcher ending each fetch, and each refusal, after `most`,
    /// for a suite that cannot wait as long as a board may take.
    #[cfg(test)]
    pub(super) fn with_longest(mut self, most: Duration) -> Fetcher<'a> {
        self.most = Some(most);
        self
    }

    /// Returns the longest that the fetch of a file of `size` bytes is waited
    /// for, from its first request.
    pub fn longest(&self, size: u64) -> Duration {
        self.most.unwrap_or_else(|| first_wait(size) + self.patience.pauses + TRANSFER + MARGIN)
    }

    /// Fetches the file that `cell` names into `into`.
    ///
    /// `at` is the cell's own permanent address.
    ///
    /// The file is good only where this returns without a fault; what `into`
    /// was given before one is no file. The body is read no further than one
    /// byte past the cell's size.
    ///
    /// **Cost.** One request, and one more for each time the board is asked
    /// again. The file is never held in memory here. The wait for the first
    /// byte grows with the cell's size, since the board hashes the file whole
    /// before it answers; and the whole fetch ends within
    /// [`Fetcher::longest`], which a line that the board itself bears with
    /// never meets.
    ///
    /// # Errors
    ///
    /// [`FetchFault`].
    pub fn fetch(&self, at: &Address, cell: &Cell, into: &mut (impl Write + ?Sized)) -> Result<(), FetchFault> {
        let mut wait = Wait::new(self.patience);
        let (size, began) = (cell.size, Instant::now());
        let late = || FetchFault::OutOfTime { size, waited: began.elapsed() };
        let of_a_dial = |halt: Halt| if matches!(halt, Halt::Dial(DialError::Timeout(_))) { late() } else { FetchFault::Halt(halt) };
        loop {
            let head = RequestHead { method: Method::Get, path: format!("/blob?i={}", at.tumbler()), headers: Vec::new(), content_length: None, awaited: size.max(1) };
            let answer = match self.board.authed_stream(self.token, head, &mut io::empty()).map_err(of_a_dial)? {
                AuthedStream::Response(resp) if resp.status == 200 => return receive(resp, cell, into, began, self.longest(size)),
                AuthedStream::Response(resp) => {
                    let body = Until { body: resp.body, ends: Instant::now() + self.most.unwrap_or(REFUSAL) };
                    word(self.token, AuthedStream::Response(StreamedResponse { body: Box::new(body), ..resp }))
                }
                closed => word(self.token, closed),
            }
            .map_err(of_a_dial)?;
            let Word::Said(resp) = answer else { return Err(FetchFault::SessionEnded) };
            // The gate's refusal is a rejected document, with no `error`.
            if let Ok(document) = json_of(&resp) {
                if let Some(rejection) = Rejection::of(&document) {
                    return Err(if rejection.code() == "withheld" { FetchFault::Withheld } else { FetchFault::Halt(rejection.refused(&document)) });
                }
            }
            let halt = transport_refused(&resp);
            let name = match &halt {
                Halt::Refused(refused) => refused.code.as_str(),
                _ => "",
            };
            return Err(match name {
                // The pauses alone bound nothing where each refusal takes its
                // time to arrive.
                "fetch_busy" if began.elapsed() <= self.patience.pauses + REFUSAL && wait.pause_busy() => continue,
                "fetch_busy" => FetchFault::StillBusy,
                "no_value" => FetchFault::NoValue,
                "not_a_cell" => FetchFault::NotACell,
                "unknown_cell_schema" => FetchFault::UnknownSchema,
                "blind_cell" => FetchFault::BlindCell,
                "blob_missing" => FetchFault::Missing,
                "blob_damaged" => FetchFault::Damaged,
                _ => FetchFault::Halt(halt),
            });
        }
    }
}

/// A body that is read until a moment, and no longer.
struct Until {
    body: Box<dyn Read + Send>,
    ends: Instant,
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.ends {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the answer ran past its time"));
        }
        self.body.read(buf)
    }
}

/// Reads an admitted answer into `into`, and holds it to `cell`. The fetch
/// `began` then, and ends `within` that long.
fn receive(resp: StreamedResponse, cell: &Cell, into: &mut (impl Write + ?Sized), began: Instant, within: Duration) -> Result<(), FetchFault> {
    let size = cell.size;
    if let Some(declared) = resp.declared().filter(|declared| *declared != size) {
        return Err(FetchFault::OtherLength { declared, size });
    }
    let mut body = resp.body.take(size.saturating_add(1));
    let mut hasher = blake3::Hasher::new();
    let (mut came, mut buf) = (0u64, [0u8; 64 * 1024]);
    loop {
        if came < size && began.elapsed() >= within {
            return Err(FetchFault::OutOfTime { size, waited: began.elapsed() });
        }
        let n = match body.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => return Err(FetchFault::Silent { came, size }),
            // A line that breaks under the body leaves too few bytes, as one
            // that closes early does.
            Err(_) => return Err(FetchFault::TooFew { came, size }),
        };
        came += n as u64;
        if came > size {
            return Err(FetchFault::TooMany { size });
        }
        hasher.update(&buf[..n]);
        into.write_all(&buf[..n]).map_err(|e| FetchFault::Unwritten(e.to_string()))?;
    }
    if came < size {
        return Err(FetchFault::TooFew { came, size });
    }
    if *hasher.finalize().as_bytes() != cell.hash {
        return Err(FetchFault::OtherBytes);
    }
    into.flush().map_err(|e| FetchFault::Unwritten(e.to_string()))
}
