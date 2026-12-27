//! A file sent to a board, and what stands there of the files sent.
//!
//! **The acts.** [`create`], [`resume`], [`progress`], [`end`] and
//! [`deposits`] are one request each of the board's upload family (wire.md
//! §Media, "The upload"), its answer read whole or said unread. A caller that
//! has a file to send wants [`Sender::send`], which is made of them.
//!
//! **The send.** An upload is created with no body, so its identifier is in
//! hand before a byte of the file goes (MEDIA-1250, MEDIA-1251); then the
//! bytes go by a resume that states the offset it starts at. The hash is taken
//! as the bytes are read. The board's answer is compared with it: a difference
//! sends the file once more, whole, and a second one ends the send
//! (MEDIA-1241).
//!
//! **A line that breaks** keeps its upload (MEDIA-1195). The board is asked
//! where the upload stands, and the send goes on from the offset it names and
//! from no count of its own (MEDIA-1189). Where the board knows the upload no
//! longer, either it finished and its answer was lost, or it was ended with
//! its reason unread. Where the whole file had been read, the deposit read
//! tells which, by the file's hash and its size. An upload the board ended is
//! never begun again here: a full account would be tried for ever.
//!
//! **A send that gives up** ends its upload on the board, so that what had
//! arrived does not count against the account until it expires (MEDIA-1200).
//! An upload whose identifier this send does not hold is never taken up and
//! never ended (MEDIA-1252): nothing ties it to a file. A creation whose
//! answer is lost may leave such a one, so it is not sent again.

use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use serde_json::Value;
use skep_cell::{Cell, DESIGNATION, HASH_BYTES};

use super::{ended, word, Patience, Wait, Word};
use crate::board::{json_of, off_the_wire, transport_refused, Authed, Board, Token};
use crate::dial::{Method, Request, RequestHead, Response};
use crate::halt::{Halt, Refused};
use crate::hex;

/// The path every act of the family is asked at.
const FAMILY: &str = "/blob/upload";

/// An upload's identifier: 32 lowercase hex characters, the board's own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UploadId(String);

impl UploadId {
    /// Parses an identifier: exactly 32 lowercase hex characters, else `None`.
    pub fn parse(text: &str) -> Option<UploadId> {
        (text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| UploadId(text.to_string()))
    }

    /// Returns the identifier's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UploadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A standing upload, as the board's record gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// Its identifier.
    pub id: UploadId,
    /// The bytes the board has of it, which a resume goes on from.
    pub offset: u64,
    /// The bytes it was created for.
    pub length: u64,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// What the board says of an upload it finished.
///
/// It is the board's word about the bytes it took, to be compared with a hash
/// of this client's own and never taken in its place (MEDIA-1240).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// The hash it answers.
    pub hash: [u8; HASH_BYTES],
    /// The size it answers.
    pub size: u64,
}

/// What a resume came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resumed {
    /// The upload still stands short of its length.
    Standing(Upload),
    /// The upload reached its length, and the board keeps the file.
    Finished(Finished),
}

/// A file the account sent, which the board keeps under a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposit {
    /// The name of its hash function.
    pub designation: String,
    /// Its hash.
    pub hash: [u8; HASH_BYTES],
    /// Its size.
    pub size: u64,
    /// When the lease ends, in milliseconds since the Unix epoch.
    ///
    /// A file that no cell names by then is removed.
    pub expires: u64,
    /// Whether the board no longer has the file whole.
    pub lapsed: bool,
}

/// Whose the limit on an account is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitSource {
    /// The software's own default: no one wrote one.
    Default,
    /// The limits record at this address.
    Record(String),
}

/// What an account has sent, what it uses and what it may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposits {
    /// The bytes of the files the account's cells name.
    pub base: u64,
    /// The bytes sent that no cell of the account's names yet.
    ///
    /// Those its standing uploads have are among them.
    pub pending: u64,
    /// The most the two may come to, or `None` where the account has no limit.
    pub per_account: Option<u64>,
    /// Whose that limit is.
    pub limit: LimitSource,
    /// The files sent whose lease stands.
    pub deposits: Vec<Deposit>,
    /// The uploads begun and not finished.
    pub uploads: Vec<Upload>,
}

impl Deposits {
    /// Returns the bytes the account may still send.
    ///
    /// It is the limit less what is used and what is pending, and never below
    /// nothing; `None` where the account has no limit.
    pub fn room(&self) -> Option<u64> {
        self.per_account.map(|limit| limit.saturating_sub(self.base.saturating_add(self.pending)))
    }

    /// Returns the deposit that is the file `cell` names.
    ///
    /// A file that was sent and never placed is found so, with the time its
    /// lease ends, and need not be sent again. It is the same file only by its
    /// designation, its hash and its size together; one the board lists as
    /// lapsed is not found (MEDIA-1234).
    pub fn find(&self, cell: &Cell) -> Option<&Deposit> {
        self.deposits.iter().find(|deposit| !deposit.lapsed && deposit.designation == DESIGNATION && deposit.hash == cell.hash && deposit.size == cell.size)
    }
}

/// The limit a deposit was refused at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The account's own.
    Own,
    /// The whole board's.
    Venue,
    /// The free space the board's machine keeps.
    Floor,
    /// The uploads an account may have standing at once.
    Standing,
}

impl Scope {
    fn named(name: &str) -> Option<Scope> {
        Some(match name {
            "own" => Scope::Own,
            "venue" => Scope::Venue,
            "floor" => Scope::Floor,
            "standing" => Scope::Standing,
            _ => return None,
        })
    }
}

/// Which refusal of the upload family the board gave (wire.md §Media).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// `malformed_blob`: the request's own shape.
    MalformedBlob,
    /// `upload_refused`: this session, or this board, takes no upload.
    ///
    /// The refusal's `detail` says which.
    UploadRefused,
    /// `no_upload`: no standing upload of the account's has the identifier.
    NoUpload,
    /// `upload_held`: another request holds the upload.
    UploadHeld,
    /// `upload_offset`: the offset stated is not the upload's.
    UploadOffset {
        /// The upload's own.
        offset: u64,
    },
    /// `upload_length`: the bytes would pass the length declared.
    UploadLength,
    /// `payload_too_large`: past the board's cap for one file.
    PayloadTooLarge,
    /// `deposit_refused`: a limit refused the bytes.
    DepositRefused {
        /// The limit.
        scope: Scope,
        /// Whether the upload was ended by it, nothing of it kept.
        ///
        /// It was where the refusal came as the bytes were written, and was not
        /// where it came before the first of them.
        ended: bool,
        /// The bytes the upload had taken.
        offset: u64,
    },
    /// `blob_io`: the board's store failed.
    BlobIo,
    /// `index_rebuilding`: the board has just started and is not ready.
    IndexRebuilding,
    /// `index_failed`: the board takes no upload until it is started again.
    IndexFailed,
    /// `upload_busy`: the board has as many uploads as it takes at once.
    UploadBusy,
}

/// A refusal of the upload family, as the board gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Which it is.
    pub why: Why,
    /// The board's own words beside it, where it gave any.
    pub detail: Option<String>,
}

/// What a send does about a refusal.
enum Class {
    /// Asks again after a pause.
    Wait,
    /// Goes on from this offset.
    GoOn(u64),
    /// Asks what became of the upload.
    Gone,
    /// Ends, the upload still standing or not.
    End { stands: bool },
}

impl Refusal {
    /// Returns whether the board was busy and took nothing of the request.
    pub(crate) fn is_busy(&self) -> bool {
        matches!(self.class(), Class::Wait)
    }

    /// Reads a refusal the wire gives the family.
    ///
    /// `None` where the answer is another's, or lacks what its name carries.
    fn of(refused: &Refused) -> Option<Refusal> {
        let number = |member: &str| refused.body[member].as_u64();
        let why = match refused.code.as_str() {
            "malformed_blob" => Why::MalformedBlob,
            "upload_refused" => Why::UploadRefused,
            "no_upload" => Why::NoUpload,
            "upload_held" => Why::UploadHeld,
            "upload_offset" => Why::UploadOffset { offset: number("offset")? },
            "upload_length" => Why::UploadLength,
            "payload_too_large" => Why::PayloadTooLarge,
            "deposit_refused" => Why::DepositRefused { scope: Scope::named(refused.body["scope"].as_str()?)?, ended: refused.body["ended"].as_bool()?, offset: number("offset")? },
            "blob_io" => Why::BlobIo,
            "index_rebuilding" => Why::IndexRebuilding,
            "index_failed" => Why::IndexFailed,
            "upload_busy" => Why::UploadBusy,
            _ => return None,
        };
        Some(Refusal { why, detail: refused.detail.clone() })
    }

    /// Pauses before the board is asked again, and returns whether it did.
    fn waits(&self, wait: &mut Wait) -> bool {
        if self.why == Why::UploadHeld { wait.pause() } else { wait.pause_busy() }
    }

    /// Returns what a send does about it.
    ///
    /// Exhaustive, so a refusal added is given its class where it is added.
    fn class(&self) -> Class {
        match self.why {
            Why::UploadHeld | Why::IndexRebuilding | Why::UploadBusy => Class::Wait,
            Why::UploadOffset { offset } => Class::GoOn(offset),
            Why::NoUpload => Class::Gone,
            Why::DepositRefused { ended, .. } => Class::End { stands: !ended },
            Why::MalformedBlob | Why::UploadRefused | Why::UploadLength | Why::PayloadTooLarge | Why::BlobIo | Why::IndexFailed => Class::End { stands: true },
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.why {
            Why::MalformedBlob => f.write_str("the board does not read the request"),
            Why::UploadRefused => f.write_str("the board takes no upload from this session"),
            Why::NoUpload => f.write_str("the board has no such upload"),
            Why::UploadHeld => f.write_str("another request holds the upload"),
            Why::UploadOffset { offset } => write!(f, "the upload stands at {offset} bytes"),
            Why::UploadLength => f.write_str("the bytes pass the length the upload was created for"),
            Why::PayloadTooLarge => f.write_str("the file is larger than the board takes"),
            Why::DepositRefused { scope, ended, offset } => {
                f.write_str(match scope {
                    Scope::Own => "the account has no room for the file",
                    Scope::Venue => "the board has no room for the file",
                    Scope::Floor => "the board's machine has no room for the file",
                    Scope::Standing => "the account has as many unfinished uploads as the board keeps",
                })?;
                if ended { write!(f, "; it ended the upload after {offset} bytes, and keeps none of them") } else { Ok(()) }
            }
            Why::BlobIo => f.write_str("the board's store failed"),
            Why::IndexRebuilding => f.write_str("the board has just started and takes no upload yet"),
            Why::IndexFailed => f.write_str("the board takes no upload until it is started again"),
            Why::UploadBusy => f.write_str("the board has as many uploads as it takes at once"),
        }?;
        self.detail.as_ref().map_or(Ok(()), |detail| write!(f, " ({detail})"))
    }
}

/// Why one act of the family gave no answer to read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActFault {
    /// The board refused it.
    Refused(Refusal),
    /// The session it rode has ended.
    SessionEnded,
    /// It failed, or the board answered what the wire does not give.
    Halt(Halt),
}

impl From<Halt> for ActFault {
    fn from(halt: Halt) -> ActFault {
        ActFault::Halt(halt)
    }
}

impl fmt::Display for ActFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActFault::Refused(refusal) => write!(f, "{refusal}"),
            ActFault::SessionEnded => f.write_str("the session has ended"),
            ActFault::Halt(halt) => write!(f, "{halt}"),
        }
    }
}

impl std::error::Error for ActFault {}

/// Returns whether a fault is a line that broke, to be asked about.
///
/// It is a request the board gave no whole answer to; or the board's own word
/// that the body did not arrive, which it gives where a transfer stalls or
/// passes its longest time, the upload kept.
fn broke(halt: &Halt) -> bool {
    match halt {
        Halt::Dial(fault) => fault.unanswered(),
        Halt::Refused(refused) => refused.code == "malformed_http",
        Halt::Halt(_) | Halt::Blocked(_) => false,
    }
}

// ── the acts ──────────────────────────────────────────────────────────────

/// Creates an upload of `length` bytes, with none of them sent.
///
/// # Errors
///
/// [`ActFault`]. A creation that fails with no answer may have made an upload
/// all the same, whose identifier no one then holds.
pub fn create(board: &Board, token: Option<&Token>, length: u64) -> Result<Upload, ActFault> {
    let resp = ask(board, token, Method::Post, format!("{FAMILY}?length={length}"))?;
    upload_of(&json_of(&resp)?).ok_or_else(|| off_the_wire("creation", "it is no upload's record").into())
}

/// Sends the next `bytes` of an upload from `body`, starting at `offset`.
///
/// `offset` is the upload's own, as its record or the last refusal gives it.
/// With no `bytes` it finishes an upload whose offset is its length already.
///
/// # Errors
///
/// [`ActFault`]. Where `body` fails or ends short, the fault is the dialer's.
pub fn resume(board: &Board, token: Option<&Token>, upload: &UploadId, offset: u64, bytes: u64, body: &mut dyn Read) -> Result<Resumed, ActFault> {
    let path = format!("{FAMILY}/{upload}?offset={offset}");
    let resp = if bytes == 0 {
        ask(board, token, Method::Patch, path)?
    } else {
        let head = RequestHead { method: Method::Patch, path, headers: vec![("Content-Type".to_string(), "application/octet-stream".to_string())], content_length: Some(bytes), awaited: 0 };
        match word(token, board.authed_stream(token, head, body)?)? {
            Word::SessionEnded => return Err(ActFault::SessionEnded),
            Word::Said(resp) => served(resp)?,
        }
    };
    let v = json_of(&resp)?;
    if v.get("hash").is_some() {
        return finished_of(&v).map(Resumed::Finished).ok_or_else(|| off_the_wire("resume", "its finished file does not read").into());
    }
    upload_of(&v).filter(|record| record.id == *upload).map(Resumed::Standing).ok_or_else(|| off_the_wire("resume", "it is neither the upload's record nor a finished file").into())
}

/// Reads where an upload stands.
///
/// # Errors
///
/// [`ActFault`]; [`Why::NoUpload`] where it finished, expired or was ended.
pub fn progress(board: &Board, token: Option<&Token>, upload: &UploadId) -> Result<Upload, ActFault> {
    let resp = ask(board, token, Method::Get, format!("{FAMILY}/{upload}"))?;
    upload_of(&json_of(&resp)?).filter(|record| record.id == *upload).ok_or_else(|| off_the_wire("progress", "it is not the upload's record").into())
}

/// Ends an upload, nothing of it kept.
///
/// # Errors
///
/// [`ActFault`].
pub fn end(board: &Board, token: Option<&Token>, upload: &UploadId) -> Result<(), ActFault> {
    ask(board, token, Method::Delete, format!("{FAMILY}/{upload}")).map(|_| ())
}

/// Reads what the account has sent, what it uses and what it may use.
///
/// It is answered whole or not at all: an answer that lacks a member, or a
/// list with an entry that does not read, is never read as fewer deposits
/// (SP-14).
///
/// # Errors
///
/// [`ActFault`].
pub fn deposits(board: &Board, token: Option<&Token>) -> Result<Deposits, ActFault> {
    let resp = ask(board, token, Method::Get, FAMILY.to_string())?;
    deposits_of(&json_of(&resp)?).map_err(|what| off_the_wire("deposit read", what).into())
}

/// Makes one request of the family that carries no body.
fn ask(board: &Board, token: Option<&Token>, method: Method, path: String) -> Result<Response, ActFault> {
    match board.authed(token, Request { method, path, headers: Vec::new(), body: Vec::new() })? {
        Authed::Closed(_) => Err(ended(token).map_or_else(ActFault::Halt, |()| ActFault::SessionEnded)),
        Authed::Response(resp) => served(resp),
    }
}

/// Tells an answer the board served from its refusal.
fn served(resp: Response) -> Result<Response, ActFault> {
    if matches!(resp.status, 200 | 204) {
        return Ok(resp);
    }
    let halt = transport_refused(&resp);
    match &halt {
        Halt::Refused(refused) => Err(Refusal::of(refused).map_or_else(|| ActFault::Halt(halt.clone()), ActFault::Refused)),
        _ => Err(ActFault::Halt(halt)),
    }
}

fn hash_of(v: &Value) -> Option<[u8; HASH_BYTES]> {
    v["hash"].as_str().and_then(skep_util::json::parse_lower_hex)
}

fn upload_of(v: &Value) -> Option<Upload> {
    Some(Upload { id: UploadId::parse(v["upload"].as_str()?)?, offset: v["offset"].as_u64()?, length: v["length"].as_u64()?, expires: v["expires"].as_u64()? })
}

fn finished_of(v: &Value) -> Option<Finished> {
    v["designation"].as_str().filter(|name| *name == DESIGNATION)?;
    Some(Finished { hash: hash_of(v)?, size: v["size"].as_u64()? })
}

fn deposit_of(v: &Value) -> Option<Deposit> {
    Some(Deposit { designation: v["designation"].as_str()?.to_string(), hash: hash_of(v)?, size: v["size"].as_u64()?, expires: v["expires"].as_u64()?, lapsed: v["lapsed"].as_bool()? })
}

/// Reads a deposit read's answer, or says what of it does not read.
fn deposits_of(v: &Value) -> Result<Deposits, String> {
    let unread = |member: &str| format!("its `{member}` does not read");
    let number = |member: &str| v[member].as_u64().ok_or_else(|| unread(member));
    let deposits = v["deposits"].as_array().and_then(|list| list.iter().map(deposit_of).collect()).ok_or_else(|| unread("deposits"))?;
    let uploads = v["uploads"].as_array().and_then(|list| list.iter().map(upload_of).collect()).ok_or_else(|| unread("uploads"))?;
    let per_account = match v.get("per_account") {
        Some(Value::Null) => None,
        Some(limit) => Some(limit.as_u64().ok_or_else(|| unread("per_account"))?),
        None => return Err(unread("per_account")),
    };
    let limit = match v.get("limits") {
        Some(Value::Null) => LimitSource::Default,
        Some(Value::String(address)) => LimitSource::Record(address.clone()),
        _ => return Err(unread("limits")),
    };
    Ok(Deposits { base: number("base")?, pending: number("pending")?, per_account, limit, deposits, uploads })
}

// ── the source ────────────────────────────────────────────────────────────

/// Why a file's source is not the file its caller said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFault {
    /// It could not be read, or put back to an offset.
    Failed(String),
    /// It ends before its length.
    Short {
        /// The length its caller gave.
        length: u64,
        /// Where it ends.
        ends: u64,
    },
    /// It goes on past its length.
    Long {
        /// The length its caller gave.
        length: u64,
    },
}

impl fmt::Display for SourceFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceFault::Failed(error) => write!(f, "the file could not be read: {error}"),
            SourceFault::Short { length, ends } => write!(f, "the file ends at {ends} bytes, short of its {length}"),
            SourceFault::Long { length } => write!(f, "the file goes on past its {length} bytes"),
        }
    }
}

/// A file's source, as a request's body is read off it.
///
/// It is hashed as it goes, each byte once however often it is sent, and held
/// to its length.
///
/// A source that is not what its caller said is a fault of the read and never
/// the end of the body, which the dialer would take for the whole of it. The
/// last bytes are handed on only once nothing follows them, so a board is
/// never given the whole of a file that is longer.
struct Tap<'s, S: ?Sized> {
    source: &'s mut S,
    length: u64,
    /// Where the source stands: never past `hashed` between two reads.
    at: u64,
    hashed: u64,
    hasher: blake3::Hasher,
    /// Whether the source is known to end at its length.
    ends: bool,
    /// What failed under a request's body, which the dialer renames.
    fault: Option<SourceFault>,
}

impl<'s, S: Read + Seek + ?Sized> Tap<'s, S> {
    fn new(source: &'s mut S, length: u64) -> Tap<'s, S> {
        Tap { source, length, at: 0, hashed: 0, hasher: blake3::Hasher::new(), ends: false, fault: None }
    }

    /// Puts the source to `offset`, which is not past what was hashed.
    fn stand_at(&mut self, offset: u64) -> Result<(), SourceFault> {
        self.source.seek(SeekFrom::Start(offset)).map_err(|e| SourceFault::Failed(e.to_string()))?;
        self.at = offset;
        if offset == self.length { self.hold_to_its_length() } else { Ok(()) }
    }

    /// Returns whether every byte of the file has been read and hashed.
    fn whole(&self) -> bool {
        self.hashed == self.length
    }

    /// Returns the cell of the file, once it is read whole.
    fn cell(&self) -> Cell {
        Cell { hash: *self.hasher.finalize().as_bytes(), size: self.length }
    }

    fn some(&mut self, buf: &mut [u8]) -> Result<usize, SourceFault> {
        loop {
            match self.source.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                read => return read.map_err(|e| SourceFault::Failed(e.to_string())),
            }
        }
    }

    fn hold_to_its_length(&mut self) -> Result<(), SourceFault> {
        if !self.ends && self.some(&mut [0])? > 0 {
            return Err(SourceFault::Long { length: self.length });
        }
        self.ends = true;
        Ok(())
    }

    fn take(&mut self, buf: &mut [u8]) -> Result<usize, SourceFault> {
        let room = buf.len().min(usize::try_from(self.length - self.at).unwrap_or(usize::MAX));
        if room == 0 {
            return Ok(0);
        }
        let n = self.some(&mut buf[..room])?;
        if n == 0 {
            return Err(SourceFault::Short { length: self.length, ends: self.at });
        }
        let past = self.at + n as u64;
        if past > self.hashed {
            self.hasher.update(&buf[(self.hashed - self.at) as usize..n]);
            self.hashed = past;
        }
        self.at = past;
        if past == self.length {
            self.hold_to_its_length()?;
        }
        Ok(n)
    }
}

impl<S: Read + Seek + ?Sized> Read for Tap<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.take(buf).map_err(|fault| {
            let error = io::Error::other(fault.to_string());
            self.fault = Some(fault);
            error
        })
    }
}

// ── the send ──────────────────────────────────────────────────────────────

/// Why a file was not sent.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum SendFault {
    /// The board takes no uploads, or does not say that it takes them.
    Closed,
    /// The board refused it.
    Refused(Refusal),
    /// The board was still busy, by this name, when the wait was over.
    StillBusy(Refusal),
    /// The session has ended.
    SessionEnded,
    /// The board ended the upload, and its reason was not read.
    ///
    /// Nothing of the file is kept, and it was not sent again.
    EndedUnread,
    /// The file's source is not the file its caller said.
    Source(SourceFault),
    /// The board answered twice that it holds other bytes than were sent.
    Differs {
        /// The file, as this client read it.
        taken: Cell,
        /// What the board answered each time.
        ///
        /// Each counts against the account until its lease ends.
        answered: Box<[Finished; 2]>,
    },
    /// The send failed, or the board answered what the wire does not give.
    Halt(Halt),
}

impl From<ActFault> for SendFault {
    fn from(fault: ActFault) -> SendFault {
        match fault {
            ActFault::Refused(refusal) => SendFault::Refused(refusal),
            ActFault::SessionEnded => SendFault::SessionEnded,
            ActFault::Halt(halt) => SendFault::Halt(halt),
        }
    }
}

impl fmt::Display for SendFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendFault::Closed => f.write_str("the board takes no uploads"),
            SendFault::Refused(refusal) => write!(f, "{refusal}"),
            SendFault::StillBusy(refusal) => write!(f, "{refusal}, and still did when the wait was over"),
            SendFault::SessionEnded => f.write_str("the session has ended"),
            SendFault::EndedUnread => f.write_str("the board ended the upload, and why was not read"),
            SendFault::Source(fault) => write!(f, "{fault}"),
            SendFault::Differs { taken, answered } => {
                write!(f, "the file is {} bytes with the hash {}, and the board answered", taken.size, hex::encode(&taken.hash))?;
                for (k, finished) in answered.iter().enumerate() {
                    write!(f, "{} {} bytes with the hash {}", if k == 0 { "" } else { ", then" }, finished.size, hex::encode(&finished.hash))?;
                }
                f.write_str(": each counts against the account until its lease ends. Whoever runs the board has published no contact to ask")
            }
            SendFault::Halt(halt) => write!(f, "{halt}"),
        }
    }
}

impl std::error::Error for SendFault {}

/// A send that ended, and whether its upload still stands on the board.
struct GaveUp {
    fault: SendFault,
    stands: bool,
}

impl GaveUp {
    fn standing(fault: impl Into<SendFault>) -> GaveUp {
        GaveUp { fault: fault.into(), stands: true }
    }

    fn gone(fault: impl Into<SendFault>) -> GaveUp {
        GaveUp { fault: fault.into(), stands: false }
    }
}

/// What sends files to one board under one session.
pub struct Sender<'a> {
    board: &'a Board,
    token: &'a Token,
    patience: Patience,
}

impl<'a> Sender<'a> {
    /// Returns a sender to `board`, whose own word on uploads is read first.
    ///
    /// # Errors
    ///
    /// [`SendFault::Closed`] at a board that takes no uploads or does not say
    /// that it takes them, and [`SendFault::Halt`] where its health does not
    /// read.
    pub fn new(board: &'a Board, token: &'a Token) -> Result<Sender<'a>, SendFault> {
        let health = board.health().map_err(SendFault::Halt)?;
        if !health.takes_uploads() {
            return Err(SendFault::Closed);
        }
        Ok(Sender { board, token, patience: Patience::default() })
    }

    /// Returns the sender under other bounds on its waits.
    pub fn with_patience(mut self, patience: Patience) -> Sender<'a> {
        self.patience = patience;
        self
    }

    /// Reads what the account has sent and may send, as [`deposits`] does.
    ///
    /// A board that is not ready is asked again.
    ///
    /// # Errors
    ///
    /// [`SendFault`].
    pub fn deposits(&self) -> Result<Deposits, SendFault> {
        self.read_deposits(&mut Wait::new(self.patience))
    }

    /// Sends a file, and returns its cell.
    ///
    /// The file is what `source` holds from its start, `length` bytes and no
    /// more. The cell's hash and size are this client's own. The file stands
    /// on the board under a lease, and is removed at its end where no cell
    /// names it.
    ///
    /// **Cost.** Two requests, and one more for each line that breaks and each
    /// refusal that is waited on. The file is never held in memory.
    ///
    /// # Errors
    ///
    /// [`SendFault`]. An upload that still stands is ended first, so that
    /// nothing of it counts against the account; where the board could not be
    /// asked to, or the session has ended, it counts until it expires. What
    /// counts at [`SendFault::Differs`] is what that fault says.
    pub fn send(&self, source: &mut (impl Read + Seek + ?Sized), length: u64) -> Result<Cell, SendFault> {
        let mut wait = Wait::new(self.patience);
        let first = match self.once(source, length, &mut wait)? {
            (cell, None) => return Ok(cell),
            (_, Some(finished)) => finished,
        };
        match self.once(source, length, &mut wait)? {
            (cell, None) => Ok(cell),
            (taken, Some(second)) => Err(SendFault::Differs { taken, answered: Box::new([first, second]) }),
        }
    }

    /// Sends the file by one upload, and returns its cell.
    ///
    /// Beside it is what the board answered, where that is not the same file.
    fn once<S: Read + Seek + ?Sized>(&self, source: &mut S, length: u64, wait: &mut Wait) -> Result<(Cell, Option<Finished>), SendFault> {
        let upload = self.begin(length, wait)?;
        let mut tap = Tap::new(source, length);
        match self.fill(&upload, &mut tap, wait) {
            Ok(finished) => {
                let cell = tap.cell();
                let same = finished.hash == cell.hash && finished.size == cell.size;
                Ok((cell, (!same).then_some(finished)))
            }
            Err(GaveUp { fault, stands }) => {
                if stands {
                    self.give_up(&upload.id, wait);
                }
                Err(fault)
            }
        }
    }

    /// Creates the upload.
    ///
    /// One whose answer is lost is not sent again: each try would leave an
    /// upload that no one holds.
    fn begin(&self, length: u64, wait: &mut Wait) -> Result<Upload, SendFault> {
        loop {
            match create(self.board, Some(self.token), length) {
                Err(ActFault::Refused(refusal)) if matches!(refusal.class(), Class::Wait) => {
                    if !refusal.waits(wait) {
                        return Err(SendFault::StillBusy(refusal));
                    }
                }
                answer => {
                    wait.answered();
                    return Ok(answer?);
                }
            }
        }
    }

    /// Sends the bytes from where the board says the upload stands.
    ///
    /// It returns what the board says of the finished file.
    ///
    /// Each turn that neither waits nor ends is a break of the line. The run
    /// of them ends at [`Patience::breaks`] and begins again only where the
    /// board's offset is past every one before it, which its length bounds.
    fn fill<S: Read + Seek + ?Sized>(&self, upload: &Upload, tap: &mut Tap<'_, S>, wait: &mut Wait) -> Result<Finished, GaveUp> {
        if (upload.offset, upload.length) != (0, tap.length) {
            return Err(GaveUp::standing(SendFault::Halt(off_the_wire("creation", "it is the record of another upload"))));
        }
        let (mut offset, mut reached, mut breaks) = (0, 0, 0);
        loop {
            tap.stand_at(offset).map_err(|fault| GaveUp::standing(SendFault::Source(fault)))?;
            let bytes = tap.length - offset;
            let answer = resume(self.board, Some(self.token), &upload.id, offset, bytes, tap);
            if let Some(fault) = tap.fault.take() {
                return Err(GaveUp::standing(SendFault::Source(fault)));
            }
            if !matches!(&answer, Err(ActFault::Refused(refusal)) if matches!(refusal.class(), Class::Wait)) {
                wait.answered();
            }
            // The offset the board named, where it named one, and what the
            // send ends by where this break is the last it takes.
            let (named, fault) = match answer {
                Ok(Resumed::Finished(finished)) if tap.whole() => return Ok(finished),
                Ok(Resumed::Finished(_)) => return Err(GaveUp::standing(SendFault::Halt(off_the_wire("resume", "it finishes a file that was not sent whole")))),
                Ok(Resumed::Standing(record)) => (Some(record.offset), SendFault::Halt(off_the_wire("resume", "it says the upload is short of the bytes sent"))),
                Err(ActFault::Halt(halt)) if broke(&halt) => (None, SendFault::Halt(halt)),
                Err(ActFault::Halt(halt)) => return Err(GaveUp::standing(SendFault::Halt(halt))),
                Err(ActFault::SessionEnded) => return Err(GaveUp::gone(SendFault::SessionEnded)),
                Err(ActFault::Refused(refusal)) => match refusal.class() {
                    Class::Wait if refusal.waits(wait) => continue,
                    Class::Wait => return Err(GaveUp::standing(SendFault::StillBusy(refusal))),
                    Class::Gone => return self.what_became(tap, wait),
                    Class::GoOn(at) => (Some(at), SendFault::Refused(refusal)),
                    Class::End { stands } => return Err(GaveUp { fault: SendFault::Refused(refusal), stands }),
                },
            };
            breaks += 1;
            let named = match named {
                Some(named) => named,
                None => match self.stands_at(&upload.id, &mut breaks, wait)? {
                    Some(named) => named,
                    None => return self.what_became(tap, wait),
                },
            };
            if named > tap.hashed {
                return Err(GaveUp::standing(SendFault::Halt(off_the_wire("progress", "it says the board has more of the file than was sent"))));
            }
            if named > reached {
                (reached, breaks) = (named, 0);
            } else if breaks >= self.patience.breaks {
                return Err(GaveUp::standing(fault));
            }
            offset = named;
        }
    }

    /// Asks where an upload stands after the line broke.
    ///
    /// `None` where the board knows it no longer. A line that breaks under the
    /// asking counts with the rest, and is asked over after a pause.
    fn stands_at(&self, upload: &UploadId, breaks: &mut u32, wait: &mut Wait) -> Result<Option<u64>, GaveUp> {
        loop {
            if *breaks > 1 {
                wait.pause();
            }
            match progress(self.board, Some(self.token), upload) {
                Ok(record) => return Ok(Some(record.offset)),
                Err(ActFault::SessionEnded) => return Err(GaveUp::gone(SendFault::SessionEnded)),
                Err(ActFault::Refused(refusal)) => match refusal.class() {
                    Class::Gone => return Ok(None),
                    Class::Wait if refusal.waits(wait) => {}
                    Class::Wait => return Err(GaveUp::standing(SendFault::StillBusy(refusal))),
                    Class::GoOn(_) | Class::End { .. } => return Err(GaveUp::standing(SendFault::Refused(refusal))),
                },
                Err(ActFault::Halt(halt)) => {
                    *breaks += 1;
                    if !broke(&halt) || *breaks >= self.patience.breaks {
                        return Err(GaveUp::standing(SendFault::Halt(halt)));
                    }
                }
            }
        }
    }

    /// Tells an upload that finished with its answer lost from one ended.
    ///
    /// It finished where the file stands among the account's deposits. That is
    /// asked only of a file that was read whole: of any other the board had
    /// too little to finish.
    fn what_became<S: Read + Seek + ?Sized>(&self, tap: &Tap<'_, S>, wait: &mut Wait) -> Result<Finished, GaveUp> {
        if tap.whole() {
            let cell = tap.cell();
            if self.read_deposits(wait).map_err(GaveUp::gone)?.find(&cell).is_some() {
                return Ok(Finished { hash: cell.hash, size: cell.size });
            }
        }
        Err(GaveUp::gone(SendFault::EndedUnread))
    }

    fn read_deposits(&self, wait: &mut Wait) -> Result<Deposits, SendFault> {
        let mut breaks = 0;
        loop {
            match deposits(self.board, Some(self.token)) {
                Err(ActFault::Refused(refusal)) if matches!(refusal.class(), Class::Wait) => {
                    if !refusal.waits(wait) {
                        return Err(SendFault::StillBusy(refusal));
                    }
                }
                Err(ActFault::Halt(halt)) if broke(&halt) => {
                    breaks += 1;
                    if breaks >= self.patience.breaks {
                        return Err(SendFault::Halt(halt));
                    }
                    wait.pause();
                }
                answer => return Ok(answer?),
            }
        }
    }

    /// Ends the upload of a send that gave up.
    ///
    /// One still held, as by a request whose line has just broken, is asked
    /// again within the send's bound; any other failure is left aside, the
    /// send's own fault being the answer.
    fn give_up(&self, upload: &UploadId, wait: &mut Wait) {
        while let Err(ActFault::Refused(refusal)) = end(self.board, Some(self.token), upload) {
            if !matches!(refusal.class(), Class::Wait) || !refusal.waits(wait) {
                return;
            }
        }
    }
}
