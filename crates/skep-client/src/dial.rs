//! The one outbound dialer (`client.md` §7).
//!
//! It is the `Dialer` seam and its plain-HTTP arm, which the `skep` command
//! and the frontend's shell use and which `client.md` names for the
//! daemon's node-pull, so no second dialer is kept in step with wire.md
//! §Transport.
//!
//! One request, one connection: every response carries `Connection: close`,
//! so a client opens a fresh `TcpStream` per call (wire.md §Transport); the
//! request head is written out — `Host: <authority>` (brackets kept for an
//! IPv6 literal), `Connection: close`, `Content-Type: application/json`
//! where a body follows and the caller names no type of its own among its
//! headers — a type the caller names stands in its place — `Content-Length`
//! as the body's length in ASCII decimal — the body follows, the answer is
//! read to close and its `Content-Length` checked against what arrived: a
//! short body is a broken connection, never an answer. So is a head cut short:
//! in both forms of the
//! dial, an answer that closes before its head's blank line is
//! [`DialError::Io`] where nothing arrived or what arrived opens as a status
//! line does (`HTTP/1.`, or a prefix of it) — a board that hung up — and
//! [`DialError::Response`], no HTTP response, where it opens any other way.
//! The response's headers are returned whole so the board can read
//! `Skepd-Session: closed`. No redirect is followed — the daemon issues
//! none, and following one would dial an origin the caller did not sign
//! (AUTH-4.8). No proxy environment is honored — a proxy is a peer the
//! signature knows nothing about (§9 item 24). A `Dialer` never rewrites the
//! origin string it is handed (§1.4): a transport that changed the origin
//! under its caller would sign one string and dial another.
//!
//! **An answer given while a body is written.** A board may refuse a streamed
//! body with part of it written: it answers, and closes with the rest unread.
//! The next write then fails, and the answer is the one fact that says why. So
//! a write of the body that fails, for any cause but a timeout, is followed by
//! a read of the answer's head: a whole head is the answer, and where none
//! stands the write's own fault is returned. A close with bytes unread may
//! reset the connection and lose the answer on its way, so a caller that must
//! know what became of its request asks the board.
//!
//! **Timeouts.** Connect 5 s, read/write 10 s a call for the frames
//! (skep-mcp's constants — a skepd op is milliseconds even under fsync), and
//! a frame's whole exchange held to a deadline besides — the per-call bound
//! plus the time its request body and the largest answer take at the
//! streamed form's rate — re-armed on the socket before every read and
//! write, so a board that trickles a byte inside each per-call bound cannot
//! hold an exchange past it. The streamed form is made in three parts, each
//! under bounds of its own. Its connection, the TLS handshake among it, is held
//! to the per-call bound and the deadline of a frame with no body, whatever
//! will be sent or answered over it. From there each read waits longer by the
//! size of the body that is declared, and, up to the answer's head, by what the
//! board reads before it answers ([`RequestHead::awaited`]); where the board
//! reads something, that head has a deadline too: that wait, and a frame's
//! deadline past it. The answer's body, read by its caller, keeps the per-call
//! bound alone, so a caller that must come to an end holds a clock of its own.
//! Those are [`PlainHttp::new`]'s. A dialer built under two
//! bounds of its caller's own — `resolve`'s, for a registry mirror's reads —
//! keeps that per-call bound and that answer cap in their place, and its
//! deadline is made from them the same way.
//!
//! **A connection never made.** The connection stands before a byte of the
//! request is written: the TCP connect, and for `https://` the TLS
//! handshake over it, run to their end first. So a connect or a handshake
//! that fails — refused, unreachable, broken off or past its bound — is
//! [`DialError::Connect`], or [`DialError::Tls`] where the TLS layer
//! refused the peer, or [`DialError::NotQuantumSafe`] where the peer cannot
//! make the one key exchange this dialer takes: nothing left, and a write its
//! caller holds is held `sent: false` (`client.md` §3c.2, §3c.4).
//! [`DialError::Timeout`] is a read or a write past its bound once the
//! connection stands.
//!
//! **Answered apart from unanswered** (`client.md` §7). A request the board
//! never answered ([`DialError::unanswered`]) is reported apart from any
//! answer it gave ([`DialError::answered`]), and never as one: the name not
//! resolved, the connection refused or not made within its bound, the secure
//! handshake not completed, no answer within the bound once connected, or the
//! connection closed before its answer was whole — a head cut short and a
//! body short of its `Content-Length` among them. An answer the board gave is
//! one whatever it says, bytes that are no HTTP response and an answer past
//! the cap among them. A request refused before any connection opened is
//! neither: it reached no board.
//!
//! The request target and the headers are written as given, so each is
//! checked first for what would end the request line or a header early —
//! refused as [`DialError::Request`] before any connection opens.
//!
//! **Quantum-safe, or no connection.** Every `https://` connection is made by
//! X25519 with ML-KEM-768 over TLS 1.3 and by nothing else. What is recorded of
//! a connection made by an older exchange can be opened once a quantum computer
//! stands, a private draft among it, and both ends are skep's, so nothing older
//! has to be reached. A server that cannot make it is refused in the handshake,
//! before a byte of the request is written, and no flag, no variable and no
//! second try goes round that. The `tls` module's `EXCHANGES` is the one place
//! that says which exchanges are taken, and `tests/it/tidy.rs` holds it there.
//!
//! `https://` is the `tls` feature's arm — rustls with the platform verifier
//! (§9 item 12) — off in the library and on in the `skep` binary; without
//! the feature an `https` origin is [`DialError::NotHeld`], refused before
//! any connection opens and never dialed in the clear. The platform's trust
//! store is the one judge of a server's certificate in every shipped build:
//! the one other judge, a single root a suite hands a dialer of its own, is
//! compiled only under `tls` and `test-hooks` together
//! (`PlainHttp::trusting_test_root`), and `tests/it/tidy.rs` holds it there.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::origin::Origin;

#[cfg(test)]
mod tests;

/// The bound on each connection attempt.
///
/// A dead local daemon answers `connection refused` at once; this bounds
/// the pathological cases — an unroutable address, a filtered port. An
/// attempt past it is a connection never made, [`DialError::Connect`], as a
/// refused one is.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The per-call read/write bound for a frame.
///
/// Ten seconds is headroom, not an expected wait (the value of skep-mcp's
/// `IO_TIMEOUT`).
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The most bytes [`PlainHttp::new`]'s dialer reads of one answer.
///
/// It is the frame routes' request cap, 8 MiB, with room for the head
/// beside it (wire.md §Transport). An answer past it is
/// [`DialError::TooLarge`], read no further: a board never sizes this
/// client's memory past it — the buffer an answer is read into never grows
/// past the cap, an answer whose head declares a body past it is refused at
/// its head, and the body handed back is that one buffer, its head taken
/// off. A dialer built under its caller's own bounds reads no further than
/// its own cap, named the same way.
pub const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024 + 64 * 1024;

/// The streamed form's read bound per declared byte, on top of [`IO_TIMEOUT`].
///
/// It is one second per 256 KiB declared (the scale's constant is the
/// build's).
const STREAM_BYTES_PER_SECOND: u64 = 256 * 1024;

/// Returns how long the streamed form waits for the first byte of an answer
/// ahead of which the board reads `awaited` bytes for itself.
pub fn first_wait(awaited: u64) -> Duration {
    IO_TIMEOUT + stream_allowance(awaited)
}

/// Returns how long the streamed form waits for the head of such an answer to
/// come whole, in a dialer of the bounds that [`PlainHttp::new`] gives it.
pub fn longest_head(awaited: u64) -> Duration {
    first_wait(awaited) + EXCHANGE_BOUND
}

/// Returns the time that `bytes` take at [`STREAM_BYTES_PER_SECOND`], in whole
/// seconds.
fn stream_allowance(bytes: u64) -> Duration {
    Duration::from_secs(bytes / STREAM_BYTES_PER_SECOND)
}

/// A frame exchange's deadline before its request body's allowance.
///
/// It runs from the connection's open: [`IO_TIMEOUT`], and the time an
/// answer at [`MAX_ANSWER_BYTES`] takes at [`STREAM_BYTES_PER_SECOND`] —
/// 42.25 s, the rate the streamed form already demands of a board. The body
/// adds its own bytes at the same rate.
const EXCHANGE_BOUND: Duration = exchange_bound(IO_TIMEOUT, MAX_ANSWER_BYTES);

/// Returns an exchange's deadline before its request body's allowance.
///
/// It is the per-call bound `io_timeout`, and the time an answer at
/// `answer_cap` takes at [`STREAM_BYTES_PER_SECOND`]: the one rule every
/// dialer's deadline is made by, whatever its two bounds.
const fn exchange_bound(io_timeout: Duration, answer_cap: usize) -> Duration {
    Duration::from_millis(io_timeout.as_millis() as u64 + answer_cap as u64 * 1000 / STREAM_BYTES_PER_SECOND)
}

/// The method of one exchange.
///
/// It is a type of its own so the method and the path, both text on the
/// request line, cannot trade places in a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// Returns the method as the request line spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// One request: the method, the path, the extra headers and the body.
///
/// The path carries its query; the extra headers are the ones a caller
/// adds — `Skepd-Session` when a token rides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The request line's method.
    pub method: Method,
    /// The request target: the path with its query.
    pub path: String,
    /// The headers a caller adds beside the dialer's own.
    pub headers: Vec<(String, String)>,
    /// The body, empty for none.
    pub body: Vec<u8>,
}

impl Request {
    /// Returns a bodiless `GET` of `path`.
    pub fn get(path: impl Into<String>) -> Request {
        Request { method: Method::Get, path: path.into(), headers: Vec::new(), body: Vec::new() }
    }

    /// Returns a `POST` of `body` to `path`.
    pub fn post(path: impl Into<String>, body: Vec<u8>) -> Request {
        Request { method: Method::Post, path: path.into(), headers: Vec::new(), body }
    }

    /// Returns the request with one more header.
    pub fn header(mut self, name: &str, value: &str) -> Request {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// The streamed form's head: the request without its body.
///
/// The caller supplies the body as a reader; the head holds the body's
/// declared length where one is declared (`Content-Length`; a
/// `GET /events` declares none and sends none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    /// The request line's method.
    pub method: Method,
    /// The request target: the path with its query.
    pub path: String,
    /// The headers a caller adds beside the dialer's own.
    pub headers: Vec<(String, String)>,
    /// The body's length where a body follows; `None` for a bodiless head.
    pub content_length: Option<u64>,
    /// How many bytes the board reads for itself before the first byte of its
    /// answer; 0 where the caller knows of none.
    ///
    /// A board hashes a stored file whole before it answers with it
    /// (MEDIA-1433), so the wait for its head grows with the file, and the
    /// whole head has a deadline by it. The body that follows waits as any read
    /// does.
    pub awaited: u64,
}

/// A response's headers, whole, looked up case-insensitively.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    /// Returns the first header named `name`, case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// Returns whether the death signal is among them.
    fn session_closed(&self) -> bool {
        self.get("Skepd-Session").is_some_and(|v| v.trim() == "closed")
    }

    /// Returns the length they declare of the body, where they declare one.
    fn body_length(&self) -> Option<u64> {
        self.get("Content-Length").and_then(|v| v.trim().parse().ok())
    }
}

/// One whole answer: the status, the headers and the body.
///
/// It is read to close with its `Content-Length` checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The headers, whole.
    pub headers: Headers,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// Returns whether the death signal rides this answer's head.
    ///
    /// The signal is wire.md §Sessions': the one fact the board's `authed`
    /// exchange reads off a response (P28).
    pub fn session_closed(&self) -> bool {
        self.headers.session_closed()
    }
}

/// The streamed form's answer: the head, and a reader over the body.
///
/// The caller holds the declared size against the body as bytes arrive —
/// read to close, or dropped by the caller.
pub struct StreamedResponse {
    /// The answer's status code.
    pub status: u16,
    /// The answer's headers, whole.
    pub headers: Headers,
    /// A reader over the body, cut to a declared `Content-Length`.
    pub body: Box<dyn Read + Send>,
}

impl StreamedResponse {
    /// Returns whether the death signal rides this answer's head.
    ///
    /// It is [`Response::session_closed`]'s, over a body still to be read.
    pub fn session_closed(&self) -> bool {
        self.headers.session_closed()
    }

    /// Returns the length the head declares of the body, if it does.
    pub fn declared(&self) -> Option<u64> {
        self.headers.body_length()
    }

    /// Reads the rest of the answer, of at most `most` bytes of body.
    ///
    /// It is for an answer that is a document and no file: a refusal, or what
    /// a board says of a body it took.
    ///
    /// # Errors
    ///
    /// [`DialError::TooLarge`] where the body runs past `most`, read no
    /// further; [`DialError::Timeout`] or [`DialError::Io`] where a read
    /// fails; and [`DialError::Truncated`] where the body ends short of the
    /// length its head declares, which is a broken connection and no answer.
    pub fn whole(self, most: usize) -> Result<Response, DialError> {
        let declared = self.declared();
        let mut body = Vec::new();
        self.body.take(most as u64 + 1).read_to_end(&mut body).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => DialError::Timeout(format!("read the answer's body: {e}")),
            _ => DialError::Io(format!("read the answer's body: {e}")),
        })?;
        if body.len() > most {
            return Err(DialError::TooLarge { cap: most });
        }
        match declared.and_then(|declared| usize::try_from(declared).ok()) {
            Some(declared) if body.len() < declared => Err(DialError::Truncated { declared, got: body.len() }),
            _ => Ok(Response { status: self.status, headers: self.headers, body }),
        }
    }
}

impl fmt::Debug for StreamedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamedResponse(status {}, {} headers)", self.status, self.headers.0.len())
    }
}

/// Why a dial failed — transport, §2.3's exit 4.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DialError {
    /// The origin's scheme is one this build does not hold.
    ///
    /// It is `https` without the `tls` feature, refused before any
    /// connection opened: it reached no board.
    NotHeld(String),
    /// The host did not resolve to an address.
    ///
    /// It is a request the board never answered.
    Resolve(String),
    /// No connection was made, and no byte of the request was written.
    ///
    /// Each address the host yields refused the connection, was unreachable
    /// or did not take it within [`CONNECT_TIMEOUT`]; or the TLS handshake
    /// over it broke off or ran past its bound. It is a request the board
    /// never answered.
    Connect(String),
    /// A read or a write ran past its bound once the connection was made.
    ///
    /// It is the exchange run past its deadline too, and a request the board
    /// never answered. A connection attempt past its bound is
    /// [`DialError::Connect`].
    Timeout(String),
    /// The request could not be written or the response read.
    ///
    /// It covers a connection closed before its answer's head was whole —
    /// nothing sent, or a head that opened as a status line and was cut off
    /// — the TLS record layer's refusals once the handshake is done, and a
    /// socket whose timeout cannot be set: a request the board never
    /// answered. Its text quotes no byte of the answer (SP-15).
    Io(String),
    /// The bytes read were no HTTP response, or no answer the wire gives.
    ///
    /// It is an answer the board gave. An answer closed before its head was
    /// whole is this only where its bytes open as no status line; one that
    /// sent nothing, or cut off a head that opened as a status line, is
    /// [`DialError::Io`].
    Response(String),
    /// The body ended before its declared `Content-Length`.
    ///
    /// It is a broken connection, never an answer: a request the board never
    /// answered.
    Truncated { declared: usize, got: usize },
    /// The answer ran past the cap and was read no further.
    ///
    /// It is an answer the board gave.
    TooLarge { cap: usize },
    /// The TLS layer refused the server name, its configuration or the peer.
    ///
    /// The peer is refused in the handshake — an untrusted certificate, an
    /// alert, bytes that are no TLS — which ends before a byte of the request
    /// is written: a request the board never answered.
    Tls(String),
    /// The server cannot make a quantum-safe connection, the one kind made.
    ///
    /// It takes neither X25519 with ML-KEM-768 nor, where it is older still,
    /// TLS 1.3, and says so in the handshake, which ends before a byte of the
    /// request is written: a request the board never answered. The text is the
    /// origin and the server's own refusal; what mends it is the `Display`'s.
    NotQuantumSafe(String),
    /// The request was refused before any connection opened.
    ///
    /// Its target or a header holds what would end the request line or a
    /// header early. It reached no board.
    Request(String),
}

impl DialError {
    /// Returns whether the board gave an answer, one this dial could not read.
    ///
    /// It is true for bytes that are no HTTP response or no answer the wire
    /// gives ([`DialError::Response`]) and for an answer past the cap
    /// ([`DialError::TooLarge`]), and false for every other variant: a
    /// request the board never answered ([`DialError::unanswered`]) and a
    /// request refused before any connection opened (`client.md` §7).
    pub fn answered(&self) -> bool {
        match self {
            DialError::Response(_) | DialError::TooLarge { .. } => true,
            DialError::NotHeld(_)
            | DialError::Resolve(_)
            | DialError::Connect(_)
            | DialError::Timeout(_)
            | DialError::Io(_)
            | DialError::Truncated { .. }
            | DialError::Tls(_)
            | DialError::NotQuantumSafe(_)
            | DialError::Request(_) => false,
        }
    }

    /// Returns whether the board gave the request no answer (`client.md` §7).
    ///
    /// It is true for the name unresolved ([`DialError::Resolve`]), a
    /// connection never made or a handshake not completed
    /// ([`DialError::Connect`], [`DialError::Tls`],
    /// [`DialError::NotQuantumSafe`]), a read past its bound
    /// ([`DialError::Timeout`]) and a connection closed before its answer was
    /// whole ([`DialError::Io`], [`DialError::Truncated`]). It is false for an
    /// answer the board gave ([`DialError::answered`]) and for a request
    /// refused before any connection opened ([`DialError::NotHeld`],
    /// [`DialError::Request`]), which reached no board.
    pub fn unanswered(&self) -> bool {
        match self {
            DialError::Resolve(_)
            | DialError::Connect(_)
            | DialError::Timeout(_)
            | DialError::Io(_)
            | DialError::Truncated { .. }
            | DialError::Tls(_)
            | DialError::NotQuantumSafe(_) => true,
            DialError::NotHeld(_) | DialError::Response(_) | DialError::TooLarge { .. } | DialError::Request(_) => false,
        }
    }

    /// Returns whether the board may have taken the request.
    ///
    /// It is false where no byte of it was written, no connection standing to
    /// carry it ([`DialError::Resolve`], [`DialError::Connect`],
    /// [`DialError::Tls`], [`DialError::NotQuantumSafe`]) or the request
    /// refused before one opened ([`DialError::NotHeld`],
    /// [`DialError::Request`]). What a write then did is known: nothing.
    pub fn reached(&self) -> bool {
        match self {
            DialError::Resolve(_)
            | DialError::Connect(_)
            | DialError::Tls(_)
            | DialError::NotQuantumSafe(_)
            | DialError::NotHeld(_)
            | DialError::Request(_) => false,
            DialError::Timeout(_) | DialError::Io(_) | DialError::Truncated { .. } | DialError::Response(_) | DialError::TooLarge { .. } => true,
        }
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialError::NotHeld(scheme) => write!(
                f,
                "no transport held for {scheme} origins in this build (the `tls` feature is off)"
            ),
            DialError::Request(e) => write!(f, "malformed request: {e}"),
            DialError::Resolve(e) => write!(f, "resolve: {e}"),
            DialError::Connect(e) => write!(f, "connect: {e}"),
            DialError::Timeout(e) => write!(f, "timed out: {e}"),
            DialError::Io(e) => write!(f, "io: {e}"),
            DialError::Response(e) => write!(f, "malformed response: {e}"),
            DialError::Truncated { declared, got } => {
                write!(f, "truncated body ({got} of {declared} bytes) — the connection broke")
            }
            DialError::TooLarge { cap } => write!(f, "the answer runs past {cap} bytes, the most read of one"),
            DialError::Tls(e) => write!(f, "tls: {e}"),
            DialError::NotQuantumSafe(e) => write!(
                f,
                "this server cannot make a quantum-safe connection, the only kind that skep makes (X25519MLKEM768 over TLS 1.3): {e}; \
                 nothing of this request was sent; whoever runs the server updates what serves https there, Caddy to 2.10.0 or later"
            ),
        }
    }
}

impl std::error::Error for DialError {}

/// The seam (`client.md` §1.4): one trait, one v1 arm.
///
/// A later transport is an implementation and never a rewrite. A `Dialer`
/// knows nothing of sessions, keys, the ceremony or the peer rule.
pub trait Dialer: Send + Sync {
    /// Makes one exchange: one request to `origin`, one response.
    ///
    /// The connection is closed after the response.
    ///
    /// # Errors
    ///
    /// The [`DialError`] naming how the dial failed.
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError>;

    /// Makes the streamed form of an exchange.
    ///
    /// The head is sent with `Expect: 100-continue` where a body follows, an
    /// interim answer's headers handed to `on_interim` before any body byte,
    /// the body written from `body`, the answer's head returned with a reader
    /// over its body — read to close, or dropped by the caller — under a read
    /// timeout that scales with the declared size, and up to the answer's head
    /// with what the board reads first ([`RequestHead::awaited`]). Where the
    /// board answers a
    /// final status instead of the interim one, no body byte is written and
    /// that head is the answer. A head the board gives while the body is
    /// being written is the answer too, the rest of the body unsent; it can
    /// be lost where the board closes with bytes unread, and the write's own
    /// fault is then what is returned.
    ///
    /// A `Content-Type` among the head's headers stands in the place of the
    /// dialer's own.
    ///
    /// # Errors
    ///
    /// The [`DialError`] naming how the dial failed.
    fn stream(
        &self,
        origin: &Origin,
        head: &RequestHead,
        body: &mut dyn Read,
        on_interim: &mut dyn FnMut(&Headers),
    ) -> Result<StreamedResponse, DialError>;
}

/// A dialer behind a reference is the dialer it refers to.
impl<D: Dialer + ?Sized> Dialer for &D {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        (**self).exchange(origin, req)
    }

    fn stream(
        &self,
        origin: &Origin,
        head: &RequestHead,
        body: &mut dyn Read,
        on_interim: &mut dyn FnMut(&Headers),
    ) -> Result<StreamedResponse, DialError> {
        (**self).stream(origin, head, body, on_interim)
    }
}

/// A dialer behind a box is the dialer it holds.
impl<D: Dialer + ?Sized> Dialer for Box<D> {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        (**self).exchange(origin, req)
    }

    fn stream(
        &self,
        origin: &Origin,
        head: &RequestHead,
        body: &mut dyn Read,
        on_interim: &mut dyn FnMut(&Headers),
    ) -> Result<StreamedResponse, DialError> {
        (**self).stream(origin, head, body, on_interim)
    }
}

/// A dialer behind an `Arc` is the dialer it shares.
///
/// It is the one dialer a shell holds, handed to a
/// [`Board`](crate::board::Board) and to `resolve`'s transport alike (§7:
/// no second dialer).
impl<D: Dialer + ?Sized> Dialer for Arc<D> {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        (**self).exchange(origin, req)
    }

    fn stream(
        &self,
        origin: &Origin,
        head: &RequestHead,
        body: &mut dyn Read,
        on_interim: &mut dyn FnMut(&Headers),
    ) -> Result<StreamedResponse, DialError> {
        (**self).stream(origin, head, body, on_interim)
    }
}

/// Returns the plaintext non-loopback warning for `origin`.
///
/// The text is answered where a signed session over `origin` would ride the
/// token in the clear; `None` where it would not. §9 item 23: a warning
/// citing AUTH-4.53, never a refusal — the bind-override tailnet path is
/// exactly a plaintext non-loopback origin the tunnel encrypts.
pub fn plaintext_non_loopback_warning(origin: &Origin) -> Option<String> {
    if origin.is_https() || origin.names_loopback_host() {
        return None;
    }
    Some(format!(
        "warning: {origin} is a plaintext non-loopback origin — the session token rides in the clear \
         unless a tunnel carries it (AUTH-4.53: a plaintext non-loopback bind is signed-session-unsafe \
         for the dialing client); a captured token is a full session for that principal until it is \
         closed, the key is retired, or the daemon restarts"
    ))
}

/// The plain-HTTP arm — and, under `tls`, the `https://` arm over rustls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainHttp {
    connect_timeout: Duration,
    io_timeout: Duration,
    /// A frame exchange's deadline before its body's allowance.
    ///
    /// It is `exchange_bound` of the two bounds beside it: [`EXCHANGE_BOUND`]
    /// for [`PlainHttp::new`]'s.
    exchange_bound: Duration,
    /// The most bytes an exchange reads of one answer.
    ///
    /// It is [`MAX_ANSWER_BYTES`] for [`PlainHttp::new`]'s.
    answer_cap: usize,
    /// The one root this dialer trusts in the platform's place.
    ///
    /// `None` in every dialer but a suite's own.
    #[cfg(all(feature = "tls", feature = "test-hooks"))]
    test_root: Option<tls::test_root::TestRoot>,
}

impl Default for PlainHttp {
    fn default() -> PlainHttp {
        PlainHttp {
            connect_timeout: CONNECT_TIMEOUT,
            io_timeout: IO_TIMEOUT,
            exchange_bound: EXCHANGE_BOUND,
            answer_cap: MAX_ANSWER_BYTES,
            #[cfg(all(feature = "tls", feature = "test-hooks"))]
            test_root: None,
        }
    }
}

impl PlainHttp {
    /// Returns the arm with the pinned timeouts.
    pub fn new() -> PlainHttp {
        PlainHttp::default()
    }

    /// Returns the arm under its caller's own per-call bound and answer cap.
    ///
    /// `io_timeout` bounds each read and each write in [`IO_TIMEOUT`]'s
    /// place, and `answer_cap` is the most bytes an exchange reads of one
    /// answer in [`MAX_ANSWER_BYTES`]'s; the exchange's deadline is made from
    /// the two as [`PlainHttp::new`]'s is from its own, and the connect bound
    /// is [`CONNECT_TIMEOUT`]. Its one caller is `resolve`, whose mirror
    /// reads under the resolver's bounds; no other dialer's bounds move.
    #[cfg(feature = "acting")]
    pub(crate) fn bounded(io_timeout: Duration, answer_cap: usize) -> PlainHttp {
        PlainHttp { io_timeout, exchange_bound: exchange_bound(io_timeout, answer_cap), answer_cap, ..PlainHttp::default() }
    }

    /// Returns the arm a suite dials a daemon of its own test build with.
    ///
    /// It waits four minutes where [`PlainHttp::new`]'s waits
    /// [`IO_TIMEOUT`]: a build with no optimisation takes past ten seconds
    /// over a large frame, or over a small one behind the disk of a machine
    /// with other work, and an answer that comes late is no fault. A board that
    /// never answers is still told as one that does not.
    #[cfg(feature = "test-hooks")]
    pub fn patient() -> PlainHttp {
        PlainHttp::bounded(Duration::from_secs(240), MAX_ANSWER_BYTES)
    }

    fn fail(origin: &Origin, what: &str, e: impl fmt::Display) -> String {
        format!("skepd at {origin}: {what}: {e}")
    }

    /// Opens the TCP connection to `origin`'s host.
    ///
    /// Every address the name yields is tried in order, each within the
    /// connect bound; the timeouts are set — and, where `budget` is given,
    /// the exchange's deadline that far from the open ([`Socket`]).
    ///
    /// # Errors
    ///
    /// [`DialError::Resolve`] where the host yields no address;
    /// [`DialError::Connect`] where no address took the connection, the last
    /// attempt refused, unreachable or past the connect bound;
    /// [`DialError::Io`] where a timeout cannot be set.
    ///
    /// # Panics
    ///
    /// Panics if no address was tried; the addresses are checked non-empty
    /// first, so the `expect` never fires.
    fn tcp(&self, origin: &Origin, read_timeout: Duration, budget: Option<Duration>) -> Result<Socket, DialError> {
        let addrs: Vec<SocketAddr> = (origin.dial_host(), origin.port())
            .to_socket_addrs()
            .map_err(|e| DialError::Resolve(Self::fail(origin, "resolve", e)))?
            .collect();
        if addrs.is_empty() {
            return Err(DialError::Resolve(Self::fail(origin, "resolve", "no addresses")));
        }
        let mut last: Option<io::Error> = None;
        let mut stream = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, self.connect_timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => {
                let e = last.expect("at least one address was tried");
                return Err(DialError::Connect(Self::fail(origin, "connect", e)));
            }
        };
        stream.set_read_timeout(Some(read_timeout)).map_err(|e| DialError::Io(Self::fail(origin, "socket", e)))?;
        stream
            .set_write_timeout(Some(self.io_timeout))
            .map_err(|e| DialError::Io(Self::fail(origin, "socket", e)))?;
        let _ = stream.set_nodelay(true);
        let deadline = budget.map(|b| Instant::now() + b);
        Ok(Socket { tcp: stream, read_bound: read_timeout, write_bound: self.io_timeout, deadline })
    }

    /// Opens the connection to `origin`.
    ///
    /// It is plain TCP for `http://`; an `https://` origin is the `tls`
    /// module's whole — TLS over TCP, its handshake run to its end, where the
    /// build holds the arm, refused before any connection opens where it
    /// does not.
    ///
    /// # Errors
    ///
    /// `tcp`'s errors; for an `https://` origin, [`DialError::NotHeld`]
    /// where the build holds no TLS arm, [`DialError::Tls`] where the TLS
    /// layer refuses the server name, its configuration or the peer,
    /// [`DialError::NotQuantumSafe`] where the peer cannot make the one key
    /// exchange taken, and [`DialError::Connect`] where the handshake breaks
    /// off or runs past its bound.
    fn connect(&self, origin: &Origin, read_timeout: Duration, budget: Option<Duration>) -> Result<Box<dyn Conn>, DialError> {
        if origin.is_https() {
            return tls::connect(self, origin, read_timeout, budget);
        }
        Ok(Box::new(self.tcp(origin, read_timeout, budget)?))
    }

    /// Checks that the target and headers are what this dialer writes as given.
    ///
    /// RFC 9112 §3.2, §5: the target visible ASCII alone, a header's name a
    /// token, its value free of CR, LF and NUL. A target or a value carrying
    /// a line break would end the request line or the header early and write
    /// a header of the bytes' own choosing.
    ///
    /// # Errors
    ///
    /// [`DialError::Request`], before any connection opens, where the target
    /// or a header breaks those rules.
    fn well_formed(path: &str, headers: &[(String, String)]) -> Result<(), DialError> {
        if let Some(b) = path.bytes().find(|b| !(0x21..=0x7e).contains(b)) {
            return Err(DialError::Request(format!("the request target holds the byte {b:#04x}")));
        }
        let token = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        for (name, value) in headers {
            if !token(name) {
                return Err(DialError::Request("a header's name is not a token".into()));
            }
            if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(DialError::Request(format!("the value of the header `{name}` holds a line break or a NUL")));
            }
        }
        Ok(())
    }

    /// Returns the request head's bytes.
    ///
    /// The daemon refuses a `Content-Length` with any non-digit, so the
    /// length is ASCII decimal and nothing else. A body is called JSON where
    /// the caller's `headers` name no `Content-Type` of its own.
    fn head_bytes(
        origin: &Origin,
        method: Method,
        path: &str,
        headers: &[(String, String)],
        content_length: Option<u64>,
        expect_continue: bool,
        has_body: bool,
    ) -> Vec<u8> {
        let mut head = format!(
            "{} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            method.as_str(),
            origin.authority()
        );
        if has_body && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Content-Type")) {
            head.push_str("Content-Type: application/json\r\n");
        }
        if let Some(n) = content_length {
            head.push_str(&format!("Content-Length: {n}\r\n"));
        }
        if expect_continue {
            head.push_str("Expect: 100-continue\r\n");
        }
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        head.into_bytes()
    }
}

/// A connection the dialer writes a request to and reads an answer from.
///
/// It is a [`Socket`], or a TLS stream over one.
trait Conn: Read + Write + Send {
    /// Holds each read from now on to `bound`, and every read and write to a
    /// deadline `within` from now, or to none.
    ///
    /// # Errors
    ///
    /// The system's, where a timeout cannot be set.
    fn bound_reads(&mut self, bound: Duration, within: Option<Duration>) -> io::Result<()>;
}

impl Conn for Socket {
    fn bound_reads(&mut self, bound: Duration, within: Option<Duration>) -> io::Result<()> {
        self.read_bound = bound;
        self.deadline = within.map(|within| Instant::now() + within);
        // A deadline that stood may have cut either short.
        self.tcp.set_read_timeout(Some(bound))?;
        self.tcp.set_write_timeout(Some(self.write_bound))
    }
}

/// A TCP connection under the dialer's bounds.
///
/// Each read and each write carries the per-call bound, and — where a deadline
/// stands: over a frame's whole exchange, and in the streamed form over the
/// making of the connection and an awaited head — the socket's timeout is re-armed
/// before every call to that bound or the time left before the exchange's
/// deadline, whichever is less, a call past the deadline answering
/// `TimedOut` unmade. A TLS stream rides over it, so every read and write
/// the TLS layer makes of the socket is held to the same deadline.
struct Socket {
    tcp: TcpStream,
    read_bound: Duration,
    write_bound: Duration,
    deadline: Option<Instant>,
}

impl Socket {
    /// Sets the timeout for the next call, where a deadline stands.
    ///
    /// The timeout is the per-call `bound`, cut to the time left.
    ///
    /// # Errors
    ///
    /// `TimedOut` where the deadline has passed, and `set`'s error where the
    /// timeout cannot be set.
    fn arm(&self, bound: Duration, set: fn(&TcpStream, Option<Duration>) -> io::Result<()>) -> io::Result<()> {
        let Some(deadline) = self.deadline else { return Ok(()) };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the exchange ran past its deadline"));
        }
        set(&self.tcp, Some(bound.min(left)))
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm(self.read_bound, TcpStream::set_read_timeout)?;
        self.tcp.read(buf)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm(self.write_bound, TcpStream::set_write_timeout)?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Dialer for PlainHttp {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        Self::well_formed(&req.path, &req.headers)?;
        let body_allowance = Duration::from_millis((req.body.len() as u64).saturating_mul(1000) / STREAM_BYTES_PER_SECOND);
        let mut conn = self.connect(origin, self.io_timeout, Some(self.exchange_bound.saturating_add(body_allowance)))?;
        let head = Self::head_bytes(
            origin,
            req.method,
            &req.path,
            &req.headers,
            Some(req.body.len() as u64),
            false,
            !req.body.is_empty(),
        );
        conn.write_all(&head)
            .and_then(|()| conn.write_all(&req.body))
            .map_err(|e| io_fault(origin, "write", e))?;
        let raw = read_to_close(&mut *conn, self.answer_cap).map_err(|e| io_fault(origin, "read", e))?;
        let raw = raw.ok_or(DialError::TooLarge { cap: self.answer_cap })?;
        let body_at = head_len(&raw).ok_or_else(|| closed_before_head(origin, &raw))?;
        let (status, headers) = parse_head(&raw[..body_at]).map_err(|e| DialError::Response(Self::fail(origin, "response", e)))?;
        // The body is the answer's own buffer with its head taken off the
        // front: no second copy of it stands beside the first.
        let mut body = raw;
        body.drain(..body_at);
        if let Some(cl) = headers.get("Content-Length").and_then(|v| v.trim().parse::<usize>().ok()) {
            if body.len() < cl {
                return Err(DialError::Truncated { declared: cl, got: body.len() });
            }
            body.truncate(cl);
        }
        Ok(Response { status, headers, body })
    }

    fn stream(
        &self,
        origin: &Origin,
        head: &RequestHead,
        body: &mut dyn Read,
        on_interim: &mut dyn FnMut(&Headers),
    ) -> Result<StreamedResponse, DialError> {
        Self::well_formed(&head.path, &head.headers)?;
        let declared = head.content_length.unwrap_or(0);
        let read_timeout = self.io_timeout + stream_allowance(declared);
        let first = read_timeout + stream_allowance(head.awaited);
        // Nothing of the file weighs on the making of the connection, so it has
        // no longer than a frame's.
        let mut conn = self.connect(origin, self.io_timeout, Some(self.exchange_bound))?;
        let whole_head = (head.awaited > 0).then(|| first.saturating_add(self.exchange_bound));
        conn.bound_reads(first, whole_head).map_err(|e| io_fault(origin, "socket", e))?;
        let has_body = head.content_length.is_some();
        let bytes = Self::head_bytes(origin, head.method, &head.path, &head.headers, head.content_length, has_body, has_body);
        conn.write_all(&bytes).map_err(|e| io_fault(origin, "write", e))?;
        // The answer's head — the interim `100 Continue` where a body
        // follows, else the final head.
        let mut reader = HeadReader::new(conn);
        let (mut status, mut headers) = reader.head(origin)?;
        if has_body {
            if status == 100 {
                on_interim(&headers);
                (status, headers) = reader.send_body(origin, body)?;
            }
            // A final status instead of the interim one: the body is not
            // sent, and that head is the answer.
        }
        if head.awaited > 0 {
            // What the board read first, it has read.
            reader.conn.bound_reads(read_timeout, None).map_err(|e| io_fault(origin, "socket", e))?;
        }
        let body: Box<dyn Read + Send> = match headers.body_length() {
            Some(n) => Box::new(reader.into_body().take(n)),
            None => Box::new(reader.into_body()),
        };
        Ok(StreamedResponse { status, headers, body })
    }
}

fn io_fault(origin: &Origin, what: &str, e: io::Error) -> DialError {
    let text = PlainHttp::fail(origin, what, &e);
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => DialError::Timeout(text),
        _ => DialError::Io(text),
    }
}

/// Reads one whole answer off `conn`, to EOF.
///
/// The answer is `None` where it runs past `cap` bytes, read no further than
/// the byte past the cap; and where its head declares a body that would
/// take it past the cap, read no further than the read that brought the
/// head.
///
/// **What it holds.** The buffer never grows past the cap. An answer whose
/// head declares its body's length (`Content-Length`) is given room for
/// exactly its bytes once, when the head has arrived, so it is read into
/// one allocation of its own size. One that declares none is read into a
/// buffer that doubles up to the cap and no further. A refused answer
/// therefore holds at most the cap, and one refused at its head holds the
/// head.
///
/// # Errors
///
/// The read's I/O error.
fn read_to_close(conn: &mut dyn Read, cap: usize) -> io::Result<Option<Vec<u8>>> {
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    // Where the search for the head's blank line resumes, and whether the
    // head has been found and read for the length it declares.
    let (mut searched, mut sized) = (0usize, false);
    loop {
        let n = match conn.read(&mut chunk) {
            Ok(0) => return Ok(Some(raw)),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if raw.len() + n > cap {
            return Ok(None);
        }
        if raw.capacity() - raw.len() < n {
            let room = raw.capacity().max(READ_CHUNK).saturating_mul(2).min(cap).max(raw.len() + n);
            raw.reserve_exact(room - raw.len());
        }
        raw.extend_from_slice(&chunk[..n]);
        if !sized {
            match head_len(&raw[searched..]) {
                Some(found) => {
                    sized = true;
                    let body_at = searched + found;
                    let declared = parse_head(&raw[..body_at]).ok().and_then(|(_, headers)| headers.get("Content-Length").and_then(|v| v.trim().parse::<usize>().ok()));
                    if let Some(declared) = declared {
                        let whole = body_at.saturating_add(declared);
                        if whole > cap {
                            return Ok(None);
                        }
                        raw.reserve_exact(whole.saturating_sub(raw.len()));
                    }
                }
                // The blank line may straddle two reads: keep its last three
                // bytes in the next search.
                None => searched = raw.len().saturating_sub(3),
            }
        }
    }
}

/// How many bytes one read of an answer asks of its connection.
const READ_CHUNK: usize = 16 * 1024;

/// The opening of every status line this dialer reads: `HTTP/1.`.
///
/// `parse_head` holds a whole head's status line to it, and
/// `closed_before_head` reads the bytes of a head cut short against it.
const STATUS_LINE_OPENING: &str = "HTTP/1.";

/// Returns the length of the response head at the start of `raw`.
///
/// The head runs through its blank line; `None` where `raw` holds none.
fn head_len(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|sep| sep + 4)
}

/// Returns the fault of an answer that closed before its head's blank line.
///
/// `got` is what arrived. Nothing at all, or bytes that open as a status line
/// does (`STATUS_LINE_OPENING`, or a prefix of it), are a connection broken
/// before the head was whole: [`DialError::Io`], as a body short of its
/// `Content-Length` is [`DialError::Truncated`], never an answer. Bytes that
/// open any other way are no HTTP response, [`DialError::Response`]. Neither
/// text quotes a byte of `got` (SP-15).
fn closed_before_head(origin: &Origin, got: &[u8]) -> DialError {
    let opening = STATUS_LINE_OPENING.as_bytes();
    if opening.starts_with(&got[..got.len().min(opening.len())]) {
        let closed = format!("the connection closed after {} bytes, before the answer's head was whole", got.len());
        DialError::Io(PlainHttp::fail(origin, "read", closed))
    } else {
        DialError::Response(PlainHttp::fail(origin, "response", "no header terminator"))
    }
}

/// Parses one response head's status and headers.
///
/// `head` is the head through its blank line, as `head_len` measures it.
///
/// # Errors
///
/// The fault in words where the head is not UTF-8, its status line is not
/// `HTTP/1.x`, or its status does not parse.
fn parse_head(head: &[u8]) -> Result<(u16, Headers), String> {
    let head = std::str::from_utf8(head).map_err(|_| String::from("non-UTF-8 response head"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| String::from("no status line"))?;
    if !status_line.starts_with(STATUS_LINE_OPENING) {
        return Err(format!("not an HTTP status line: {status_line:?}"));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| String::from("malformed status line"))?;
    let headers = Headers(
        lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect(),
    );
    Ok((status, headers))
}

/// A head reader over a connection.
///
/// It reads one response head (through its blank line) and keeps whatever
/// body bytes arrived with it.
struct HeadReader {
    conn: Box<dyn Conn>,
    buffered: Vec<u8>,
}

impl HeadReader {
    fn new(conn: Box<dyn Conn>) -> HeadReader {
        HeadReader { conn, buffered: Vec::new() }
    }

    /// Writes a request's body and reads the head that answers it.
    ///
    /// A write that fails for any cause but a timeout is followed by a read of
    /// the head: a board that refuses a body part written answers and closes
    /// with the rest unread, so the write fails with the answer waiting. A
    /// whole head there is the answer, the rest of `body` left unread.
    ///
    /// # Errors
    ///
    /// `body`'s own fault, as `io_fault` names it; the write's, where it is a
    /// timeout or no whole head follows it; and [`HeadReader::head`]'s, once
    /// the whole body is written.
    fn send_body(&mut self, origin: &Origin, body: &mut dyn Read) -> Result<(u16, Headers), DialError> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = body.read(&mut buf).map_err(|e| io_fault(origin, "read body", e))?;
            if n == 0 {
                return self.head(origin);
            }
            if let Err(e) = self.conn.write_all(&buf[..n]) {
                return match io_fault(origin, "write body", e) {
                    late @ DialError::Timeout(_) => Err(late),
                    fault => self.head(origin).map_err(|_| fault),
                };
            }
        }
    }

    /// Reads the next head off the connection.
    ///
    /// The bytes after its blank line stay buffered for the body (or the
    /// next head).
    ///
    /// # Errors
    ///
    /// [`DialError::Timeout`] or [`DialError::Io`] where a read fails, as
    /// `io_fault` names it; `closed_before_head`'s error where the connection
    /// closes before the head is whole; and [`DialError::Response`] where the
    /// head runs past 64 KiB or `parse_head` refuses it.
    fn head(&mut self, origin: &Origin) -> Result<(u16, Headers), DialError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(len) = head_len(&self.buffered) {
                let head = parse_head(&self.buffered[..len]).map_err(|e| DialError::Response(PlainHttp::fail(origin, "response", e)));
                self.buffered.drain(..len);
                return head;
            }
            if self.buffered.len() > 64 * 1024 {
                return Err(DialError::Response(PlainHttp::fail(origin, "response", "response head past 64 KiB")));
            }
            let n = match self.conn.read(&mut chunk) {
                // A signal that the process handles cuts a read that has a time
                // limit, on Linux whatever was asked of the handler. The answer
                // is still on its way.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                read => read.map_err(|e| io_fault(origin, "read", e))?,
            };
            if n == 0 {
                return Err(closed_before_head(origin, &self.buffered));
            }
            self.buffered.extend_from_slice(&chunk[..n]);
        }
    }

    /// Returns the body: the buffered bytes, then the connection to its close.
    fn into_body(self) -> impl Read + Send {
        io::Cursor::new(self.buffered).chain(self.conn)
    }
}

#[cfg(feature = "tls")]
mod tls {
    //! The `https://` arm: rustls over the TCP stream.
    //!
    //! The server's certificate is judged by the platform's own trust store
    //! (`rustls-platform-verifier`; §9 item 12). The crypto provider is
    //! `aws-lc-rs`, named explicitly so the build's provider never depends on
    //! which features another crate turned on, and cut to `EXCHANGES`; `begun`
    //! is where every configuration starts, a suite's among them, so none is
    //! made under another exchange or version. Under `test-hooks` a suite's
    //! dialer is judged by the one root it was handed instead, the `test_root`
    //! module's whole; a build without the feature compiles none of it.

    use std::io;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::ServerName;
    use rustls::{AlertDescription, ClientConfig, ClientConnection, ConfigBuilder, PeerIncompatible, PeerMisbehaved, StreamOwned, SupportedProtocolVersion, WantsVerifier};
    use rustls_platform_verifier::BuilderVerifierExt;

    use super::{Conn, DialError, Origin, PlainHttp, Socket};

    impl Conn for StreamOwned<ClientConnection, Socket> {
        fn bound_reads(&mut self, bound: Duration, within: Option<Duration>) -> io::Result<()> {
            self.sock.bound_reads(bound, within)
        }
    }

    /// The key exchanges a connection may be made by: the one place that says.
    ///
    /// It is X25519 with ML-KEM-768 alone, so what is recorded of a connection
    /// stays closed as long as either of the two holds.
    const EXCHANGES: [&dyn SupportedKxGroup; 1] = [aws_lc_rs::kx_group::X25519MLKEM768];

    /// The versions a connection may be made over: TLS 1.3, the one that has
    /// the exchange.
    const VERSIONS: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

    /// Begins a configuration under `EXCHANGES` and `VERSIONS`.
    ///
    /// # Errors
    ///
    /// rustls's, where the provider holds no cipher suite for the versions.
    fn begun() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
        let provider = CryptoProvider { kx_groups: EXCHANGES.to_vec(), ..aws_lc_rs::default_provider() };
        ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&VERSIONS)
    }

    /// Returns the configuration every shipped dial handshakes under.
    ///
    /// The platform's trust store judges the server's certificate.
    ///
    /// # Errors
    ///
    /// [`DialError::Tls`] where the protocol versions or the platform's
    /// verifier are refused.
    fn config() -> Result<Arc<ClientConfig>, DialError> {
        static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
        CONFIG
            .get_or_init(|| {
                begun()
                    .and_then(|begun| begun.with_platform_verifier())
                    .map_err(|e| e.to_string())
                    .map(|b| Arc::new(b.with_no_client_auth()))
            })
            .clone()
            .map_err(DialError::Tls)
    }

    /// Opens the TCP connection to `origin` and runs the TLS handshake over it.
    ///
    /// The handshake runs to its end here, before a byte of the request is
    /// written, so one that does not finish is a connection never made.
    /// Every socket call the TLS layer makes is held to the connection's
    /// deadline, where one stands.
    ///
    /// The certificate's judge is the platform's trust store; under
    /// `test-hooks`, the one root a suite's dialer holds where it holds one.
    ///
    /// # Errors
    ///
    /// `tcp`'s errors; [`DialError::Tls`] where the server name or the TLS
    /// configuration is refused; `handshake_fault`'s error where the
    /// handshake does not finish, and [`DialError::Connect`] where rustls
    /// answers that it can make no progress.
    pub(super) fn connect(dialer: &PlainHttp, origin: &Origin, read_timeout: Duration, budget: Option<Duration>) -> Result<Box<dyn Conn>, DialError> {
        let mut tcp = dialer.tcp(origin, read_timeout, budget)?;
        let name = ServerName::try_from(origin.dial_host().to_string())
            .map_err(|e| DialError::Tls(PlainHttp::fail(origin, "server name", e)))?;
        #[cfg(not(feature = "test-hooks"))]
        let config = config()?;
        #[cfg(feature = "test-hooks")]
        let config = match test_root::held(dialer) { Some(held) => held, None => config()? };
        let mut conn = ClientConnection::new(config, name).map_err(|e| DialError::Tls(PlainHttp::fail(origin, "tls", e)))?;
        // `complete_io` can answer mid-handshake — a read past its bound
        // after earlier progress — so it is driven to the handshake's end; an
        // answer of no progress at all ends the loop, which no socket call
        // would bound.
        while conn.is_handshaking() {
            match conn.complete_io(&mut tcp) {
                Ok((0, 0)) => {
                    let stalled = PlainHttp::fail(origin, "tls handshake", "it made no progress");
                    return Err(DialError::Connect(stalled));
                }
                Ok(_) => {}
                Err(e) => return Err(handshake_fault(origin, e)),
            }
        }
        Ok(Box::new(StreamOwned::new(conn, tcp)))
    }

    /// Returns the fault of a TLS handshake that did not finish.
    ///
    /// No byte of the request was written, so it is a connection never made:
    /// [`DialError::NotQuantumSafe`] where the peer cannot make the exchange
    /// (`lacks_the_exchange`), [`DialError::Tls`] where the TLS layer refused
    /// the peer for another cause (`InvalidData` — an untrusted certificate, an
    /// alert, bytes that are no TLS), and [`DialError::Connect`] where the peer
    /// stalled past the bound or broke the connection off.
    fn handshake_fault(origin: &Origin, e: io::Error) -> DialError {
        let refusal = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
        match e.kind() {
            _ if refusal.is_some_and(lacks_the_exchange) => DialError::NotQuantumSafe(PlainHttp::fail(origin, "tls handshake", e)),
            io::ErrorKind::InvalidData => {
                DialError::Tls(PlainHttp::fail(origin, "tls handshake", e))
            }
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                DialError::Connect(PlainHttp::fail(origin, "tls handshake timed out", e))
            }
            _ => DialError::Connect(PlainHttp::fail(origin, "tls handshake", e)),
        }
    }

    /// Returns whether the peer refused for want of the exchange or its version.
    ///
    /// A server with no exchange in common says `handshake_failure` or
    /// `insufficient_security`, and one of an older TLS `protocol_version`, or
    /// answers in its own version. One that asks for, or takes, an exchange it
    /// was not offered lacks this one too. `handshake_failure` is also what a
    /// server says that shares no cipher or no signature with its client; every
    /// server of TLS 1.3 has a cipher this dialer offers, and a signature that
    /// it does not is as much the server's to mend.
    fn lacks_the_exchange(refusal: &rustls::Error) -> bool {
        use rustls::Error::{AlertReceived, PeerIncompatible as Incompatible, PeerMisbehaved as Misbehaved};
        matches!(
            refusal,
            AlertReceived(AlertDescription::HandshakeFailure | AlertDescription::InsufficientSecurity | AlertDescription::ProtocolVersion)
                | Incompatible(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig | PeerIncompatible::ServerDoesNotSupportTls12Or13)
                | Misbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup | PeerMisbehaved::WrongGroupForKeyShare)
        )
    }

    /// The test trust root: one root a suite's dialer trusts.
    ///
    /// It is the one judge of a server's certificate beside the platform's
    /// trust store, and the one place this crate builds a root store. A
    /// suite's TLS front serves a certificate no platform trusts, so its
    /// dialer is handed that certificate as its root
    /// (`PlainHttp::trusting_test_root`) and trusts it alone: the platform's
    /// store is not asked, so such a dialer completes a handshake with the
    /// front and with no public server.
    ///
    /// Compiled only under `tls` and `test-hooks` together: a suite turns
    /// the feature on, a build that compiles no test carries none of it —
    /// no shipped dialer can trust a root the platform does not — and
    /// `tests/it/tidy.rs` checks the gate on this module and on each line
    /// outside it that names it.
    #[cfg(feature = "test-hooks")]
    pub(super) mod test_root {
        use std::fmt;
        use std::sync::Arc;

        use rustls::pki_types::CertificateDer;
        use rustls::{ClientConfig, RootCertStore};

        use super::begun;
        use crate::dial::{DialError, PlainHttp};

        /// One root, and the configuration that trusts it alone.
        #[derive(Clone)]
        pub(in crate::dial) struct TestRoot {
            der: Arc<[u8]>,
            config: Arc<ClientConfig>,
        }

        impl TestRoot {
            /// Returns the configuration that trusts `der` alone.
            ///
            /// `der` is one certificate. The exchange and the protocol
            /// version are the shipped configuration's; the judge is
            /// rustls's own verifier over a store of that one root.
            ///
            /// # Errors
            ///
            /// [`DialError::Tls`] where `der` is no certificate a trust
            /// anchor is read from, or the protocol versions are refused.
            fn new(der: &[u8]) -> Result<TestRoot, DialError> {
                let mut roots = RootCertStore::empty();
                roots
                    .add(CertificateDer::from(der.to_vec()))
                    .map_err(|e| DialError::Tls(format!("the test root: {e}")))?;
                let config = begun()
                    .map_err(|e| DialError::Tls(e.to_string()))?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Ok(TestRoot { der: der.into(), config: Arc::new(config) })
            }
        }

        /// Shows the root's size and none of its bytes.
        impl fmt::Debug for TestRoot {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "TestRoot({} bytes)", self.der.len())
            }
        }

        /// Two are equal where they trust the same certificate.
        impl PartialEq for TestRoot {
            fn eq(&self, other: &TestRoot) -> bool {
                self.der == other.der
            }
        }

        impl Eq for TestRoot {}

        impl PlainHttp {
            /// Returns this dialer trusting `root` alone over `https://`.
            ///
            /// `root` is one certificate, in DER. The dialer answered keeps
            /// this one's bounds and dials `http://` as before; over
            /// `https://` a server's certificate is judged by `root` and no
            /// other — the platform's trust store is not asked.
            ///
            /// # Errors
            ///
            /// [`DialError::Tls`] where `root` is no certificate a trust
            /// anchor is read from.
            #[doc(hidden)]
            pub fn trusting_test_root(mut self, root: &[u8]) -> Result<PlainHttp, DialError> {
                self.test_root = Some(TestRoot::new(root)?);
                Ok(self)
            }
        }

        /// Returns the configuration of the test root `dialer` holds, if any.
        pub(super) fn held(dialer: &PlainHttp) -> Option<Arc<ClientConfig>> {
            dialer.test_root.as_ref().map(|root| root.config.clone())
        }
    }
}

#[cfg(not(feature = "tls"))]
mod tls {
    //! Without the feature an `https` origin is no transport this build holds.
    //!
    //! It is refused by name before any connection opens: this arm is handed
    //! no stream, so it can never dial in the clear.

    use std::time::Duration;

    use super::{Conn, DialError, Origin, PlainHttp};

    pub(super) fn connect(_dialer: &PlainHttp, _origin: &Origin, _read_timeout: Duration, _budget: Option<Duration>) -> Result<Box<dyn Conn>, DialError> {
        Err(DialError::NotHeld("https".into()))
    }
}
