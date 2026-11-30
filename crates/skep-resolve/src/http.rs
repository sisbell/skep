//! THE WIRE, from the client's side: a written-out HTTP/1.1 client over
//! `std::net` ([`Http`]) — skepd speaks one request per connection with
//! `Connection: close` on every response (wire.md §Transport), so a client
//! is a `TcpStream`, one request, and a read to EOF — behind a trait
//! ([`Transport`]) the board's typed reads ([`crate::board`]) run over and a
//! suite can replay a recorded feed through. The connection is made the way
//! `TcpStream::connect` makes one: every address the host's name yields is
//! tried in order, and the first that answers is the board's.
//!
//! The client speaks plain `http` alone: this crate links no TLS library, so
//! an `https` root in a hint is a transport this build does not hold,
//! refused by name ([`TransportError::NotHeld`]) and never dialed in the
//! clear. An `https` root is reached through the dialer the `skep` command
//! and the frontend's shell already hold: `skep-client` fills [`Transport`]
//! over it and hands a mirror its dial (`skep_client::resolve::mirror_dial`),
//! for an `https` root and an `http` one alike, under this client's own two
//! bounds — the per-call bound and the answer cap below — so a fold reads
//! the same answers whichever client carried them.
//!
//! An answer is read to EOF and no further than THE ANSWER CAP: a board
//! sizes this client's memory by at most the largest answer the fold reads
//! whole, and an answer past it is [`TransportError::TooLarge`], never read
//! on.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use crate::origin::Origin;

/// A dead local daemon answers `connection refused` instantly; this bounds
/// the pathological cases (an unroutable address, a filtered port).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-call read/write bound. A page of the feed or a historical read is at
/// most seconds even on a loaded board; a minute is headroom, not a wait.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// THE ANSWER CAP: the most bytes one exchange reads off a board. The
/// largest answer the fold must read whole is a feed page at THE PAGE BYTE
/// BUDGET, 2 MiB (wire.md §The change feed, Paging); 4 KiB beside it hold
/// the status line, the headers and the page's envelope. Every other answer
/// the fold reads whole is smaller by construction: a registry or credential
/// link is one atom and at most one address (the daemon's shape check,
/// wire.md §Registry), a binding's or an endpoint's record — the registry
/// records the fold reads — at most `MAX_REGISTRY_RECORD_BYTES` (16 KiB),
/// a key set at most sixteen keys, a doc 1's image at most `MAX_IMAGE_ISPANS`
/// runs. Raising the board's page budget raises this.
const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024 + 4 * 1024;

/// Why an exchange could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    /// The origin's scheme is one this transport does not hold (`https`).
    NotHeld(String),
    /// The host did not resolve to an address.
    Resolve(String),
    /// The connection was refused or timed out at every address the host
    /// yields.
    Connect(String),
    /// The request could not be written or the response read whole.
    Io(String),
    /// The bytes read were no HTTP response.
    Response(String),
    /// The answer ran past `cap` bytes, the most the transport reads of
    /// one, and was read no further.
    TooLarge { cap: usize },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::NotHeld(scheme) => {
                write!(f, "no transport held for {scheme} origins")
            }
            TransportError::Resolve(e) => write!(f, "resolve: {e}"),
            TransportError::Connect(e) => write!(f, "connect: {e}"),
            TransportError::Io(e) => write!(f, "io: {e}"),
            TransportError::Response(e) => write!(f, "response: {e}"),
            TransportError::TooLarge { cap } => write!(f, "the answer runs past {cap} bytes, the most read of one"),
        }
    }
}

impl std::error::Error for TransportError {}

/// The method of one exchange: the reads this crate makes of a board take
/// two — `GET` for the feed's pages, `/health` and `/chain`, `POST` for
/// `/op` and `/op-at` — and a type of its own keeps the method and the path,
/// both text on the request line, from trading places in a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    /// The method as the request line spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One exchange with a board: write a request, read the answer whole.
/// `Err` means the board was not reached or did not answer, or answered past
/// what the transport reads of one ([`TransportError::TooLarge`]) — the one
/// `Err` the typed reads take as an answer they cannot read; an answered
/// refusal is a status and a body.
pub trait Transport {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError>;
}

/// A transport behind a reference or a pointer is the transport it points
/// to, as std's own `Read` and `Write` are: one transport can be shared — a
/// recording its caller reads back once the mirror is done, say — with no
/// wrapper of the caller's own, which the orphan rule would refuse it.
impl<T: Transport + ?Sized> Transport for &T {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        (**self).exchange(method, path, body)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        (**self).exchange(method, path, body)
    }
}

impl<T: Transport + ?Sized> Transport for Rc<T> {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        (**self).exchange(method, path, body)
    }
}

impl<T: Transport + ?Sized> Transport for Arc<T> {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        (**self).exchange(method, path, body)
    }
}

/// The function a mirror dials an origin through: the shipped one is
/// [`dial_http`]; a suite's replays a recording.
pub type Dial<'a> = dyn Fn(&Origin) -> Result<Box<dyn Transport>, TransportError> + 'a;

/// One board's plain-HTTP endpoint: host, port, and the authority string for
/// the `Host` header and error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http {
    host: String,
    port: u16,
    authority: String,
}

impl Http {
    /// The transport for `origin`, where it is an `http` origin; an `https`
    /// one is not held.
    pub fn for_origin(origin: &Origin) -> Result<Http, TransportError> {
        if origin.is_https() {
            return Err(TransportError::NotHeld("https".into()));
        }
        Ok(Http { host: origin.dial_host().to_string(), port: origin.port(), authority: origin.authority().to_string() })
    }

    /// The authority dialed — host and port as the origin spells them.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    fn fail(&self, what: &str, e: impl fmt::Display) -> String {
        format!("skepd at http://{}: {what}: {e}", self.authority)
    }
}

impl Transport for Http {
    fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| TransportError::Resolve(self.fail("resolve", e)))?
            .collect();
        if addrs.is_empty() {
            return Err(TransportError::Resolve(self.fail("resolve", "no addresses")));
        }
        let mut stream = connect_any(&addrs).map_err(|e| TransportError::Connect(self.fail("connect", e)))?;
        stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| TransportError::Io(self.fail("socket", e)))?;
        stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(|e| TransportError::Io(self.fail("socket", e)))?;
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            self.authority,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .map_err(|e| TransportError::Io(self.fail("write", e)))?;
        let raw = read_answer(&mut stream, MAX_ANSWER_BYTES)
            .map_err(|e| TransportError::Io(self.fail("read", e)))?
            .ok_or(TransportError::TooLarge { cap: MAX_ANSWER_BYTES })?;
        parse_response(&raw).map_err(|e| TransportError::Response(self.fail("response", e)))
    }
}

/// One whole answer off `stream`, to EOF — or `None` where it runs past
/// `cap` bytes, read no further than the byte past the cap: no answer sizes
/// this client's memory past it.
fn read_answer(stream: impl Read, cap: usize) -> io::Result<Option<Vec<u8>>> {
    let mut raw = Vec::new();
    stream.take(cap as u64 + 1).read_to_end(&mut raw)?;
    Ok((raw.len() <= cap).then_some(raw))
}

/// The shipped dial: plain HTTP to the origin.
pub fn dial_http(origin: &Origin) -> Result<Box<dyn Transport>, TransportError> {
    Ok(Box::new(Http::for_origin(origin)?))
}

/// A connection to the first of `addrs` that answers, each tried in order
/// within the connect bound — as `TcpStream::connect` tries every address a
/// name yields — else the last refusal: a host whose name yields `::1`
/// before `127.0.0.1`, where the board listens on the second alone, is
/// reached at the second.
fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address to connect to")))
}

/// Split status and body out of one complete HTTP response. The daemon
/// always sends `Content-Length`; checking it catches a connection that
/// broke mid-body, which would otherwise surface as truncated JSON.
fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| String::from("no header terminator"))?;
    let head = std::str::from_utf8(&raw[..sep]).map_err(|_| String::from("non-UTF-8 response head"))?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| String::from("malformed status line"))?;
    let mut content_length: Option<usize> = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                content_length = v.trim().parse().ok();
            }
        }
    }
    let mut body = raw[sep + 4..].to_vec();
    if let Some(cl) = content_length {
        if body.len() < cl {
            return Err(format!("truncated body ({} of {cl} bytes)", body.len()));
        }
        body.truncate(cl);
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn a_response_splits_into_status_and_body_and_a_broken_one_is_refused() {
        let (st, body) = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").expect("parse");
        assert_eq!((st, body.as_slice()), (200, &b"{}"[..]));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}").is_err(), "a short body is a broken connection");
        assert!(parse_response(b"garbage").is_err());
    }

    /// THE ANSWER CAP: an answer of `cap` bytes is read whole, and one a
    /// byte past it is no answer — read no further than that byte, so a
    /// board that never stops sending sizes nothing.
    #[test]
    fn an_answer_past_the_cap_is_read_no_further() {
        let at_cap = vec![7u8; 1024];
        assert_eq!(read_answer(&at_cap[..], 1024).expect("read"), Some(at_cap.clone()), "at the cap, whole");
        assert_eq!(read_answer(&[7u8; 1025][..], 1024).expect("read"), None, "a byte past it");
        let mut endless = io::repeat(7).take(u64::MAX);
        assert_eq!(read_answer(&mut endless, 1024).expect("read"), None, "a board that never stops");
        assert_eq!(endless.limit(), u64::MAX - 1025, "read no further than the byte past the cap");
    }

    /// An `https` root is a transport this build does not hold, refused by
    /// name; an `http` one is dialed at its host and port.
    #[test]
    fn https_is_not_held_and_http_is() {
        let o = Origin::parse("https://registry.example").unwrap();
        assert_eq!(Http::for_origin(&o).unwrap_err(), TransportError::NotHeld("https".into()));
        let o = Origin::parse("http://[::1]:8642").unwrap();
        let h = Http::for_origin(&o).expect("held");
        assert_eq!((h.host.as_str(), h.port, h.authority()), ("::1", 8642, "[::1]:8642"));
    }

    /// The dial tries every address a name yields, in order, as
    /// `TcpStream::connect` does: a refused address is passed over for the
    /// next, and only where none answers is a refusal the error. The closed
    /// address is port 1, which no ephemeral bind is ever handed — a port
    /// freed by a dropped listener can be the next bind's, and answer.
    #[test]
    fn every_address_is_tried_in_order() {
        let live = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let live_at = live.local_addr().expect("its address");
        let closed: SocketAddr = "127.0.0.1:1".parse().expect("an address");
        let stream = connect_any(&[closed, live_at]).expect("the second address answers");
        assert_eq!(stream.peer_addr().expect("a peer"), live_at);
        assert!(connect_any(&[closed]).is_err(), "no address answers");
        assert!(connect_any(&[]).is_err(), "no address at all");
    }

    /// A board that answers each exchange with its own method and path.
    struct Echo;

    impl Transport for Echo {
        fn exchange(&self, method: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
            Ok((200, [method.as_str().as_bytes(), b" ", path.as_bytes(), b" ", body].concat()))
        }
    }

    /// A transport behind a reference or a pointer is the transport it
    /// points to: the method, the path and the body reach it as given.
    #[test]
    fn a_shared_transport_answers_as_itself() {
        let echoed = |t: &dyn Transport| t.exchange(Method::Post, "/op", b"{}").expect("answered").1;
        let expected = b"POST /op {}".to_vec();
        assert_eq!(echoed(&&Echo), expected);
        assert_eq!(echoed(&Box::new(Echo)), expected);
        assert_eq!(echoed(&Rc::new(Echo)), expected);
        assert_eq!(echoed(&Arc::new(Echo)), expected);
        assert_eq!((Method::Get.to_string(), Method::Post.to_string()), ("GET".to_string(), "POST".to_string()));
    }
}
