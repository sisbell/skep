use std::io::Write;
use std::net::TcpListener;
use std::thread;

use super::*;

/// A response splits into status, headers and body; a body short of its
/// `Content-Length` is a broken connection; garbage is no response.
#[test]
fn a_response_parses_and_a_short_body_is_a_break() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSkepd-Session: closed\r\n\r\n{}";
    let at = head_len(raw).expect("a whole head");
    let (st, headers) = parse_head(&raw[..at]).expect("parse");
    assert_eq!((st, at), (200, 61));
    assert_eq!(headers.get("skepd-session"), Some("closed"));
    assert_eq!(head_len(b"garbage"), None);
    assert!(parse_head(b"garbage\r\n\r\n").is_err());
    let resp = Response { status: 200, headers, body: b"{}".to_vec() };
    assert!(resp.session_closed());
}

/// The answer cap: read no further than the byte past it.
#[test]
fn an_answer_past_the_cap_is_read_no_further() {
    assert_eq!(read_to_close(&mut &[7u8; 10][..], 10).unwrap(), Some(vec![7u8; 10]));
    assert_eq!(read_to_close(&mut &[7u8; 11][..], 10).unwrap(), None);
}

/// A connection that hands over `step` bytes a read, and counts what was
/// read of it.
struct Counted<'a> {
    bytes: &'a [u8],
    step: usize,
    read: usize,
}

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.step.min(buf.len()).min(self.bytes.len() - self.read);
        buf[..n].copy_from_slice(&self.bytes[self.read..self.read + n]);
        self.read += n;
        Ok(n)
    }
}

/// The buffer an answer is read into never grows past the cap: an answer
/// whose head declares a body past the cap is refused at its head, read no
/// further than the read that brought the head — however the head arrived,
/// a byte a read among them — one that declares a body within the cap is
/// read whole into a buffer no larger than the cap, and one that declares
/// none is read to its close within the cap or refused at the byte past it.
#[test]
fn an_answer_is_read_into_no_more_than_its_cap_and_refused_at_its_head_where_it_declares_more() {
    let answer = |declared: Option<usize>, body: usize| {
        let mut answer = match declared {
            Some(n) => format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes(),
            None => b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        };
        answer.resize(answer.len() + body, b'x');
        answer
    };
    let declared = answer(Some(1_000_000), 1_000_000);
    for step in [usize::MAX, 1] {
        let mut conn = Counted { bytes: &declared, step, read: 0 };
        assert_eq!(read_to_close(&mut conn, 500_000).unwrap(), None, "declared past the cap");
        assert!(conn.read <= READ_CHUNK, "refused at the head: {} bytes read of a cap of 500000", conn.read);
    }
    let mut conn = Counted { bytes: &declared, step: usize::MAX, read: 0 };
    let raw = read_to_close(&mut conn, declared.len()).unwrap().expect("within the cap, read whole");
    assert!(raw == declared && raw.capacity() <= declared.len(), "one buffer of the answer's size: {} for {}", raw.capacity(), declared.len());
    // A body shorter than its head declares is read to the close: the
    // exchange names it truncated, never too large.
    let short = answer(Some(400_000), 1_000);
    assert_eq!(read_to_close(&mut Counted { bytes: &short, step: usize::MAX, read: 0 }, 500_000).unwrap().map(|raw| raw.len()), Some(short.len()));
    // No length declared: to the close within the cap, and no further than
    // the byte past it.
    let undeclared = answer(None, 300_000);
    let raw = read_to_close(&mut Counted { bytes: &undeclared, step: 7_000, read: 0 }, 400_000).unwrap().expect("within the cap");
    assert!(raw == undeclared && raw.capacity() <= 400_000, "the buffer within the cap: {}", raw.capacity());
    let mut conn = Counted { bytes: &undeclared, step: 7_000, read: 0 };
    assert_eq!(read_to_close(&mut conn, 100_000).unwrap(), None, "past the cap");
    assert!(conn.read <= 100_000 + 7_000, "read no further than the read that passed the cap: {}", conn.read);
}

/// One whole request off `s`: the head to its blank line, then exactly
/// the body its `Content-Length` declares. The dialer writes the head
/// and the body in two calls, so a single `read` may answer with the
/// head alone and the body still in flight.
fn read_request(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let body_at = loop {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "the peer closed before the head's blank line");
        got.extend_from_slice(&buf[..n]);
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let declared: usize = String::from_utf8_lossy(&got[..body_at])
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: ").map(|v| v.trim().parse().unwrap()))
        .unwrap_or(0);
    while got.len() < body_at + declared {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "the peer closed before the declared body was in");
        got.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&got).to_string()
}

/// One request, one connection, `Connection: close`, the `Host` the
/// authority with brackets kept, no redirect followed — against a
/// listener that answers a redirect and a short body.
#[test]
fn the_plain_arm_writes_one_head_and_checks_the_length() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut heads = Vec::new();
        for answer in [
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 2\r\n\r\nok".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}".to_string(),
        ] {
            let (mut s, _) = listener.accept().unwrap();
            heads.push(read_request(&mut s));
            s.write_all(answer.as_bytes()).unwrap();
        }
        heads
    });
    let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let dialer = PlainHttp::new();
    let resp = dialer.exchange(&origin, &Request::post("/op", b"{}".to_vec()).header("Skepd-Session", "abc")).unwrap();
    assert_eq!((resp.status, resp.body.as_slice()), (302, &b"ok"[..]), "a redirect is an answer, never followed");
    let err = dialer.exchange(&origin, &Request::get("/health")).unwrap_err();
    assert_eq!(err, DialError::Truncated { declared: 5, got: 2 });
    let heads = server.join().unwrap();
    assert!(heads[0].starts_with("POST /op HTTP/1.1\r\n"), "{}", heads[0]);
    assert!(heads[0].contains(&format!("Host: 127.0.0.1:{port}\r\n")));
    assert!(heads[0].contains("Connection: close\r\n"));
    assert!(heads[0].contains("Content-Length: 2\r\n"));
    assert!(heads[0].contains("Skepd-Session: abc\r\n"));
    assert!(heads[0].ends_with("\r\n\r\n{}"));
    assert!(heads[1].starts_with("GET /health HTTP/1.1\r\n"));
    assert!(!heads[1].contains("Content-Type"), "a bodiless GET declares no content type");
}

/// The streamed form: `Expect: 100-continue` on the head where a body
/// follows, the interim head handed on before any body byte, the body
/// written after it, the final head returned with a reader over its body.
#[test]
fn the_streamed_form_waits_for_the_interim_head_before_the_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&got).to_string();
        assert!(!head.contains("hello"), "no body byte before the interim head");
        s.write_all(b"HTTP/1.1 100 Continue\r\nUpload-Id: u1\r\n\r\n").unwrap();
        let mut body = vec![0u8; 5];
        s.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"hello");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").unwrap();
        head
    });
    let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let head = RequestHead { method: Method::Post, path: "/blob/upload?length=5".into(), headers: vec![], content_length: Some(5), awaited: 0 };
    let mut interim = Vec::new();
    let mut body = &b"hello"[..];
    let resp = PlainHttp::new().stream(&origin, &head, &mut body, &mut |h: &Headers| interim.push(h.get("Upload-Id").map(str::to_string))).unwrap();
    assert_eq!(resp.status, 200);
    let mut out = String::new();
    let mut reader = resp.body;
    reader.read_to_string(&mut out).unwrap();
    assert_eq!(out, "done");
    assert_eq!(interim, vec![Some("u1".to_string())]);
    let sent = server.join().unwrap();
    assert!(sent.contains("Expect: 100-continue\r\n"), "{sent}");
}

/// A connection that takes `room` bytes and then fails every write with
/// `fault`, `answer` waiting to be read of it.
struct Refusing {
    room: usize,
    fault: io::ErrorKind,
    answer: &'static [u8],
}

impl Read for Refusing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.answer.read(buf)
    }
}

impl Write for Refusing {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.room.min(buf.len());
        self.room -= n;
        if n == 0 { Err(self.fault.into()) } else { Ok(n) }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Conn for Refusing {
    fn bound_reads(&mut self, _bound: Duration, _within: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// A head the board gives while the body is being written is the answer: the
/// write that fails past it is followed by a read, and a whole head there is
/// returned with its body behind it. Where none stands, or one cut short, the
/// write's own fault is; and a write that ran out of time is that fault
/// whatever stands, since the board may still be reading.
#[test]
fn an_answer_given_while_the_body_is_written_is_the_answer() {
    const REFUSED: &[u8] = b"HTTP/1.1 507 Insufficient Storage\r\nContent-Length: 2\r\n\r\n{}";
    let origin = Origin::parse("http://127.0.0.1:8642").unwrap();
    let send = |fault: io::ErrorKind, answer: &'static [u8]| {
        let mut reader = HeadReader::new(Box::new(Refusing { room: 100_000, fault, answer }));
        let mut body = io::repeat(7).take(1 << 20);
        let answered = reader.send_body(&origin, &mut body);
        (answered.map(|(status, _)| (status, reader.into_body())), body.limit())
    };
    let (answered, unread) = send(io::ErrorKind::BrokenPipe, REFUSED);
    let (status, mut rest) = answered.unwrap_or_else(|e| panic!("the answer was waiting: {e}"));
    let mut text = String::new();
    rest.read_to_string(&mut text).unwrap();
    assert_eq!((status, text.as_str()), (507, "{}"));
    assert!(unread > 0, "the rest of the body is not read off its source");
    for (what, fault, answer) in [
        ("no answer", io::ErrorKind::ConnectionReset, &b""[..]),
        ("a head cut short", io::ErrorKind::BrokenPipe, &REFUSED[..30]),
        ("a write past its bound", io::ErrorKind::TimedOut, REFUSED),
    ] {
        let fell = send(fault, answer).0.map(|(status, _)| status).unwrap_err();
        assert!(fell.to_string().contains("write body"), "{what}: {fell}");
        assert_eq!(matches!(fell, DialError::Timeout(_)), fault == io::ErrorKind::TimedOut, "{what}: {fell:?}");
    }
}

/// A streamed request's body is called what its caller calls it: a
/// `Content-Type` among the head's headers, in any case, is the one the
/// request carries, and a caller that names none sends the dialer's own.
#[test]
fn a_streamed_body_carries_the_content_type_its_caller_names_and_no_other() {
    for (named, carried) in [(Some("content-type"), "content-type: application/octet-stream"), (None, "Content-Type: application/json")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
            while head_len(&got).is_none() {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
            String::from_utf8(got).unwrap()
        });
        let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let headers = named.map(|name| (name.to_string(), "application/octet-stream".to_string())).into_iter().collect();
        let head = RequestHead { method: Method::Patch, path: "/blob/upload/x?offset=0".into(), headers, content_length: Some(5), awaited: 0 };
        PlainHttp::new().stream(&origin, &head, &mut &b"hello"[..], &mut |_: &Headers| {}).unwrap();
        let sent = server.join().unwrap();
        let types: Vec<&str> = sent.lines().filter(|line| line.to_ascii_lowercase().starts_with("content-type:")).collect();
        assert_eq!(types, [carried], "{sent}");
    }
}

/// The plaintext warning fires on a plaintext non-loopback origin alone.
#[test]
fn the_plaintext_warning_keys_on_scheme_and_host() {
    assert!(plaintext_non_loopback_warning(&Origin::parse("http://127.0.0.1:8642").unwrap()).is_none());
    assert!(plaintext_non_loopback_warning(&Origin::parse("https://board.example").unwrap()).is_none());
    assert!(plaintext_non_loopback_warning(&Origin::parse("http://board.example:8642").unwrap()).is_some());
}

/// Without the `tls` arm an `https` origin is refused BY NAME BEFORE ANY
/// CONNECTION OPENS: a listening port and a closed one answer the same
/// refusal in both forms of the dial, and nothing reaches the listener.
#[cfg(not(feature = "tls"))]
#[test]
fn an_https_origin_without_the_tls_arm_is_refused_before_any_connection() {
    let listening = TcpListener::bind("127.0.0.1:0").unwrap();
    listening.set_nonblocking(true).unwrap();
    let open = listening.local_addr().unwrap().port();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let https = |port: u16| Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let not_held = DialError::NotHeld("https".into());
    for port in [open, closed] {
        assert_eq!(PlainHttp::new().exchange(&https(port), &Request::get("/health")).unwrap_err(), not_held, "port {port}");
    }
    let head = RequestHead { method: Method::Get, path: "/events".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    assert_eq!(PlainHttp::new().stream(&https(open), &head, &mut io::empty(), &mut |_: &Headers| {}).unwrap_err(), not_held);
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    while std::time::Instant::now() < deadline {
        match listening.accept() {
            Ok((_, peer)) => panic!("a connection from {peer} reached the listener"),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("accept: {e}"),
        }
    }
}

/// With the `tls` arm an `https` origin puts no plaintext on the wire:
/// what reaches a plain listener is a TLS record or nothing — never a
/// request line, never the session header.
#[cfg(feature = "tls")]
#[test]
fn an_https_origin_puts_no_plaintext_request_on_the_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = vec![0u8; 16 * 1024];
        let n = s.read(&mut got).unwrap_or(0);
        got.truncate(n);
        got
    });
    let origin = Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let req = Request::post("/op", b"{}".to_vec()).header("Skepd-Session", "9f3a6c21d4b8e07a5c1b2d4e6f708192");
    PlainHttp::new().exchange(&origin, &req).expect_err("no TLS server answers");
    let got = server.join().unwrap();
    assert!(!got.windows(8).any(|w| w == b"HTTP/1.1") && !got.windows(13).any(|w| w == b"Skepd-Session"), "plaintext on the wire: {got:?}");
    assert!(got.first().is_none_or(|b| *b == 0x16), "not a TLS handshake record: {got:?}");
}

/// A TLS handshake that does not finish is a connection never made, in both
/// forms of the dial: the handshake runs to its end before a byte of the
/// request is written, so a peer that stalls it is `DialError::Connect` and
/// one the TLS layer refuses — here a plain HTTP answer to the client's
/// hello — is `DialError::Tls`, a write its caller holds held unsent either
/// way (client.md §3c.2); nothing that reaches the peer is the request (the
/// mutant that runs the handshake inside the request's first write names a
/// stall a read's `Timeout` and a refusal `Io`, answers lost for a write
/// that never left).
#[cfg(feature = "tls")]
#[test]
fn a_tls_handshake_that_does_not_finish_is_a_connection_never_made() {
    let refusal: &'static [u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    let token = "9f3a6c21d4b8e07a5c1b2d4e6f708192";
    for (cell, answer) in [("stalled", None), ("refused", Some(refusal))] {
        for form in ["exchange", "stream"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            // The peer reads the client's hello, answers it where the cell
            // does, and keeps what arrives until the client hangs up.
            let server = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut got = vec![0u8; 16 * 1024];
                let n = s.read(&mut got).unwrap_or(0);
                got.truncate(n);
                if let Some(answer) = answer {
                    s.write_all(answer).unwrap();
                }
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut buf) {
                    got.extend_from_slice(&buf[..n]);
                }
                got
            });
            let origin = Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap();
            let dialer = PlainHttp { io_timeout: Duration::from_millis(300), ..PlainHttp::new() };
            let err = if form == "exchange" {
                dialer.exchange(&origin, &Request::post("/op", b"{}".to_vec()).header("Skepd-Session", token)).unwrap_err()
            } else {
                let headers = vec![("Skepd-Session".to_string(), token.to_string())];
                let head = RequestHead { method: Method::Get, path: "/events".into(), headers, content_length: None, awaited: 0 };
                dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}).unwrap_err()
            };
            let got = server.join().unwrap();
            match cell {
                "stalled" => assert!(matches!(err, DialError::Connect(_)), "{cell} {form}: {err:?}"),
                _ => assert!(matches!(err, DialError::Tls(_)), "{cell} {form}: {err:?}"),
            }
            assert!(
                !got.windows(8).any(|w| w == b"HTTP/1.1") && !got.windows(13).any(|w| w == b"Skepd-Session"),
                "{cell} {form}: plaintext on the wire: {got:?}"
            );
        }
    }
}

/// A board that trickles its answer a byte at a time, each inside the
/// per-call bound, is cut off at the exchange's DEADLINE: the dialer arms
/// every read with the time left, and answers `Timeout` once it is spent —
/// here a deadline of one second against an answer that would take a
/// hundred.
#[test]
fn a_trickling_board_is_cut_off_at_the_exchanges_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        read_request(&mut s);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
        for _ in 0..50 {
            if s.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let dialer = PlainHttp { exchange_bound: Duration::from_secs(1), ..PlainHttp::new() };
    let began = std::time::Instant::now();
    let err = dialer.exchange(&origin, &Request::get("/health")).expect_err("the deadline passed");
    assert!(matches!(err, DialError::Timeout(_)), "{err}");
    assert!(began.elapsed() < Duration::from_secs(2), "cut off after {:?}", began.elapsed());
    server.join().unwrap();
}

/// A board for one connection that reads the request and hangs up.
///
/// It reads the request whole, so its close is a clean end of stream and
/// never a reset, then writes `answer` and drops the connection.
fn hanging_up(answer: &'static [u8]) -> (Origin, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        read_request(&mut s);
        s.write_all(answer).unwrap();
    });
    (origin, server)
}

/// A board that hangs up before its answer's head is whole — with nothing
/// sent, or a status line begun and cut off — is a broken connection,
/// `DialError::Io`, in both forms of the dial, its text quoting none of what
/// arrived; bytes that open as no status line are no HTTP response,
/// `DialError::Response` (the mutant that reads every close before the head
/// as no HTTP tells the shell a board that hung up answered garbled, and
/// points the person at the board's operator for a connection that broke).
#[test]
fn a_board_that_hangs_up_is_a_broken_connection_and_bytes_that_are_no_http_are_garbled() {
    let cut: &'static [u8] = b"HTTP/1.1 200 OK\r\nContent-Le";
    let ssh: &'static [u8] = b"SSH-2.0-OpenSSH_9.6\r\n";
    let judged = |form: &str, answer: &[u8], hung_up: bool, err: DialError| {
        assert_eq!((err.answered(), err.unanswered()), (!hung_up, hung_up), "{form} {answer:?}: a hang-up is no answer, and bytes that are no HTTP are one: {err:?}");
        match (err, hung_up) {
            (DialError::Io(text), true) => {
                assert!(!text.contains("200 OK") && !text.contains("Content-Le"), "{form} {answer:?}: the text quotes what arrived: {text}");
            }
            (DialError::Response(_), false) => {}
            (err, _) => panic!("{form} {:?}: a hang-up {hung_up}, answered {err:?}", String::from_utf8_lossy(answer)),
        }
    };
    for (answer, hung_up) in [(&b""[..], true), (&b"HTTP/1"[..], true), (cut, true), (ssh, false)] {
        let (origin, server) = hanging_up(answer);
        let err = PlainHttp::new().exchange(&origin, &Request::post("/op", b"{}".to_vec())).unwrap_err();
        server.join().unwrap();
        judged("exchange", answer, hung_up, err);
    }
    let head = RequestHead { method: Method::Get, path: "/events".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    for (answer, hung_up) in [(&b""[..], true), (cut, true), (ssh, false)] {
        let (origin, server) = hanging_up(answer);
        let err = PlainHttp::new().stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}).unwrap_err();
        server.join().unwrap();
        judged("stream", answer, hung_up, err);
    }
}

/// A streamed head that waits past its read bound is `DialError::Timeout`,
/// as a frame exchange's read is: the board took the request and sends
/// nothing (the mutant that names every failed head read a malformed
/// response tells the person a board answered that never did).
#[test]
fn a_streamed_head_that_waits_past_its_bound_is_a_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        read_request(&mut s);
        // Silent until the client gives up and closes.
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.read(&mut [0u8; 1]);
    });
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), ..PlainHttp::new() };
    let head = RequestHead { method: Method::Get, path: "/events".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    let err = dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}).unwrap_err();
    assert!(matches!(err, DialError::Timeout(_)), "{err}");
    server.join().unwrap();
}

/// The wait for a streamed head grows with what the board reads before it
/// answers, and the body's reads wait no longer for that: a board that is
/// silent past the per-call bound while it reads a file is heard, and one that
/// falls silent inside the body is given up at the per-call bound.
#[test]
fn a_streamed_head_is_waited_for_by_what_the_board_reads_first() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            read_request(&mut s);
            // Set while the client is there: macOS takes no timeout on a
            // connection that its other end has closed.
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            thread::sleep(Duration::from_millis(900));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel");
            // Silent until the client gives up and closes.
            let _ = s.read(&mut [0u8; 1]);
        }
    });
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), ..PlainHttp::new() };
    let asked = |awaited: u64| {
        let head = RequestHead { method: Method::Get, path: "/blob?i=1".into(), headers: Vec::new(), content_length: None, awaited };
        dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {})
    };
    assert!(matches!(asked(0), Err(DialError::Timeout(_))), "nothing says that the board has a file to read");
    let mut answer = asked(4 * STREAM_BYTES_PER_SECOND).expect("the head is waited for");
    let mut came = Vec::new();
    let began = std::time::Instant::now();
    answer.body.read_to_end(&mut came).expect_err("the body falls silent");
    assert!(came == b"hel" && began.elapsed() < Duration::from_secs(3), "{came:?} after {:?}", began.elapsed());
    drop(answer);
    server.join().unwrap();
}

/// A board that sends a byte of its head now and then is given up once the wait
/// for what it reads first, and a frame's deadline past it, are over; and the
/// body of an answer whose head came is under no such deadline.
#[test]
fn an_awaited_head_that_trickles_comes_to_an_end() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    thread::spawn(move || {
        for (k, conn) in listener.incoming().enumerate() {
            let mut s = conn.unwrap();
            thread::spawn(move || {
                read_request(&mut s);
                let _ = s.write_all(if k == 0 { b"HTTP/1.1 200 OK\r\n" } else { b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n" });
                while s.write_all(b"x").is_ok() {
                    thread::sleep(Duration::from_millis(100));
                }
            });
        }
    });
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), exchange_bound: Duration::from_millis(600), ..PlainHttp::new() };
    let head = RequestHead { method: Method::Get, path: "/blob?i=1".into(), headers: Vec::new(), content_length: None, awaited: 1 };
    let ask = || dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {});
    let began = std::time::Instant::now();
    assert!(matches!(ask(), Err(DialError::Timeout(_))));
    let waited = began.elapsed();
    assert!(waited >= Duration::from_millis(600) && waited < Duration::from_secs(5), "{waited:?}");
    let mut came = Vec::new();
    ask().expect("its head").body.read_to_end(&mut came).expect("its body, over two seconds");
    assert_eq!(came.len(), 20);
}

/// A server that has no exchange or no version in common is told from one that
/// refuses for another cause, by what each sends back to the client's hello.
///
/// The answers are the bytes that servers send: an alert, a `ServerHello` of
/// TLS 1.2, which names no other version, and a request to begin again by
/// X25519, which the hello did not offer.
#[cfg(feature = "tls")]
#[test]
fn a_server_without_the_exchange_is_told_from_one_that_refuses_for_another_cause() {
    let alert = |code: u8| vec![0x15, 3, 3, 0, 2, 2, code];
    let hello = |random: [u8; 32], session: &[u8], suite: [u8; 2], extensions: &[u8]| {
        let mut body = vec![3, 3];
        body.extend(random);
        body.push(session.len() as u8);
        body.extend(session);
        body.extend(suite);
        body.push(0);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut record = vec![0x16, 3, 3];
        record.extend((body.len() as u16 + 4).to_be_bytes());
        record.extend([2, 0]);
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    };
    // RFC 8446 §4.1.3: the `random` by which a hello asks to begin again.
    let again: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    ];
    type Answer = Box<dyn Fn(&[u8]) -> Vec<u8> + Send>;
    let cells: [(&str, bool, Answer); 8] = [
        ("handshake_failure", true, Box::new(move |_| alert(40))),
        ("protocol_version", true, Box::new(move |_| alert(70))),
        ("insufficient_security", true, Box::new(move |_| alert(71))),
        ("a hello of TLS 1.2", true, Box::new(move |_| hello([7; 32], &[], [0xc0, 0x2f], &[]))),
        ("X25519 asked for", true, Box::new(move |session| hello(again, session, [0x13, 0x01], &[0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 0x1d]))),
        ("internal_error", false, Box::new(move |_| alert(80))),
        ("unrecognized_name", false, Box::new(move |_| alert(112))),
        ("no TLS", false, Box::new(|_| b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())),
    ];
    for (cell, lacks_the_exchange, answer) in cells {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Origin::parse(&format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = vec![0u8; 5];
            s.read_exact(&mut got).unwrap();
            let mut rest = vec![0u8; usize::from(u16::from_be_bytes([got[3], got[4]]))];
            s.read_exact(&mut rest).unwrap();
            // The hello's session id, which a server of TLS 1.3 gives back.
            let session = &rest[39..39 + usize::from(rest[38])];
            s.write_all(&answer(session)).unwrap();
            let _ = s.read_to_end(&mut Vec::new());
        });
        let refused = PlainHttp::new().exchange(&origin, &Request::get("/health")).unwrap_err();
        server.join().unwrap();
        assert_eq!(matches!(refused, DialError::NotQuantumSafe(_)), lacks_the_exchange, "{cell}: {refused:?}");
        assert!(lacks_the_exchange || matches!(refused, DialError::Tls(_)), "{cell}: {refused:?}");
        assert!(!refused.reached(), "{cell}: {refused:?}");
    }
}

/// A host that is silent, or sends a byte now and then, before the secure
/// connection stands is given up as soon at a fetch, whatever its file's size,
/// and at an upload as at a request that is neither.
#[cfg(feature = "tls")]
#[test]
fn a_secure_connection_is_waited_for_no_longer_by_the_size_of_a_file() {
    let host = |trickles: bool| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for conn in listener.incoming() {
                thread::spawn(move || {
                    let mut s = conn.unwrap();
                    // The opening of a server's first record, of 16 KiB.
                    let _ = trickles.then(|| s.write_all(b"\x16\x03\x03\x40\x00\x02\x00\x3f\xfc"));
                    while !trickles || s.write_all(b"\x03").is_ok() {
                        thread::sleep(Duration::from_millis(50));
                    }
                });
            }
        });
        Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap()
    };
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), exchange_bound: Duration::from_millis(900), ..PlainHttp::new() };
    for (trickles, least) in [(false, 300), (true, 900)] {
        let origin = host(trickles);
        for (method, content_length, awaited) in [(Method::Get, None, 64 << 20), (Method::Get, None, 0), (Method::Patch, Some(64 << 20), 0)] {
            let head = RequestHead { method, path: "/blob".into(), headers: Vec::new(), content_length, awaited };
            let began = std::time::Instant::now();
            let fault = dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}).expect_err("no connection stands");
            let waited = began.elapsed();
            assert!(matches!(fault, DialError::Connect(_)), "{fault:?}");
            assert!(waited >= Duration::from_millis(least) && waited < Duration::from_millis(least + 2_000), "{method:?} of {content_length:?}, {awaited}: {waited:?}");
        }
    }
}

/// Checks that a silent board's frame exchange ends at its per-call bound.
///
/// The board takes the request and sends nothing, the per-call bound 300 ms
/// and the exchange's deadline the pinned one: the dial is `Timeout`, a
/// request the board never answered, inside five seconds (the mutant that
/// arms the read with the exchange's whole deadline waits 42.25 s on every
/// board that stopped answering).
#[test]
fn a_frame_exchange_whose_board_says_nothing_is_a_timeout_at_its_per_call_bound() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        read_request(&mut s);
        // Silent until the client gives up and closes.
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = s.read(&mut [0u8; 1]);
    });
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), ..PlainHttp::new() };
    let began = std::time::Instant::now();
    let err = dialer.exchange(&origin, &Request::post("/op", b"{}".to_vec())).unwrap_err();
    let waited = began.elapsed();
    assert!(matches!(err, DialError::Timeout(_)) && err.unanswered(), "{err:?}");
    assert!(waited < Duration::from_secs(5), "answered after {waited:?}");
    server.join().unwrap();
}

/// Checks that each dial error is an answer, a request unanswered, or neither.
///
/// One cell per variant: an answer the dial could not read — bytes that are
/// no HTTP, an answer past the cap — is an answer; a request the board never
/// answered is unanswered; and a request refused before any connection
/// opened is neither, having reached no board (`client.md` §7; the mutant
/// that reads a timeout or a hang-up as an answer walks the shell's resend on
/// into a board that is not there, the one that reads a garbled answer as
/// none ends it on a board that answered, and the one that reads a request
/// it never made as unanswered holds for ever a burst no probe can send).
///
/// And each says whether the board may have taken the request: every one but
/// those that end before a byte of it was written, by which a write that never
/// left this machine is told from one whose answer was lost.
#[test]
fn every_dial_error_is_an_answer_a_request_unanswered_or_neither() {
    let cells = [
        (DialError::NotHeld("https".into()), false, false, false),
        (DialError::Resolve("x".into()), false, true, false),
        (DialError::Connect("x".into()), false, true, false),
        (DialError::Timeout("x".into()), false, true, true),
        (DialError::Io("x".into()), false, true, true),
        (DialError::Response("x".into()), true, false, true),
        (DialError::Truncated { declared: 5, got: 2 }, false, true, true),
        (DialError::TooLarge { cap: 1 }, true, false, true),
        (DialError::Tls("x".into()), false, true, false),
        (DialError::NotQuantumSafe("x".into()), false, true, false),
        (DialError::Request("x".into()), false, false, false),
    ];
    for (err, answered, unanswered, reached) in cells {
        assert_eq!((err.answered(), err.unanswered(), err.reached()), (answered, unanswered, reached), "{err:?}");
    }
}

/// A connection attempt past its bound is a connection never made,
/// `DialError::Connect`, in both forms of the dial, as a refused one is: no
/// byte of the request was written, so a caller holding a write holds it
/// unsent (client.md §3c.2, §3c.4). The listener never accepts and the
/// connect bound is a nanosecond, so a connect the kernel leaves in progress
/// runs past it — every one on a clock that ticks in nanoseconds, a share of
/// them on a coarser one; a connect that beats it is answered by no one and
/// times out on its read, the phase after (the mutant that names a connect
/// past its bound a timeout tells the shell an answer was lost for a write
/// that never left this machine).
#[test]
fn a_connect_past_its_bound_is_a_connection_never_made() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
    let dialer = PlainHttp { connect_timeout: Duration::from_nanos(1), io_timeout: Duration::from_millis(50), ..PlainHttp::new() };
    let head = RequestHead { method: Method::Get, path: "/events".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    let mut past_the_bound = 0;
    for n in 0..32 {
        let err = if n % 2 == 0 {
            dialer.exchange(&origin, &Request::post("/op", b"{}".to_vec())).unwrap_err()
        } else {
            dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}).unwrap_err()
        };
        let text = err.to_string();
        if text.contains(": connect: ") {
            assert!(text.contains("timed out"), "dial {n}: a connect that did not run past its bound: {err:?}");
            assert!(matches!(err, DialError::Connect(_)), "dial {n}: a connect past its bound: {err:?}");
            past_the_bound += 1;
        } else {
            assert!(matches!(err, DialError::Timeout(_)), "dial {n}: a connection made, unanswered: {err:?}");
        }
    }
    assert!(past_the_bound > 0, "no dial's connect ran past its bound");
    drop(listener);
}

/// The pinned bounds are `new`'s, and a dialer under its own keeps its own.
///
/// `new`'s four figures are spelled out, so a dialer built under other
/// bounds beside it moves none of them; and a dialer under its caller's
/// bounds holds that per-call bound and that cap, the connect bound as
/// pinned, and a deadline made from its two by the one rule — here a minute
/// and a feed page's cap, 60 s and the 8.015 s the cap takes at the streamed
/// form's rate.
#[cfg(feature = "acting")]
#[test]
fn the_pinned_bounds_are_news_and_a_dialer_under_its_own_bounds_keeps_them() {
    let figures = |d: &PlainHttp| (d.connect_timeout, d.io_timeout, d.exchange_bound, d.answer_cap);
    let pinned = (Duration::from_secs(5), Duration::from_secs(10), Duration::from_millis(42_250), 8 * 1024 * 1024 + 64 * 1024);
    assert_eq!(figures(&PlainHttp::new()), pinned);
    assert_eq!((CONNECT_TIMEOUT, IO_TIMEOUT, EXCHANGE_BOUND, MAX_ANSWER_BYTES), pinned);
    let own = PlainHttp::bounded(Duration::from_secs(60), 2 * 1024 * 1024 + 4 * 1024);
    assert_eq!(figures(&own), (Duration::from_secs(5), Duration::from_secs(60), Duration::from_millis(68_015), 2 * 1024 * 1024 + 4 * 1024));
    assert_eq!(figures(&PlainHttp::new()), pinned, "a dialer built beside it moved none of them");
}

/// A dialer under its own bounds reads to its own cap and waits its own bound.
///
/// The cap counts the bytes on the wire, head and body: an answer of exactly
/// the cap is read whole and one a byte past it is `TooLarge` at that cap,
/// while `new`'s dialer reads either. And the per-call bound is the read's:
/// a board that answers after 600 ms is a `Timeout` to a dialer bounded at
/// 300 ms and an answer to one bounded at five seconds (the mutant that
/// reads under the pinned cap sizes a mirror's memory by a frame's, and the
/// one that waits the pinned bound gives up on a feed page a large board
/// takes longer to make).
#[cfg(feature = "acting")]
#[test]
fn a_dialer_under_its_own_bounds_reads_to_its_cap_and_waits_its_bound() {
    let answer: &'static [u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let whole = Ok((200, b"{}".to_vec()));
    let dial = |dialer: PlainHttp, wait: Duration| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Origin::parse(&format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_request(&mut s);
            thread::sleep(wait);
            // A dialer past its bound has hung up on the answer.
            let _ = s.write_all(answer);
        });
        let got = dialer.exchange(&origin, &Request::get("/changes?since=0")).map(|resp| (resp.status, resp.body));
        server.join().unwrap();
        got
    };
    let at = |cap: usize| PlainHttp::bounded(IO_TIMEOUT, cap);
    assert_eq!(dial(at(answer.len()), Duration::ZERO), whole, "an answer of the cap, to the byte");
    assert_eq!(dial(at(answer.len() - 1), Duration::ZERO), Err(DialError::TooLarge { cap: answer.len() - 1 }), "a byte past the cap");
    assert_eq!(dial(PlainHttp::new(), Duration::ZERO), whole, "the pinned cap reads it");
    let bounded_at = |bound: Duration| PlainHttp::bounded(bound, MAX_ANSWER_BYTES);
    let slow = Duration::from_millis(600);
    assert!(matches!(dial(bounded_at(Duration::from_millis(300)), slow), Err(DialError::Timeout(_))), "an answer past the bound");
    assert_eq!(dial(bounded_at(Duration::from_secs(5)), slow), whole, "an answer inside the bound");
}

/// A test root that is no certificate is refused, and one dialer's is its own.
///
/// The seam hands a dialer one root: bytes that are no certificate make no
/// dialer, and a dialer that was handed none is `new`'s, trusting the
/// platform's store alone.
#[cfg(all(feature = "tls", feature = "test-hooks"))]
#[test]
fn a_test_root_that_is_no_certificate_makes_no_dialer() {
    let refused = PlainHttp::new().trusting_test_root(b"no certificate").unwrap_err();
    assert!(matches!(refused, DialError::Tls(_)), "{refused:?}");
    assert_eq!(PlainHttp::new().test_root, None, "no dialer holds a root it was not handed");
}

/// The request target and the headers are written as given, so a line
/// break in either — the bytes that would end the request line or a header
/// and write one of their own choosing — is refused before any connection
/// opens, in both forms of the dial; nothing reaches the listener.
#[test]
fn a_target_or_header_that_would_end_its_line_is_refused_before_any_connection() {
    let listening = TcpListener::bind("127.0.0.1:0").unwrap();
    listening.set_nonblocking(true).unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", listening.local_addr().unwrap().port())).unwrap();
    let refused = |r: Result<Response, DialError>| matches!(r, Err(DialError::Request(_)));
    // Short bounds, so a request that did reach the listener would fail
    // fast — unanswered — rather than wait out the pinned ones.
    let dialer = PlainHttp { io_timeout: Duration::from_millis(300), exchange_bound: Duration::from_millis(300), ..PlainHttp::new() };
    assert!(refused(dialer.exchange(&origin, &Request::get("/health\r\nInjected: yes"))));
    assert!(refused(dialer.exchange(&origin, &Request::get("/a b"))));
    assert!(refused(dialer.exchange(&origin, &Request::get("/health").header("Skepd-Session", "abc\r\nInjected: yes"))));
    assert!(refused(dialer.exchange(&origin, &Request::get("/health").header("Bad Name", "v"))));
    assert!(refused(dialer.exchange(&origin, &Request::get("/health").header("", "v"))));
    let head = RequestHead { method: Method::Get, path: "/events\n".into(), headers: Vec::new(), content_length: None, awaited: 0 };
    assert!(matches!(dialer.stream(&origin, &head, &mut io::empty(), &mut |_: &Headers| {}), Err(DialError::Request(_))));
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    while std::time::Instant::now() < deadline {
        match listening.accept() {
            Ok((_, peer)) => panic!("a connection from {peer} reached the listener"),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("accept: {e}"),
        }
    }
}
