use super::*;

/// A program with no help, for the codes alone.
const PROGRAM: &str = "skep";

/// Every stop answers §2.3's code from the one renderer: a usage refusal
/// 2, a halt the code its family carries, a store refusal faced as a
/// halt, and a DATA write stdout refused a halt, 3.
#[test]
fn every_stop_finishes_with_its_exit_code() {
    let ends = |outcome| finish(PROGRAM, None, outcome, &Sent::default());
    assert_eq!(ends(Ok(())), 0);
    assert_eq!(ends(Err(Usage("a command is required".into()).into())), 2);
    assert_eq!(ends(Err(Stop::NotKnown("an act with no answer".into()))), 3);
    for code in [1, 3, 4] {
        assert_eq!(ends(Err(Stop::Ended { said: "an act on a tree".into(), code })), code);
    }
    assert_eq!(ends(Err(Halt::face("state", "cause", "act").into())), 3);
    let refused = skep_client::Refused {
        status: 200,
        code: "credential_refused".into(),
        detail: None,
        op: None,
        body: serde_json::Value::Null,
    };
    assert_eq!(ends(Err(Halt::Refused(refused).into())), 1);
    assert_eq!(
        ends(Err(Halt::Dial(skep_client::DialError::Connect("refused".into())).into())),
        4
    );
    assert_eq!(ends(Err(StoreError::NotFound { select: "zz".into() }.into())), 3);
    assert_eq!(ends(Err(data_refused(io::ErrorKind::BrokenPipe.into()).into())), 3);
}

/// Once the board has something of a run, or may have, no stop ends it as if it had
/// nothing: what stands is said, and a face's own step is told from the run.
#[test]
fn a_stop_behind_a_write_ends_three_and_says_what_stands() {
    use skep_client::dial::{Dialer, Headers, Request, RequestHead, Response, StreamedResponse};
    use skep_client::Origin;
    struct Answers(&'static str);
    impl Dialer for Answers {
        fn exchange(&self, _: &Origin, _: &Request) -> Result<Response, DialError> {
            if self.0.is_empty() { Err(DialError::Io("cut".into())) } else { Ok(Response { status: 200, headers: Headers(Vec::new()), body: self.0.as_bytes().to_vec() }) }
        }
        fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            unreachable!("no file is sent")
        }
    }
    let after = |answer: &'static str| {
        let sent = Arc::new(Sent::default());
        let request = Request::post("/op", br#"{"op":"create_new_document","account":"1.0.1","id":"a"}"#.to_vec());
        let _ = sent.watches(Answers(answer)).exchange(&Origin::parse("http://127.0.0.1:1").unwrap(), &request);
        sent
    };
    let refused = || Stop::Halt(Halt::Refused(skep_client::Refused { status: 200, code: "not_owner".into(), detail: None, op: None, body: serde_json::Value::Null }));
    let lost = || Stop::Halt(Halt::Dial(DialError::Connect("refused".into())));
    let too_old = || Stop::Halt(Halt::Dial(DialError::NotQuantumSafe("refused".into())));
    let told = |stop: Stop, sent: &Sent| {
        let End { said, code, outcome } = end_of(stop, sent);
        (code, outcome, said)
    };
    let nothing = Sent::default();
    assert_eq!((told(refused(), &nothing).0, told(refused(), &nothing).1), (1, "refused"));
    assert_eq!((told(lost(), &nothing).0, told(lost(), &nothing).1), (4, "stopped"));
    let (code, outcome, said) = told(too_old(), &nothing);
    assert!((code, outcome) == (4, "stopped") && said.contains("act: nothing was sent"), "{said}");
    let stands = after(r#"{"resp":"ack_addr","addr":"1.0.1.0.64","at":7}"#);
    let in_doubt = after("");
    for stop in [refused, lost, too_old] {
        let (code, outcome, said) = told(stop(), &stands);
        assert_eq!((code, outcome), (3, "stopped"), "{said}");
        assert!(said.contains("standing: a private draft, 1.0.1.0.64, at position 7") && !said.contains("nothing was sent"), "{said}");
        let (code, outcome, said) = told(stop(), &in_doubt);
        assert_eq!((code, outcome), (3, "unknown"), "{said}");
        assert!(said.contains("so it may stand: a private draft, of 1.0.1") && said.contains("no proof"), "{said}");
    }
    assert!(told(too_old(), &stands).2.contains("cannot make a quantum-safe connection"));
    let face = Halt::face("a state", "a cause", "an act; nothing was written");
    assert!(told(face.clone().into(), &nothing).2.contains("nothing was written"));
    assert!(!told(face.into(), &stands).2.contains("nothing was written"));
    let halted = Stop::Halt(Halt::Refused(skep_client::Refused { status: 200, code: "poisoned".into(), detail: None, op: None, body: serde_json::Value::Null }));
    assert_eq!((told(halted, &nothing).0, told(Stop::NotKnown("x".into()), &nothing).1), (3, "unknown"));
}

/// Every transport halt carries an act, by where its exchange broke —
/// nothing sent before the request was written, the read-back after it,
/// the opening daemon and this client's bounds at a timeout — and a
/// retry-class refusal the retry; `index_failed`'s 503, a `rejected`
/// document and a face carry none beside their own.
#[test]
fn a_transport_halt_and_a_busy_board_name_their_act() {
    let act =
        |d: DialError| act_beside(&Halt::Dial(d)).expect("every transport halt carries an act");
    let quantum = act(DialError::NotQuantumSafe("refused".into()));
    assert!(
        quantum.starts_with("nothing was sent") && quantum.contains("no flag, variable or setting goes round this") && quantum.contains("names no `curves` and no `protocols`"),
        "{quantum}"
    );
    for unsent in [DialError::Connect("refused".into()), DialError::Resolve("no addresses".into())]
    {
        let a = act(unsent);
        assert!(
            a.starts_with("nothing was sent") && a.contains("or SKEP_BOARD where no flag is given"),
            "{a}"
        );
    }
    for broke in [
        DialError::Io("read".into()),
        DialError::Truncated { declared: 9, got: 3 },
        DialError::Tls("record".into()),
        DialError::Response("not http".into()),
        DialError::TooLarge { cap: 9 },
    ] {
        let a = act(broke);
        assert!(a.contains("read back"), "{a}");
    }
    let a = act(DialError::Timeout("read".into()));
    assert!(
        a.contains("still opening its journal")
            && a.contains("answers nothing until it serves")
            && a.contains(&format!(
                "{} s for a connection and {} s on a read",
                CONNECT_TIMEOUT.as_secs(),
                IO_TIMEOUT.as_secs()
            ))
            && a.contains("reading back first"),
        "{a}"
    );
    assert!(act(DialError::NotHeld("https".into())).contains("`tls`"));
    assert!(act(DialError::Request("target".into())).starts_with("nothing was sent"));
    let refused = |status: u16, code: &str| {
        Halt::Refused(skep_client::Refused {
            status,
            code: code.into(),
            detail: None,
            op: None,
            body: serde_json::Value::Null,
        })
    };
    for busy in ["write_busy", "scan_busy", "history_busy", "feed_rebuilding"] {
        assert!(
            act_beside(&refused(503, busy))
                .is_some_and(|a| a.contains("took nothing of this request")),
            "{busy}"
        );
    }
    assert_eq!(act_beside(&refused(503, "index_failed")), None, "the one 503 no retry clears");
    assert_eq!(act_beside(&refused(200, "credential_refused")), None);
    assert_eq!(act_beside(&Halt::face("state", "cause", "act")), None, "a face names its own act");
}

/// A write refused for the board's own state names the act that clears
/// it: `poisoned` the restart, room BEFORE it where the volume is full;
/// `durability` the room alone, no restart owed — each a rejected
/// document's code (HTTP 200), and no other code at 200 an act.
#[test]
fn a_halted_board_and_a_full_volume_name_their_act() {
    let rejected = |code: &str| {
        Halt::Refused(skep_client::Refused {
            status: 200,
            code: code.into(),
            detail: None,
            op: Some("delegate".into()),
            body: serde_json::Value::Null,
        })
    };
    let poisoned = act_beside(&rejected("poisoned")).expect("poisoned names its act");
    assert!(
        poisoned.contains("until its daemon restarts")
            && poisoned.contains("make room BEFORE the restart")
            && poisoned.contains("a daemon restarted at a full volume does not open, and a board that served reads is then down"),
        "{poisoned}"
    );
    let durability = act_beside(&rejected("durability")).expect("durability names its act");
    assert!(
        durability.starts_with("the write did nothing")
            && durability.contains("no restart owed")
            && durability.contains("never by deleting, moving or truncating a file"),
        "{durability}"
    );
    assert_eq!(act_beside(&rejected("credential_refused")), None);
    assert_eq!(act_beside(&rejected("not_owner")), None);
}

/// A DATA line carries no control a board chose: each C0 control — a
/// clipboard write's escape and bell, a carriage return, the line break
/// that would forge a second line — shown as its code point; and a
/// canonical record whose label holds a tab, DEL and a bidi control
/// passes byte for byte, its encoder having escaped the tab and left the
/// other two standing (AUTH-2.130 clause 3).
#[test]
fn a_data_line_renders_every_c0_control_and_passes_a_record_whole() {
    assert_eq!(
        c0_inert("claimed by 1.0.1\x1b]52;c;cHduZWQ=\x07\r\naccount 1.0.9"),
        "claimed by 1.0.1<U+001B>]52;c;cHduZWQ=<U+0007><U+000D><U+000A>account 1.0.9"
    );
    let key =
        skep_client::sheet::KeyFile::new(skep_client::sheet::Seed::new([7; 32]), false, None, None)
            .public;
    let record = skep_identity::encode_enroll(&[skep_identity::Enrollment::new(
        key,
        false,
        Some("a\tb\u{7f}c\u{202e}d".into()),
    )
    .unwrap()]);
    assert!(
        record.contains('\u{7f}') && record.contains('\u{202e}') && !record.contains('\t'),
        "{record}"
    );
    assert!(matches!(c0_inert(&record), Cow::Borrowed(text) if text == record));
}

/// A third party's text a line echoes is clipped to [`CLIPPED_CHARS`]
/// characters — counted in chars, so a cut never splits one — an
/// ellipsis marking the cut; text at or under the bound stands whole.
#[test]
fn a_third_partys_text_is_clipped_to_its_bound_in_chars() {
    assert_eq!(clipped("1.0.1"), "1.0.1");
    let at = "é".repeat(CLIPPED_CHARS);
    assert_eq!(clipped(&at), at, "at the bound, whole");
    assert_eq!(clipped(&format!("{at}é")), format!("{at}…"), "past it, cut at a character");
    assert_eq!(clipped(&"a".repeat(100_000)).chars().count(), CLIPPED_CHARS + 1);
}

/// A key is named by its fingerprint and its label, `(none)` where it has
/// none, the label rendered inert.
#[test]
fn a_key_is_named_by_its_fingerprint_and_its_label() {
    let file = |label: Option<&str>| {
        let file = skep_client::sheet::KeyFile::new(
            skep_client::sheet::Seed::new([7; 32]),
            false,
            label.map(|l| skep_client::sheet::Label::new(l).unwrap()),
            None,
        );
        KeyFacts {
            fingerprint: file.fingerprint,
            public: file.public.clone(),
            anchor: false,
            label: label.map(str::to_string),
            path: "/s/keys/k.key".into(),
        }
    };
    let phone = file(Some("phone\u{202e}"));
    assert_eq!(key_named(&phone), format!("{} (label phone<U+202E>)", phone.fingerprint));
    let bare = file(None);
    assert_eq!(key_named(&bare), format!("{} (label (none))", bare.fingerprint));
}
