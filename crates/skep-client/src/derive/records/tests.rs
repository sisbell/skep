use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::json;
use skep_identity::{canonical_record, SIG_ALGS};
use skep_signature::HybridSigner;

use super::*;
use crate::board::fake::{self, Fake};

const LINK: &str = "1.0.1.0.1.0.2.7";

/// A board's history over the committed positions `committed`, the
/// genesis at 0 beside them, its retention floor at `floor`, a link
/// committed at `p`: `/op-at` answers as the wire does — `410
/// history_reclaimed` below the floor, `400 not_a_position` naming the
/// nearest position under a gap, and otherwise the discovery, holding
/// the link from `p` on.
fn history(committed: Vec<u64>, floor: Option<u64>, p: u64) -> Arc<Fake> {
    Fake::new(move |req| {
        assert_eq!(req.path, "/op-at", "the bisection reads history alone");
        let at = serde_json::from_slice::<Value>(&req.body).unwrap()["at"].as_u64().unwrap();
        if floor.is_some_and(|f| at < f) {
            return fake::json(410, json!({"error": "history_reclaimed", "floor": floor}));
        }
        if at == 0 || committed.contains(&at) {
            let addrs: Vec<&str> = if at >= p { vec![LINK] } else { Vec::new() };
            return fake::json(200, json!({"addrs": addrs, "as_of": at, "resp": "addrs"}));
        }
        let nearest = committed.iter().copied().filter(|c| *c <= at).max().unwrap_or(0);
        fake::json(400, json!({"error": "not_a_position", "nearest": nearest}))
    })
}

/// THE BISECTION (AUTH-5.68) as a law over generated histories — every
/// gapless history to 20 positions and two with gaps, every position the
/// link commits at, every retention floor or none: the answer is the
/// LEAST position at which the discovery returns the link where that lies
/// above the floor, and NONE where it lies at or below it — an answer,
/// never an exit, and no position asserted (§9 item 50) — in at most
/// 2·⌈log₂ head⌉ + 3 reads.
#[test]
fn the_bisection_finds_the_least_position_and_asserts_none_below_the_floor() {
    let mut histories: Vec<Vec<u64>> = (1..=20).map(|head| (1..=head).collect()).collect();
    histories.push(vec![1, 4, 5, 9, 12]);
    histories.push(vec![2, 3, 7, 8, 15, 16]);
    let frame = frames::find_links_ftt(T_ENROLL, "1.0.1");
    let mut cases = 0;
    for committed in histories {
        let head = *committed.last().unwrap();
        let bound = 2 * u64::from(head.next_power_of_two().trailing_zeros()) + 3;
        for &p in &committed {
            for floor in std::iter::once(None).chain(committed.iter().copied().map(Some)) {
                let fake = history(committed.clone(), floor, p);
                let found = position_of(&fake::board(&fake), &frame, LINK, head).expect("an answer, never an exit");
                let expected = match floor {
                    Some(f) if p <= f => (None, Some(f)),
                    _ => (Some(p), floor),
                };
                assert_eq!(found, expected, "{committed:?}, the link at {p}, the floor at {floor:?}");
                let reads = fake.sent.lock().unwrap().len() as u64;
                assert!(reads <= bound, "{reads} reads past {bound}: {committed:?}, the link at {p}, the floor at {floor:?}");
                cases += 1;
            }
        }
    }
    assert!(cases > 3000, "the family holds {cases} cases");
}

/// Below the retention floor neither a record's position nor its hand is
/// derivable, and the read ASSERTS NEITHER (§9 item 50), reading neither
/// the feed nor the set to try: an unsigned record read position-free,
/// and a signed one whose base is unreadable and which no key of this
/// store verifies, each answer `Unreadable`.
#[test]
fn below_the_floor_no_hand_is_asserted_and_no_read_is_made() {
    let board = fake::board(&Fake::unread());
    let key = |b: u8| HybridSigner::public_key(&crate::sign::signer_from_seed(&[b; 32])).clone();
    let own = [(Fingerprint::of(&key(4)), key(4))];
    let term = Some(BoardTerm { log_position: 12, chain: [7; 32] });
    let unsigned = enrollment("1.0.1.0.1.0.2.1", vec![Enrollment::new(key(1), true, Some("paper".into())).unwrap()]);
    let mut signed = enrollment("1.0.1.0.1.0.2.2", vec![Enrollment::new(key(2), false, Some("phone".into())).unwrap()]);
    // A hybrid blob of a row's width, which no key of this store verifies.
    signed.sig = Some("ab".repeat(SIG_ALGS[0].sig_len()));
    for record in [unsigned, signed] {
        let hand = hand_of(&board, &record, term, &own, None).expect("no read, so no fault");
        assert!(matches!(hand, Hand::Unreadable(_)), "{}: {hand:?}", record.link);
    }
}

/// A `sig` of no row's width — the classical 64 bytes, here — is no hybrid
/// blob (skep-identity's `HybridBlob::parse_hex`), so no key could verify
/// it: its hand is `NoKeyVerifies`, answered before the set as of its base
/// is read, where a blob of a row's width would read that set to try.
#[test]
fn a_sig_of_no_rows_width_is_verified_by_no_key_and_reads_nothing() {
    let board = fake::board(&Fake::unread());
    let key = |b: u8| HybridSigner::public_key(&crate::sign::signer_from_seed(&[b; 32])).clone();
    let own = [(Fingerprint::of(&key(4)), key(4))];
    let term = Some(BoardTerm { log_position: 12, chain: [7; 32] });
    let mut classical = enrollment("1.0.1.0.1.0.2.2", vec![Enrollment::new(key(2), false, None).unwrap()]);
    classical.sig = Some("ab".repeat(64));
    let hand = hand_of(&board, &classical, term, &own, Some(19)).expect("no read, so no fault");
    assert_eq!(hand, Hand::NoKeyVerifies);
}

#[test]
fn addresses_order_by_component() {
    let mut v = vec!["1.0.1.0.1.0.2.10".to_string(), "1.0.1.0.1.0.2.2".to_string()];
    v.sort_by_cached_key(|a| components(a));
    assert_eq!(v, ["1.0.1.0.1.0.2.2", "1.0.1.0.1.0.2.10"]);
}

/// An enrollment record of `entries` at `link`.
fn enrollment(link: &str, entries: Vec<Enrollment>) -> Record {
    let sigless = canonical_record(&entries, None);
    Record {
        kind: Kind::Enroll,
        link: link.into(),
        home: "1.0.1.0.1".into(),
        home_account: "1.0.1".into(),
        subject: "1.0.1".into(),
        atom: format!("{link}.1"),
        bytes: sigless.clone().into_bytes(),
        sigless,
        sig: None,
        enrolled: entries,
        retired: Vec::new(),
        position: None,
        base: None,
        hand: Hand::Bare,
        anchor_grade: false,
    }
}

/// AUTH-5.69 — a key's label is the one on the record that FIRST enrolled
/// it, and `None` — never an empty string — where that record carried
/// none, whatever a later record names it.
#[test]
fn a_label_is_the_first_enrolling_records_and_none_where_it_carried_none() {
    let key = |b: u8| HybridSigner::public_key(&crate::sign::signer_from_seed(&[b; 32])).clone();
    let (labelled, bare) = (key(1), key(2));
    let records = Records {
        account: "1.0.1".into(),
        records: vec![
            enrollment("1.0.1.0.1.0.2.1", vec![Enrollment::new(labelled.clone(), true, Some("paper".into())).unwrap(), Enrollment::new(bare.clone(), false, None).unwrap()]),
            enrollment("1.0.1.0.1.0.2.2", vec![Enrollment::new(bare.clone(), false, Some("named later".into())).unwrap()]),
        ],
        head: 9,
        floor: None,
        claim_entry: None,
        claimed: false,
    };
    assert_eq!(records.label_of(&Fingerprint::of(&labelled)).as_deref(), Some("paper"));
    assert_eq!(records.enrollment_of(&Fingerprint::of(&bare)).map(|r| r.link.as_str()), Some("1.0.1.0.1.0.2.1"), "the record that FIRST enrolled it");
    assert!(records.enrollment_of(&Fingerprint::of(&key(3))).is_none());
    assert_eq!(records.label_of(&Fingerprint::of(&bare)), None);
    assert_eq!(records.label_of_hand(&Hand::Key(Fingerprint::of(&bare))), None);
    assert_eq!(records.label_of(&Fingerprint::of(&key(3))), None, "a key no record enrolled");
}

/// THE BISECTION's bound holds whatever the board answers: a board that
/// names the head as `nearest` at every position below it — a `nearest`
/// above the position asked, which the wire never answers — is bisected
/// all the same, its `nearest` taken only within the half asked, in the
/// law's 2·⌈log₂ head⌉ + 3 reads; the fake refuses to answer past 200.
#[test]
fn a_board_whose_nearest_does_not_descend_is_bisected_in_its_bound() {
    const HEAD: u64 = 1000;
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let fake = Fake::new(move |req| {
        assert!(asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 200, "the bisection spun past 200 reads");
        let at = serde_json::from_slice::<Value>(&req.body).unwrap()["at"].as_u64().unwrap();
        if at == HEAD {
            return fake::json(200, json!({"addrs": [LINK], "as_of": at, "resp": "addrs"}));
        }
        fake::json(400, json!({"error": "not_a_position", "nearest": HEAD}))
    });
    let frame = frames::find_links_ftt(T_ENROLL, "1.0.1");
    assert_eq!(position_of(&fake::board(&fake), &frame, LINK, HEAD).expect("an answer"), (Some(HEAD), None));
    let bound = 2 * u64::from(HEAD.next_power_of_two().trailing_zeros()) + 3;
    assert!(fake.sent.lock().unwrap().len() as u64 <= bound, "{} reads past {bound}", fake.sent.lock().unwrap().len());
}

/// The head's probe takes a `nearest` only at or below the head it asked of:
/// a board answering the head with a `nearest` past it — which the wire never
/// answers — leaves the link at no position this read asserts, and the
/// positions above the head are never bisected.
#[test]
fn a_nearest_past_the_head_asked_asserts_no_position() {
    const HEAD: u64 = 1000;
    let fake = Fake::new(|req| {
        let at = serde_json::from_slice::<Value>(&req.body).unwrap()["at"].as_u64().unwrap();
        match at {
            HEAD => fake::json(400, json!({"error": "not_a_position", "nearest": 5000})),
            at if at >= 2000 => fake::json(200, json!({"addrs": [LINK], "as_of": at, "resp": "addrs"})),
            _ => fake::json(200, json!({"addrs": [], "as_of": at, "resp": "addrs"})),
        }
    });
    let frame = frames::find_links_ftt(T_ENROLL, "1.0.1");
    assert_eq!(position_of(&fake::board(&fake), &frame, LINK, HEAD).expect("an answer"), (None, None));
    assert_eq!(fake.log(), ["POST /op-at find_links_ftt", "POST /op-at find_links_ftt"], "the lowest position's probe and the head's");
}

/// A probe whose discovery does not read says nothing of where the link is.
///
/// At one position of the range the list holds an entry that is no address,
/// is no list, or the board refuses the discovery: read as a list without the
/// link, the bisection would go on past it and answer a later position than
/// the record's, so it halts there (SP-14). The same range, each list whole,
/// is bisected to the link.
#[test]
fn a_probe_over_a_list_that_does_not_read_is_never_the_links_absence() {
    let found = |unread: Option<(u64, Value)>| {
        let fake = Fake::new(move |req| {
            let at = serde_json::from_slice::<Value>(&req.body).unwrap()["at"].as_u64().unwrap();
            match &unread {
                Some((k, answer)) if *k == at => fake::json(200, answer.clone()),
                _ => fake::json(200, json!({"addrs": if at >= 5 { vec![LINK] } else { Vec::new() }, "as_of": at, "resp": "addrs"})),
            }
        });
        position_of(&fake::board(&fake), &frames::find_links_ftt(T_ENROLL, "1.0.1"), LINK, 16)
    };
    assert_eq!(found(None), Ok((Some(5), None)), "the premise: every position's list reads");
    // The bisection of 1 to 16 asks 0, 16, 8, 4, 6 and 5.
    for at in [0, 16, 8, 6] {
        for (answer, code) in [
            (json!({"addrs": [LINK, 7], "as_of": at, "resp": "addrs"}), 4),
            (json!({"addrs": null, "as_of": at, "resp": "addrs"}), 4),
            (json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": "find_links_ftt"}), 1),
        ] {
            assert_eq!(found(Some((at, answer.clone()))).expect_err("no position").exit_code(), code, "at {at}: {answer}");
        }
    }
}

/// A retention floor at the top of the range — past the head the board
/// answered for — leaves no position to bisect: the read answers none below
/// the floor and overflows nothing.
#[test]
fn a_floor_at_the_top_of_the_range_overflows_nothing() {
    let fake = Fake::new(|req| {
        let at = serde_json::from_slice::<Value>(&req.body).unwrap()["at"].as_u64().unwrap();
        match at {
            0 => fake::json(410, json!({"error": "history_reclaimed", "floor": u64::MAX})),
            u64::MAX => fake::json(200, json!({"addrs": [], "as_of": at, "resp": "addrs"})),
            _ => fake::json(200, json!({"addrs": [LINK], "as_of": at, "resp": "addrs"})),
        }
    });
    let frame = frames::find_links_ftt(T_ENROLL, "1.0.1");
    assert_eq!(position_of(&fake::board(&fake), &frame, LINK, 20).expect("an answer"), (None, Some(u64::MAX)));
}

/// The set as of a base is read upward from ω's prefix only where that
/// prefix lies within the namespace's depth: a deeper one is unreadable,
/// with no read made.
#[test]
fn a_home_account_deeper_than_the_namespace_reads_no_set() {
    let deep = format!("1.0.1{}", ".1".repeat(crate::address::MAX_PRINCIPAL_COMPONENTS));
    assert_eq!(set_opening_at(&fake::board(&Fake::unread()), &deep, 9).expect("no read, so no fault"), None);
}

/// A home in more ispans than one answer carries is inverted whole: 5,000
/// ispans read in two frames as a guest, every ispan at its own ordinal (the
/// mutant that takes the first page for the image answers no map, and the
/// home's records read as unreadable).
#[test]
fn a_long_homes_inversion_is_read_whole_in_pages() {
    let home = Arc::new(answers::paging::Paged::of("1.0.1.0.1", 5_000));
    let serving = home.clone();
    let fake = Fake::new(move |req| {
        let f = fake::frame(req);
        match f["op"].as_str().unwrap_or("?") {
            "retrieve_doc_v_span_set" => fake::json(200, json!({"as_of": 9, "resp": "span_set", "set": [{"start": "1.1", "width": "0.5000"}]})),
            "image" => fake::json(200, serving.answer(&f, None)),
            other => panic!("the inversion sends no `{other}`"),
        }
    });
    let ispans = inversion(&fake::board(&fake), "1.0.1.0.1").expect("the inversion");
    assert_eq!(ispans.len(), 5_000);
    assert_eq!(answers::ordinal_of(&ispans, &home.ispans[4_499].0), Some(4_500), "an atom on the second page, at its own ordinal");
    assert_eq!(fake.log(), ["POST /op retrieve_doc_v_span_set", "POST /op image", "POST /op image"]);
}

/// The home the records of [`Account`]'s board lie in.
const HOME: &str = "1.0.1.0.1";

/// A claimed board holding the credential records of the account `1.0.1`.
///
/// Its records are enrollments of one key each, homed in `1.0.1.0.1`, the
/// k-th at the link `…0.2.k` over the atom `…0.1.k`, minted at `minted[k - 1]`;
/// the claim is minted at 3. Its history answers every position up to `head`.
#[derive(Clone, Default)]
struct Account {
    minted: Vec<u64>,
    head: u64,
    /// What `read_link` answers of a link in place of what it holds.
    links: Vec<(String, Value)>,
    /// The links the board refuses the read of, and by what code.
    refused: Vec<(String, &'static str)>,
    /// What `follow_link` answers of a link's `to`.
    to_alone: Vec<(String, Value)>,
    /// The links a search answers beside the records' own, each by the type
    /// searched for.
    beside: Vec<(&'static str, String)>,
    /// What `retrieve_v` answers of the k-th record's atom, in place of its
    /// bytes.
    values: Vec<(usize, Value)>,
    /// What `retrieve_doc_v_span_set` answers of the home, in place of its
    /// length.
    extent: Option<Value>,
}

impl Account {
    fn link(k: usize) -> String {
        format!("{HOME}.0.2.{k}")
    }

    fn atom(k: usize) -> String {
        format!("{HOME}.0.1.{k}")
    }

    /// The board, its records' links as `self` says.
    fn board(self) -> Arc<Fake> {
        Fake::new(self.answers())
    }

    /// What the board answers each request.
    fn answers(self) -> impl Fn(&crate::dial::Request) -> crate::dial::Response + Send + Sync + 'static {
        let claim = "1.0.1.0.1.0.2.900";
        let found = |of: &Account, f: &Value, at: u64| -> Vec<String> {
            let ty = f["q"]["ty"][0]["start"].as_str().unwrap_or("?");
            let mut links = match ty {
                T_CLAIM => if at >= 3 { vec![claim.to_string()] } else { Vec::new() },
                T_ENROLL => (1..=of.minted.len()).filter(|k| of.minted[k - 1] <= at).map(Account::link).collect(),
                _ => Vec::new(),
            };
            links.extend(of.beside.iter().filter(|(of, _)| *of == ty).map(|(_, link)| link.clone()));
            links
        };
        let atoms: Vec<Vec<u8>> = (1..=self.minted.len())
            .map(|k| {
                let key = HybridSigner::public_key(&crate::sign::signer_from_seed(&[k as u8; 32])).clone();
                canonical_record(&[Enrollment::new(key, false, Some(format!("key {k}"))).unwrap()], None).into_bytes()
            })
            .collect();
        move |req| {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            match req.path.as_str() {
                "/health" => return fake::json(200, json!({"ok": true, "log_position": self.head, "chain_head": "00".repeat(32), "auth": {"claimant": "1.0.1", "local_trust": true, "origins": [], "signed_origins": []}})),
                "/op-at" => {
                    let at = body["at"].as_u64().expect("a position");
                    let f = &body["frame"];
                    return match f["op"].as_str() {
                        Some("find_links_ftt") => fake::json(200, json!({"as_of": at, "resp": "addrs", "addrs": found(&self, f, at)})),
                        _ => fake::json(200, json!({"as_of": at, "resp": "span_set", "set": []})),
                    };
                }
                path if path.starts_with("/changes") => return fake::json(200, json!({"changes": [], "last": self.head, "more": false})),
                _ => {}
            }
            match body["op"].as_str().unwrap_or("?") {
                "find_links_ftt" => fake::json(200, json!({"as_of": self.head, "resp": "addrs", "addrs": found(&self, &body, self.head)})),
                "read_link" => {
                    let asked: Vec<&str> = body["links"].as_array().expect("links").iter().filter_map(Value::as_str).collect();
                    if let Some((_, code)) = self.refused.iter().find(|(link, _)| asked.contains(&link.as_str())) {
                        return fake::json(200, json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "read_link"}));
                    }
                    let entry = |link: &&str| {
                        if let Some((_, said)) = self.links.iter().find(|(of, _)| of == link) {
                            return json!({"at": 5, "link": said});
                        }
                        let k: usize = link.rsplit('.').next().unwrap().parse().unwrap();
                        json!({"at": 5, "link": {"slots": [frames::unit_span(&Account::atom(k)), frames::unit_span("1.0.1"), frames::unit_span(T_ENROLL)]}})
                    };
                    fake::json(200, json!({"as_of": self.head, "resp": "link_value", "links": asked.iter().map(entry).collect::<Vec<_>>()}))
                }
                "follow_link" => {
                    assert_eq!(body["slot"], 2, "a credential link is told by its subject");
                    fake::json(200, self.to_alone.iter().find(|(link, _)| body["a"] == *link).map(|(_, said)| said.clone()).expect("a slot the test says"))
                }
                "retrieve_doc_v_span_set" => fake::json(200, self.extent.clone().unwrap_or_else(|| json!({"as_of": self.head, "resp": "span_set", "set": [{"start": "1.1", "width": format!("0.{}", atoms.len())}]}))),
                "image" => fake::json(200, json!({"as_of": self.head, "resp": "ispans", "ispans": [{"i_start": Account::atom(1), "width": atoms.len().to_string()}]})),
                "retrieve_v" if body["specs"][0]["doc"] == HOME => {
                    let k: usize = body["specs"][0]["span"]["start"].as_str().unwrap().rsplit('.').next().unwrap().parse().unwrap();
                    if let Some((_, said)) = self.values.iter().find(|(of, _)| *of == k) {
                        return fake::json(200, said.clone());
                    }
                    fake::json(200, json!({"as_of": self.head, "resp": "delivery", "items": [{"atom": String::from_utf8(atoms[k - 1].clone()).unwrap()}]}))
                }
                "retrieve_v" => fake::json(200, json!({"resp": "rejected", "op": "retrieve_v", "code": "doc_not_registered", "disposition": "permanent"})),
                "effective_owner" => fake::json(200, json!({"as_of": self.head, "resp": "owner", "prefix": "1.0.1", "principal": 1})),
                other => panic!("the records' read sends no `{other}`"),
            }
        }
    }
}

/// The searches for a position `fake` was asked for: a search opens with the
/// discovery at position 0.
fn searches(fake: &Fake) -> usize {
    fake.sent.lock().unwrap().iter().filter(|(_, req)| req.path == "/op-at").filter(|(_, req)| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        body["at"] == 0 && body["frame"]["op"] == "find_links_ftt"
    }).count()
}

/// A CREDENTIAL LINK THAT DOES NOT READ ENDS THE READ, AND ONE WHOSE READ THE
/// BOARD REFUSES (SP-14): of two records the second's `to` or `from` does not
/// read, or its read is refused, and the read halts naming the link — passed
/// over, a key's record would be missing and nothing would say so. A link that
/// is not there is answered `null`, and is no record. A link too heavy to read
/// ends no read, whatever its `to`: no credential link weighs so much.
#[test]
fn a_credential_link_that_does_not_read_ends_the_read_and_an_absent_one_is_none() {
    let account = Account { minted: vec![5, 9], head: 20, ..Account::default() };
    let read = |account: Account| credential_records(&fake::board(&account.board()), "1.0.1", &[]);
    let links = |read: Result<Records, Halt>| read.map(|records| records.records.into_iter().map(|r| r.link).collect::<Vec<_>>());
    assert_eq!(links(read(account.clone())), Ok(vec![Account::link(1), Account::link(2)]), "the premise");
    let second = Account::link(2);
    let holding = |slots: Value| Account { links: vec![(second.clone(), slots)], ..account.clone() };
    assert_eq!(links(read(holding(Value::Null))), Ok(vec![Account::link(1)]), "no link there");
    let (from, to, ty) = (frames::unit_span(&Account::atom(2)), frames::unit_span("1.0.1"), frames::unit_span(T_ENROLL));
    for (what, slots) in [
        ("a `to` with no start", json!({"slots": [from, [{"width": "0.0.1"}], ty]})),
        ("a `to` whose later span has none", json!({"slots": [from, [to[0], {"width": "0.0.1"}], ty]})),
        ("a `from` that is no list", json!({"slots": ["x", to, ty]})),
        ("a start that is no address", json!({"slots": [[{"start": "1.0.x", "width": "0.1"}], to, ty]})),
        ("no slots", json!({})),
    ] {
        let halt = read(holding(slots)).expect_err(what);
        assert!(halt.exit_code() == 4 && halt.to_string().contains(&second), "{what}: {halt}");
    }
    for code in ["withheld", "internal"] {
        let halt = read(Account { refused: vec![(second.clone(), code)], ..account.clone() }).expect_err("a refused read");
        assert!(matches!(&halt, Halt::Refused(r) if r.code == code) && halt.to_string().contains(&second), "{code}: {halt}");
    }
    let heavy = |to: Value| read(Account { refused: vec![(second.clone(), "too_many_items")], to_alone: vec![(second.clone(), json!({"as_of": 20, "resp": "follow", "result": {"ok": to}}))], ..account.clone() });
    for (whose, to) in [("this account", json!(frames::unit_span("1.0.1"))), ("an account beneath", json!(frames::unit_span("1.0.1.2"))), ("more than one", json!([to[0], {"start": "1.0.1.2", "width": "0.0.0.1"}])), ("none", json!([]))] {
        assert_eq!(links(heavy(to)), Ok(vec![Account::link(1)]), "a heavy link to {whose} is no record of this account's");
    }
}

/// A link of another account's, in a document of its own.
const THEIRS: &str = "1.0.2.0.1.0.2.5";

/// A LINK TOO HEAVY TO READ IS NEVER THIS ACCOUNT'S RECORD, AND THE RECORD
/// BESIDE IT IS READ (SP-14). Any account may write a link that a search for
/// this account's records answers and whose value no answer carries: its type
/// beneath a credential type, its `to` this account, its `from` thousands of
/// long addresses. Among the enrollments and among the retirements, whatever
/// its `to` names, the records are the ones that stand without it, each with
/// its position and its hand; and its `to` is not asked for by itself. Every
/// other refusal of its read still ends the read, naming the link.
#[test]
fn a_link_too_heavy_to_read_is_never_this_accounts_record_and_the_record_beside_it_is_read() {
    let account = Account { minted: vec![5, 9], head: 20, ..Account::default() };
    let read = |account: Account| {
        let fake = account.board();
        (credential_records(&fake::board(&fake), "1.0.1", &[]), fake)
    };
    let (alone, _) = read(account.clone());
    let alone = alone.expect("the premise: the records with no such link among them");
    assert_eq!(alone.records.iter().map(|r| r.position).collect::<Vec<_>>(), [Some(5), Some(9)]);
    let both = json!([{"start": "1.0.1", "width": "0.0.1"}, {"start": "1.0.3", "width": "0.0.1"}]);
    for kind in [T_ENROLL, T_RETIRE] {
        let beside = |code: &'static str, to: Value| Account {
            beside: vec![(kind, THEIRS.to_string())],
            refused: vec![(THEIRS.to_string(), code)],
            to_alone: vec![(THEIRS.to_string(), json!({"as_of": 20, "resp": "follow", "result": {"ok": to}}))],
            ..account.clone()
        };
        for (whose, to) in [("this account", frames::unit_span("1.0.1")), ("an account beneath", frames::unit_span("1.0.1.2")), ("two accounts", both.clone()), ("none", json!([]))] {
            let (records, fake) = read(beside("too_many_items", to));
            assert_eq!(records.as_ref(), Ok(&alone), "a heavy link typed {kind}, its `to` {whose}");
            assert!(!fake.log().iter().any(|line| line.ends_with("follow_link")), "nothing more is asked of it: {:?}", fake.log());
        }
        for code in ["withheld", "internal", "scan_busy"] {
            let halt = read(beside(code, frames::unit_span("1.0.1"))).0.expect_err("every other refusal");
            assert!(matches!(&halt, Halt::Refused(r) if r.code == code) && halt.to_string().contains(THEIRS), "{kind} {code}: {halt}");
        }
    }
}

/// A LINK IS KEPT ONLY WHERE ITS TYPE AND ITS `to` ARE EXACTLY THE ONES ASKED
/// (AUTH-1219). The board answers a search by overlap, so the links of a type
/// beneath the credential type, of the type beside another, naming this
/// account beside another, or a span that only starts at it, are answered too:
/// none is a record of this account's, though each names an atom that holds
/// one, and none is read further, so one whose `from` does not read ends
/// nothing. A type or a `to` that does not read could be this account's own,
/// and so could a link that passes both whose `from` does not: each ends the
/// read, naming the link.
#[test]
fn a_link_is_kept_only_where_its_type_and_its_to_are_exactly_the_ones_asked() {
    const BESIDE: &str = "1.0.1.0.1.0.2.77";
    let account = Account { minted: vec![5], head: 20, ..Account::default() };
    let read = |slots: Value| {
        let held = Account { beside: vec![(T_ENROLL, BESIDE.to_string())], links: vec![(BESIDE.to_string(), json!({"slots": slots}))], ..account.clone() };
        credential_records(&fake::board(&held.board()), "1.0.1", &[]).map(|records| records.records.into_iter().map(|r| r.link).collect::<Vec<_>>())
    };
    let (from, to, ty) = (frames::unit_span(&Account::atom(1)), frames::unit_span("1.0.1"), frames::unit_span(T_ENROLL));
    let mut premise = read(json!([from, to, ty])).expect("the premise");
    premise.sort();
    assert_eq!(premise, [Account::link(1), BESIDE.to_string()], "the premise: with both exact it is a record");
    let beneath = frames::unit_span(&format!("{T_ENROLL}.1"));
    let and_another = json!([ty[0], frames::unit_span("1.1.0.1.0.1.0.3.12")[0]]);
    let two = json!([to[0], frames::unit_span("1.0.2")[0]]);
    let wider = json!([{"start": "1.0.1", "width": "0.0.2"}]);
    for (what, to, ty) in [
        ("a type beneath the kind's", to.clone(), beneath.clone()),
        ("the kind's type beside another", to.clone(), and_another),
        ("a type that is a wider span", to.clone(), json!([{"start": T_ENROLL, "width": ty[0]["width"].as_str().unwrap().replace('1', "2")}])),
        ("no type", to.clone(), json!([])),
        ("this account and another", two, ty.clone()),
        ("a span that only starts at this account", wider, ty.clone()),
        ("no account", json!([]), ty.clone()),
    ] {
        for from in [from.clone(), json!("x"), json!([{"width": "0.1"}])] {
            assert_eq!(read(json!([from, to, ty])), Ok(vec![Account::link(1)]), "{what}, its `from` {from}");
        }
    }
    for (what, slots) in [
        ("a type that is no list", json!([from, to, "x"])),
        ("a type whose start is no address", json!([from, to, [{"start": "1.x", "width": "0.1"}]])),
        ("a type with no width", json!([from, to, [{"start": T_ENROLL}]])),
        ("no type slot", json!([from, to])),
        ("a `to` that is no list", json!([from, null, ty])),
        ("a `to` with no width", json!([from, [{"start": "1.0.1"}], ty])),
        ("a `to` that does not read, its type another", json!([from, "x", beneath])),
        ("a `from` that is no list, both exact", json!(["x", to, ty])),
        ("a `from` whose start is no address, both exact", json!([[{"start": "1.0.x", "width": "0.1"}], to, ty])),
    ] {
        let halt = read(slots).expect_err(what);
        assert!(halt.exit_code() == 4 && halt.to_string().contains(BESIDE), "{what}: {halt}");
    }
}

/// A RECORD WHOSE BYTES DO NOT READ IS NEVER NO RECORD (SP-14). What the board
/// answers of the second record's value is another kind of answer, holds no
/// item, holds bytes that do not decode, is withheld, or is a refusal: the
/// read halts, naming the atom, where a list one short would say nothing of
/// the key. A value of another kind reads, and is no record; and so is an atom
/// the home's arrangement does not hold.
#[test]
fn a_record_whose_value_does_not_read_ends_the_read_and_one_not_arranged_is_none() {
    let account = Account { minted: vec![5, 9], head: 20, ..Account::default() };
    let read = |account: Account| credential_records(&fake::board(&account.board()), "1.0.1", &[]).map(|records| records.records.into_iter().map(|r| r.link).collect::<Vec<_>>());
    let holding = |said: Value| read(Account { values: vec![(2, said)], ..account.clone() });
    let delivery = |items: Value| json!({"as_of": 20, "resp": "delivery", "items": items});
    for unread in [
        json!({"as_of": 20, "resp": "addrs", "addrs": []}),
        json!({"as_of": 20, "resp": "delivery"}),
        delivery(json!([])),
        delivery(json!([{}])),
        delivery(json!([{"atom": 7}])),
        delivery(json!([{"atom_hex": "zz"}])),
        delivery(json!([{"withheld": {"origin": "1.0.1.0.64", "width": "1"}}])),
        json!({"resp": "rejected", "op": "retrieve_v", "code": "internal", "disposition": "reorder"}),
    ] {
        let halt = holding(unread.clone()).expect_err("a value unread");
        assert!(halt.to_string().contains(&Account::atom(2)), "{unread}: {halt}");
    }
    for other in [json!([{"content": "x"}]), json!([{"hex": "ff"}]), json!([{"ref": "1.0.1"}]), json!([{"long_value": {"bytes": 4_000_000, "width": "1"}}])] {
        assert_eq!(holding(delivery(other.clone())), Ok(vec![Account::link(1)]), "a value of another kind: {other}");
    }
    let elsewhere = json!({"slots": [frames::unit_span(&Account::atom(99)), frames::unit_span("1.0.1"), frames::unit_span(T_ENROLL)]});
    assert_eq!(read(Account { links: vec![(Account::link(2), elsewhere)], ..account.clone() }), Ok(vec![Account::link(1)]), "an atom the home does not arrange");
}

/// A home whose length does not read, or whose read is refused, ends the read
/// of the records: read as nothing, every record in it would be missing.
#[test]
fn a_records_home_whose_length_does_not_read_is_no_home_of_no_records() {
    let read = |extent: Value| credential_records(&fake::board(&Account { minted: vec![5], head: 20, extent: Some(extent), ..Account::default() }.board()), "1.0.1", &[]);
    assert_eq!(read(json!({"as_of": 20, "resp": "span_set", "set": []})).map(|r| r.records.len()), Ok(0), "a home that holds nothing");
    for unread in [json!({"as_of": 20, "resp": "span_set", "set": [{"start": "1.1", "width": "0.x"}]}), json!({"as_of": 20, "resp": "span_set"}), json!({"resp": "rejected", "op": "retrieve_doc_v_span_set", "code": "internal", "disposition": "reorder"})] {
        let halt = read(unread.clone()).expect_err("no length");
        assert!(halt.to_string().contains(HOME), "{unread}: {halt}");
    }
}

/// A RECORD PLACED ONCE IS NOT PLACED AGAIN (AUTH-1929). An account's records
/// are read, one more is minted, and they are read again with the positions the
/// first reading found: the second searches for the new one's alone, and says
/// of every other record what the first did. A record the first could not
/// place, minted past the head that reading took, is searched for again; and
/// the second reading says what a reading with no positions handed to it says.
#[test]
fn a_record_placed_once_is_not_placed_again_and_one_not_placed_is() {
    let of = |minted: &[u64], head: u64| Account { minted: minted.to_vec(), head, ..Account::default() }.board();
    let mut placed = Placed::default();
    let first = of(&[5, 9], 20);
    let before = credential_records_from(&fake::board(&first), "1.0.1", &[], &mut placed).expect("the records");
    assert_eq!((before.records.iter().map(|r| r.position).collect::<Vec<_>>(), before.claim_entry), (vec![Some(5), Some(9)], Some(3)));
    assert_eq!(searches(&first), 3, "the claim's and each record's");
    let later = of(&[5, 9, 24], 30);
    let after = credential_records_from(&fake::board(&later), "1.0.1", &[], &mut placed).expect("the records");
    assert_eq!(searches(&later), 1, "the new record's alone");
    assert_eq!(after.records[..2], before.records[..], "what was placed is said as it was");
    assert_eq!((after.records[2].position, after.records[2].base), (Some(24), Some(23)));
    assert_eq!(after, credential_records(&fake::board(&of(&[5, 9, 24], 30)), "1.0.1", &[]).expect("a reading of its own"), "as a reading handed nothing says it");

    // The third record is found, and its history not yet: the discovery at the
    // head this reading took answers it nowhere.
    let mut placed = Placed::default();
    let unplaced = Account { minted: vec![5, 9, 24], head: 20, ..Account::default() };
    let ahead = {
        let (known, late) = (unplaced.answers(), Account { minted: vec![5, 9, 24], head: 30, ..Account::default() }.answers());
        Fake::new(move |req| if req.path == "/op" { late(req) } else { known(req) })
    };
    let read = credential_records_from(&fake::board(&ahead), "1.0.1", &[], &mut placed).expect("the records");
    assert_eq!(read.records.iter().map(|r| r.position).collect::<BTreeSet<_>>(), BTreeSet::from([None, Some(5), Some(9)]), "the third is past the head");
    let later = of(&[5, 9, 24], 30);
    let after = credential_records_from(&fake::board(&later), "1.0.1", &[], &mut placed).expect("the records");
    assert_eq!((searches(&later), after.records[2].position), (1, Some(24)), "asked again, and it alone");
}

/// The account's links are read a list a kind: `n` enroll links the
/// discovery answers for an account — each naming the account above it, as
/// a four-set matched by overlap answers them — are read by one list a wire
/// list's worth, where a link at a time read `n`, and none is a record of
/// the account's. Each figure is said before any is judged.
#[test]
fn the_accounts_links_are_read_a_list_a_kind() {
    const ACCOUNT: &str = "1.0.1.2";
    let mut counted = Vec::new();
    for n in [1u64, 100, 1_613, 4_097] {
        let fake = Fake::new(move |req| {
            if req.path == "/health" {
                return fake::json(200, json!({"ok": true, "log_position": 40, "chain_head": "00".repeat(32), "auth": {"claimant": null, "local_trust": true, "origins": [], "signed_origins": []}}));
            }
            let f = fake::frame(req);
            match f["op"].as_str().unwrap_or("?") {
                "retrieve_v" => fake::json(200, json!({"resp": "rejected", "op": "retrieve_v", "code": "doc_not_registered", "disposition": "permanent"})),
                "find_links_ftt" if f["q"]["ty"][0]["start"] == T_ENROLL => fake::json(200, json!({"as_of": 40, "resp": "addrs", "addrs": (1..=n).map(|i| format!("1.0.1.0.1.0.2.{i}")).collect::<Vec<_>>()})),
                "find_links_ftt" => fake::json(200, json!({"as_of": 40, "resp": "addrs", "addrs": []})),
                "read_link" => {
                    let entries: Vec<Value> = f["links"].as_array().expect("links").iter().map(|_| json!({"at": 5, "link": {"slots": [frames::unit_span("1.0.1.0.1.0.1.1"), frames::unit_span("1.0.1"), frames::unit_span(T_ENROLL)]}, "retracted_at": null, "time": null, "time_from": null})).collect();
                    fake::json(200, json!({"as_of": 40, "resp": "link_value", "links": entries}))
                }
                other => panic!("the records' read sends no `{other}`"),
            }
        });
        let records = credential_records(&fake::board(&fake), ACCOUNT, &[]).expect("the records");
        let lists = fake.log().iter().filter(|line| *line == "POST /op read_link").count() as u64;
        println!("C-MEASURE credential_records, {n} links: {lists} read_link of {} requests", fake.log().len());
        assert!(records.records.is_empty(), "a link naming the account above is no record of this one");
        counted.push((n, lists));
    }
    for (n, lists) in counted {
        assert_eq!(lists, n.div_ceil(4_096), "{n} links: one list a wire list's worth");
    }
}
