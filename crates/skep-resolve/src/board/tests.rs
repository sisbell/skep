use std::cell::RefCell;
use std::rc::Rc;

use skep_registry::{t_binding, t_endpoint};
use skep_signature::{HybridSigner, TAG_MLDSA65_ED25519};

use super::*;

fn a(s: &str) -> Address {
    parse_address(s).unwrap()
}

/// A board that answers every exchange with one status and one body.
struct Canned(u16, String);

impl Transport for Canned {
    fn exchange(&self, _: Method, _: &str, _: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        Ok((self.0, self.1.clone().into_bytes()))
    }
}

fn canned(body: Value) -> Board {
    Board::new(Box::new(Canned(200, body.to_string())))
}

/// A board that answers every read with a well-formed empty answer of
/// its kind, `/op-at` only after `busy` refusals `history_busy`.
struct Busy {
    busy: Cell<u32>,
}

impl Transport for Busy {
    fn exchange(&self, method: Method, path: &str, _: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let answer = match (method, path) {
            (Method::Post, "/op-at") if self.busy.get() > 0 => {
                self.busy.set(self.busy.get() - 1);
                return Ok((503, json!({ "error": "history_busy" }).to_string().into_bytes()));
            }
            (Method::Post, "/op" | "/op-at") => json!({ "resp": "ispans", "ispans": [] }),
            (Method::Get, "/health") => json!({}),
            (Method::Get, "/changes?since=0") => json!({ "changes": [], "last": 0, "more": false }),
            (Method::Get, "/chain?at=5") => json!({ "at": 5, "chain": "07".repeat(32) }),
            _ => panic!("a read this board does not answer: {method} {path}"),
        };
        Ok((200, answer.to_string().into_bytes()))
    }
}

/// THE COUNT OF EVERY READ: each request counted once, under its kind —
/// one over `/op-at` under its own kind AND under `op_at` — and a busy
/// answer retried counted under `busy_retries` and never again under its
/// kind; the total is the requests made, the `op_at` tally and the
/// retries never among them.
#[test]
fn every_read_is_counted_once_by_its_kind() {
    let board = Board::new(Box::new(Busy { busy: Cell::new(2) }));
    let doc = a("1.0.1.0.1");
    board.op_at(5, &image_frame(&doc, 1, 1)).expect("answered after two busy refusals");
    board.op(&span_set_frame(&doc)).expect("answered");
    board.op_at(5, &retrieve_frame(&doc, 1)).expect("answered");
    board.health().expect("answered");
    board.changes(0, &mut None).expect("answered");
    board.chain_at(5).expect("answered");
    let r = board.reads();
    assert_eq!((r.image, r.span_set, r.retrieve, r.op_at, r.busy_retries), (1, 1, 1, 2, 2));
    assert_eq!((r.health, r.changes, r.chain), (1, 1, 1));
    assert_eq!(r.total(), 6, "{r:?}");
}

/// A chain is sixty-four hex characters, either case, and nothing else —
/// text of any other shape is no chain and never a panic: a multi-byte
/// character at sixty-four bytes, a sign `from_str_radix` would read.
#[test]
fn chain_hex_parses_at_sixty_four_characters_alone() {
    assert!(parse_chain(&"ab".repeat(32)).is_some());
    assert_eq!(parse_chain(&"AB".repeat(32)), parse_chain(&"ab".repeat(32)), "either case");
    assert!(parse_chain(&"ab".repeat(31)).is_none());
    assert!(parse_chain(&"zz".repeat(32)).is_none());
    assert!(parse_chain(&format!("a€{}", "0".repeat(60))).is_none(), "a character across a byte pair");
    assert!(parse_chain(&"+f".repeat(32)).is_none(), "a sign is no hex digit");
}

/// The values taken on the board's word are read where the wire spells
/// them: the head pair only where its chain is a chain, the board term
/// off `H.1`'s record with its chain as spelled, where `H.1` delivers one
/// atom and never the first of several, and a key set only where
/// the answer is one this build reads whole — its `as_of` and every entry
/// beside it; an entry of an algorithm this build holds no row for, an
/// answer with no list, and an entry with no anchor flag are no table,
/// never a smaller one and never an empty one. A board shows the reads
/// it made, and a reclaimed read names its floor where the board named
/// one.
#[test]
fn the_boards_word_is_typed_where_the_wire_spells_it() {
    let chain = "07".repeat(32);
    let board = canned(json!({ "log_position": 9, "chain_head": chain }));
    assert_eq!(board.head_pair(), Ok(Some((9, chain.clone()))));
    assert!(format!("{board:?}").contains("health: 1"), "a board shows the reads it made: {board:?}");
    assert_eq!(canned(json!({ "log_position": 9, "chain_head": "07" })).head_pair(), Ok(None), "no chain");
    assert_eq!(canned(json!({ "chain_head": chain })).head_pair(), Ok(None), "no position");
    let h1 = json!({ "position": 4, "chain": chain }).to_string();
    let term = canned(json!({ "resp": "delivery", "items": [{ "atom": h1 }] })).board_term().expect("read");
    assert_eq!(term, Some((BoardTerm { log_position: 4, chain: [7; 32] }, chain.clone())));
    assert_eq!(canned(json!({ "resp": "delivery", "items": [] })).board_term(), Ok(None), "no H.1");
    let two = json!({ "resp": "delivery", "items": [{ "atom": h1 }, { "atom": h1 }] });
    assert_eq!(canned(two).board_term(), Ok(None), "a delivery of two atoms is no H.1");
    let key = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[3; 32]).expect("tag 1").public_key().clone();
    let entry = json!({ "alg": key.alg(), "key": key.to_hex(), "anchor": true });
    let answer = canned(json!({ "resp": "key_set", "as_of": 12, "enrolled": [entry] })).key_set(&a("1.0.2"));
    assert_eq!(answer, Ok(Some(KeySetAnswer { as_of: Some(12), enrolled: vec![Enrolled { key: key.clone(), anchor: true }] })));
    let refused = json!({ "resp": "rejected", "op": "key_set", "code": "no_such_account" });
    assert_eq!(canned(refused).key_set(&a("1.0.2")), Ok(None), "a refusal is no key set");
    let newer = json!({ "alg": "a-row-this-build-lacks", "key": key.to_hex(), "anchor": false });
    let partial = json!({ "resp": "key_set", "as_of": 12, "enrolled": [entry, newer] });
    assert_eq!(canned(partial).key_set(&a("1.0.2")), Ok(None), "an entry this build cannot read");
    assert_eq!(canned(json!({ "resp": "key_set", "as_of": 12 })).key_set(&a("1.0.2")), Ok(None), "no list");
    let unflagged = json!({ "alg": key.alg(), "key": key.to_hex() });
    let answer = json!({ "resp": "key_set", "as_of": 12, "enrolled": [unflagged] });
    assert_eq!(canned(answer).key_set(&a("1.0.2")), Ok(None), "an entry with no anchor flag");
    let keyless = json!({ "resp": "key_set", "as_of": 12, "enrolled": [] });
    assert_eq!(canned(keyless).key_set(&a("1.0.2")), Ok(Some(KeySetAnswer { as_of: Some(12), enrolled: Vec::new() })), "a keyless account");
    let reclaimed = |floor| BoardError::Reclaimed { floor }.to_string();
    assert_eq!(reclaimed(Some(42)), "history reclaimed below position 42");
    assert_eq!(reclaimed(None), "history reclaimed", "no floor named, none rendered");
}

/// The answers both readers of the board read alike: a link's slots, a
/// document's content extent, an image's ispans — whole or not at all —
/// and an atom's V-ordinal among them, the ispans taken in V-order, a gap
/// between two ispans no V-ordinal, and widths that overflow no V-ordinal
/// either; a one-position delivery's one atom, and no atom of a delivery
/// of per-byte values, of a delivery of two, or of an answer that is no
/// delivery; and a content element's ordinal in its own document, never a
/// link element's nor a member's mint.
#[test]
fn the_shared_answers_read_one_way() {
    let link = json!({ "link": { "slots": [
        [{ "start": "1.0.1.0.1.0.1.4", "width": "0.1" }],
        [{ "start": "1.0.2", "width": "0.1" }, { "start": "not an address", "width": "0.1" }],
    ] } });
    assert_eq!(link_slot(&link, 0), [a("1.0.1.0.1.0.1.4")]);
    assert_eq!(link_slot(&link, 1), [a("1.0.2")], "a span that starts at no address is dropped");
    assert!(link_slot(&link, 2).is_empty(), "an absent slot is empty");
    let set = json!({ "set": [{ "start": "2.1", "width": "0.3" }, { "start": "1.1", "width": "0.7" }] });
    assert_eq!(content_extent(&set), Some(7));
    assert_eq!(content_extent(&json!({ "set": [{ "start": "2.1", "width": "0.3" }] })), None);
    let image = json!({ "resp": "ispans", "ispans": [
        { "i_start": "1.0.1.0.1.0.1.1", "width": "2" },
        { "i_start": "1.0.1.0.1.0.1.7", "width": "3" },
    ] });
    let ispans = ispans_of(&image).expect("every ispan reads");
    assert_eq!(ispans, [(a("1.0.1.0.1.0.1.1"), 2), (a("1.0.1.0.1.0.1.7"), 3)]);
    assert_eq!(v_ordinal_in(&ispans, &a("1.0.1.0.1.0.1.2")), Some(2));
    assert_eq!(v_ordinal_in(&ispans, &a("1.0.1.0.1.0.1.8")), Some(4));
    assert_eq!(v_ordinal_in(&ispans, &a("1.0.1.0.1.0.1.3")), None);
    assert_eq!(v_ordinal_in(&ispans, &a("1.0.1.0.1.0.2.1")), None, "a link element");
    let overflowing = [(a("1.0.1.0.1.0.2.1"), u64::MAX), (a("1.0.1.0.1.0.1.1"), 1)];
    assert_eq!(v_ordinal_in(&overflowing, &a("1.0.1.0.1.0.1.1")), None, "widths that overflow place nothing");
    let torn = json!({ "resp": "ispans", "ispans": [
        { "i_start": "1.0.1.0.1.0.1.1", "width": "2" },
        { "i_start": "not an address", "width": "4" },
        { "i_start": "1.0.1.0.1.0.1.7", "width": "3" },
    ] });
    assert_eq!(ispans_of(&torn), None, "an ispan that does not read would shift every ispan after it");
    assert_eq!(ispans_of(&json!({ "resp": "rejected" })), None);
    let delivered = |items: Value| json!({ "resp": "delivery", "items": items });
    assert_eq!(atom_of(&delivered(json!([{ "atom": "a record" }]))), Some("a record".to_string()));
    assert_eq!(atom_of(&delivered(json!([{ "content": "a" }]))), None, "a run of per-byte values is no atom");
    assert_eq!(atom_of(&delivered(json!([{ "atom": "a" }, { "atom": "b" }]))), None, "a delivery of two");
    assert_eq!(atom_of(&json!({ "resp": "rejected", "items": [{ "atom": "a record" }] })), None, "no delivery");
    assert_eq!(content_ordinal_in(&a("1.0.1.0.1"), &a("1.0.1.0.1.0.1.4")), Some(4));
    assert_eq!(content_ordinal_in(&a("1.0.1.0.1"), &a("1.0.1.0.1.0.2.4")), None, "a link element");
    assert_eq!(content_ordinal_in(&a("1.0.1.0.1"), &a("1.0.1.0.1.1.0.1.4")), None, "a member's mint");
    assert_eq!(content_ordinal_in(&a("1.0.1.0.1"), &a("1.0.2.0.1.0.1.4")), None, "another document's element");
}

/// A LINK IS TYPED BY ITS TYPE SLOT ALONE, the daemon's own reading of a
/// registry or credential type (`single_address`): one span, the unit span
/// of a type the reader named. A span starting at that type with another
/// width, the type beside a second span, and a type the reader did not name
/// type nothing — and a link that types nothing has none of its spans
/// parsed, however many it holds.
#[test]
fn a_link_is_typed_by_its_type_slot_alone_and_read_no_further() {
    let named = [t_binding(), t_endpoint()];
    let read = |ty: Value| {
        let from: Vec<Value> = (1..=3).map(|n| json!({ "start": format!("1.0.2.0.1.0.1.{n}"), "width": "0.0.0.0.0.0.0.1" })).collect();
        let answer = json!({ "resp": "link_value", "links": [{ "link": { "slots": [from, [unit_span_json(&a("1.0.2"))], ty] } }] });
        canned(answer).link_slots(&a("1.0.2.0.1.0.2.1"), &named).expect("answered").expect("a link stands")
    };
    let typed = read(json!([unit_span_json(t_endpoint())]));
    assert_eq!(typed.ty.as_ref(), Some(t_endpoint()));
    assert_eq!((typed.from.len(), typed.to), (3, vec![a("1.0.2")]), "a typed link's from and to");
    let wider = json!([{ "start": t_endpoint().to_string(), "width": "0.1" }]);
    let beside = json!([unit_span_json(t_endpoint()), unit_span_json(t_binding())]);
    let unnamed = json!([unit_span_json(&skep_registry::commons_type(&[1]))]);
    for (ty, case) in [(wider, "another width"), (beside, "a second span beside it"), (unnamed, "a type not named")] {
        assert_eq!(read(ty), LinkSlots { ty: None, from: Vec::new(), to: Vec::new() }, "{case}");
    }
    let none = canned(json!({ "resp": "link_value", "links": [{ "link": null }] })).link_slots(&a("1.0.2.0.1.0.2.1"), &named);
    assert_eq!(none, Ok(None), "no link stands");
}

/// A board that answers every exchange with `answer`, the one frame it was
/// asked kept.
struct Asked {
    answer: Value,
    frame: RefCell<Option<Value>>,
}

impl Transport for Asked {
    fn exchange(&self, _: Method, _: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        *self.frame.borrow_mut() = Some(serde_json::from_slice(body).expect("a frame"));
        Ok((200, self.answer.to_string().into_bytes()))
    }
}

/// A DEPOSIT STANDS ON THE ACTIVE VIEW where the board's own reading answers
/// it (REG-1.11): asked as the active links homed in its home, typed its
/// type, naming its atom in their `from`, it stands where the answer lists
/// it — beside any other link — and has left the view where an answer lists
/// it nowhere; a refusal, or an answer with no list, takes nothing off the
/// view.
#[test]
fn a_deposit_stands_where_the_active_view_answers_it() {
    let (deposit, home, atom) = (a("1.0.2.0.1.0.2.1"), a("1.0.2.0.1"), a("1.0.2.0.1.0.1.1"));
    let asked = |answer: Value| {
        let board = Rc::new(Asked { answer, frame: RefCell::new(None) });
        let stands = Board::new(Box::new(board.clone())).stands_active(&deposit, &home, t_endpoint(), &atom).expect("answered");
        let frame = board.frame.borrow_mut().take().expect("asked");
        (stands, frame)
    };
    let (stands, frame) = asked(json!({ "resp": "addrs", "addrs": ["1.0.2.0.1.0.2.2", "1.0.2.0.1.0.2.1"] }));
    assert!(stands, "listed beside another link");
    let query = json!({ "op": "find_links_ftt", "q": {
        "home": [unit_span_json(&home)], "from": [unit_span_json(&atom)], "to": "any", "ty": [unit_span_json(t_endpoint())],
    }});
    assert_eq!(frame, query, "the active links of its home, its type and its atom");
    assert!(!asked(json!({ "resp": "addrs", "addrs": ["1.0.2.0.1.0.2.2"] })).0, "listed nowhere: off the view");
    assert!(!asked(json!({ "resp": "addrs", "addrs": [] })).0, "an empty list: off the view");
    let refused = json!({ "resp": "rejected", "op": "find_links_ftt", "code": "unparseable" });
    assert!(asked(refused).0, "a refusal takes nothing off the view");
    assert!(asked(json!({ "resp": "addrs" })).0, "nor does an answer with no list");
}

/// THE PAGE'S OWN RULES (wire.md §The change feed, Paging): a page is taken
/// where each entry's position rises past `since` and past the entry before
/// it, `last` is the final entry's position — `since` echoed on an empty
/// page — and an empty page announces no more; a page that re-serves a row,
/// re-orders two, names another `last`, names no position, or announces
/// more with nothing on it is refused, a seed of the page check's corpus.
#[test]
fn a_page_that_does_not_advance_is_refused() {
    let page = |since: u64, ats: &[Option<u64>], last: u64, more: bool| {
        let rows: Vec<Value> = ats.iter().map(|at| match at {
            Some(at) => json!({ "at": at, "op": "publish", "docs": [] }),
            None => json!({ "op": "publish", "docs": [] }),
        }).collect();
        canned(json!({ "changes": rows, "last": last, "more": more })).changes(since, &mut None)
    };
    assert!(page(4, &[Some(5), Some(7)], 7, true).is_ok(), "rising entries, more beyond them");
    assert!(page(9, &[], 9, false).is_ok(), "the empty page at the head");
    for (since, ats, last, more, case) in [
        (5, &[Some(5)][..], 5, true, "an entry at since"),
        (4, &[Some(5), Some(5)][..], 5, false, "an entry re-served"),
        (4, &[Some(7), Some(6)][..], 6, false, "two entries re-ordered"),
        (4, &[Some(5), Some(7)][..], 6, false, "a last before the final entry"),
        (4, &[Some(5)][..], 9, true, "a last past the final entry"),
        (4, &[None][..], 4, false, "an entry naming no position"),
        (9, &[][..], 9, true, "more announced with nothing on the page"),
        (9, &[][..], 12, false, "an empty page whose last is not since"),
    ] {
        assert!(matches!(page(since, ats, last, more), Err(BoardError::Malformed(_))), "{case}");
    }
}

/// A feed whose page from 0 passes its byte budget at every limit but one:
/// asked at `serves` it serves the page, and asked otherwise it refuses
/// `400 malformed_changes` naming `fits` 0. Every path asked is kept.
struct Budget {
    serves: Option<usize>,
    asked: RefCell<Vec<String>>,
}

impl Transport for Budget {
    fn exchange(&self, _: Method, path: &str, _: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        self.asked.borrow_mut().push(path.to_string());
        if self.serves.is_some_and(|l| path == format!("/changes?since=0&limit={l}")) {
            let page = json!({ "changes": [{ "at": 5, "op": "publish", "docs": [] }], "last": 5, "more": true });
            return Ok((200, page.to_string().into_bytes()));
        }
        Ok((400, json!({ "error": "malformed_changes", "budget": 2_097_152, "fits": 0 }).to_string().into_bytes()))
    }
}

/// THE PAGE BYTE BUDGET (wire.md §The change feed, Paging), the feed read's
/// own: a page refused past its budget is asked again ONCE, at the limit the
/// feed names — `1` where it names `0`, which the wire refuses — and that
/// limit is kept for the pages after it; a feed that refuses again the
/// limit it named is malformed, and is not asked a third time. Every
/// request is counted.
#[test]
fn a_page_past_the_byte_budget_is_re_asked_once_at_the_limit_the_feed_names() {
    let paged = |serves| {
        let feed = Rc::new(Budget { serves, asked: RefCell::new(Vec::new()) });
        let board = Board::new(Box::new(feed.clone()));
        let mut limit = None;
        let last = board.changes(0, &mut limit).map(|page| page.last);
        let asked = feed.asked.borrow().clone();
        (last, limit, asked, board.reads().changes)
    };
    let re_asked = ["/changes?since=0", "/changes?since=0&limit=1"];
    let (last, limit, asked, counted) = paged(Some(1));
    assert_eq!((last, limit), (Ok(5), Some(1)), "served at the limit the feed named, the limit kept");
    assert_eq!((asked, counted), (re_asked.map(String::from).to_vec(), 2));
    let (last, limit, asked, counted) = paged(None);
    assert!(matches!(last, Err(BoardError::Malformed(_))), "the limit it named refused again");
    assert_eq!((limit, asked, counted), (Some(1), re_asked.map(String::from).to_vec(), 2), "never asked a third time");
}

/// ONE WINDOW OF A CLASS SCAN is asked as `window_ftt` reads it — the class
/// by its type's unit span, the home where one is named, the cursor and the
/// count — and the last window lists the links of its batch that read.
#[test]
fn a_class_window_is_asked_by_its_type_its_home_and_its_cursor() {
    let (home, cur) = (a("1.0.2.0.1"), a("1.0.2.0.1.0.2.1"));
    let last = json!({ "resp": "page", "window": { "batch": ["1.0.2.0.1.0.2.2", "not an address"], "exhausted": true } });
    let board = Rc::new(Asked { answer: last, frame: RefCell::new(None) });
    let n = NonZeroUsize::new(2).expect("two");
    let window = Board::new(Box::new(board.clone())).class_window(t_endpoint(), Some(&home), Some(&cur), n).expect("answered");
    assert_eq!(window, Window { batch: vec![a("1.0.2.0.1.0.2.2")], exhausted: true });
    let asked = json!({ "op": "window_ftt", "cur": cur.to_string(), "n": 2, "q": {
        "home": [unit_span_json(&home)], "from": "any", "to": "any", "ty": [unit_span_json(t_endpoint())],
    }});
    assert_eq!(board.frame.borrow_mut().take(), Some(asked), "its type, its home, its cursor and its count");
}

/// A RECLAIMED READ NAMES A FLOOR PAST THE POSITION ASKED (wire.md §Reading
/// history: the floor is the oldest position still answerable): over
/// `/op-at` and `/chain` alike a floor past the position is
/// [`BoardError::Reclaimed`], `/chain`'s as `/op-at`'s, and a floor at the
/// position — which answers it — is no refusal the wire gives, and
/// malformed. A refusal over `/op` or `/op-at` names its op, whatever the
/// status.
#[test]
fn a_reclaimed_read_names_a_floor_past_the_position_asked() {
    let reclaimed = || Board::new(Box::new(Canned(410, json!({ "error": "history_reclaimed", "floor": 5 }).to_string())));
    let frame = key_set_frame(&a("1.0.2"));
    assert_eq!(reclaimed().op_at(4, &frame), Err(BoardError::Reclaimed { floor: Some(5) }), "/op-at below the floor");
    assert_eq!(reclaimed().chain_at(4), Err(BoardError::Reclaimed { floor: Some(5) }), "/chain below the floor");
    assert!(matches!(reclaimed().op_at(5, &frame), Err(BoardError::Malformed(_))), "/op-at at the floor");
    assert!(matches!(reclaimed().chain_at(5), Err(BoardError::Malformed(_))), "/chain at the floor");
    let unnamed = Board::new(Box::new(Canned(410, json!({ "error": "history_reclaimed" }).to_string())));
    assert_eq!(unnamed.op_at(5, &frame), Err(BoardError::Reclaimed { floor: None }), "no floor named, none held to");
    let down = Board::new(Box::new(Canned(503, "unavailable".into())));
    let refused = BoardError::Status { status: 503, body: "key_set: unavailable".into() };
    assert_eq!(down.op_at(5, &frame), Err(refused), "a 503 not busy names its op");
    let gone = Board::new(Box::new(Canned(404, "no such route".into())));
    assert_eq!(gone.op(&frame), Err(BoardError::Status { status: 404, body: "key_set: no such route".into() }));
}

/// A board whose change feed is being rebuilt behind the listener: the
/// first `refusals` pages are refused `503 feed_rebuilding`, then every
/// page is served empty.
struct Rebuilding {
    refusals: Cell<u32>,
}

impl Transport for Rebuilding {
    fn exchange(&self, method: Method, path: &str, _: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        assert!(method == Method::Get && path.starts_with("/changes?since=0"), "{method} {path}");
        if self.refusals.get() > 0 {
            self.refusals.set(self.refusals.get() - 1);
            let body = json!({ "error": "feed_rebuilding", "detail": "the change feed is being rebuilt behind the listener; retry shortly" });
            return Ok((503, body.to_string().into_bytes()));
        }
        Ok((200, json!({ "changes": [], "last": 0, "more": false }).to_string().into_bytes()))
    }
}

/// A REBUILDING FEED IS RETRIED AS A BUSY BOARD IS (the operations design
/// §3.3 step 2; the ops lanes' D10): a page refused `503 feed_rebuilding`
/// fewer times than `BUSY_RETRIES` is served at the retry, each retry
/// counted under `busy_retries` and the page under `changes` once; one
/// refused past the retries is given up as `BoardError::Busy`; and a `503`
/// naming another token is `BoardError::Status`, as it always was.
#[test]
fn a_rebuilding_feed_is_retried_as_a_busy_board_is_and_given_up_past_the_retries() {
    let board = Board::new(Box::new(Rebuilding { refusals: Cell::new(3) }));
    let page = board.changes(0, &mut None).expect("the page after three refusals");
    assert_eq!((page.rows.len(), page.last, page.more), (0, 0, false));
    let r = board.reads();
    assert_eq!((r.changes, r.busy_retries), (4, 3), "every request counted, the retries apart: {r:?}");

    let board = Board::new(Box::new(Rebuilding { refusals: Cell::new(BUSY_RETRIES + 1) }));
    assert_eq!(board.changes(0, &mut None), Err(BoardError::Busy), "given up past the retries");
    assert_eq!(board.reads().busy_retries, u64::from(BUSY_RETRIES));

    let other = Board::new(Box::new(Canned(503, json!({ "error": "upload_busy" }).to_string())));
    assert_eq!(
        other.changes(0, &mut None),
        Err(BoardError::Status { status: 503, body: json!({ "error": "upload_busy" }).to_string() }),
        "a 503 naming no retry-class token of the feed's is refused as it was"
    );
}

/// A board whose every answer runs past the transport's cap.
struct Oversized;

impl Transport for Oversized {
    fn exchange(&self, _: Method, _: &str, _: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        Err(TransportError::TooLarge { cap: 1 })
    }
}

/// AN ANSWER PAST THE CAP is no answer a typed read takes: every `/op`
/// read answers its own cannot-read — no link, no key set, no board term,
/// a deposit left standing — and the feed, `/health` and `/chain`, whose
/// answers a caller must have whole, name the transport's refusal.
#[test]
fn an_answer_past_the_cap_is_no_answer_a_typed_read_takes() {
    let board = Board::new(Box::new(Oversized));
    let (link, account) = (a("1.0.2.0.1.0.2.1"), a("1.0.2"));
    assert_eq!(board.op(&json!({ "op": "read_link", "links": [link.to_string()] })), Ok(Value::Null));
    assert_eq!(board.link_slots(&link, &[t_endpoint()]), Ok(None), "no link");
    assert_eq!(board.key_set(&account), Ok(None), "no key set");
    assert_eq!(board.board_term(), Ok(None), "no board term");
    assert_eq!(board.stands_active(&link, &a("1.0.2.0.1"), t_endpoint(), &a("1.0.2.0.1.0.1.1")), Ok(true), "a deposit left standing");
    let refused = BoardError::Transport(TransportError::TooLarge { cap: 1 });
    assert_eq!(board.changes(0, &mut None), Err(refused.clone()), "a page");
    assert_eq!(board.health(), Err(refused.clone()), "/health");
    assert_eq!(board.chain_at(5), Err(refused), "/chain");
}

/// A board holding one home of `ispans` one-position ispans, its `image`
/// answered as the wire pages it ([`paged_image_of`]): each answer at the
/// head one position past the last, the next `moved` continuations at the
/// head refused `page_moved`, and every frame kept — the position it was
/// read at, its span's first ordinal, and whether it carried a go-on.
struct Paging {
    ispans: u64,
    moved: Cell<u32>,
    head: Cell<u64>,
    asked: Rc<RefCell<Vec<(Option<u64>, u64, bool)>>>,
}

impl Transport for Paging {
    fn exchange(&self, _: Method, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let request: Value = serde_json::from_slice(body).expect("a JSON body");
        let (frame, at) = if path == "/op-at" { (&request["frame"], request["at"].as_u64()) } else { (&request, None) };
        let start = frame["region"][0]["start"].as_str().and_then(|s| s.strip_prefix("1.")).and_then(|n| n.parse().ok()).expect("an image");
        let continued = !frame["cur"].is_null();
        self.asked.borrow_mut().push((at, start, continued));
        if continued && at.is_none() && self.moved.get() > 0 {
            self.moved.set(self.moved.get() - 1);
            return Ok((200, json!({ "resp": "rejected", "op": "image", "code": "page_moved", "site": { "addr": frame["d"] } }).to_string().into_bytes()));
        }
        let as_of = at.unwrap_or_else(|| self.head.replace(self.head.get() + 1));
        Ok((200, paged_image_of(frame, self.ispans, as_of).to_string().into_bytes()))
    }
}

/// A paging board over `ispans` ispans whose next `moved` continuations are
/// refused, and the frames it is asked.
fn paging(ispans: u64, moved: u32) -> (Board, Rc<RefCell<Vec<(Option<u64>, u64, bool)>>>) {
    let asked = Rc::new(RefCell::new(Vec::new()));
    (Board::new(Box::new(Paging { ispans, moved: Cell::new(moved), head: Cell::new(100), asked: asked.clone() })), asked)
}

/// **An image past one answer is read whole**, a page a frame and no frame
/// more: 5,000 ispans in two frames and 12,289 in four, each the rest of the
/// span from where the page before it ended, the go-on sent back whole;
/// every ispan in one answer of `resp` `ispans`, its `as_of` the first page's; at the
/// head over `/op`, and as of a position every frame over `/op-at` there
/// (the mutant that takes the first page for the image answers a short
/// page, which no reader takes for the whole image).
#[test]
fn an_image_past_one_answer_is_read_whole_a_page_a_frame() {
    let doc = a("1.0.2.0.1");
    for (ispans, pages) in [(5_000u64, 2u64), (12_289, 4), (4_096, 1)] {
        for at in [None, Some(7)] {
            let (board, asked) = paging(ispans, 0);
            let answer = board.image(&doc, 1, ispans, at).expect("answered");
            let read = ispans_of(&answer).expect("an image");
            assert_eq!((answer["resp"].as_str(), read.len() as u64), (Some("ispans"), ispans), "{ispans} ispans, every one");
            assert_eq!(read[ispans as usize - 1], (a(&format!("{doc}.0.1.{}", 2 * ispans)), 1));
            assert_eq!(answer["as_of"].as_u64(), Some(at.unwrap_or(100)), "the first page's position");
            let expected: Vec<(Option<u64>, u64, bool)> = (0..pages).map(|page| (at, 1 + page * 4_096, page > 0)).collect();
            assert_eq!(*asked.borrow(), expected, "{ispans} ispans at {at:?}: ⌈R ÷ 4,096⌉ frames");
            assert_eq!((board.reads().image, board.reads().op_at), (pages, if at.is_some() { pages } else { 0 }), "each page a read, counted");
        }
    }
    // A window inside the home, past the budget too.
    let (board, asked) = paging(9_000, 0);
    assert_eq!(ispans_of(&board.image(&doc, 501, 8_500, None).expect("answered")).map(|ispans| ispans.len()), Some(8_500));
    assert_eq!(*asked.borrow(), [(None, 501, false), (None, 4_597, true), (None, 8_693, true)]);
}

/// **A moved image is begun again**, and past the bound read at one position: a
/// continuation refused `page_moved` restarts the read from its first page,
/// at most [`PAGE_RESTARTS`] times; a home that moves at every reading the
/// bound allows is read once more as of the last first page's position,
/// every page over `/op-at`, and that state answered whole.
#[test]
fn a_moved_image_is_begun_again_and_past_the_bound_read_at_one_position() {
    let doc = a("1.0.2.0.1");
    let (board, asked) = paging(5_000, 1);
    assert_eq!(ispans_of(&board.image(&doc, 1, 5_000, None).expect("answered")).map(|ispans| ispans.len()), Some(5_000));
    assert_eq!(*asked.borrow(), [(None, 1, false), (None, 4_097, true), (None, 1, false), (None, 4_097, true)], "begun again from its first page");
    let (board, asked) = paging(5_000, PAGE_RESTARTS + 1);
    let answer = board.image(&doc, 1, 5_000, None).expect("answered");
    let at_head = asked.borrow().iter().filter(|frame| frame.0.is_none()).count() as u32;
    assert_eq!(at_head, 2 * (PAGE_RESTARTS + 1), "the first reading and the bound's restarts, each refused at its second page");
    // Each first page answered stands one position on; a refusal answers
    // at none.
    let stood = 100 + u64::from(PAGE_RESTARTS);
    assert_eq!(asked.borrow()[at_head as usize..], [(Some(stood), 1, false), (Some(stood), 4_097, true)], "then every page as of the last first page's position");
    assert_eq!((ispans_of(&answer).map(|ispans| ispans.len()), answer["as_of"].as_u64()), (Some(5_000), Some(stood)), "that state, whole");
    // A read as of a position, of a home that moves at every reading at
    // the head: its state does not move, and it is answered whole.
    let (board, _) = paging(5_000, u32::MAX);
    let answer = board.image(&doc, 1, 5_000, Some(7)).expect("answered");
    assert_eq!(ispans_of(&answer).map(|ispans| ispans.len()), Some(5_000), "a read at a position meets no such refusal");
}

/// A board answering `read_link` lists: a link among `held` its endpoint
/// slots, its `from` the atom of its own ordinal, any other address no link.
/// A list of more than `budget` addresses is refused `too_many_items`, and
/// one naming `huge` is an answer past the transport's cap. Every list
/// asked is kept, in order.
struct Listing {
    held: Vec<String>,
    budget: usize,
    huge: Option<String>,
    asked: Rc<RefCell<Vec<Vec<String>>>>,
}

impl Transport for Listing {
    fn exchange(&self, _: Method, _: &str, body: &[u8]) -> Result<(u16, Vec<u8>), TransportError> {
        let frame: Value = serde_json::from_slice(body).expect("a frame");
        let links: Vec<String> = frame["links"].as_array().expect("a list").iter().map(|l| l.as_str().expect("an address").to_string()).collect();
        self.asked.borrow_mut().push(links.clone());
        if self.huge.as_ref().is_some_and(|huge| links.contains(huge)) {
            return Err(TransportError::TooLarge { cap: 1 });
        }
        if links.len() > self.budget {
            return Ok((200, json!({ "resp": "rejected", "code": "too_many_items", "op": "read_link" }).to_string().into_bytes()));
        }
        let entry = |link: &String| match self.held.contains(link) {
            true => json!({ "link": { "slots": [[unit_span_json(&atom_of_link(link))], [], [unit_span_json(t_endpoint())]] } }),
            false => json!({ "link": null }),
        };
        Ok((200, json!({ "resp": "link_value", "links": links.iter().map(entry).collect::<Vec<_>>() }).to_string().into_bytes()))
    }
}

/// The atom [`Listing`] serves as the `from` of the link at `link`: the
/// position of the link's own ordinal in its home.
fn atom_of_link(link: &str) -> Address {
    let (home, ordinal) = link.split_once(".0.2.").expect("a link's address");
    a(&format!("{home}.0.1.{ordinal}"))
}

/// A LIST OF LINKS IS EACH LINK'S OWN READ, in order: an absent address is
/// no link in its own place, an address named twice is read twice, and the
/// links go a wire list's worth a request — one list for one link, a
/// hundred and 1,613, two for 4,097. A list the board refuses for what it
/// carries, or the transport for what it weighs, is read as its two halves,
/// the first half first, down to a list of one: whose refusal is the
/// read's, and whose answer past the cap is that one link read as none,
/// its neighbours read.
#[test]
fn a_list_of_links_is_each_links_own_read_and_a_refused_list_is_read_as_its_halves() {
    let link = |n: usize| format!("1.0.2.0.1.0.2.{n}");
    let listing = |budget: usize, huge: Option<String>| {
        let asked = Rc::new(RefCell::new(Vec::new()));
        let held = (1..=4_097).filter(|n| *n != 3).map(link).collect();
        (Board::new(Box::new(Listing { held, budget, huge, asked: asked.clone() })), asked)
    };
    let slots_of = |n: usize| Some(LinkSlots { ty: Some(t_endpoint().clone()), from: vec![atom_of_link(&link(n))], to: Vec::new() });
    let asked_links: Vec<Address> = [1, 2, 3, 1, 5].into_iter().map(|n| a(&link(n))).collect();
    let each: Vec<Option<LinkSlots>> = vec![slots_of(1), slots_of(2), None, slots_of(1), slots_of(5)];
    let lengths = |asked: &Rc<RefCell<Vec<Vec<String>>>>| asked.borrow().iter().map(Vec::len).collect::<Vec<_>>();

    let (board, asked) = listing(usize::MAX, None);
    assert_eq!(board.links_slots(&asked_links, &[t_endpoint()]), Ok(each.clone()), "in order, the absent link in its place, the link named twice read twice");
    assert_eq!(lengths(&asked), [5], "one list");
    for (index, link) in asked_links.iter().enumerate() {
        assert_eq!(board.link_slots(link, &[t_endpoint()]), Ok(each[index].clone()), "the list's entry is the read of the one link");
    }
    // A wire list's worth a request.
    for (n, lists) in [(1usize, vec![1]), (100, vec![100]), (1_613, vec![1_613]), (4_097, vec![4_096, 1])] {
        let (board, asked) = listing(usize::MAX, None);
        let links: Vec<Address> = (1..=n).map(|k| a(&link(k))).collect();
        let slots = board.links_slots(&links, &[t_endpoint()]).expect("read");
        assert_eq!((slots.len(), lengths(&asked)), (n, lists), "{n} links");
        assert!(slots.iter().enumerate().all(|(index, slots)| *slots == if index == 2 { None } else { slots_of(index + 1) }), "{n} links, each in its place");
    }
    // Refused past two addresses: the halves, the first half first.
    let (board, asked) = listing(2, None);
    assert_eq!(board.links_slots(&asked_links, &[t_endpoint()]), Ok(each.clone()), "the same answer by halves");
    assert_eq!(*asked.borrow(), [vec![link(1), link(2), link(3), link(1), link(5)], vec![link(1), link(2)], vec![link(3), link(1), link(5)], vec![link(3)], vec![link(1), link(5)]]);
    // A list of one the board refuses is the read's refusal.
    let (board, _) = listing(0, None);
    assert_eq!(board.links_slots(&asked_links[..1], &[t_endpoint()]), Err(BoardError::Rejected { op: "read_link".into(), code: "too_many_items".into(), detail: None }));
    // One link past the transport's cap is read as none, alone.
    let (board, asked) = listing(usize::MAX, Some(link(2)));
    assert_eq!(board.links_slots(&asked_links, &[t_endpoint()]), Ok(vec![slots_of(1), None, None, slots_of(1), slots_of(5)]), "the link past the cap is no link, its neighbours read");
    assert_eq!(lengths(&asked), [5, 2, 1, 1, 3], "halved to the one link the transport cannot read");
}
