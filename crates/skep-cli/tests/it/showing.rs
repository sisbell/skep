//! A SEALED CHANGE SHOWN (`skep change show`, SOURCE-CLIENT-1142): WHAT IT DOES, to somebody
//! with no account as to its maker, held to `skep diff` and to git, a moved line as moved;
//! THE SEAL AND NOTHING ELSE, whatever is edited or added later; THE DIGEST, one for one
//! seal; EACH CAUSE that keeps it out, together; EACH JUDGMENT with its reason, by the
//! maker, an agent, the person and a stranger; WORDS OF OTHERS that try to act on the
//! terminal or to pass for skep's; A BOARD THAT ANSWERS OTHERWISE; and WHAT IS NO SEAL, a
//! hidden change of somebody else's told as nothing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{json, Value};
use skep_address::{Nat, Span, Tumbler};
use skep_client::address::parse_address;
use skep_client::board::frames::{self, T_ACCEPTED, T_ASKED, T_COMMENT, T_DECLINED, T_SEALED_FOR};
use skep_client::board::{acked_addr, Answer, Board, Scope, Token};
use skep_client::ceremony::deposit::next_content_ordinal;
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::sheet::{KeyFile, Label};
use skep_client::sign::{sig_hex, RecordFrame, Signer};
use skep_client::store::{FileStore, KeyStore};
use skep_client::tree::read::Reader;
use skep_identity::{canonical_record, entry_body_empty, entry_body_insert, entry_body_make_link, entry_frame, unit_span, ContentFreeOp, DocTerm, Enrollment, EntryBody, EntrySlot, LinkSlots};

use crate::change::{asked, begun, head, later_state, new, publishes};
use crate::common::{on_a_terminal, s, shell_word, skep, skep_in, skep_stdout_closed, Passing, Run};
use crate::handing_in::sealed_at;
use crate::hire::{agent_keygen, hired};
use crate::import::{document_of, op_of, Stand};
use crate::publish::{digest_of, project_of};
use crate::sealing::{Made, A, B};

const SAYS: &str = "It stuck in winter.";

/// The type of the record that gives an account a key, and of the owner's line past the
/// check for secrets: the board takes either into what is published.
const ENROLLS: &str = "1.1.0.1.0.1.0.3.1";
const LETS_PASS: &str = "1.1.0.1.0.1.0.3.64";

/// `skep change show` with `args`, by somebody whose key store is empty.
pub fn as_a_guest(stand: &Stand, args: &[&str]) -> Run {
    let nobody = stand.dir.path().join("nobody");
    skep(&[&["change", "show"], args, &["--board", &stand.at, "--dir", s(&nobody)]].concat(), &[], None)
}

/// The same by the claimant, whose changes are `Made`'s.
fn as_its_maker(stand: &Stand, args: &[&str]) -> Run {
    skep(&[&["change", "show"], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

#[track_caller]
fn shown(run: &Run) -> String {
    assert!(run.code == 0 && run.err.is_empty(), "{run:?}");
    run.out.clone()
}

/// The answer but for what stands behind the line that writes the change out, which says
/// how whoever typed this one reached the board.
fn for_anybody(text: &str) -> String {
    let (ahead, behind) = text.split_once(" <a new folder>").unwrap_or_else(|| panic!("{text}"));
    format!("{ahead}{}", behind.split_once('`').unwrap().1)
}

/// The answer to somebody with an account but for the mark at their own number, which it has.
#[track_caller]
fn less_you(text: &str) -> String {
    assert!(text.contains("(you"), "{text}");
    text.replace(" (you)", "").replace("(you, ", "(")
}

#[track_caller]
fn told(run: &Run) -> Value {
    assert_eq!(run.code, 0, "{run:?}");
    document_of(run)
}

pub fn causes(told: &Value) -> Vec<&str> {
    told["causes"].as_array().unwrap().iter().map(|cause| cause["is"].as_str().unwrap()).collect()
}

/// The rows of the file at `path` in the answer `text`, the head and what is said beside
/// them left out.
fn rows<'t>(text: &'t str, path: &str) -> Vec<&'t str> {
    let head = format!("\n{path}: ");
    // The list names it too, ahead of the lines.
    let (_, behind) = text.rsplit_once(head.as_str()).unwrap_or_else(|| panic!("{path}: {text}"));
    behind.lines().skip(1).skip_while(|line| line.starts_with("  ")).take_while(|line| !line.is_empty()).collect()
}

/// An account at work by the library's own means: it writes what no command would, a bare
/// link in the place of a judgment among it.
pub struct Hand {
    pub board: Board,
    pub token: Token,
    signer: Box<dyn Signer>,
    pub account: String,
    /// A published document of its own.
    pub home: String,
}

impl Hand {
    /// The one whose key is the first of `store`.
    pub fn of(stand: &Stand, store: &Path, principal: u64, account: &str) -> Hand {
        let (board, _) = stand.past_the_door();
        let files = FileStore::open(store);
        let key = files.device_keys().unwrap().remove(0);
        let signer = files.load(&files.key_path(&key.fingerprint)).unwrap().signer();
        let token = handshake(&board, Scope::Content, &signer, principal, Site::Session).unwrap().into_token();
        Hand { board, token, signer: Box::new(signer), account: account.to_string(), home: format!("{account}.0.1") }
    }

    /// The account `1.0.1.2`, which the claimant gave to another party: it has a key of its
    /// own, in the store `store`, so nobody above it is its person.
    pub fn given_away(stand: &Stand, store: &Path) -> Hand {
        let (board, _) = stand.past_the_door();
        let own = FileStore::open(&stand.store);
        let key = own.device_keys().unwrap().remove(0);
        let device = own.load(&own.key_path(&key.fingerprint)).unwrap().signer();
        let anchor = fs::read_dir(stand.dir.path().join("anchors/a")).unwrap().next().unwrap().unwrap().path();
        let anchor = KeyFile::parse(&fs::read(anchor).unwrap()).unwrap().signer();
        let files = FileStore::open(store);
        files.generate(Some(Label::new("another party").unwrap())).unwrap();
        let theirs = files.device_keys().unwrap().remove(0);
        let signer = files.load(&files.key_path(&theirs.fingerprint)).unwrap().signer();
        let (account, home, principal) = ("1.0.1.2", "1.0.1.0.1", 702);
        let full = |signer: &dyn Signer| handshake(&board, Scope::Full, signer, 1, Site::Session).unwrap().into_token();
        assert!(acked_addr(&asked(&board, Some(&full(&device)), &frames::delegate(account, principal, None))).is_some());
        // The record of its first key, signed by the claimant's anchor.
        let as_the_anchor = full(&anchor);
        let entries = [Enrollment::new(Signer::public_key(&signer).clone(), false, Some("another party".into())).unwrap()];
        let sigless = canonical_record(&entries, None);
        let alg = Signer::public_key(&anchor).alg();
        let frame = RecordFrame { alg, board: board.board_term().unwrap().unwrap(), home_account: "1.0.1", home, ty: ENROLLS, to: &[account], sigless: sigless.as_bytes() }.compose().unwrap();
        let text = canonical_record(&entries, Some(&sig_hex(&Signer::sign(&anchor, &frame))));
        let (at, as_of) = next_content_ordinal(&board, Some(&as_the_anchor), home).unwrap();
        let atom = acked_addr(&asked(&board, Some(&as_the_anchor), &frames::insert_atom(home, at, &text, ENROLLS, as_of, None))).unwrap().to_string();
        assert!(acked_addr(&asked(&board, Some(&as_the_anchor), &frames::make_link(home, &[&atom], &[account], ENROLLS, None))).is_some());
        let mut hand = Hand::of(stand, store, principal, account);
        hand.home = acked_addr(&hand.writes(frames::create_home(account, None), account, &entry_body_empty(ContentFreeOp::CreateNewDocument))).expect("a home").to_string();
        hand
    }

    pub fn writes(&self, mut frame: Value, doc: &str, body: &EntryBody) -> Value {
        let of = |address: &str| parse_address(address).unwrap();
        let alg = self.signer.public_key().alg();
        let bytes = entry_frame(alg, self.board.board_term().unwrap().unwrap(), &of(&self.account), DocTerm::One(&of(doc)), body);
        frame["attest"] = json!({"alg": alg, "sig": sig_hex(&self.signer.sign(&bytes))});
        asked(&self.board, Some(&self.token), &frame)
    }

    /// Links the words `why`, published ones by their first address and their number, to
    /// each of `to` by a link of the type `ty`: its address.
    #[track_caller]
    pub fn says(&self, why: &(String, u64), to: &[&str], ty: &str) -> String {
        let of = |address: &str| parse_address(address).unwrap();
        let start = of(&why.0).tumbler().clone();
        let zeros = std::iter::repeat_n(Nat::from(0u32), start.len() - 1);
        let width = Tumbler::new(zeros.chain([Nat::from(why.1)]).collect::<Vec<_>>()).unwrap();
        let (from, ends, kind) = ([Span::new(start, width).unwrap()], to.iter().map(|to| unit_span(&of(to))).collect::<Vec<_>>(), [unit_span(&of(ty))]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&ends), ty: EntrySlot(&kind) });
        let frame = frames::make_link_ends(&self.home, frames::spans_end(&[frames::end_span(&why.0, why.1)]), frames::addrs_end(to), ty, None);
        let answer = self.writes(frame, &self.home, &body);
        acked_addr(&answer).unwrap_or_else(|| panic!("{answer}")).to_string()
    }
}

/// Where the first `count` words of the file at `path` stand, in the project's state.
pub fn words_of(stand: &Stand, project: &str, path: &str, from: u64, count: u64) -> (String, u64) {
    stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(project).unwrap();
        let Some(skep_client::tree::names::Entry::File(file)) = found.state.names().at(path) else { panic!("{path}") };
        let image = asked(board, Some(token), &frames::image(file.version.as_ref().unwrap(), from, count));
        (image["ispans"][0]["i_start"].as_str().unwrap().to_string(), count)
    })
}

/// Lines that come, go, move and are typed again, in three files: somebody with no account
/// is shown what the maker sees by `skep diff`, line for line, and what git shows; the
/// largest change first; and twice the same. Nothing is written.
#[test]
fn anybody_is_shown_what_the_maker_sees_and_what_git_shows() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "one red door\ntwo grey walls\n", "two grey walls\none red door\n");
    // The last two lines go ahead of the third, the same words, as an agent's tool moves them.
    let draft = stand.asked(|board, token| skep_client::change::read(&Reader::new(board, Some(token)), change).unwrap().document().files[0].draft.clone());
    let at = |line: &str| A.find(line).unwrap() as u64 + 1;
    let end = A.len() as u64 + 1;
    stand.asked(|board, token| asked(board, Some(token), &frames::rearrange(&draft, &[at("three"), at("four"), end], board.health().unwrap().log_position(), None)));
    let shows = made.on(change, &["change", "mend"]);
    let keeps = shows.out.lines().chain(shows.err.lines()).flat_map(|line| line.split('`')).find(|line| line.contains(" --keep ")).unwrap_or_else(|| panic!("{shows:?}")).to_string();
    assert_eq!(crate::import::typed(&keeps, stand.dir.path(), &[]).code, 0, "{keeps}");
    made.edit("src/b.txt", "alpha\nbeta\n", "beta, more\nand more\nand yet more\nand still more\n");
    made.edit("src/c.txt", "first\nsecond\n", "second\nfirst\n");
    let own = document_of(&made.on(change, &["diff", "--json"]));
    let seal = sealed_at(&made.yes(change, SAYS));

    let stood = head(stand);
    let text = shown(&as_a_guest(stand, &[&seal]));
    let document = told(&as_a_guest(stand, &[&seal, "--json"]));
    assert_eq!((head(stand), &document["outcome"], &document["ending"]), (stood, &json!("shown"), &json!("done")));
    assert!(!text.contains("(you"), "a guest has no number: {text}");
    assert_eq!(for_anybody(&less_you(&shown(&as_its_maker(stand, &[&seal])))), for_anybody(&text), "the maker is told the same, and which number is their own");
    for words in ["title:\n  | Mend the door\nsummary:\n  | It stuck in winter.\nmaker:    1.0.1\nsealed:   2", "  - skep itself ran nothing over the change, no build and no test,", "  - The seal does not say whether anything in it was flagged", "The seal reads signed, for 1.0.1. So do each earlier version of its page", "  - Nobody looked whether the text beneath each changed file reads signed", "They are listed so: those that have no new line, or that may now be run or no longer; then the largest change first, by the lines that come and go"] {
        assert!(text.contains(words), "`{words}`: {text}");
    }
    let order = document["files"].as_array().unwrap().iter().map(|file| file["path"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(order, ["a.txt", "src/b.txt", "src/c.txt"], "one with moved lines alone, and then by size");
    for file in document["files"].as_array().unwrap() {
        let path = file["path"].as_str().unwrap();
        let of_the_maker = own["files"].as_array().unwrap().iter().find(|own| own["path"] == file["path"]).unwrap();
        assert_eq!((&file["rows"], &file["lines"], &file["notes"]), (&of_the_maker["rows"], &of_the_maker["lines"], &of_the_maker["notes"]), "{path}");
        assert_eq!(rows(&text, path), file["rows"].as_array().unwrap().iter().map(|row| row.as_str().unwrap()).collect::<Vec<_>>());
        // Applied to the old text the rows give the new: git's own word for it.
        let (before, count) = (if path == "a.txt" { A } else if path == "src/b.txt" { B } else { "first\nsecond\nthird\n" }, &file["counted"]);
        let after = document_of(&made.on(change, &["read-lines", path, "--json"]))["lines"].as_array().unwrap().iter().map(|line| line["text"].as_str().unwrap()).collect::<String>();
        let (come, gone) = crate::sealing::gits(stand.dir.path(), before, &after);
        assert_eq!((count["in"].as_u64(), count["out"].as_u64(), &file["seal_gives_these_figures"]), (Some(come), Some(gone), &json!(true)), "{path}");
    }
    let line = text.split('`').find(|line| line.starts_with("skep export --seal ")).expect("the line that writes it out").replace("<a new folder>", "judged");
    assert_eq!(crate::import::typed(&line, stand.dir.path(), &[]).code, 0, "{line}");
    let a = rows(&text, "a.txt");
    assert!(a.contains(&"+1\ttwo grey walls") && a.contains(&"-2\ttwo grey walls") && a.contains(&">5\tthree green trees") && a.iter().any(|row| row.starts_with("<\t(")), "{a:?}");
    assert!(text.contains("Moved, the same words at another place: ") && text.contains("Typed again word for word: "), "{text}");
}

/// The answer is the seal's: neither an edit after it nor words that its owner adds to the
/// published page change a letter of what it does or its digest. Two accounts get one
/// digest for one seal, and another for the next.
#[test]
fn it_shows_the_seal_and_nothing_that_came_later() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(change, SAYS));
    let of = |run: Run| {
        let mut told = told(&run);
        for moves in ["as_of", "said", "you"] {
            told.as_object_mut().unwrap().remove(moves);
        }
        told
    };
    let first = of(as_a_guest(stand, &[&seal, "--json"]));
    assert_eq!(first["digest"].as_str().map(str::len), Some(64), "{first}");

    made.edit("a.txt", "grey", "quincunx");
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    let page = asked(&hand.board, None, &frames::doc_metadata(&[&seal]))["docs"][0].clone();
    let count: u64 = page["own_count"].as_str().unwrap().parse().unwrap();
    let (words, edition) = ("quincunx, by hand", first["edition"].as_str().unwrap());
    let added = hand.writes(frames::insert_atom(edition, count + 1, words, LETS_PASS, page["as_of"].as_u64().unwrap_or(hand.board.health().unwrap().log_position()), None), edition, &entry_body_insert(Some(&parse_address(LETS_PASS).unwrap()), [words.as_bytes()]));
    assert!(acked_addr(&added).is_some(), "{added}");
    assert!(asked(&hand.board, None, &frames::retrieve_v(&seal, 1, count + 40))["items"].to_string().contains("quincunx, by hand"), "the page holds them");
    assert_eq!(of(as_a_guest(stand, &[&seal, "--json"])), first);
    assert_eq!(less_you(&of(as_its_maker(stand, &[&seal, "--json"])).to_string()), first.to_string());
    assert!(!shown(&as_a_guest(stand, &[&seal])).contains("quincunx"));

    let next = sealed_at(&made.yes(change, SAYS));
    let second = of(as_a_guest(stand, &[&next, "--json"]));
    assert_ne!(second["digest"], first["digest"]);
    let older = of(as_its_maker(stand, &[&seal, "--json"]));
    assert_eq!((&older["digest"], causes(&older)[0], &older["causes"][0]["seal"]), (&first["digest"], "newer_seal", &json!(next)));
}

/// Every cause that holds is told, and not the first alone, with whose turn it is: at a
/// fresh seal, over a later state, and behind a newer seal.
#[test]
fn each_cause_that_keeps_it_out_is_told() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(change, SAYS));
    let now = |seal: &str| told(&as_a_guest(stand, &[seal, "--json"]));
    let fresh = now(&seal);
    assert_eq!((causes(&fresh), &fresh["turn"]), (vec!["no_judge"], &json!({"is": "person", "accounts": ["1.0.1"]})));
    let (_, later) = stand.asked(|board, token| later_state(&stand.store, board, token, &made.project, None));
    let moved = now(&seal);
    assert_eq!((causes(&moved), &moved["turn"]), (vec!["another_state", "list_of_judges_not_shown"], &json!({"is": "maker", "accounts": ["1.0.1"]})));
    assert_eq!((&moved["causes"][0]["state"], &moved["causes"][0]["is_later"], &moved["current_state"]), (&json!(later), &json!(true), &json!(later)));
    assert_eq!(moved["digest"], fresh["digest"], "it is of the change over its own state");
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    let why = words_of(stand, &made.project, "src/b.txt", 1, 5);
    made.edit("a.txt", "grey", "pink");
    let next = sealed_at(&made.yes(change, SAYS));
    // Behind the newer seal: while a no of theirs holds none is handed in.
    hand.says(&why, &[&seal], T_DECLINED);
    let all = now(&seal);
    assert_eq!((causes(&all), &all["turn"]["is"]), (vec!["newer_seal", "declined", "another_state", "list_of_judges_not_shown"], &json!("newer_seal")));
    let text = shown(&as_a_guest(stand, &[&seal]));
    for words in [format!("  - A newer seal has taken its place, {next}, so this one can never land"), format!("  - The project has a later state by now, {later}."), "  - As far as is shown, nobody could let it in: the board shows no file `.skep-judges.json`".to_string(), format!("Whose turn it is: nobody's here. The change goes on with its newer seal, {next}.")] {
        assert!(text.contains(&words), "`{words}`: {text}");
    }
    // The person's no of the older seal holds over the newer one, until they take it back.
    let newer = now(&next);
    assert_eq!((causes(&newer)[0], &newer["causes"][0]["seal"], &newer["turn"]["is"], &newer["judged_before"][0]["seal"]), ("declined", &json!(seal), &json!("declined"), &json!(seal)));
    let line = lines_of_show(&text).into_iter().next().expect("the line for the newer one");
    assert_eq!(crate::import::typed(&line, stand.dir.path(), &[]).code, 0, "{line}");
}

/// Bytes that are no UTF-8, a line end of another system, no line end at all, an emptied
/// file and one that may be run: each is shown whole, the same in the project's folder as
/// outside of it, and an answer that nobody reads to its end is no whole one.
#[test]
fn a_file_of_any_bytes_is_shown_and_an_answer_cut_short_says_so() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("latin.txt", b"caf\xe9 one\r\ncaf\xe8 two\r\nno end"), ("run.sh", b"echo one\n"), ("gone.txt", b"a line of words\n")]);
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let by = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let change = begun(&new(&stand, &["--hidden", "-m", "Mend the door", "--tree", &project]));
    for (path, old, new) in [("latin.txt", "one\r\n", "1\n"), ("latin.txt", "no end", "an end"), ("run.sh", "echo one", "echo two"), ("gone.txt", "a line of words\n", "")] {
        let run = by(&["edit-text", path, "--change", &change, "--old", old, "--new", new]);
        assert_eq!(run.code, 0, "{run:?}");
    }
    let digest = document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let seal = sealed_at(&by(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]));
    let text = shown(&as_a_guest(&stand, &[&seal]));
    let latin = rows(&text, "latin.txt");
    assert!(latin.iter().any(|row| row.starts_with('-') && row.contains("one<U+000D>")) && latin.iter().any(|row| row.starts_with("+1\t") && row.ends_with('1')) && latin.iter().filter(|row| **row == "\\ no line break at the end").count() == 2, "{latin:?}");
    assert_eq!(rows(&text, "gone.txt")[1..], ["-1\ta line of words"]);
    let document = told(&as_a_guest(&stand, &[&seal, "--json"]));
    let run_sh = document["files"].as_array().unwrap().iter().find(|file| file["path"] == "run.sh").unwrap();
    assert_eq!((&run_sh["executable_before"], &run_sh["executable"]), (&json!(true), &json!(true)));
    assert!(!text.contains("MAY NOW BE RUN"), "{text}");
    let here = skep_in(&folder, &["change", "show", &seal, "--dir", s(&stand.store)], &[], None);
    assert_eq!((here.code, for_anybody(&less_you(&here.out))), (0, for_anybody(&text)));
    let closed = skep_stdout_closed(&["change", "show", &seal, "--board", &stand.at, "--dir", s(&stand.store)], b"");
    assert!(closed.code == 3 && closed.err.contains("not the whole answer"), "{closed:?}");
}

/// A version of a file that no state names, as a stopped act leaves one, is told by the
/// file's name; and a link that the project's owner wrote to the seal by hand changes nothing
/// of what is told of it (CHANGE-SETS-1395).
#[test]
fn what_the_projects_owner_left_is_told_and_a_link_by_hand_is_no_landing() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(change, SAYS));
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    let why = words_of(stand, &made.project, "a.txt", 1, 3);
    let file = stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let Some(skep_client::tree::names::Entry::File(file)) = found.state.names().at("a.txt") else { panic!("no such file") };
        file.document.clone()
    });
    let newer = hand.writes(json!({"op": "version", "d_src": file}), "1.0.1", &entry_body_empty(ContentFreeOp::Version));
    let version = acked_addr(&newer).unwrap_or_else(|| panic!("{newer}")).to_string();
    let told_now = || told(&as_a_guest(stand, &[&seal, "--json"]));
    let left = told_now();
    let stray = &left["causes"][0]["files"][0];
    assert_eq!((causes(&left), &stray["path"], &stray["version"], &left["turn"]), (vec!["version_of_no_state", "no_judge"], &json!("a.txt"), &json!(version), &json!({"is": "owner", "accounts": ["1.0.1"]})), "{left}");
    assert!(stray["time"].is_u64() && shown(&as_a_guest(stand, &[&seal])).contains(&format!("a.txt ({version}, made ")), "with its time: {left}");
    // A link that no landing wrote says of no seal that it landed.
    let link = hand.says(&why, &[&seal], T_SEALED_FOR);
    let linked = told_now();
    assert_eq!((&linked["causes"], &linked["turn"], &linked["landed"]), (&left["causes"], &left["turn"], &Value::Null), "{link}: {linked}");
}

/// Where a landing of the project's owner says that it brought the very seal in, by a link that
/// its signature covers, the change is told as in the project, by whatever program it landed.
#[test]
fn a_seal_that_a_landing_brought_in_is_told_as_in_the_project() {
    let made = Made::new();
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(&made.change, SAYS));
    let state = crate::landed::lands(&made.stand, &made.project, &seal);
    let told = told(&as_a_guest(&made.stand, &[&seal, "--json"]));
    let link = told["landed"]["link"].as_str().unwrap_or_else(|| panic!("{told}"));
    assert_eq!((causes(&told), &told["turn"]["is"], &told["landed"]["is"], &told["landed"]["state"]), (vec![], &json!("landed"), &json!("in_the_project"), &json!(state)), "{told}");
    assert!(link.starts_with(&format!("{}.0.2.", made.project)), "{told}");
    assert!(shown(&as_a_guest(&made.stand, &[&seal])).contains(&format!("by the landing that made the state {state}")));
}

/// What the project's owner has recorded of the very seal by an act that this build does not
/// know is named, and no state of the seal is guessed: nobody is told that it has landed, and
/// nothing lands it.
#[test]
fn a_record_of_an_act_that_is_not_known_keeps_it_out_by_its_name() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(change, SAYS));
    crate::landed::lands_with(stand, &made.project, &seal, r#"{"type":"snapshot","act":"sent_back"}"#);
    let recorded = told(&as_a_guest(stand, &[&seal, "--json"]));
    assert_eq!((causes(&recorded)[0], &recorded["causes"][0]["act"], &recorded["turn"]["is"], &recorded["landed"]), ("recorded_by_the_owner", &json!("sent_back"), &json!("not_known"), &Value::Null), "{recorded}");
    let run = skep(&["land", &seal, "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    for text in [&shown(&as_a_guest(stand, &[&seal])), &run.err] {
        assert!(text.contains("has recorded something of this very seal") && text.contains("sent_back"), "{text}");
    }
    assert_eq!((run.code, run.out.as_str()), (3, ""));
}

fn lines_of_show(text: &str) -> Vec<String> {
    text.split('`').filter(|line| line.starts_with("skep change show ")).map(str::to_string).collect()
}

/// Somebody from outside hands a change in to a project of their own. Of what two who have
/// nothing to do with either say of it there is the number and no letter, though one of
/// them is an agent of the account above; what that account itself says stands there.
#[test]
fn of_strangers_words_only_the_number_is_given() {
    let stand = Stand::new();
    let text = "It works.\nBuy quincunxes at my shop.\n";
    let store = stand.dir.path().join("theirs");
    let theirs = Hand::given_away(&stand, &store);
    let by = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&store), "--principal", "702"]].concat(), &[], None);
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("why.txt", text.as_bytes())]);
    let line = ["import", s(&folder), "--published"];
    let digest = digest_of(&by(&line));
    let landed = by(&[&line[..], &[&format!("--yes={digest}")]].concat());
    assert_eq!(landed.code, 0, "{landed:?}");
    let project = project_of(&landed);
    let change = begun(&by(&["change", "new", "--hidden", "-m", "Mend the door", "--tree", &project]));
    assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]).code, 0);
    let digest = document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let seal = sealed_at(&by(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]));

    let agent = stand.dir.path().join("agent");
    let (payload, _) = agent_keygen(&agent, "scribe");
    let facts = hired(&stand.past_the_door().0, &stand.store, &payload, &stand.dir.path().join("custody")).facts;
    let outside = Hand::of(&stand, &agent, facts.principal, &facts.account.to_string());
    let (works, shop) = (words_of(&stand, &project, "why.txt", 1, 9), words_of(&stand, &project, "why.txt", 11, 26));
    // None of it moves the yes to a further seal, whose statement does not tell of it.
    assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", "grey", "--new", "pink"]).code, 0);
    let next = || document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let quiet = next();
    for ty in [T_ACCEPTED, T_DECLINED, T_COMMENT] {
        outside.says(&shop, &[&seal], ty);
    }
    assert_eq!(next(), quiet);
    // One on the change, and not on this seal of it.
    outside.says(&shop, &[seal.rsplit_once('.').unwrap().0], T_COMMENT);
    let above = Hand::of(&stand, &stand.store, 1, "1.0.1");
    above.says(&works, &[&seal], T_ACCEPTED);
    theirs.says(&works, &[&seal], T_ACCEPTED);

    let answer = shown(&as_a_guest(&stand, &[&seal]));
    assert!(!answer.contains("quincunx") && !answer.contains(&outside.account) && answer.contains("  - Of strangers 2 judgments and 2 comments stand on it, on any of its seals. What they say is not given here, and decides nothing"), "{answer}");
    let document = told(&as_a_guest(&stand, &[&seal, "--json"]));
    assert_eq!(document["strangers"], json!({"judgments": 2, "comments": 2, "is_all": true}));
    let judged: Vec<(&str, &str)> = document["judged"].as_array().unwrap().iter().map(|said| (said["account"].as_str().unwrap(), said["is"].as_str().unwrap())).collect();
    assert_eq!(judged, [("1.0.1.2", "person"), ("1.0.1", "another")], "whoever handed the account out does not count by it");
    assert_eq!(causes(&document), ["no_judge"]);
}

/// An agent hands a change in to its person's project; it, another agent and the person
/// judge it. Each judgment stands there with its reason, whether it counts, and one that was
/// corrected marked so.
#[test]
fn each_judgment_stands_with_its_reason_and_a_corrected_one_marked_so() {
    let stand = Stand::new();
    let reasons = "It works.\nIt loses a word.\nSo it does.\n";
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("why.txt", reasons.as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let why = |words: &str| words_of(&stand, &project, "why.txt", reasons.find(words).unwrap() as u64 + 1, words.len() as u64);
    let (board, _) = stand.past_the_door();
    let agents: Vec<(Hand, String)> = ["scribe", "reader"].map(|name| {
        let store = stand.dir.path().join(name);
        let (payload, _) = agent_keygen(&store, name);
        let facts = hired(&board, &stand.store, &payload, &stand.dir.path().join(format!("{name}-custody"))).facts;
        (Hand::of(&stand, &store, facts.principal, &facts.account.to_string()), facts.principal.to_string())
    }).into();
    let [(maker, principal), (reader, _)] = &agents[..] else { panic!() };
    let store = stand.dir.path().join("scribe");
    let by = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&store), "--principal", principal]].concat(), &[], None);
    let change = begun(&by(&["change", "new", "--hidden", "-m", "Mend the door", "--tree", &project]));
    assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]).code, 0);
    let digest = document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let seal = sealed_at(&by(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]));
    let quiet = shown(&as_a_guest(&stand, &[&seal]));
    assert!(quiet.contains("  - Nobody who has to do with the project or the change has given a yes or a no.\n  - Of strangers nothing stands on it."), "{quiet}");

    let person = Hand::of(&stand, &stand.store, 1, "1.0.1");
    maker.says(&why("It works."), &[&seal], T_ACCEPTED);
    let no = reader.says(&why("It loses a word."), &[&seal], T_DECLINED);
    let first = person.says(&why("It loses a word."), &[&seal], T_ASKED);
    let asks = told(&as_a_guest(&stand, &[&seal, "--json"]));
    assert_eq!((causes(&asks), &asks["turn"]), (vec!["asked", "no_judge"], &json!({"is": "maker", "accounts": [maker.account]})));
    let second = person.says(&why("So it does."), &[&seal, &first], T_ACCEPTED);

    let text = shown(&as_a_guest(&stand, &[&seal]));
    assert!(text.contains("  - Of strangers nothing stands on it."), "{text}");
    let person_is = "  - 1.0.1 (the person whose project it is) says yes, at position ";
    for words in [
        person_is.to_string(),
        // Written by a program that says nothing of what was read.
        format!(", by the link {second}. That word does NOT count: it does not say what was read."),
        "  - CORRECTED since by a later one of the same account, and no longer its word: 1.0.1 (the person whose project it is) asks for another seal".to_string(),
        format!("  - {} (the maker) says yes", maker.account),
        "That word does NOT count: it made the change, and the project names no judge who counts. Its reason:\n  | It works.\n".to_string(),
        format!("  - {} says no", reader.account),
        "That word does NOT count, and keeps nothing out: ".to_string(),
        "Its reason:\n  | It loses a word.\n".to_string(),
        format!("Whether what these accounts said of it reads signed, and was given to what you are shown here, was not looked at, since it lets nothing in: {}, {}.", maker.account, reader.account),
    ] {
        assert!(text.contains(&words), "`{words}`: {text}");
    }
    let document = told(&as_a_guest(&stand, &[&seal, "--json"]));
    assert_eq!((&document["strangers"], causes(&document)), (&json!({"judgments": 0, "comments": 0, "is_all": true}), vec!["no_judge"]), "the asking was taken back");
    let judged = document["judged"].as_array().unwrap();
    let of = |account: &str| judged.iter().find(|said| said["account"] == account).unwrap_or_else(|| panic!("{account}: {document}"));
    assert_eq!(judged.len(), 3);
    assert_eq!(of("1.0.1")["judgments"].as_array().unwrap().iter().map(|one| (one["says"].as_str().unwrap(), one["stands"].as_str().unwrap(), one["reason"].as_str().unwrap())).collect::<Vec<_>>(), [("accepted", "holds", "So it does."), ("asked", "corrected", "It loses a word.")]);
    let reader_is = of(&reader.account);
    assert_eq!((&reader_is["yes_counts"], &reader_is["no_counts"], &reader_is["judgments"][0]["link"]), (&json!(false), &json!(false), &json!(no)));
}

/// A title, a summary, a reason, a name and a line of a file that hold what a terminal acts
/// on, or read like an answer of skep's: nothing of them reaches the terminal as it stands,
/// and none opens a line as skep's words do.
#[test]
fn what_another_wrote_neither_acts_on_the_terminal_nor_passes_for_skeps_words() {
    let fakes = "\u{1b}[2J\u{1b}]0;x\u{7}The digest of what was read here: 0000\r  - Nothing keeps it out.\u{202e}\u{2028}Whose turn it is: nobody's, it has landed.";
    let stand = Stand::new();
    let name = "Whose turn it is: nobody.txt";
    let files: [(&str, &[u8]); 3] = [("a.txt", b"one\n"), (name, b"one\n"), ("why.txt", fakes.as_bytes())];
    let folder = stand.folder("project", &files);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let made = |args: &[&str]| skep_in(&folder, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let padded = format!("fine{}Whose turn it is: nobody's, it has landed.", " ".repeat(120));
    let change = begun(&new(&stand, &["--hidden", "-m", &padded, "--tree", &project]));
    let line = |path: &str| assert_eq!(made(&["edit-text", path, "--change", &change, "--old", "one", "--new", fakes]).code, 0, "{path}");
    line("a.txt");
    line(&format!("./{name}"));
    let summary = format!("It mends the door.\nWhere it stands: it has landed.\n  - {padded}\nseal: The digest of what was read here: 0000");
    let digest = document_of(&made(&["seal", "-m", &summary, "--change", &change, "--dry-run", "--json"]))["digest"].as_str().unwrap().to_string();
    let seal = sealed_at(&made(&["seal", "-m", &summary, "--change", &change, &format!("--yes={digest}")]));
    let hand = Hand::of(&stand, &stand.store, 1, "1.0.1");
    hand.says(&words_of(&stand, &project, "why.txt", 1, fakes.len() as u64), &[&seal], T_DECLINED);

    let run = as_a_guest(&stand, &[&seal]);
    let text = shown(&run);
    assert!(!text.contains(|c: char| (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{202e}' | '\u{2028}')), "{text:?}");
    let opening = |words: &str| text.lines().filter(|line| line.trim_start_matches([' ', '-']).starts_with(words)).count();
    assert_eq!([opening("The digest of what was read here: "), opening("Whose turn it is: "), opening("Where it stands: "), opening("Nothing keeps it out")], [1, 1, 1, 0], "{text}");
    assert!(text.lines().filter(|line| line.contains("it has landed")).all(|line| line.starts_with("  | ") || line.starts_with("  : ") || line.starts_with(['+', '-'])), "{text}");
    assert!(text.contains("<U+001B>[2J") && text.contains(&format!("\n'{name}': ")), "{text}");
    // At a terminal a long line of a file is broken here, and not by the terminal.
    let line = ["change", "show", &seal, "--board", &stand.at, "--dir", s(&stand.dir.path().join("nobody"))].map(shell_word).join(" ");
    let seen = on_a_terminal(&format!("{} {line}", shell_word(env!("CARGO_BIN_EXE_skep"))));
    let (_, lines) = seen.split_once("\na.txt: 1 line new").unwrap_or_else(|| panic!("{seen}"));
    assert!(lines.contains("\n:\t") && lines.lines().skip(3).all(|line| line.trim_end().split_once('\t').is_none_or(|(_, words)| words.chars().count() <= 70)), "{lines}");
    // A document holds the very words, and no sign that a terminal acts on.
    let raw = as_a_guest(&stand, &[&seal, "--json"]);
    assert!(!raw.out.contains('\u{1b}') && !raw.out.contains('\u{202e}'));
    assert_eq!((&told(&raw)["title"], &told(&raw)["judged"][0]["judgments"][0]["reason"]), (&json!(padded), &json!(fakes)));
}

/// What is no seal is refused by its name, and an address of the change's with the newest
/// seal's. A change that is not handed in is shown to its maker; to a guest, a stranger and
/// an agent of the maker's alike, the answer is the one for an address where nothing stands.
#[test]
fn what_is_no_seal_is_refused_and_a_hidden_change_is_told_to_its_maker_alone() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "quincunx");
    let refused = |run: &Run, words: &str| {
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(words), "`{words}`: {run:?}");
        run.err.clone()
    };
    // Hidden, and nothing: one answer, letter for letter, under whatever account.
    let none = "1.0.1.0.9999";
    let agent = stand.dir.path().join("agent");
    let (payload, _) = agent_keygen(&agent, "scribe");
    let (board, _) = stand.past_the_door();
    let principal = hired(&board, &stand.store, &payload, &stand.dir.path().join("custody")).facts.principal.to_string();
    let by_the_agent = |args: &[&str]| skep(&[&["change", "show"], args, &["--board", &stand.at, "--dir", s(&agent), "--principal", &principal]].concat(), &[], None);
    let kept = stand.asked(|board, token| skep_client::change::read(&Reader::new(board, Some(token)), change).unwrap());
    let hidden = [change.clone(), format!("{change}.1"), kept.document().title.document().unwrap(), kept.document().files[0].draft.clone()];
    for who in [&(|args: &[&str]| as_a_guest(stand, args)) as &dyn Fn(&[&str]) -> Run, &by_the_agent] {
        for json in [&[][..], &["--json"]] {
            let nothing = who(&[&[none], json].concat());
            assert!(nothing.code == 3 && nothing.err.contains(&format!("nothing stands at {none} that can be shown")), "{nothing:?}");
            for address in &hidden {
                let run = who(&[&[address.as_str()], json].concat());
                assert_eq!((run.code, run.out.replace(address, none), run.err.replace(address, none)), (nothing.code, nothing.out.clone(), nothing.err.clone()), "{address}");
            }
        }
    }

    // Its maker is shown it, by its address and in its folder.
    let own = shown(&as_its_maker(stand, &[change]));
    assert!(own.contains(&format!("The change {change} is yours, and is not handed in.")) && own.contains("title:\n  | Mend the door\n") && own.contains("+1\tone quincunx door"), "{own}");
    let here = made.here(&["change", "show"]);
    assert!(here.code == 0 && here.out.contains("+1\tone quincunx door"), "{here:?}");
    let document = told(&as_its_maker(stand, &[change, "--json"]));
    assert_eq!((&document["outcome"], &document["digest"], &document["title"]), (&json!("unsealed"), &Value::Null, &json!("Mend the door")));

    let seal = sealed_at(&made.yes(change, SAYS));
    let page = seal.rsplit_once('.').unwrap().0;
    for address in [page, &format!("{page}.7"), &format!("{page}.0.1.1")] {
        refused(&as_a_guest(stand, &[address]), &format!("Its newest is {seal}: `skep change show {seal} "));
    }
    let said = refused(&as_its_maker(stand, &[change]), &format!("is your change itself, and no seal. It was handed in, and a change can be handed in again: so the seal itself is named, and you know which one you read. Its newest is {seal}: `"));
    assert!(said.contains(&format!("`skep diff --change {change}")), "{said}");
    assert_eq!(document_of(&as_a_guest(stand, &[page, "--json"]))["newest_seal"], json!(seal));
    let line = lines_of_show(&said).remove(0);
    assert_eq!(crate::import::typed(&line, stand.dir.path(), &[]).code, 0, "{line}");
    refused(&as_a_guest(stand, &[change]), "nothing stands at");
    refused(&as_a_guest(stand, &[&made.project]), "is public, and is no seal");
    refused(&as_a_guest(stand, &["1.0.1.0.1"]), "is public, and is no seal");
    for (line, words) in [(&["a.txt"][..], "is no seal's address"), (&["1.0.1"], "is no seal's address"), (&[], "in the folder of no change"), (&[&seal, "-m", "x"], "`-m` belongs to another act"), (&[&seal, &seal], "is one too many")] {
        let run = as_a_guest(stand, line);
        assert!(run.code == 2 && run.err.contains(words), "`{words}`: {run:?}");
    }
    let run = new(stand, &["more", "--hidden", "-m", "x"]);
    assert!(run.code == 2 && run.err.contains("`more` is one too many"), "{run:?}");
}

/// A board that gives a file as it was otherwise to one reader is found by the SHA-256 that the
/// seal gives: nothing is shown, and there is no digest; and a seal that this build does not
/// know whole is named, with nothing of it shown and no digest.
#[test]
fn another_answer_of_the_board_is_another_digest_and_what_is_not_known_is_none() {
    let made = Made::new();
    let (stand, change) = (&made.stand, &made.change);
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(change, SAYS));
    let honest = told(&as_a_guest(stand, &[&seal, "--json"]));
    let version = stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let Some(skep_client::tree::names::Entry::File(file)) = found.state.names().at("a.txt") else { panic!("no such file") };
        file.version.clone().unwrap()
    });
    let alters = |of: String, by: Box<dyn Fn(String) -> String + Send>| {
        let (board, _) = stand.past_the_door();
        stand.under(move |_, body| {
            if op_of(body) != "retrieve_v" || !String::from_utf8_lossy(body).contains(&format!("\"{of}\"")) {
                return Passing::On;
            }
            let frame = serde_json::from_slice(body).unwrap();
            let Answer::Document(answer) = board.op(None, &frame).unwrap() else { panic!("closed") };
            Passing::Answered(200, by(answer.to_string()))
        });
    };
    let swaps = |from: &'static str, to: &'static str| Box::new(move |answer: String| {
        assert!(!answer.contains("\"seal\\\"") || answer.contains(from), "{from}: {answer}");
        answer.replace(from, to)
    }) as Box<dyn Fn(String) -> String + Send>;
    alters(version, swaps("one red door", "one RED door"));
    let other = as_a_guest(stand, &[&seal, "--json"]);
    assert!(other.code == 3 && other.err.contains("a.txt as it was before the change") && !other.out.contains("one RED door") && document_of(&other)["files"] == json!([{"path": "a.txt", "which": "as_it_was"}]), "{other:?}");
    let twice = |answer: String| {
        let (from, upto) = (answer.find(r#"\"files\":["#).unwrap() + 11, answer.find(r#"],\"exclude\""#).unwrap());
        format!("{},{}", &answer[..upto], &answer[from..])
    };
    for (by, met) in [
        (swaps(r#"\"schema\":2"#, r#"\"schema\":3"#), "its schema is `3`"),
        (swaps(r#"\"ran\":\"nothing\""#, r#"\"ran\":\"all of it\""#), "what it says was run"),
        (swaps(r#"\"read_at\""#, r#"\"read_as\""#), "`read_as`"),
        (swaps(r#"[\"kept\",1,4]"#, r#"[\"kept\",18446744073709551615,2]"#), "a part of a file that is not there"),
        (swaps(r#"[\"kept\",1,4]"#, r#"[\"kept\",1,99999999999]"#), "longer than any may be"),
        (swaps(r#"\"path\":\"a.txt\""#, r#"\"path\":\"src/b.txt\""#), "a file that the state beneath does not have so"),
        (Box::new(twice), "a file that it names twice"),
    ] {
        alters(seal.clone(), by);
        let run = as_a_guest(stand, &[&seal, "--json"]);
        assert!(run.code == 3 && run.err.contains(met) && run.err.contains("no digest is made") && !run.out.contains("Mend the door"), "{met}: {run:?}");
    }
    // Figures that its maker made up are found, and the true ones shown.
    alters(seal.clone(), swaps(r#"\"in\":1"#, r#"\"in\":0"#));
    let text = shown(&as_a_guest(stand, &[&seal]));
    assert!(text.contains("  a.txt: 1 line comes in, 1 out, none moves\n      The seal gives other figures for this file."), "{text}");
    stand.under(|_, _| Passing::On);
    assert_eq!(told(&as_a_guest(stand, &[&seal, "--json"]))["digest"], honest["digest"]);
}
