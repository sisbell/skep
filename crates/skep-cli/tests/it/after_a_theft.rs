//! What a stolen key shared, at a terminal: `skep retire` and `skep recover --stolen` show
//! each share that stands, and each line that they give is typed just as it stands, in
//! another folder, and ends its share, so that the reader, whose account stands beside the
//! giver's, reads no more by it. What they write on stdout is what it was.

use std::path::{Path, PathBuf};
use std::process::Command;

use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, Board, Scope};
use skep_client::ceremony::deposit::{deposit, Deposit, DepositKind};
use skep_client::ceremony::first_session::{first_session, FirstSessionReads};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::share::{issued, share, GrantState, Issuer};
use skep_client::sheet::Label;
use skep_client::sign::{signer_from_seed, Signer};
use skep_client::store::{FileStore, KeySelector, KeyStore};
use skep_identity::{Enrollment, Fingerprint};
use skep_signature::HybridSigner;

use crate::common::{on_a_terminal_typing, origin, s, shell_word, spawn};
use crate::hire::claimed;

/// A board whose owner's second device was stolen, and what its key has shared: a draft of
/// a part of the account that has no keys of its own, and the whole account, each with an
/// account beside that part.
struct Stolen {
    dir: tempfile::TempDir,
    _sd: skepd::Skepd,
    origin: String,
    board: Board,
    /// The owner's store, in a folder whose name a shell reads otherwise than it stands.
    owner: PathBuf,
    mine: Box<dyn Signer>,
    phone: HybridSigner,
    draft: String,
}

const PART: (&str, u64) = ("1.0.1.2", 702);
const READER: (&str, u64) = ("1.0.1.3", 703);

fn session<'b>(board: &'b Board, key: &dyn Signer, principal: u64) -> Session<'b> {
    handshake(board, Scope::Full, key, principal, Site::Session).expect("a session")
}

impl Stolen {
    fn new() -> Stolen {
        let dir = tempfile::tempdir().unwrap();
        let sd = spawn(&dir.path().join("board"), false);
        let origin = origin(sd.port());
        let owner = dir.path().join("the owner's store");
        let board = claimed(&origin, &owner, &dir.path().join("anchors"));
        let store = FileStore::open(&owner);
        let key = store.device_keys().unwrap().remove(0);
        let mine = store.signer(&KeySelector::Path(&key.path)).unwrap();
        let phone = signer_from_seed(&[81; 32]);
        let as_owner = session(&board, &*mine, 1);
        let entry = Enrollment::new(HybridSigner::public_key(&phone).clone(), false, Some("phone".into())).unwrap();
        assert!(deposit(&board, as_owner.token(), &Deposit { home: "1.0.1.0.1", subject: "1.0.1", kind: DepositKind::Enroll(vec![entry]), hand: Some(&*mine), id: "phone" }).is_ok());
        for (account, principal) in [PART, READER] {
            let Answer::Document(answer) = as_owner.op(&frames::delegate(account, principal, None)).unwrap() else { panic!() };
            assert!(answer["code"].is_null(), "{answer}");
        }
        as_owner.close().unwrap();
        // The thief, by the key alone.
        let as_thief = session(&board, &phone, PART.1);
        first_session(&board, &FirstSessionReads::take(&board, PART.0, &fp(&phone), None).unwrap(), &as_thief, &phone, None).expect("a home");
        let Answer::Document(answer) = as_thief.op(&frames::create_document(PART.0, false, None)).unwrap() else { panic!() };
        let draft = acked_addr(&answer).unwrap_or_else(|| panic!("{answer}")).to_string();
        let reader = parse_address(READER.0).unwrap();
        share(&board, &Issuer { token: as_thief.token(), account: PART.0, signer: &phone }, &parse_address(&draft).unwrap(), &reader).expect("the draft shared");
        as_thief.close().unwrap();
        let as_thief = session(&board, &phone, 1);
        share(&board, &Issuer { token: as_thief.token(), account: "1.0.1", signer: &phone }, &parse_address("1.0.1").unwrap(), &reader).expect("the account shared");
        as_thief.close().unwrap();
        Stolen { dir, _sd: sd, origin, board, owner, mine, phone, draft }
    }

    /// Whether the reader reads the draft, which lies neither above nor beneath them. `by`
    /// opens their account, whose own keys are none.
    fn is_read(&self, by: &dyn Signer) -> bool {
        let reader = session(&self.board, by, READER.1);
        let Answer::Document(answer) = reader.op(&frames::span_set(&self.draft)).unwrap() else { panic!() };
        reader.close().unwrap();
        answer["resp"] == "span_set"
    }

    fn standing(&self) -> usize {
        [PART.0, "1.0.1"].iter().flat_map(|account| issued(&self.board, None, account).unwrap()).filter(|(_, state)| *state == GrantState::Live).count()
    }

    /// Types `line` at a terminal, and then `typed`: the exit, stdout and the screen.
    fn types(&self, line: &str, typed: &str) -> (i32, String, String) {
        let (out, code) = (self.dir.path().join("out"), self.dir.path().join("code"));
        let _ = std::fs::remove_file(&code);
        let seen = on_a_terminal_typing(&format!("{} {line} > {}; echo $? > {}", shell_word(env!("CARGO_BIN_EXE_skep")), shell_word(s(&out)), shell_word(s(&code))), typed, &code);
        let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the exit: {e}: {seen}"));
        (exit.trim().parse().unwrap(), std::fs::read_to_string(&out).unwrap(), seen)
    }
}

fn fp(key: &HybridSigner) -> Fingerprint {
    Fingerprint::of(HybridSigner::public_key(key))
}

/// The lines that end a share, as the screen shows them between their marks.
fn lines_given(seen: &str) -> Vec<String> {
    seen.split('`').filter(|part| part.starts_with("skep share --revoke ")).map(str::to_string).collect()
}

/// Types `line` as it stands into a shell in an empty folder, as somebody does who has just
/// opened a terminal: nothing of the run that gave it is set there.
fn typed_elsewhere(line: &str, folder: &Path) {
    std::fs::create_dir_all(folder).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_skep")).parent().unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let run = Command::new("/bin/bash").args(["-c", line]).current_dir(folder).env_clear().env("PATH", path).env("HOME", folder).output().unwrap();
    assert_eq!(run.status.code(), Some(0), "{line}\n{}", String::from_utf8_lossy(&run.stderr));
}

/// `skep retire` OF THE STOLEN KEY, from a store that holds two keys and stands in a folder
/// with a space in its name: each line that it gives ends its share, in the account and in
/// the part of it that has no keys; and the same line again shows nothing more of them.
#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn each_line_that_a_retirement_gives_ends_its_share() {
    let t = Stolen::new();
    // A second key in the store, so that the part's principal finds none by itself.
    FileStore::open(&t.owner).generate(Some(Label::new("a spare one").unwrap())).unwrap();
    assert!(t.is_read(&*t.mine) && t.standing() == 2, "the premise");
    let phone = fp(&t.phone).to_hex();
    let line = format!("retire --fingerprint {} --board {} --dir {} --principal 1", &phone[..8], t.origin, shell_word(s(&t.owner)));
    let (exit, out, seen) = t.types(&line, &format!("{}\n", &phone[..8]));
    assert_eq!((exit, out.as_str()), (0, format!("retired {phone} at 1.0.1\n").as_str()), "{seen}");
    assert!(t.is_read(&*t.mine), "ending the key ends no share: {seen}");
    let given = lines_given(&seen);
    assert_eq!(given.len(), 2, "{seen}");
    assert!(given.iter().any(|line| line.contains(" --key ")) && given.iter().any(|line| !line.contains(" --key ")), "{given:?}");
    for line in &given {
        typed_elsewhere(line, &t.dir.path().join("elsewhere"));
    }
    assert!(!t.is_read(&*t.mine) && t.standing() == 0);
    let (exit, out, seen) = t.types(&line, "");
    assert!(exit == 3 && out.is_empty() && seen.contains("NO SHARE STANDS from any account"), "{exit} {out} {seen}");
}

/// `skep recover --stolen` ON A NEW DEVICE: its stdout says what it said, and each line that
/// it gives ends its share by the new key.
#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn each_line_that_a_recovery_gives_ends_its_share_by_the_new_key() {
    let t = Stolen::new();
    let device = t.dir.path().join("new device");
    let store = FileStore::open(&device);
    let new = store.generate(Some(Label::new("new notebook").unwrap())).unwrap().0;
    let phone = fp(&t.phone).to_hex();
    let paper = std::fs::read_dir(t.dir.path().join("anchors/a")).unwrap().next().unwrap().unwrap().path();
    let line = format!("recover --stolen --lost {} --anchor {} --board {} --dir {} --principal 1", &phone[..8], shell_word(s(&paper)), t.origin, shell_word(s(&device)));
    let (exit, out, seen) = t.types(&line, &format!("y\nkept\ny\n{}\n{}\n", &phone[..8], &new.to_hex()[..8]));
    assert_eq!(exit, 0, "{seen}");
    assert!(out.ends_with(&format!("enrolled {new}\nretired {phone}\n")), "{out}\n{seen}");
    let given = lines_given(&seen);
    assert_eq!(given.len(), 2, "{seen}");
    for line in &given {
        typed_elsewhere(line, &t.dir.path().join("elsewhere"));
    }
    let key = store.signer(&KeySelector::Path(&store.key_path(&new))).unwrap();
    assert!(!t.is_read(&*key) && t.standing() == 0);
}

/// THE LAST KEY OF THE STORE retired: what has to come first is given with the line, and
/// each of the lines, typed in their order, does what is said of it.
#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn what_comes_first_is_given_with_the_line_where_no_key_is_left() {
    let t = Stolen::new();
    let mine = Fingerprint::of(t.mine.public_key()).to_hex();
    let phone = fp(&t.phone).to_hex();
    let retire = |key: &str| format!("retire --fingerprint {} --board {} --dir {} --principal 1", &key[..8], t.origin, shell_word(s(&t.owner)));
    assert_eq!(t.types(&retire(&phone), &format!("{}\n", &phone[..8])).0, 0);
    let (exit, _, seen) = t.types(&retire(&mine), &format!("{}\n", &mine[..8]));
    assert_eq!(exit, 0, "{seen}");
    let of_the_account = seen.split("share ").find(|part| part.contains("written by the account: 1.0.1\r") || part.contains("written by the account: 1.0.1\n")).unwrap_or_else(|| panic!("{seen}")).to_string();
    let rest = &seen[seen.find(&of_the_account).unwrap()..];
    let typed: Vec<&str> = rest.split('`').filter(|part| part.starts_with("skep ")).take(3).collect();
    assert!(typed[0].starts_with("skep keygen") && typed[1].starts_with("skep recover ") && typed[2].starts_with("skep share --revoke "), "{typed:?}");
    // It asks for the name of the device.
    let (exit, _, asked) = t.types(typed[0].strip_prefix("skep ").unwrap(), "the same notebook\n");
    assert_eq!(exit, 0, "{asked}");
    let store = FileStore::open(&t.owner);
    let new = store.device_keys().unwrap().into_iter().map(|key| key.fingerprint.to_hex()).find(|key| *key != mine).expect("a new key");
    let paper = std::fs::read_dir(t.dir.path().join("anchors/a")).unwrap().next().unwrap().unwrap().path();
    let (exit, out, seen) = t.types(typed[1].strip_prefix("skep ").unwrap(), &format!("n\ny\nf\n{}\nkept\ny\n{}\n", s(&paper), &new[..8]));
    assert_eq!(exit, 0, "{seen}");
    assert!(out.contains(&format!("enrolled {new}")), "{out}\n{seen}");
    typed_elsewhere(typed[2], &t.dir.path().join("elsewhere"));
    assert_eq!(t.standing(), 1, "the part's alone is left");
}
