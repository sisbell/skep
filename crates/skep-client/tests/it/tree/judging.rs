//! Whose word counts on a change, by `skep_client::change::whose`, and which judgment
//! of an account holds, by `skep_client::change::judged`: over judgments, a record of
//! the judges and landings that are written by hand on the running board, some of them such
//! as no build makes, each by a seal that holds what it puts in and a yes that says what was
//! read (`by_hand`); and what a further seal goes by
//! (`skep_client::change::standing::before`).

use skep_client::board::frames::{T_ACCEPTED, T_ASKED, T_DECLINED, T_JUDGMENT, T_SEALED_FOR};
use skep_client::change::judged::{holding, Holding, Met, NotTold, Of, Signed, Verdict};
use skep_client::change::judges::{self, Judges, PATH};
use skep_client::change::whose::{Brought, Change, Is, Nobody, Otherwise, MAX_BYTES, Unread, Whose, WhyNot, Word, Yes};
use skep_client::board::Scope;
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::derive::principal_of;
use skep_client::sign::signer_from_seed;
use skep_client::tree::read::Reader;
use skep_client::verify::word::Retired;
use skep_identity::Enrollment;

use super::by_hand::{Changes, Part};
use super::*;
use crate::common::{bare, keyed_sub_account, wire_delegate, wire_enroll, wire_home, wire_link, wire_session};

/// A type of a judgment that no build has a row for.
const OF_A_LATER_BUILD: &str = "1.1.0.1.0.1.0.3.63.8.4";

/// The words that say why, each judgment's its own.
fn why(rig: &Rig, text: &str) -> StoredIspan {
    let (document, _) = rig.file(text);
    words(&document, 1, text.len() as u64)
}

fn of<'o>(seal: &'o str, account: &'o str) -> Of<'o> {
    Of { seal, account, is_the_person: false, before: None }
}

fn told(rig: &Rig, of: &Of<'_>) -> Option<Holding> {
    holding(&Reader::new(rig.board, Some(&rig.token)), of).expect("the judgments")
}

fn links(all: &[skep_client::change::judged::Judgment]) -> Vec<&str> {
    all.iter().map(|one| one.link.as_str()).collect()
}

/// Of the judgments of one account on one seal the one holds that nothing corrects;
/// of two at one moment the stricter one; two that are the same are one; and a private
/// one, one of the change alone and what others say decide nothing.
#[test]
fn of_an_accounts_judgments_the_one_holds_that_nothing_corrects() {
    let rig = Rig::new();
    let (edition, seal) = rig.file("what was sealed\n");
    let home = rig.document();
    let judges = |why: &StoredIspan, to: &[&str], ty: &str| rig.names(&home, std::slice::from_ref(why), to, ty, None);
    let now = || told(&rig, &of(&seal, ACCOUNT));

    // Somebody else's, ahead of the account's own in time and behind it in address.
    let (theirs, their_principal) = (signer_from_seed(&[52; 32]), 702);
    let another = keyed_sub_account(rig.board, &rig.dir.path().join("anchors"), &rig.signer, 2, their_principal, &theirs, "another");
    let session = wire_session(rig.board, their_principal, &theirs);
    let their_home = wire_home(rig.board, &session, &theirs, &another).expect("their home");
    let link = |to: &[&str], ty: &[&str]| {
        let owned = |all: &[&str]| all.iter().map(|one| one.to_string()).collect::<Vec<_>>();
        wire_link(rig.board, &session, &theirs, &another, &their_home, &[format!("{edition}.0.1.1")], &owned(to), &owned(ty)).expect("their link").0
    };
    let theirs_is = link(&[&seal], &[T_DECLINED]);
    assert_eq!(now(), None, "what another says is not the account's");

    // A private one is passed over by its own writer's reader too.
    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    let reason = why(&rig, "It works.\n");
    let start = format!("{}.{}", reason.chain, reason.first);
    rig.plain(&frames::make_link(&draft, &[&start], &[&seal], T_ACCEPTED, None));
    // So are one of the change's edition, and one that a second type stands beside.
    judges(&reason, &[&edition], T_ACCEPTED);
    assert_eq!(now(), None);

    let first = judges(&reason, &[&seal], T_ACCEPTED);
    let holding_first = now().expect("one holds");
    assert_eq!((holding_first.judgment.link.as_str(), holding_first.judgment.verdict, holding_first.signed), (first.as_str(), Verdict::Accepted, Signed::NotLookedAt));
    assert_eq!((holding_first.judgment.why.as_slice(), holding_first.judgment.at), (std::slice::from_ref(&reason), rig.link(&first).at));

    // The same once more is the same one.
    judges(&reason, &[&seal], T_ACCEPTED);
    assert_eq!(now(), Some(holding_first));

    // Two in a row, each correcting the one before; a copy of the first brings nothing back.
    let second = judges(&why(&rig, "It loses a word.\n"), &[&seal, &first], T_DECLINED);
    let third = judges(&why(&rig, "Alter that.\n"), &[&seal, &second], T_ASKED);
    judges(&reason, &[&seal], T_ACCEPTED);
    let holds = now().expect("one holds");
    assert_eq!((holds.judgment.link.as_str(), holds.judgment.verdict, links(&holds.corrected)), (third.as_str(), Verdict::Asked, vec![first.as_str(), &second]));
    assert_eq!((holds.beside.len(), holds.judgment.corrects), (0, vec![second.clone()]));

    // As it was before the third.
    let then = told(&rig, &Of { before: rig.link(&third).at, ..of(&seal, ACCOUNT) }).expect("one held");
    assert_eq!(then.judgment.link, second);

    // Two at one moment: neither names the other, and the no counts.
    let yes = judges(&why(&rig, "Good.\n"), &[&seal, &third], T_ACCEPTED);
    let no = judges(&why(&rig, "Bad.\n"), &[&seal, &third], T_DECLINED);
    let holds = now().expect("one counts");
    assert_eq!((holds.judgment.link.as_str(), links(&holds.beside)), (no.as_str(), vec![yes.as_str()]));
    let both = judges(&why(&rig, "Good after all.\n"), &[&seal, &yes, &no], T_ACCEPTED);
    let holds = now().expect("one counts");
    assert_eq!((holds.judgment.link.as_str(), holds.beside.len(), holds.corrected.len()), (both.as_str(), 0, 5));

    // What another account wrote is theirs alone: it corrects nothing of this one's.
    let theirs_now = |met: &str| assert_eq!(told(&rig, &of(&seal, &another)).map(|holding| holding.judgment.link).as_deref(), Some(met));
    theirs_now(&theirs_is);
    link(&[&seal], &[T_ACCEPTED, T_SNAPSHOT]);
    theirs_now(&theirs_is);
    // One that names its type twice names no other, and the board keeps it.
    let twice = link(&[&seal, &theirs_is], &[T_ACCEPTED, T_ACCEPTED]);
    theirs_now(&twice);
    let beside = link(&[&seal, &both], &[T_DECLINED]);
    let reader = Reader::new(rig.board, None);
    assert_eq!(holding(&reader, &of(&seal, &another)), Err(NotTold::Unknown { link: beside, met: Met::Beside(both.clone()) }), "a judgment of another account's is none to correct");
    assert_eq!(told(&rig, &of(&seal, ACCOUNT)).map(|holding| holding.judgment.link), Some(both));

    // A kind that this build does not know stops the read of that account's.
    let later = judges(&reason, &[&seal], OF_A_LATER_BUILD);
    assert_eq!(holding(&reader, &of(&seal, ACCOUNT)), Err(NotTold::Unknown { link: later, met: Met::Kind(OF_A_LATER_BUILD.to_string()) }));
    let (_, other_seal) = rig.file("another\n");
    let parent = judges(&reason, &[&other_seal], T_JUDGMENT);
    assert_eq!(holding(&reader, &of(&other_seal, ACCOUNT)), Err(NotTold::Unknown { link: parent, met: Met::Kind(T_JUDGMENT.to_string()) }));
}

/// An edit of somebody's judgment (`edit_link`) makes one more link, under the account of
/// whoever edits, and names words where the judgment names a seal. So it is no word of the
/// editor's on the change, and it leaves the judgment that it was made of as it is.
#[test]
fn an_edit_of_a_judgment_gives_no_word_of_the_editors() {
    let rig = Rig::new();
    let editor = an_agent_of(&rig);
    let (edition, seal) = rig.file("what was sealed\n");
    let (home, own_home) = (rig.document(), editor.document());
    let reason = why(&rig, "It works.\n");
    let yes = rig.names(&home, std::slice::from_ref(&reason), &[&seal], T_ACCEPTED, None);
    let sealed = words(&edition, 1, 4);
    let end = |of: &StoredIspan| frames::spans_end(&[frames::end_span(&format!("{}.{}", of.chain, of.first), of.width)]);
    let frame = json!({"op": "edit_link", "original": yes, "d_s": own_home, "d_a": own_home, "successor": {"from": end(&reason), "to": end(&sealed), "ty": frames::addrs_end(&[T_ACCEPTED])}});
    let (from, to, ty) = ([stored(&reason)], [stored(&sealed)], [unit_span(&addr(T_ACCEPTED))]);
    let body = skep_identity::entry_body_edit_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) }, &unit_span(&addr(&yes)));
    let term = rig.board.board_term().expect("the term").expect("H.1 stands");
    let alg = Signer::public_key(&editor.signer).alg();
    let bytes = entry_frame(alg, term, &addr(&editor.account), DocTerm::Pair { d_s: &addr(&own_home), d_a: &addr(&own_home) }, &body);
    let mut signed = frame;
    signed["attest"] = json!({"alg": alg, "sig": sig_hex(&Signer::sign(&editor.signer, &bytes))});
    let Ok(Answer::Document(answer)) = editor.session.op(&signed) else { panic!("no answer") };
    let made = answer["successor"].as_str().unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(rig.link(made).ty[0].start, T_ACCEPTED, "the edit stands, typed as a judgment");
    assert_eq!(told(&rig, &of(&seal, &editor.account)), None);
    assert_eq!(told(&rig, &of(&seal, ACCOUNT)).map(|holding| holding.judgment.link), Some(yes));
}

/// The person's decline of a seal is corrected by their judgment of a later seal of the
/// same change; a judge's is not, nor by a judgment of another change's.
#[test]
fn a_later_seals_judgment_corrects_the_persons_decline_alone() {
    let rig = Rig::new();
    let (edition, first) = rig.file("one");
    let second = rig.version(&edition, Some((&first, 3)), None, &[Run::New { atom: None, text: "two" }]);
    let (_, elsewhere) = rig.file("three");
    let home = rig.document();
    let judges = |to: &[&str], ty: &str| rig.names(&home, &[why(&rig, "Because.\n")], to, ty, None);
    let as_the_person = Of { is_the_person: true, ..of(&first, ACCOUNT) };
    let no = judges(&[&first], T_DECLINED);
    judges(&[&elsewhere, &no], T_ACCEPTED);
    assert_eq!(told(&rig, &as_the_person).map(|holding| holding.judgment.link), Some(no.clone()), "of another change");
    let yes = judges(&[&second, &no], T_ACCEPTED);
    assert_eq!(told(&rig, &as_the_person), None);
    assert_eq!(told(&rig, &of(&first, ACCOUNT)).map(|holding| holding.judgment.link), Some(no), "a judge's holds");
    assert_eq!(told(&rig, &of(&second, ACCOUNT)).map(|holding| holding.judgment.link), Some(yes));
}

/// A project whose states a test makes one by one, each of one file: the record of its
/// judges.
struct Judged {
    rig: Rig,
    tree: String,
    /// The record's document and its path link.
    file: String,
    path: String,
    last: Option<String>,
}

impl Judged {
    fn new(rig: Rig) -> Judged {
        let tree = rig.document();
        rig.designate(&tree);
        let names = Said { record: rig.record(&json!({statement::TYPE: "words"}), PATH), text: PATH.to_string() };
        let file = rig.document();
        let path = rig.name(meta::path(&tree, &[names.at(PATH)], &file, None));
        Judged { rig, tree, file, path, last: None }
    }

    /// Publishes a first version that holds `text` in a document of its own, and has the
    /// project's file be that one: its version.
    fn holds(&mut self, text: &str) -> String {
        let (file, version) = self.rig.file(text);
        let names = Said { record: self.rig.record(&json!({statement::TYPE: "words"}), PATH), text: PATH.to_string() };
        self.path = self.rig.name(meta::path(&self.tree, &[names.at(PATH)], &file, None));
        self.file = file;
        version
    }

    /// Hands in, by `maker`, a change over the last state that has the project's file hold
    /// `text`: its seal.
    fn sealed(&self, maker: &Rig, text: &str) -> String {
        let state = self.last.as_ref().expect("a state");
        let mut reader = Reader::new(self.rig.board, None);
        let found = reader.at_address(state).expect("the state");
        let Some(skep_client::tree::names::Entry::File(held)) = found.state.names().at(PATH) else { panic!("no record stands there") };
        let change = Changes { path: PATH, file: held.document.clone(), version: held.version.clone().unwrap(), executable: false, parts: vec![Part::New(text)], moves: Vec::new() };
        maker.seals(None, state, &[change])
    }

    /// Makes the state that names `entries`, by the act `act`, which was sealed as `seals`.
    fn state(&mut self, act: Option<&str>, entries: &[&str], seals: &[&str]) -> String {
        let record = self.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act}), "");
        for seal in seals {
            self.rig.names(&self.tree, &[words(&record, 1, 1)], &[seal], T_SEALED_FOR, None);
        }
        let state = self.rig.names(&self.tree, &[words(&record, 1, 1)], entries, T_SNAPSHOT, self.last.as_deref());
        self.last = Some(state.clone());
        state
    }

    fn whose(&self) -> Whose {
        self.whose_at(self.last.as_ref().expect("a state"))
    }

    fn whose_at(&self, state: &str) -> Whose {
        let mut reader = Reader::new(self.rig.board, None);
        let found = reader.at_address(state).expect("the state");
        Whose::read(&mut reader, &found).expect("whose word counts")
    }
}

fn naming(judges: &[&str]) -> String {
    Judges { judges: judges.iter().map(|judge| judge.to_string()).collect(), ..Judges::default() }.text()
}

/// How a record came there by which nobody counts.
fn nobody(project: &Judged) -> Brought {
    match project.whose().judges() {
        Err(Nobody::NotBrought(brought)) => brought,
        other => panic!("{other:?}"),
    }
}

const JUDGE: &str = "1.0.1.1.3";

/// An agent of the owner's of `rig`, with its home, that writes on the same board.
fn an_agent_of(rig: &Rig) -> Rig {
    let (board, account, principal, signer) = (rig.board, "1.0.1.1.1".to_string(), 790, signer_from_seed(&[90; 32]));
    let space = principal_of(board, "1.0.1.1").expect("the read").expect("the claim makes one");
    let as_the_space = wire_session(board, space, &rig.signer);
    wire_delegate(board, &as_the_space, &account, principal).expect("delegated");
    let key = Enrollment::new(HybridSigner::public_key(&signer).clone(), false, Some("an agent".into())).expect("a label");
    wire_enroll(board, &as_the_space, &rig.signer, "1.0.1.1.0.1", &account, &[key]).expect("the genesis");
    let session = handshake(board, Scope::Content, &signer, principal, Site::Session).expect("a session");
    let token = session.token().clone();
    wire_home(board, &token, &signer, &account).expect("its home");
    Rig { bare: bare(board, principal), session, token, signer, board, account, _daemon: None, dir: tempfile::tempdir().expect("a folder") }
}

/// A project that an agent owns goes by the yes of the person whose agent it is, and by
/// none of the agent's own (CHANGE-SETS-1100).
#[test]
fn an_agents_project_goes_by_the_yes_of_its_person() {
    let person = Rig::new();
    let mut project = Judged::new(an_agent_of(&person));
    let (says_of_agent, says_of_person) = (project.rig.document(), person.document());
    let (first, first_path) = (project.holds(&naming(&[])), project.path.clone());
    project.state(Some(statement::ACT_FIRST_IMPORT), &[&first, &first_path], &[]);
    let record = project.holds(&naming(&[JUDGE]));
    let path = project.path.clone();
    let seal = project.sealed(&person, &naming(&[JUDGE]));
    project.rig.judges(&says_of_agent, &seal, Verdict::Accepted, &[]);
    let without = project.state(Some(statement::ACT_LANDING), &[&record, &path], &[&seal]);
    let whose = project.whose();
    assert_eq!((whose.owner.as_str(), whose.person.as_str()), ("1.0.1.1.1", ACCOUNT));
    assert_eq!(whose.judges(), Err(Nobody::NotBrought(Brought::NotLanded { without_yes: Some(without) })), "on the agent's own yes");
    let (other, other_path) = (project.holds("nothing\n"), project.path.clone());
    project.state(Some(statement::ACT_COMMIT), &[&other, &other_path], &[]);
    person.judges(&says_of_person, &seal, Verdict::Accepted, &[]);
    project.state(Some(statement::ACT_LANDING), &[&record, &path], &[&seal]);
    let whose = project.whose();
    assert_eq!(whose.judges().map(|says| says.judges.clone()), Ok(vec![JUDGE.to_string()]));
    let change = |maker: &str| Change { maker: maker.to_string(), ..Change::default() };
    let yes = |account: &str, maker: &str| whose.word_of(person.board, account, &change(maker)).unwrap().yes;
    assert!(matches!(yes(JUDGE, ACCOUNT), Yes::Counts { .. }), "a judge beneath the person, on their own change");
    assert_eq!(yes("1.0.1.1.1", ACCOUNT), Yes::DoesNot(vec![WhyNot::Lander, WhyNot::NotNamed]));
}

/// The record counts from the landing that brought it on the person's yes, and each state
/// says who judged then.
#[test]
fn a_record_counts_by_the_landing_that_brought_it() {
    let mut project = Judged::new(Rig::new());
    let links_home = project.rig.document();
    let says_yes = |rig: &Rig, seal: &str| rig.judges(&links_home, seal, Verdict::Accepted, &[]);

    // An import names nobody, by a good record too, and what it says is told.
    let one = project.holds(&naming(&[JUDGE]));
    let path_one = project.path.clone();
    let imported = project.state(Some(statement::ACT_FIRST_IMPORT), &[&one, &path_one], &[]);
    assert_eq!(nobody(&project), Brought::NotLanded { without_yes: None });
    assert_eq!(project.whose().record.unwrap().says.unwrap().judges, [JUDGE]);

    // A landing that changes something else brings no record.
    let (_, seal_0) = project.rig.file("a change of another file\n");
    project.rig.names(&links_home, &[why(&project.rig, "Because.\n")], &[&seal_0], T_ACCEPTED, None);
    project.state(Some(statement::ACT_LANDING), &[&one, &path_one], &[&seal_0]);
    assert_eq!(nobody(&project), Brought::NotLanded { without_yes: None });

    // One without the person's yes names nobody: with no seal, with a seal that they did
    // not accept, and with a yes that they gave after it.
    let two = project.holds(&naming(&[JUDGE, "1.0.1.1.4"]));
    let path_two = project.path.clone();
    let seal_1 = project.sealed(&project.rig, &naming(&[JUDGE, "1.0.1.1.4"]));
    let no_seal = project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[]);
    assert_eq!(nobody(&project), Brought::NotLanded { without_yes: Some(no_seal) });
    project.state(Some(statement::ACT_UNDO), &[&one, &path_one], &[]);
    let no_yes = project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal_1]);
    assert_eq!(nobody(&project), Brought::NotLanded { without_yes: Some(no_yes.clone()) });
    let yes = says_yes(&project.rig, &seal_1);
    assert_eq!(nobody(&project), Brought::NotLanded { without_yes: Some(no_yes) });

    // On the yes it counts, and in the state before nobody does.
    project.state(Some(statement::ACT_UNDO), &[&one, &path_one], &[]);
    let landed = project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal_1]);
    let whose = project.whose();
    let Some(Brought::Landed { snapshot, seal, yes: by }) = whose.record.as_ref().map(|record| &record.brought) else { panic!("{whose:?}") };
    assert_eq!((snapshot, seal, &by.judgment.link, by.signed), (&landed, &seal_1, &yes, Signed::Signed { retired: Retired::No }));
    assert!(whose.has_looked() && whose.has_looked_at(&seal_1) && whose.record.as_ref().unwrap().looked.iter().all(|thing| thing.holds()));
    assert_eq!((whose.person.as_str(), whose.owner.as_str(), whose.judges().unwrap().judges.len()), (ACCOUNT, ACCOUNT, 2));
    let change = Change { maker: "1.0.1.1.4".to_string(), ..Change::default() };
    let word = whose.word_of(project.rig.board, JUDGE, &change).unwrap();
    assert_eq!(word, Word { account: JUDGE.to_string(), is: Is::AJudges, yes: Yes::Counts { signed: Signed::NotLookedAt }, no_counts: true });
    assert_eq!(whose.word_of(project.rig.board, "1.0.1.1.4", &change).unwrap().yes, Yes::DoesNot(vec![WhyNot::Maker]));
    assert!(project.whose_at(&imported).judges().is_err());
}

/// A landing under a seal that the person accepted for something else names nobody, and no
/// more does one that put in other words than its seal holds, or one whose yes says nothing
/// of what was read.
#[test]
fn a_landing_puts_in_what_its_seal_held_or_names_nobody() {
    let mut project = Judged::new(Rig::new());
    let links_home = project.rig.document();
    let (one, path_one) = (project.holds(&naming(&[])), project.path.clone());
    let (good, text) = (naming(&[JUDGE]), naming(&[JUDGE, "1.0.1.1.4"]));
    let imported = project.state(Some(statement::ACT_FIRST_IMPORT), &[&one, &path_one], &[]);
    let (two, path_two) = (project.holds(&text), project.path.clone());
    let (more, path_more) = (project.holds(&format!("{text}\n")), project.path.clone());
    let back = |project: &mut Judged| project.state(Some(statement::ACT_UNDO), &[&one, &path_one], &[]);

    // Plain words, which are no seal at all.
    let (_, plain) = project.rig.file("a change of another file\n");
    project.rig.names(&links_home, &[why(&project.rig, "Yes.\n")], &[&plain], T_ACCEPTED, None);
    project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&plain]);
    assert!(matches!(nobody(&project), Brought::Otherwise { what: Otherwise::NoSeal { seal, .. }, .. } if seal == plain));
    back(&mut project);

    // A seal that changes the record otherwise, and the right one with one byte more.
    for (held, version, path) in [(&good, &two, &path_two), (&text, &more, &path_more)] {
        let seal = project.sealed(&project.rig, held);
        project.rig.judges(&links_home, &seal, Verdict::Accepted, &[]);
        let state = project.state(Some(statement::ACT_LANDING), &[version, path], &[&seal]);
        assert_eq!(nobody(&project), Brought::Otherwise { snapshot: state, what: Otherwise::OtherWords { seal } });
        back(&mut project);
    }

    // A yes that does not say what was read.
    let seal = project.sealed(&project.rig, &text);
    let bare = project.rig.names(&links_home, &[why(&project.rig, "Yes.\n")], &[&seal], T_ACCEPTED, None);
    project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal]);
    assert!(matches!(nobody(&project), Brought::Otherwise { what: Otherwise::NoYes { why, .. }, .. } if why.contains("does not say what was read")));
    back(&mut project);

    // The honest one, beside them, and what each says of itself.
    project.rig.judges(&links_home, &seal, Verdict::Accepted, &[&bare]);
    project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal]);
    assert_eq!(project.whose().judges().map(|says| says.judges.len()), Ok(2));
    assert!(project.whose_at(&imported).judges().is_err());
}

/// Once it counts it does until an act puts another in its place, and again once the same
/// words stand there; an act that this build does not know is not passed over; and a yes
/// that the person takes back is none from then on.
#[test]
fn a_record_that_landed_counts_while_it_stands_and_the_yes_does() {
    let mut project = Judged::new(Rig::new());
    let links_home = project.rig.document();
    let (one, path_one) = (project.holds(&naming(&[JUDGE])), project.path.clone());
    let (two, path_two) = (project.holds(&naming(&[JUDGE, "1.0.1.1.4"])), project.path.clone());
    let (_, seal_0) = project.rig.file("a change of another file\n");
    project.state(Some(statement::ACT_FIRST_IMPORT), &[&one, &path_one], &[]);
    let seal_1 = project.sealed(&project.rig, &naming(&[JUDGE, "1.0.1.1.4"]));
    let yes = project.rig.judges(&links_home, &seal_1, Verdict::Accepted, &[]);
    let landed = project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal_1]);
    assert!(project.whose().judges().is_ok());

    // An act that leaves it as it is changes nothing. One that puts another in its place
    // names nobody, until the same words stand there again, in another document too.
    project.state(Some(statement::ACT_COMMIT), &[&two, &path_two], &[]);
    assert!(project.whose().judges().is_ok());
    project.state(Some(statement::ACT_UNDO), &[&one, &path_one], &[]);
    assert_eq!(nobody(&project), Brought::Replaced { landed: landed.clone() });
    let again = project.holds(&naming(&[JUDGE, "1.0.1.1.4"]));
    let path_again = project.path.clone();
    project.state(Some(statement::ACT_COMMIT), &[&again, &path_again], &[]);
    assert!(project.whose().judges().is_ok());

    // An act of a later build that changed it may have been a landing. One that did not
    // is no matter, nor what stood there before a landing that counts.
    let stands = project.state(Some("a_later_act"), &[&again, &path_again], &[]);
    assert!(project.whose().judges().is_ok());
    let other = project.state(Some("a_later_act"), &[&two, &path_two], &[]);
    assert!(matches!(nobody(&project), Brought::Unknown { snapshot, why } if snapshot == other && why.contains("a_later_act")));
    let unsaid = project.state(None, &[&one, &path_one], &[]);
    assert!(matches!(nobody(&project), Brought::Unknown { snapshot, .. } if snapshot == unsaid));
    project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[&seal_1]);
    assert!(project.whose().judges().is_ok());

    // A yes that the person has taken back since is none, but for a state that was
    // followed by another before that.
    project.rig.judges(&links_home, &seal_1, Verdict::Declined, &[&yes]);
    assert!(project.whose().judges().is_err() && project.whose_at(&stands).judges().is_ok());

    // Two that were sealed for one landing: which was accepted is not known.
    let doubted = project.state(Some(statement::ACT_LANDING), &[&one, &path_one], &[&seal_0, &seal_1]);
    assert!(matches!(nobody(&project), Brought::Unknown { snapshot, .. } if snapshot == doubted));

    // A link to an accepted seal that was written behind the landing is no part of it.
    project.rig.names(&links_home, &[why(&project.rig, "Because.\n")], &[&seal_0], T_ACCEPTED, None);
    let late = project.state(Some(statement::ACT_LANDING), &[&two, &path_two], &[]);
    let record = project.rig.link(&late).from[0].start.rsplit_once(".0.1.").expect("a word").0.to_string();
    project.rig.names(&project.tree, &[words(&record, 1, 1)], &[&seal_0], T_SEALED_FOR, None);
    assert!(project.whose().judges().is_err());

    // Taken out, nobody is named.
    let (other_file, other_version) = project.rig.file("x");
    let names = Said { record: project.rig.record(&json!({statement::TYPE: "words"}), "x"), text: "x".to_string() };
    let x = project.rig.name(meta::path(&project.tree, &[names.at("x")], &other_file, None));
    project.state(Some(statement::ACT_COMMIT), &[&other_version, &x], &[]);
    assert_eq!(project.whose().judges(), Err(Nobody::NoRecord));
}

/// A record that landed and is not read whole names nobody, and what was met is told; a
/// file kept whole and a symlink at its path are none.
#[test]
fn a_record_that_is_not_read_whole_names_nobody() {
    let mut project = Judged::new(Rig::new());
    let good = naming(&[JUDGE]);
    let met = |project: &Judged| match project.whose().judges() {
        Err(Nobody::Unread(unread)) => unread,
        other => panic!("{other:?}"),
    };
    let cases = [
        (good.replace("\"auditor\"", "\"checkers\": [],\n  \"auditor\""), judges::Met::Member("checkers".to_string())),
        (good.replace(JUDGE, "everybody"), judges::Met::Value { member: "judges", value: "everybody".to_string() }),
        (good.replace("\"schema\": 1", "\"schema\": 2"), judges::Met::Schema(Some("2".to_string()))),
        (good[..good.len() / 2].to_string(), judges::Met::NoObject),
        (String::new(), judges::Met::NoObject),
    ];
    for (text, expected) in cases {
        let version = project.holds(&text);
        let path = project.path.clone();
        project.state(Some(statement::ACT_COMMIT), &[&version, &path], &[]);
        assert_eq!(met(&project), Unread::Unknown(expected), "{text}");
    }
    // One past the bound is not read.
    let mut long = good.clone();
    long.extend(std::iter::repeat_n(' ', MAX_BYTES as usize));
    let version = project.holds(&long);
    let path = project.path.clone();
    project.state(Some(statement::ACT_COMMIT), &[&version, &path], &[]);
    assert!(matches!(met(&project), Unread::NoFile(_)));
    let names = Said { record: project.rig.record(&json!({statement::TYPE: "words"}), PATH), text: PATH.to_string() };
    let symlink = project.rig.name(meta::symlink(&project.tree, &[names.at(PATH)], &[names.at(PATH)], None));
    project.state(Some(statement::ACT_COMMIT), &[&symlink], &[]);
    assert!(matches!(met(&project), Unread::NoFile(_)));
}

/// By a record that landed a further seal names whose yes would count and when a judge last
/// gave a word, on whatever change; a judge's no holds on the newest seal alone, and one of
/// an account that the record does not name holds nowhere.
#[test]
fn what_a_further_seal_goes_by_where_the_project_names_judges() {
    use skep_client::change::standing::before;
    let person = Rig::new();
    let judge = an_agent_of(&person);
    let mut project = Judged::new(person);
    let (first, first_path) = (project.holds(&naming(&[])), project.path.clone());
    project.state(Some(statement::ACT_FIRST_IMPORT), &[&first, &first_path], &[]);
    let record = project.holds(&naming(&[&judge.account, JUDGE]));
    let path = project.path.clone();
    let links_home = project.rig.document();
    let seal = project.sealed(&project.rig, &naming(&[&judge.account, JUDGE]));
    project.rig.judges(&links_home, &seal, Verdict::Accepted, &[]);
    let state = project.state(Some(statement::ACT_LANDING), &[&record, &path], &[&seal]);
    let read = || {
        let mut reader = Reader::new(project.rig.board, None);
        let found = reader.at_address(&state).expect("the state");
        before(project.rig.board, &mut reader, &found, &Change { maker: ACCOUNT.to_string(), ..Change::default() }, None).expect("what a seal goes by")
    };
    let first = read();
    let counts: Vec<bool> = first.judges.expect("judges").iter().map(|word| matches!(word.yes, Yes::Counts { .. })).collect();
    assert_eq!((counts, first.last_acted), (vec![true, true], None));
    let (_, other) = project.rig.file("another change\n");
    let home = judge.document();
    let reason = why(&judge, "Not this one.\n");
    let link = judge.names(&home, &[reason], &[&other], T_DECLINED, None);
    let acted = read().last_acted.expect("a judge has acted");
    assert_eq!((acted.by.as_str(), Some(acted.at)), (judge.account.as_str(), project.rig.link(&link).at));
}
