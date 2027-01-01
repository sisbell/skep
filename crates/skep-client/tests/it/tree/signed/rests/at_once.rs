//! What a landing in one commit brought, by its one signature: a record of the judges that
//! it put in names them as any other does, a change over the state that it made gets its yes,
//! and what is wrong with such a landing is told apart from what could not be determined.

use sha2::{Digest, Sha256};
use skep_client::tree::read::Reader as Trees;
use skep_client::change::whose::Whose;
use skep_client::verify::word::{FirstWentOut, WhatWasThere, WhyUnfit};
use skep_identity::{entry_body_land, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion};

use super::judges::nobody;
use super::lies::{gone, unsigned};
use super::*;

fn sum(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A landing in one commit that puts `text` in at `path`: words of the page of `seal`, from
/// the place `from` of it on.
pub(super) struct AtOnce<'a> {
    seal: &'a str,
    path: &'a str,
    text: &'a str,
    from: u64,
    /// What is done to the statement of its record before it is signed.
    says: fn(String) -> String,
    /// A second seal that it says it was made from. No board takes two, so the landing is sent
    /// with the one, and the signature over both is for a board that lies.
    second: Option<&'a str>,
}

impl<'a> AtOnce<'a> {
    pub(super) fn of(seal: &'a str, path: &'a str, text: &'a str) -> AtOnce<'a> {
        // Behind the statement and eleven words of the title and the summary.
        AtOnce { seal, path, text, from: 13, says: |says| says, second: None }
    }
}

impl Case {
    /// Lands `what` in the owner's name, over the state as it stands: the record, the next
    /// version, which quotes the seal's own words, the new state and the link to the seal.
    /// Returns the new state.
    pub(super) fn lands_at_once(&mut self, what: &AtOnce<'_>) -> String {
        self.lands_and_signs(what).0
    }

    /// The same, with the signature over the landing and its second seal, where it has one.
    fn lands_and_signs(&mut self, what: &AtOnce<'_>) -> (String, Value) {
        let AtOnce { seal, path, text, from, says, second } = what;
        let (rig, tree, held) = (&self.files.rig, self.files.tree.clone(), self.files.held[*path].clone());
        let (state, edition) = (self.files.now().to_string(), document_of(seal).unwrap());
        let beneath = {
            let first = rig.link(&state).from[0].start.clone();
            let told = read(rig.board, None, &frames::retrieve_i(&[(&first, 1)]));
            let item = &told["items"][0];
            let value = if item.get("value").is_some() { &item["value"] } else { item };
            value["atom"].as_str().unwrap_or_else(|| panic!("{told}")).to_string()
        };
        let statement = says(format!(
            r#"{{"type":"snapshot","act":"landing","schema":1,"base":"{state}","base_statement_sha256":"{}","base_held":"kept","read":"{}","read_at":1,"files":[{{"path":"{path}","executable":false,"sha256":"{}","beneath":"signed"}}],"exclude":[],"per_byte":[],"per_file_cap":1048576,"ran":"nothing","by":"a test"}}"#,
            sum(beneath.as_bytes()),
            rig.digest_of(seal),
            sum(text.as_bytes())
        ));
        let draft = mint(rig.board, &rig.bare, &rig.account, false);
        rig.plain(&frames::insert_plain_atom(&draft, 1, &statement, typed_at(rig.board, &rig.bare, &draft), None));
        let names = self.files.pieces.last().unwrap().1.clone();
        assert!(names.contains(&held.version), "the snapshot names the file");
        let (start, old, new) = (format!("{edition}.0.1.{from}"), held.text.len() as u64, text.len() as u64);
        let of_record = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}});
        let to: Vec<Value> = names.iter().map(|name| if *name == held.version { json!({"part": 1}) } else { json!(name) }).collect();
        let parts = json!([
            {"make": "record", "draft": draft, "ispans": [{"origin": draft, "i_start": format!("{draft}.0.1.1"), "width": "1"}]},
            {"make": "version", "doc": held.file, "base": held.version, "base_extent": old.to_string(), "stretches": [{"start": "1", "width": old.to_string(), "count": "1"}], "ispans": [{"origin": edition, "i_start": start, "width": new.to_string()}]},
            {"make": "link", "home": tree, "from": of_record, "to": {"addrs": to}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": state},
            {"make": "link", "home": tree, "from": of_record, "to": {"addrs": [seal]}, "ty": {"addrs": [frames::T_SEALED_FOR]}},
        ]);
        let (tree_, file, base, start, replaced) = (addr(&tree), addr(&held.file), addr(&held.version), addr(&start), addr(&state));
        let spans: BTreeMap<&str, Span> = names.iter().map(String::as_str).chain([*seal, T_SNAPSHOT, frames::T_SEALED_FOR]).chain(*second).map(|name| (name, unit_span(&addr(name)))).collect();
        let home = LinkHome::Standing(tree_.clone());
        let own = || vec![LandedEnd::Words { document: 1, ordinal: 1, width: 1 }];
        let ends = names.iter().map(|name| if *name == held.version { LandedEnd::NextVersion(file.clone()) } else { LandedEnd::Span(&spans[name.as_str()]) }).collect();
        let from_seal = |seal: &str| LandedLink { home: home.clone(), ty: vec![LandedEnd::Span(&spans[frames::T_SEALED_FOR])], from: own(), to: vec![LandedEnd::Span(&spans[seal])], replaces: None };
        let mut landing = Landing {
            tree: &tree_,
            account: addr(&rig.account),
            documents: vec![MadeDocument { first_version: Some(vec![ShotSegmentPiece::Value(statement.as_bytes())]) }],
            versions: vec![NextVersion { file: file.clone(), base: ShotBase { member: &base, extent: old }, pieces: vec![ShotSegmentPiece::Window { start: &start, width: std::num::NonZeroU64::new(new).unwrap() }, ShotSegmentPiece::Stretch { start: 1, width: old }] }],
            links: vec![
                LandedLink { home: home.clone(), ty: vec![LandedEnd::Span(&spans[T_SNAPSHOT])], from: own(), to: ends, replaces: Some(replaced) },
                from_seal(seal),
            ],
        };
        let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
        landing.links.extend(second.map(from_seal));
        let twice = rig.attest_by(&rig.signer, &rig.account, &tree, &entry_body_land(&landing, usize::MAX).expect("the signed body"));
        let made = address_of(&rig.signed(json!({"op": "land", "tree": tree, "parts": parts}), &tree, &body));
        let (document, number) = held.version.rsplit_once('.').unwrap();
        let version = format!("{document}.{}", number.parse::<u64>().unwrap() + 1);
        let names = names.into_iter().map(|name| if name == held.version { version.clone() } else { name }).collect();
        let record = document_of(&rig.link(&made).from[0].start).unwrap();
        let text = text.to_string();
        self.files.held.insert(path.to_string(), crate::tree::by_hand::Held { version, text, ..held });
        self.files.pieces.push((made.clone(), names));
        (self.files.last, self.files.record) = (Some(made.clone()), record);
        (made, twice)
    }

    /// Seals a change of `path` to `text` as `by` would, over the state as it stands.
    pub(super) fn whole_file(&self, by: &Rig, path: &str, text: &str) -> String {
        by.seals(None, self.files.now(), &[self.files.changes(path, vec![Part::New(text)])])
    }

    /// Lands another list of the judges in one commit, which names the other judge alone, on
    /// the person's yes; and hands the change in again. Returns the seal, the yes and the state.
    pub(super) fn names_one_at_once(&mut self, says: fn(String) -> String) -> (String, String, String) {
        let only = naming(&[&self.other.account]);
        let seal = self.whole_file(&self.files.rig, PATH, &only);
        let yes = self.files.rig.judges(&self.homes[0], &seal, Verdict::Accepted, &[]);
        let state = self.lands_at_once(&AtOnce { says, ..AtOnce::of(&seal, PATH, &only) });
        self.seal = self.seals(None);
        (seal, yes, state)
    }

    /// The judges that the state names, as the answer and as the commands are told.
    #[track_caller]
    fn named(&self) -> Vec<String> {
        let whose = self.honest().whose.unwrap();
        let mut reader = Trees::new(self.files.rig.board, None);
        let found = reader.at_address(self.files.now()).unwrap();
        let told = Whose::read(&mut reader, &found).unwrap();
        assert_eq!(told.judges().ok(), whose.judges().ok());
        whose.judges().unwrap_or_else(|nobody| panic!("{nobody}")).judges.clone()
    }
}

/// A landing in one commit that changes the record on the person's yes names its judges, and
/// goes on doing so behind a later act that leaves the record; and a change over the state
/// that it made gets the yes that it would get over an import, with all that it rests on.
#[test]
fn a_record_that_came_by_one_commit_names_its_judges() {
    let mut case = Case::new();
    let (seal, yes, state) = case.names_one_at_once(|says| says);
    case.other.judges(&case.homes[2], &case.seal, Verdict::Accepted, &[]);
    let rests = case.honest();
    assert_eq!(case.named(), [case.other.account.clone()]);
    let whose = rests.whose.as_ref().unwrap();
    let Brought::Landed { snapshot, seal: from, yes: by } = &whose.record.as_ref().unwrap().brought else { panic!("{whose:?}") };
    assert_eq!((snapshot, from, &by.judgment.link), (&state, &seal, &yes));
    assert!(rests.is_signed() && voice(&rests, &case.other.account).yes().is_some(), "{:?}", wrong(&rests));
    nothing_is_sent_twice(&case);
    // Whatever the landing wrote is among what it rests on, and reads signed by that one act.
    let record = format!("{}.1", case.files.record);
    for (what, address) in [(What::Snapshot, &state), (What::Record, &record)] {
        let thing = rests.things.iter().find(|thing| thing.what == what && thing.address == *address).unwrap_or_else(|| panic!("{what}"));
        assert!(thing.holds() && thing.act.as_ref().unwrap().address == state, "{thing}");
    }
    assert!(rests.record.as_ref().is_some_and(|record| record.says.as_ref().is_ok_and(|says| says.act == Some(Act::Landing))));
    let looked = &whose.record.as_ref().unwrap().looked;
    let of_the_file = looked.iter().find(|thing| thing.what == What::Judges && thing.address == case.files.held[PATH].version).expect("the record's version");
    assert!(looked.iter().all(Thing::holds) && of_the_file.holds());
    // Beside a version that it made stands what its signature does not show of that version
    // alone; and beside the rest, that the words which it quotes were looked at too.
    let beside = |what| match rests.things.iter().find(|thing| thing.what == what && thing.act.as_ref().is_some_and(|act| act.address == state)).map(|thing| &thing.reads) {
        Some(skep_client::change::rests::thing::Reads::Signed { beside, .. }) => (beside.before, beside.quoted),
        other => panic!("{what}: {other:?}"),
    };
    assert_eq!(beside(What::Record), (Before::None, None));
    assert_eq!(beside(What::Snapshot).1, Some(FirstWentOut::Signed));

    // Another link from its record to another seal, written by hand behind it, is none of it.
    let home = case.homes[0].clone();
    case.files.rig.names(&home, &[words(&case.files.record, 1, 1)], &[&case.record.0], frames::T_SEALED_FOR, None);
    assert_eq!(case.named(), [case.other.account.clone()]);

    // Behind a landing in one commit of another file, and behind an undo that says nothing of
    // the record before its own.
    let text = "# b\n";
    let other = case.whole_file(&case.maker, "README.md", text);
    case.lands_at_once(&AtOnce::of(&other, "README.md", text));
    case.seal = case.seals(None);
    assert_eq!(case.named(), [case.other.account.clone()]);
    case.files.state(statement::ACT_UNDO, &[]);
    case.seal = case.seals(None);
    assert_eq!(case.named(), [case.other.account.clone()]);
    assert!(case.honest().is_signed());
}

/// Over a state that one commit made too, a request that fails gives no answer and no word.
#[test]
fn a_request_that_fails_gives_no_word_on_a_landing_in_one_commit() {
    let mut case = Case::new();
    case.names_one_at_once(|says| says);
    each_cut_is_no_answer(&case);
}

/// What is wrong with such a landing is told: unsigned, or that it could not be determined.
#[test]
fn a_landing_in_one_commit_that_is_lied_about_names_nobody() {
    let mut case = Case::new();
    let (seal, yes, state) = case.names_one_at_once(|says| says);
    let link = sealed_for(&case, &seal);
    // Of the newest state it is not known how its record came there, where it does not read.
    let told = nobody(&case, &case.lying(unsigned(case.at(&state))), "the newest state");
    assert!(matches!(&told, Brought::Unknown { why, .. } if why.contains("reads unsigned")), "{told:?}");
    case.files.state(statement::ACT_COMMIT, &[]);
    case.seal = case.seals(None);
    let case = case;
    let otherwise = |what: &str, lie: Told| match nobody(&case, &case.lying(lie), what) {
        Brought::Otherwise { what, .. } => what,
        other => panic!("{what}: {other:?}"),
    };
    assert!(matches!(otherwise("the landing", unsigned(case.at(&state))), Otherwise::NotSigned(_)));
    assert!(matches!(otherwise("the yes", unsigned(case.at(&yes))), Otherwise::NoYes { .. }));
    assert!(matches!(otherwise("the seal", unsigned(case.at(&seal))), Otherwise::NotSigned(_)));
    // A link of it that leads elsewhere: the signature does not fit, and it is said that the
    // board may keep a link back.
    let lie = || {
        let first = case.record.0.clone();
        super::link(&link, move |one| one["link"]["slots"][1][0]["start"] = json!(first))
    };
    let Otherwise::NotSigned(why) = otherwise("another seal's link", lie()) else { panic!() };
    assert!(why.contains("the landing that wrote it") && why.contains("may have kept one of its links back"), "{why}");
    let rests = case.over(&case.lying(lie()), &case.seal);
    let looked = rests.whose.unwrap().record.unwrap().looked;
    let snapshot = looked.iter().find(|thing| thing.address == state).expect("the snapshot");
    assert!(matches!(&snapshot.reads, skep_client::change::rests::thing::Reads::Unsigned(WhatWasThere::OverALanding(unfit)) if unfit.why == WhyUnfit::FitsNoKey), "{snapshot}");

    for (what, lie) in [("its signature is lost", row(case.at(&state), |one| one["attest"] = Value::Null)), ("its link to the seal is kept back", gone(&link))] {
        let told = nobody(&case, &case.lying(lie), what);
        assert!(matches!(&told, Brought::Unknown { snapshot, .. } if *snapshot == state), "{what}: {told:?}");
    }
}

/// The record of a landing in one commit is gone by as the reader of landings goes by it: where
/// it gives another digest than that of the seal as it is served, is spelled otherwise, or is
/// another than the next one gives, nobody is named, and it is told which.
#[test]
fn the_record_of_a_landing_in_one_commit_is_held_to() {
    let mut case = Case::new();
    let (seal, _, state) = case.names_one_at_once(|says| {
        let last = says.find("\"read\":\"").unwrap() + 8 + 63;
        let other = if &says[last..=last] == "0" { "1" } else { "0" };
        format!("{}{other}{}", &says[..last], &says[last + 1..])
    });
    assert_eq!(nobody(&case, case.files.rig.board, "another digest"), Brought::Otherwise { snapshot: state, what: Otherwise::AnotherSeal { seal } });

    let mut case = Case::new();
    let (.., state) = case.names_one_at_once(|says| says.replace("\"schema\":1,", "\"schema\": 1,"));
    let Brought::Unknown { snapshot, why } = nobody(&case, case.files.rig.board, "spelled otherwise") else { panic!() };
    assert!(snapshot == state && why.contains("could not be determined"), "{why}");

    // What is signed tells that it is a landing, whatever its statement calls it.
    let mut case = Case::new();
    let (.., state) = case.names_one_at_once(|says| says.replace("\"act\":\"landing\"", "\"act\":\"undo\""));
    let told = nobody(&case, case.files.rig.board, "called an undo");
    assert!(matches!(&told, Brought::Unknown { snapshot, .. } if *snapshot == state), "{told:?}");

}

/// A seal that is served as none to the look which holds it to the landing's digest, and as it
/// was signed to the look at its signature, names nobody; nor does a landing whose record is
/// another than the next one gives.
#[test]
fn a_landing_in_one_commit_is_held_to_what_stands_behind_it() {
    let mut case = Case::new();
    let (seal, _, state) = case.names_one_at_once(|says| says);
    let (edition, asked_before) = (format!("\"{}", document_of(&seal).unwrap()), std::sync::atomic::AtomicBool::new(false));
    let board = case.lying(Box::new(move |_, asked, told| {
        if asked["op"].as_str().is_some_and(|op| op.starts_with("retrieve")) && asked.to_string().contains(&edition) && asked_before.swap(true, Ordering::SeqCst) {
            // The first that asks is who reads it by its signature, and that one asks once.
            let item = &mut told["items"][0];
            let value = if item.get("value").is_some() { &mut item["value"] } else { item };
            value["atom"] = json!("{}");
        }
    }));
    let told = nobody(&case, &board, "one answer otherwise");
    assert!(matches!(&told, Brought::Unknown { snapshot, .. } if *snapshot == state), "{told:?}");

    // The landing behind it gives another SHA-256 for its record.
    let mut case = Case::new();
    let (.., state) = case.names_one_at_once(|says| says);
    let text = "# b\n";
    let other = case.whole_file(&case.maker, "README.md", text);
    case.lands_at_once(&AtOnce { says: another_record, ..AtOnce::of(&other, "README.md", text) });
    case.seal = case.seals(None);
    let told = nobody(&case, case.files.rig.board, "another record");
    assert!(matches!(&told, Brought::Unknown { snapshot, .. } if *snapshot == state), "{told:?}");
}

/// A landing in one commit whose signature covers two links to what was sealed brings nothing
/// that counts, whether it is the newest act or stands behind another; nor does it let the
/// maker of the one judge a change that takes in words of theirs.
#[test]
fn by_a_landing_from_two_seals_nobody_goes() {
    let mut case = Case::new();
    let only = naming(&[&case.other.account]);
    let theirs = case.whole_file(&case.judge, PATH, &only);
    case.files.rig.judges(&case.homes[0], &theirs, Verdict::Accepted, &[]);
    let first = case.record.0.clone();
    let (state, twice) = case.lands_and_signs(&AtOnce { second: Some(&first), ..AtOnce::of(&theirs, PATH, &only) });
    let (one, at) = (sealed_for(&case, &theirs), case.at(&state));
    let (home, number) = one.rsplit_once('.').unwrap();
    let next = format!("{home}.{}", number.parse::<u64>().unwrap() + 1);
    let quotes = |case: &Case| case.maker.seals(None, case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::Quoted(format!("{}.0.1.13", document_of(&theirs).unwrap()), 4)])]);
    for is_newest in [true, false] {
        if !is_newest {
            // The address of the second link is taken by then, by a link that nothing rests on.
            let (tree, readme) = (case.files.tree.clone(), case.files.held["README.md"].file.clone());
            case.files.rig.names(&tree, &[], &[&readme], "1.1.0.1.0.1.0.3.13", None);
            case.files.state(statement::ACT_COMMIT, &[]);
        }
        case.seal = quotes(&case);
        assert!(case.honest().whose.unwrap().judges().is_ok() && case.honest().takes_from[0].landed == Landed::Stands(state.clone()));
        let served = |link: &str| read(case.files.rig.board, None, &frames::read_link(&[link]))["links"][0].clone();
        let mut entry = served(&one);
        entry["link"]["slots"][1] = served(&sealed_for(&case, &first))["link"]["slots"][1].clone();
        entry["at"] = json!(at);
        let attest = twice.clone();
        let board = case.lying(both(vec![row(at, move |one| one["attest"] = attest.clone()), super::link(&next, move |one| *one = entry.clone())]));
        let Brought::Unknown { snapshot, why } = nobody(&case, &board, "two seals") else { panic!() };
        assert!(snapshot == state && why.contains("names 2 versions"), "{why}");
        let landed = case.over(&board, &case.seal).takes_from[0].landed.clone();
        assert!(matches!(&landed, Landed::NotTold(why) if why.contains("names 2 versions")), "{landed:?}");
    }
}

/// A list that a landing in one commit puts in under a seal which holds another one, or none,
/// names nobody: beside the honest one, which counts.
#[test]
fn a_landing_in_one_commit_puts_in_what_its_seal_held() {
    let mut case = Case::new();
    // The seal holds the list of both, and the landing puts in a part of its page.
    let both_named = naming(&[&case.other.account, &case.judge.account]);
    let seal = case.whole_file(&case.files.rig, PATH, &format!("{both_named}\n"));
    case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
    let state = case.lands_at_once(&AtOnce::of(&seal, PATH, &both_named));
    case.seal = case.seals(None);
    assert_eq!(nobody(&case, case.files.rig.board, "a byte less"), Brought::Otherwise { snapshot: state, what: Otherwise::OtherWords { seal } });

    let elsewhere = case.whole_file(&case.files.rig, "README.md", &both_named);
    case.files.rig.judges(&case.homes[0], &elsewhere, Verdict::Accepted, &[]);
    case.files.held.get_mut(PATH).unwrap().text.truncate(both_named.len());
    let state = case.lands_at_once(&AtOnce::of(&elsewhere, PATH, &both_named));
    case.seal = case.seals(None);
    assert_eq!(nobody(&case, case.files.rig.board, "another file's"), Brought::Otherwise { snapshot: state, what: Otherwise::NotInTheSeal { seal: elsewhere } });
}

/// Whether a change that words are taken from has landed in one commit is told by what that
/// landing's signature covers: no link that was written by hand makes it so.
#[test]
fn a_change_that_landed_in_one_commit_gives_its_maker_their_yes() {
    let mut case = Case::new();
    let text = "# b\n";
    let (theirs, others) = (case.whole_file(&case.judge, "README.md", text), case.whole_file(&case.maker, "README.md", text));
    let edition = document_of(&theirs).unwrap();
    let quotes = |case: &Case| {
        let seal = case.maker.seals(None, case.files.now(), &[case.files.changes(SCRIPT, vec![Part::Kept(1, 10), Part::Quoted(format!("{edition}.0.1.13"), 4)])]);
        case.over(case.files.rig.board, &seal).takes_from[0].landed.clone()
    };
    case.lands_at_once(&AtOnce::of(&others, "README.md", text));
    let home = case.homes[0].clone();
    case.files.rig.names(&home, &[words(&case.files.record, 1, 1)], &[&theirs], frames::T_SEALED_FOR, None);
    assert_eq!(quotes(&case), Landed::No, "a landing of another change, and a link by hand");
    let state = case.lands_at_once(&AtOnce::of(&theirs, "README.md", text));
    assert_eq!(quotes(&case), Landed::Stands(state));
}

/// A version that a landing made is no change that was handed in, whatever its words are: what
/// it says was written by another act, which its signature does not speak for.
#[test]
fn what_a_landing_wrote_is_no_seal() {
    let mut case = Case::new();
    let own = case.whole_file(&case.files.rig, "README.md", "# b\n");
    // The whole page of a seal, its statement the first of it.
    let width = case.files.rig.places(&own) as usize;
    let text = "x".repeat(width);
    case.lands_at_once(&AtOnce { from: 1, ..AtOnce::of(&own, "README.md", &text) });
    let version = case.files.held["README.md"].version.clone();
    let rests = Asks::new(case.files.rig.board, None).about(&version, case.files.now()).unwrap();
    let seal = rests.things.iter().find(|thing| thing.what == What::Seal).expect("the seal");
    assert!(seal.reads.is_signed() && matches!(&seal.amiss, Some(Amiss::Another(what)) if what.contains("a landing made it")), "{seal}");
    assert!(!rests.is_signed());
}

/// The same statement with another SHA-256 of the record before.
fn another_record(says: String) -> String {
    let at = says.find("\"base_statement_sha256\":\"").unwrap() + 25;
    format!("{}{}{}", &says[..at], sum(b"another"), &says[at + 64..])
}
