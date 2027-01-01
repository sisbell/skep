//! What is told of a seal once it has landed, by whatever links lead to it; what came between the
//! last look and the landing; and what this machine keeps of it.

use skep_client::landing::since::ahead_of;

use super::*;

impl Bench {
    /// What is told of `seal` by way of `board`: whether it is in, and the causes.
    fn told(&self, board: &Board, seal: &str) -> (InProject, Vec<String>) {
        let own = OwnSecrets::none();
        let planned = plan(&self.asks(board, seal, &own, &self.known())).unwrap_or_else(|no| panic!("{no:?}"));
        (planned.standing.is_in.clone(), why(&planned))
    }

    /// A link of the type of a landing's, from `from` to `seal`, by the owner's own hand.
    fn by_hand(&self, from: &str, seal: &str) -> String {
        let (rig, home) = (&self.case.files.rig, self.case.homes[0].clone());
        let words = [StoredIspan { chain: from.rsplit_once('.').unwrap().0.to_string(), first: from.rsplit_once('.').unwrap().1.parse().unwrap(), width: 1 }];
        rig.names(&home, &words, &[seal], frames::T_SEALED_FOR, None)
    }
}

/// A seal that landed is told as in, by its own state, at once and after two more; a link by the
/// owner's hand makes no seal landed and keeps none out; and one from the record of an act that
/// this build does not know does keep it out, by its name.
#[test]
fn a_seal_is_in_by_the_link_that_its_landing_signed_and_by_no_other() {
    let mut bench = Bench::new();
    let first = bench.case.seal.clone();
    bench.says_yes(&first);
    // Ahead of its landing, a link by hand.
    let words = format!("{}.0.1.1", bench.case.files.record);
    bench.by_hand(&words, &first);
    assert!(bench.plan(&first).lands(), "{:?}", why(&bench.plan(&first)));
    let landed = bench.goes_in(&first);
    for (n, text) in ["one\n", "two\n"].into_iter().enumerate() {
        let (is_in, causes) = bench.told(bench.case.files.rig.board, &first);
        assert!(matches!(&is_in, InProject::Since(since) if since.state == landed.state && Some(since.at) == landed.at) && causes.is_empty(), "{n}: {is_in:?}");
        let next = bench.case.another(text);
        bench.says_yes(&next);
        // Behind another's landing, one more by hand, from that landing's own record.
        let record = bench.case.files.rig.link(bench.case.files.now()).from[0].start.clone();
        bench.by_hand(&record, &next);
        assert!(bench.plan(&next).lands(), "{n}");
        bench.goes_in(&next);
    }
    let fresh = bench.case.whole_file(&bench.case.maker, README, "fresh\n");
    bench.says_yes(&fresh);
    let sent_back = bench.case.files.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: "sent_back"}), "");
    let link = bench.by_hand(&format!("{sent_back}.0.1.1"), &fresh);
    let planned = bench.plan(&fresh);
    assert!(matches!(&planned.keeps_out[..], [KeepsOut::Cause(Cause::Recorded(recorded))] if recorded.link == link && recorded.act.as_deref() == Ok("sent_back")), "{:?}", planned.keeps_out);
    assert!(!planned.lands() && planned.standing.turn == Turn::NotKnown);
}

/// Where the board keeps back what tells whether the landing signed the link, nobody says that
/// the change is not in, nor sends it to be moved: the landing's signature, a record of the
/// owner's keys, the link itself, what the landing's row names. So it is where the owner has
/// disavowed what they signed.
#[test]
fn where_it_cannot_be_told_nobody_says_that_it_is_not_in() {
    let mut bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    // Another key of the owner's, ahead of the landing: what they have from then on rests on its
    // record.
    let keys = {
        let (rig, home) = (&bench.case.files.rig, skep_client::address::doc_1_of(ACCOUNT));
        let full = crate::common::wire_session(rig.board, 1, &rig.signer);
        crate::common::wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&skep_client::sign::signer_from_seed(&[98; 32]), "another")).expect("enrolled")
    };
    let landed = bench.goes_in(&seal);
    let (at, rig) = (landed.at.unwrap(), &bench.case.files.rig);
    let record = rig.link(&keys).from[0].start.clone();
    let link = { let (InProject::Since(since), _) = bench.told(rig.board, &seal) else { panic!() }; since.link.clone() };
    let kept_back: [(&str, Told); 5] = [
        ("a record of the owner's keys", Box::new(move |_, asked, told| {
            if asked["op"] == "retrieve_i" {
                told["items"].as_array_mut().into_iter().flatten().filter(|item| item["at"] == record.as_str()).for_each(|item| item["value"] = Value::Null);
            }
        })),
        ("its signature", row(at, |one| one["attest"] = Value::Null)),
        ("a signature that does not fit", unsigned(at)),
        ("its link to the seal", both(vec![super::super::super::lies::gone(&link), {
            let gone = link.clone();
            Box::new(move |_, asked, told| {
                if asked["op"].as_str().is_some_and(|op| op.contains("window") || op.contains("link_values")) {
                    for at in ["/window/batch", "/links"] {
                        if let Some(all) = told.pointer_mut(at).and_then(Value::as_array_mut) {
                            all.retain(|one| !one.to_string().contains(&gone));
                        }
                    }
                }
            })
        }])),
        ("what its row names", row(at, |one| one["docs"] = json!([one["docs"][0]]))),
    ];
    for (what, lie) in kept_back {
        let (is_in, causes) = bench.told(&bench.case.lying(lie), &seal);
        println!("{what}: {is_in:?}");
        assert!(matches!(&is_in, InProject::NotKnown { .. }), "{what}: {is_in:?} {causes:?}");
        assert_eq!(causes, ["LandedNotKnown"], "{what}: no other cause stands beside it");
    }
    assert!(matches!(bench.told(rig.board, &seal).0, InProject::Since(_)), "by an honest board it is told");
    const T_DISAVOWAL: &str = "1.1.0.1.0.1.0.3.58.2";
    rig.names(&skep_client::address::doc_1_of(ACCOUNT), &[], &[&landed.state], T_DISAVOWAL, None);
    let (is_in, causes) = bench.told(rig.board, &seal);
    assert!(matches!(&is_in, InProject::NotKnown { why, .. } if why.contains("disavowed")), "{is_in:?}");
    assert_eq!(causes, ["LandedNotKnown"]);
}

/// The board puts a link to a fresh seal in that nobody signed: the one that the owner wrote to
/// another seal, given as if it led to this one. It neither makes the seal landed nor keeps it
/// out.
#[test]
fn a_link_that_the_board_made_up_says_nothing_of_a_seal() {
    let bench = Bench::new();
    let (seal, other) = (bench.case.seal.clone(), bench.case.another("a line\n"));
    bench.says_yes(&seal);
    let link = bench.by_hand(&format!("{}.0.1.1", bench.case.files.record), &other);
    let (own, theirs) = (format!("\"{seal}\""), format!("\"{other}\""));
    let honest = Board::new(origin_of(bench.case.files.rig.port()), PlainHttp::patient());
    let met = Arc::new(AtomicUsize::new(0));
    let count = met.clone();
    let board = bench.case.lying(Box::new(move |_, asked, told| {
        let text = asked.to_string();
        if text.contains(&own) && text.contains(frames::T_SEALED_FOR) {
            let answer = read(&honest, None, &serde_json::from_str(&text.replace(&own, &theirs)).unwrap());
            *told = serde_json::from_str(&answer.to_string().replace(&theirs, &own)).unwrap();
            count.fetch_add(usize::from(told.to_string().contains(&link)), Ordering::SeqCst);
        }
    }));
    let planned = bench.over(&board, &seal);
    assert!(met.load(Ordering::SeqCst) > 0, "the board gave it");
    assert!(matches!(planned.standing.is_in, InProject::No) && planned.lands(), "{:?} {:?}", planned.standing.is_in, why(&planned));
}

/// A no, an asking and a newer seal that come between the last look and the commit are told beside
/// «landed», with whose they are; and by a later run beside «unchanged», by their positions.
#[test]
fn what_comes_between_the_last_look_and_the_landing_is_told() {
    let bench = Arc::new(Bench::new());
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (aside, own, n) = (bench.clone(), seal.clone(), AtomicUsize::new(0));
    let (board, _) = bench.through(move |_, asked, on| {
        if asked["op"] == "land_preview" && n.fetch_add(1, Ordering::SeqCst) == 0 {
            let yes = aside.case.over(aside.case.files.rig.board, &own).voices.iter().find_map(|voice| voice.yes()).unwrap().judgment.link.clone();
            aside.case.other.judges(&aside.case.homes[2], &own, Verdict::Declined, &[&yes]);
            aside.person_says(&own, Verdict::Asked, &[]);
        }
        on()
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    let came = landed.since.as_ref().expect("it was looked");
    let said = |came: &skep_client::landing::since::Meanwhile| {
        let mut said: Vec<(String, Verdict, bool)> = came.words.iter().map(|one| (one.by.clone(), one.judged.judgment.verdict, one.counts())).collect();
        said.sort_by(|a, b| a.0.cmp(&b.0));
        said
    };
    let expected = [(ACCOUNT.to_string(), Verdict::Asked, true), (bench.case.other.account.clone(), Verdict::Declined, true)];
    assert_eq!(said(came), expected, "{came:?}");
    let again = bench.plan(&seal);
    let later = ahead_of(bench.case.files.rig.board, &again, again.is_in_since().unwrap()).unwrap().expect("a record that reads");
    let theirs: Vec<_> = said(&later).into_iter().filter(|(_, verdict, _)| *verdict != Verdict::Accepted).collect();
    assert_eq!(theirs, expected, "{later:?}");
    // What comes behind the landing is none of it.
    bench.case.seals(Some((&seal, bench.case.maker.places(&seal))));
    let after = ahead_of(bench.case.files.rig.board, &again, again.is_in_since().unwrap()).unwrap().unwrap();
    assert_eq!(after.newer, Vec::<String>::new());
}

/// A key that is retired behind the last look, and a yes that its account disavows there, are told
/// beside «landed» too: the first counts as it did, and the second counts no more.
#[test]
fn a_key_that_is_retired_behind_the_last_look_is_told() {
    let bench = Arc::new(Bench::new());
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (aside, n) = (bench.clone(), AtomicUsize::new(0));
    let (board, _) = bench.through(move |_, asked, on| {
        if asked["op"] == "land_preview" && n.fetch_add(1, Ordering::SeqCst) == 0 {
            super::looks::retires(&aside.case.other);
        }
        on()
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    let came = landed.since.as_ref().expect("it was looked");
    let is_theirs = |keys: &[skep_client::change::rests::RetiredSince]| matches!(keys, [one] if one.yes_of.as_ref() == Some(&bench.case.other.account) && one.at.is_some());
    assert!(is_theirs(&came.retired) && came.lapsed.is_empty() && came.not_signed.is_empty(), "{came:?}");
    let again = bench.plan(&seal);
    let later = ahead_of(bench.case.files.rig.board, &again, again.is_in_since().unwrap()).unwrap().unwrap();
    assert!(is_theirs(&later.retired), "{later:?}");
}

/// This machine keeps each state that it lands, as it was sent: the next landing says so in its
/// record, a file that it changed is held from then on, and a board that shows an older state,
/// or one landing in the place of another with the same files, lands nothing.
#[test]
fn the_machine_keeps_what_it_landed_and_holds_the_next_to_it() {
    let mut bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let store = bench.store.path().join("kept");
    let known = Known::in_store(&store);
    let (outcome, _) = bench.run_in(bench.case.files.rig.board, &seal, &known, || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    let record = outcome.planned.landing.as_ref().unwrap().record.clone();
    assert_eq!((record.base_held, record.files[0].beneath), (BaseHeld::NothingKept, Some(Beneath::NotLookedAt)), "a machine that knew nothing");
    let (chain, first) = (kept_of(&bench, &known), landed.state.clone());
    assert_eq!((chain.state.as_ref(), chain.held, chain.statement), (Some(&first), true, Some(sum(&outcome.planned.landing.as_ref().unwrap().statement))));
    let text = |kept: &Kept, path: &str| match &kept.entries.as_ref().unwrap()[path] { skep_client::tree::known::Entry::File { text, .. } => *text, other => panic!("{other:?}") };
    assert!(matches!(text(&chain, MAIN), Text::Served(_)), "over a text that was held to nothing");
    bench.takes_up(&outcome.planned, &first);

    // The next one is over the state that it kept, and the text is held to the record.
    let next = bench.case.whole_file(&bench.case.maker, MAIN, "anew\n");
    bench.says_yes(&next);
    let (outcome, _) = bench.run_in(bench.case.files.rig.board, &next, &known, || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    let record = outcome.planned.landing.as_ref().unwrap().record.clone();
    assert_eq!((record.base_held, record.files[0].beneath), (BaseHeld::Kept, Some(Beneath::Recorded)));
    assert!(matches!(text(&kept_of(&bench, &known), MAIN), Text::Held(_)));
    bench.takes_up(&outcome.planned, &landed.state.clone());

    // A board that was put back to the state before: both are shown, and nothing is written.
    let (second, board) = (landed.state.clone(), bench.case.files.rig.board);
    let fresh = bench.case.whole_file(&bench.case.maker, README, "fresh\n");
    bench.says_yes(&fresh);
    let own = OwnSecrets::none();
    let put_back = bench.case.lying(without_the_newest(&second));
    let planned = plan(&bench.asks(&put_back, &fresh, &own, &known)).unwrap();
    assert!(planned.keeps_out.iter().any(|one| matches!(one, KeepsOut::KnownOtherwise(shown) if shown.kept.as_ref().unwrap().state.as_ref() == Some(&second) && shown.said().iter().any(|line| line.contains("put back to an older copy")))), "{:?}", why(&planned));
    assert!(plan(&bench.asks(board, &fresh, &own, &known)).unwrap().lands());
}

/// Two landings, and the first served whole at the address of the second, which its signature does
/// not show: the machine that made both lands nothing over it, and shows both. So where the
/// record of the newest is given as that of another seal with the same files over the same state,
/// which nothing but the record tells apart.
#[test]
fn an_older_landing_in_the_place_of_the_newest_lands_nothing() {
    let mut bench = Bench::new();
    let store = bench.store.path().join("kept");
    let known = Known::in_store(&store);
    let mut states = vec![bench.case.files.now().to_string()];
    let (mut sealed, mut twin) = (String::new(), None);
    for text in ["one\n", "two\n"] {
        // What the twin of the second one is made of, over the same version of the file.
        twin = Some(bench.case.files.changes(README, vec![Part::New(text)]));
        let seal = bench.case.whole_file(&bench.case.maker, README, text);
        sealed.clone_from(&seal);
        bench.says_yes(&seal);
        let (outcome, _) = bench.run_in(bench.case.files.rig.board, &seal, &known, || ());
        let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
        states.push(landed.state.clone());
        bench.takes_up(&outcome.planned, &landed.state.clone());
    }
    // A change over the first landing's files, by what the board then shows as the newest state.
    let fresh = bench.case.whole_file(&bench.case.maker, MAIN, "fresh\n");
    bench.says_yes(&fresh);
    let own = OwnSecrets::none();
    assert!(plan(&bench.asks(bench.case.files.rig.board, &fresh, &own, &known)).unwrap().lands());
    let (second, twin) = (states[2].clone(), twin.unwrap());
    let instead = read(bench.case.files.rig.board, None, &frames::read_link(&[&states[1]]))["links"][0]["link"]["slots"].clone();
    let board = bench.case.lying(link(&second, move |one| one["link"]["slots"] = instead.clone()));
    let planned = plan(&bench.asks(&board, &fresh, &own, &known)).unwrap();
    let shown = planned.keeps_out.iter().find_map(|one| if let KeepsOut::KnownOtherwise(shown) = one { Some(shown) } else { None }).unwrap_or_else(|| panic!("{:?}", why(&planned)));
    assert!(!planned.lands() && planned.is_not_yet() && shown.kept.as_ref().unwrap().state.as_ref() == Some(&second), "{shown:?}");
    assert!(shown.said().iter().any(|line| line.contains(&known.path_of(&shown.kept.as_ref().unwrap().board, &bench.case.files.tree).display().to_string())), "the file here is named: {:?}", shown.said());
    // Another seal over the state that the second one went over, with the same files.
    let twin = bench.case.maker.seals(None, &states[1], &[twin]);
    let (own, its, own_keys) = (bench.case.files.rig.digest_of(&sealed), bench.case.files.rig.digest_of(&twin), OwnSecrets::none());
    assert_ne!(own, its);
    let board = bench.case.lying(Box::new(move |_, _, told| {
        let text = told.to_string();
        if text.contains(&own) {
            *told = serde_json::from_str(&text.replace(&own, &its)).unwrap();
        }
    }));
    let planned = plan(&bench.asks(&board, &fresh, &own_keys, &known)).unwrap();
    assert!(!planned.lands() && planned.keeps_out.iter().any(|one| matches!(one, KeepsOut::KnownOtherwise(_))), "{:?}", why(&planned));
}

/// A state that was only served to this machine, and held to nothing: a later one is gone by where
/// each on the way reads signed, and the record says all the same that nothing was kept. Where
/// the signature of one on the way is not served, nothing lands.
#[test]
fn a_state_that_was_only_served_is_gone_past_by_signatures() {
    let mut bench = Bench::new();
    let rig = &bench.case.files.rig;
    let chain: String = rig.board.board_term().unwrap().unwrap().chain.iter().map(|byte| format!("{byte:02x}")).collect();
    let found = Trees::new(rig.board, None).current(&bench.case.files.tree).unwrap();
    let statement = bench.plan(&bench.case.seal).standing.rests.record.clone().unwrap().statement;
    let served = Known::in_store(&bench.store.path().join("served"));
    served.keep(&Kept::of(&chain, &rig.board.dialed().to_string(), &found.state, Some(&statement), |_| Text::NotHad), None).expect("kept");
    let mut positions = Vec::new();
    for text in ["one\n", "two\n"] {
        let seal = bench.case.whole_file(&bench.case.maker, README, text);
        bench.says_yes(&seal);
        positions.push(bench.goes_in(&seal).at.unwrap());
    }
    let fresh = bench.case.whole_file(&bench.case.maker, MAIN, "fresh\n");
    bench.says_yes(&fresh);
    let own = OwnSecrets::none();
    let planned = plan(&bench.asks(bench.case.files.rig.board, &fresh, &own, &served)).unwrap();
    assert!(planned.lands(), "{:?}", why(&planned));
    assert!(matches!(planned.known.as_ref().unwrap().verdict, Shown::HeldToNothing { .. }), "{:?}", planned.known.as_ref().unwrap().verdict);
    assert_eq!(planned.landing.as_ref().unwrap().record.base_held, BaseHeld::NothingKept);
    for at in positions {
        let board = bench.case.lying(row(at, |one| one["attest"] = Value::Null));
        let planned = plan(&bench.asks(&board, &fresh, &own, &served)).unwrap();
        assert!(!planned.lands() && planned.landing.is_none() || planned.keeps_out.iter().any(|one| matches!(one, KeepsOut::KnownOtherwise(_) | KeepsOut::KnownNotRead(_))), "{at}: {:?}", why(&planned));
        println!("{at}: {:?}", why(&planned));
    }
    let (outcome, _) = bench.run_in(bench.case.files.rig.board, &fresh, &served, || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    let now = kept_of(&bench, &served);
    assert_eq!((now.state.as_ref(), now.held), (Some(&landed.state), true));
    assert!(now.entries.as_ref().unwrap().values().all(|entry| !matches!(entry, skep_client::tree::known::Entry::File { text: Text::Held(_), .. })), "no text beneath was held to anything");
}

/// The private draft that a landing took its record's words from has gone out, as any other draft
/// of which words went out: its publication is the landing's record.
#[test]
fn the_draft_of_the_records_words_is_told_as_gone_out() {
    let mut bench = Bench::new();
    let drafts: Vec<String> = ["one\n", "two\n"].map(|text| {
        let seal = bench.case.whole_file(&bench.case.maker, README, text);
        bench.says_yes(&seal);
        let outcome = bench.acts(&seal);
        let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
        bench.takes_up(&outcome.planned, &landed.state.clone());
        outcome.staged.clone().unwrap()
    }).to_vec();
    assert_eq!(drafts[0], drafts[1], "one for the project, whatever lands");
    let (rig, own) = (&bench.case.files.rig, OwnSecrets::none());
    let publisher = skep_client::publication::Publisher::new(rig.board, &rig.token, &rig.account, &rig.signer, &own);
    let told = skep_client::publication::outings(&publisher, &skep_client::address::parse_address(&drafts[0]).unwrap(), None).unwrap();
    let records: Vec<String> = bench.case.files.pieces.iter().rev().take(2).rev().map(|(state, _)| document_of(&rig.link(state).from[0].start).unwrap()).collect();
    assert_eq!(told.all.iter().map(|outing| (outing.went_out(), document_of(&outing.member.to_string()).unwrap())).collect::<Vec<_>>(), records.into_iter().map(|record| (true, record)).collect::<Vec<_>>());
}

fn kept_of(bench: &Bench, known: &Known) -> Kept {
    let chain: String = bench.case.files.rig.board.board_term().unwrap().unwrap().chain.iter().map(|byte| format!("{byte:02x}")).collect();
    known.kept(&chain, &bench.case.files.tree).unwrap().expect("something is kept")
}

/// Hides the state `newest` of the project, as a board does that was put back to a copy from
/// before it.
fn without_the_newest(newest: &str) -> Told {
    let newest = newest.to_string();
    let number: u64 = newest.rsplit_once('.').unwrap().1.parse().unwrap();
    let behind = format!("{}.{}", newest.rsplit_once('.').unwrap().0, number + 1);
    Box::new(move |_, asked, told| {
        if !asked["op"].as_str().is_some_and(|op| op.contains("window") || op.contains("link_values")) {
            return;
        }
        let names = |one: &Value| [&newest, &behind].iter().any(|own| one.to_string().contains(&format!("\"{own}\"")));
        for at in ["/window/batch", "/links", "/addrs"] {
            if let Some(all) = told.pointer_mut(at).and_then(Value::as_array_mut) {
                all.retain(|one| !names(one));
            }
        }
    })
}
