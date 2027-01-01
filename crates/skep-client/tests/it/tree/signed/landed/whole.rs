//! What one landing wrote, by its own address, and boards that lie about it.

use skep_client::board::frames::T_ACCEPTED;
use skep_client::sign::signer_from_seed;
use skep_client::verify::word::{Again, Before, Begins, Other, Place, Retired, Side, WayOn};
use skep_identity::{Enrollment, Fingerprint};

use super::super::lies::addresses;
use super::*;
use crate::common::{bare, board, keyed_sub_account, spawn, wire_enroll, wire_retire, wire_session};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";
const T_DISAVOWAL: &str = "1.1.0.1.0.1.0.3.58.2";

/// Serves nothing at the link `address`.
pub(super) fn hidden(address: &str) -> Told {
    link(address, |one| *one = json!({"link": null, "at": null, "retracted_at": null}))
}

/// The link at `address` as the board serves it.
fn served(rig: &Rig, address: &str) -> Value {
    read(rig.board, None, &frames::read_link(&[address]))["links"][0].clone()
}

/// Puts `entry` at the address `address`, where nothing stands, as of `at`.
fn put_in(address: &str, mut entry: Value, at: u64) -> Told {
    entry["at"] = json!(at);
    link(address, move |one| *one = entry.clone())
}

fn next_in(rig: &Rig, home: &str) -> u64 {
    (1..).find(|number| served(rig, &format!("{home}.0.2.{number}"))["link"].is_null()).unwrap()
}

/// Everything that a landing wrote reads signed by its own address, for whoever asks, each
/// by the one landing, and what the signature covers is what was asked for; so at a second
/// landing over the first, and after a restart.
#[test]
fn everything_that_a_landing_wrote_reads_signed_by_its_own_address() {
    let mut ground = Ground::new();
    let one = of(&[("a.txt", Some("alpha\ngamma\n")), ("run.sh", Some("#!/bin/sh\nexec true\n"))]);
    let first = ground.lands(&ground.first, &one);
    let second = ground.lands(&first, &of(&[("a.txt", Some("")), ("still.txt", None)]));
    let key = Fingerprint::of(HybridSigner::public_key(&ground.rig.signer));
    let theirs = signer_from_seed(&[52; 32]);
    let another = keyed_sub_account(ground.rig.board, &ground.rig.dir.path().join("anchors"), &ground.rig.signer, 2, 702, &theirs, "another");
    assert_ne!(another, ACCOUNT);

    let check = |board: &Board, asks: &[Option<&Token>]| {
        for token in asks {
            for (made, before, change) in [(&first, &ground.first, 2), (&second, &first, 1)] {
                assert!(made.wrote.len() >= 8 + change, "{:?}", made.wrote);
                let reader = Reader::new(board, *token);
                let all = reader.words_of(&made.wrote).expect("words");
                for (address, judged) in made.wrote.iter().zip(&all) {
                    let alone = Reader::new(board, *token).word_of(address).expect("a word");
                    assert_eq!(&alone.word, &judged.word, "{address}, alone and with others");
                    assert_eq!((judged.act.as_ref().unwrap().address.as_str(), judged.act.as_ref().unwrap().position), (made.state.as_str(), made.at), "{address}");
                    let signed = signed(judged);
                    assert_eq!((signed.account.as_str(), signed.key, signed.retired), (ACCOUNT, key, Retired::No), "{address}");
                    assert!(landing_of(judged).covers(address), "{address}");
                }
                let landing = landing_of(&all[0]);
                assert_eq!((landing.project.as_str(), landing.state.as_str(), landing.replaced.as_str()), (ground.tree.as_str(), made.state.as_str(), before.state.as_str()));
                assert_eq!(landing.statement(), made.statement.as_deref().map(str::as_bytes));
                assert_eq!(landing.record().unwrap().document, made.record);
                let words: Vec<u8> = landing.record().unwrap().places.iter().flat_map(|place| if let Place::Words { values, .. } = place { values.concat() } else { Vec::new() }).collect();
                assert_eq!(String::from_utf8(words).unwrap(), format!("{}landed: why", made.statement.as_ref().unwrap()));
                let sealed: Vec<_> = landing.sealed().map(|link| (link.address.clone(), link.to[0].start.clone())).collect();
                assert_eq!(sealed, [made.sealed.clone().unwrap()]);
                // Each version that it made, over which one, and what was put where.
                let files: Vec<_> = landing.versions.iter().filter(|version| !version.made_the_document).collect();
                assert_eq!(files.len(), change);
                for file in files {
                    let (path, stands) = made.files.iter().find(|(_, stands)| stands.version == file.version).unwrap();
                    let under = &before.files[path];
                    assert_eq!(file.base, Some((under.version.clone(), under.text.len() as u64)));
                    assert_eq!(file.replaced, Some(vec![(1, under.text.len() as u64, stands.text.len() as u64)]));
                    let (from, width) = made.quoted[&file.version].clone();
                    assert_eq!(file.places, if width == 0 { vec![] } else { vec![Place::Quoted { at: 1, from, width }] });
                    assert_eq!((file.beside.quoted.is_some(), file.beside.kept, &file.beside.begins), (width > 0, None, &Begins::NoNewWords));
                }
                let of_the_state = landing.links.iter().find(|link| link.address == made.state).unwrap();
                assert_eq!((of_the_state.home.as_str(), of_the_state.replaces.as_deref()), (ground.tree.as_str(), Some(before.state.as_str())));
                let served: Vec<_> = made.wrote.iter().filter(|one| one.contains(".0.2.") && **one != landing.replaces).collect();
                assert_eq!(landing.links.len(), served.len());
            }
        }
    };
    let stranger = wire_session(ground.rig.board, 702, &theirs);
    check(ground.rig.board, &[None, Some(&ground.rig.token), Some(&stranger)]);

    ground.rig._daemon.take().unwrap().shutdown();
    let daemon = spawn(&ground.rig.dir.path().join("board"), true);
    let again = board(daemon.port());
    check(&again, &[None, Some(&bare(&again, 1))]);
}

/// A landing by a key of the other kind that skep makes reads signed too.
#[test]
fn a_landing_by_a_key_of_the_other_kind_reads_signed() {
    let ground = Ground::over(super::super::keys::of_the_other_kind());
    let key = Fingerprint::of(HybridSigner::public_key(&ground.rig.signer));
    let made = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    for judged in ground.guest().words_of(&made.wrote).unwrap() {
        assert_eq!(signed(&judged).key, key, "{judged:?}");
    }
}

/// A landing that the owner's agent makes in its own project reads signed for the agent.
#[test]
fn a_landing_by_an_agent_reads_signed_for_the_agent() {
    let owner = Rig::new();
    let agent = super::super::keys::agent_of(&owner, 1, 790, 90);
    let account = agent.account.clone();
    let daemon_of = owner._daemon.as_ref().unwrap().port();
    let ground = Ground::over(agent);
    let made = ground.lands(&ground.first, &of(&[("a.txt", Some("by the agent\n"))]));
    assert!(daemon_of > 0);
    for judged in ground.guest().words_of(&made.wrote).unwrap() {
        assert_eq!(signed(&judged).account, account, "{judged:?}");
    }
    // A link of the owner's that is served at the position of the agent's landing is none of
    // that one's, also where its row carries no signature.
    let (home, at) = (owner.document(), made.at);
    let note = owner.names(&home, &[], &[&home], T_NOTE, None);
    let bare = row(at, |one| {
        one.as_object_mut().unwrap().remove("attest");
        one["key"] = json!("bare");
    });
    let board = owner.lying(both(vec![bare, link(&note, move |one| one["at"] = json!(at))]));
    assert_eq!(word(&board, &made.state).word, Word::Unsigned(WhatWasThere::Nothing));
    assert_eq!(met(&word(&board, &note)), &Met::RowOfAnother(at));
}

/// What comes out of a lying board.
enum Comes {
    Signed,
    /// Unsigned, for a signature that does not fit, with the digest of what was put
    /// together, and that a link may have been kept back.
    Unfit,
    /// Unsigned, since this could not have been signed.
    Never(fn(&WhyUnfit) -> bool),
    Met(fn(&Met) -> bool),
}

/// A table of lying boards over the real landing that all of them serve.
#[test]
fn nothing_that_its_owner_did_not_sign_reads_signed_by_a_landing() {
    let ground = Ground::new();
    let rig = &ground.rig;
    let first = ground.lands(&ground.first, &of(&[("a.txt", Some("alpha\ngamma\n"))]));
    let another = rig.document();
    rig.names(&another, &[], &[&another], T_NOTE, None);
    let made = ground.lands(&first, &of(&[("a.txt", Some("one\n")), ("run.sh", Some("two\n"))]));
    let (file, state) = (made.files["a.txt"].version.clone(), made.state.clone());
    let record = format!("{}.1", made.record);
    let (tree, links) = (ground.tree.as_str(), ground.links.as_str());
    let landing = landing_of(&rig.word(&state));
    let replaces = landing.replaces.clone();
    let piece = landing.links.iter().find(|one| one.ty[0].start == T_PIECE).unwrap().address.clone();
    let (sealed, seal) = made.sealed.clone().unwrap();
    let old_seal = first.sealed.clone().unwrap().1;
    let rows = sweep::rows(rig.board, None);
    let of_first = rows.iter().find(|row| row["at"] == first.at).unwrap().clone();
    let (at, first_state) = (made.at, first.state.clone());
    let end = |home: &str| format!("{home}.0.2.{}", next_in(rig, home));
    let (seal_entry, replaces_entry) = (served(rig, &sealed), served(rig, &replaces));
    let to_the_old = { let mut entry = seal_entry.clone(); entry["link"]["slots"][1][0]["start"] = json!(old_seal); entry };
    let edition = skep_client::address::document_of(&seal).unwrap();
    let beside = landing.links.iter().filter(|one| one.home == tree).map(|one| one.address.clone()).collect::<Vec<_>>();

    let table: Vec<(&str, Told, Comes)> = vec![
        ("honest", no_lie(), Comes::Signed),
        ("a word of the record", values(&record, |each| each[3] = json!({"content": "X"})), Comes::Unfit),
        ("the record's statement", values(&record, |each| each[0] = json!({"atom": each[0]["atom"].as_str().unwrap().replace("a test", "a tesT")})), Comes::Unfit),
        ("a stretch's start", meta(&file, |one| one["stretches"] = json!([{"start": "2", "width": "11", "placed": "4"}])), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
        ("a stretch's width", meta(&file, |one| one["stretches"][0]["width"] = json!("3")), Comes::Unfit),
        ("how many places", meta(&file, |one| one["placed"] = json!("3")), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
        ("no terms", meta(&file, |one| one["placed"] = Value::Null), Comes::Met(|met| matches!(met, Met::NoTerms(_)))),
        ("no position", meta(&file, |one| one["at"] = Value::Null), Comes::Met(|met| matches!(met, Met::NoPosition(_)))),
        ("the extent of the base", meta(&file, |one| one["base_extent"] = json!("11")), Comes::Unfit),
        ("the base", { let base = made.files["run.sh"].version.clone(); meta(&file, move |one| one["shot_base"] = json!(base)) }, Comes::Met(|met| matches!(met, Met::VersionAgainstBase { .. }))),
        ("an older base", { let base = ground.first.files["a.txt"].version.clone(); meta(&file, move |one| one["shot_base"] = json!(base)) }, Comes::Met(|met| matches!(met, Met::VersionAgainstBase { version, .. } if version.ends_with(".3")))),
        ("where new words are quoted from", { let other = format!("{edition}.0.1.3"); addresses(&file, move |each| each[0] = other.clone()) }, Comes::Unfit),
        ("a link's type", link(&sealed, |one| one["link"]["slots"][2][0]["start"] = json!(T_ACCEPTED)), Comes::Met(|met| matches!(met, Met::NoLinkToTheSeal(_)))),
        ("another link's type", link(beside.last().unwrap(), |one| one["link"]["slots"][2][0]["start"] = json!(T_PIECE)), Comes::Unfit),
        ("a link whose end is none", link(beside.last().unwrap(), |one| one["link"]["slots"][2][0]["width"] = json!("0.x")), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
        ("what a link leads from", link(&sealed, |one| one["link"]["slots"][0][0]["width"] = json!("0.0.0.0.0.0.0.2")), Comes::Unfit),
        ("the seal that it leads to", { let entry = to_the_old.clone(); link(&sealed, move |one| one["link"] = entry["link"].clone()) }, Comes::Unfit),
        ("a name less in the piece", link(&piece, |one| drop(one["link"]["slots"][1].as_array_mut().unwrap().pop())), Comes::Unfit),
        ("two names of the piece in the other order", link(&piece, |one| one["link"]["slots"][1].as_array_mut().unwrap().swap(0, 1)), Comes::Unfit),
        ("the order of two links", { let (one, other) = (served(rig, &format!("{links}.0.2.1")), served(rig, &format!("{links}.0.2.2"))); both(vec![link(&format!("{links}.0.2.1"), move |entry| *entry = other.clone()), link(&format!("{links}.0.2.2"), move |entry| *entry = one.clone())]) }, Comes::Unfit),
        ("the state replaced", { let other = ground.first.state.clone(); link(&replaces, move |one| one["link"]["slots"][1][0]["start"] = json!(other)) }, Comes::Unfit),
        ("a second `replaces`", put_in(&end(tree), replaces_entry.clone(), at), Comes::Never(|why| matches!(why, WhyUnfit::SecondReplaces(_)))),
        ("a second `replaces` in the document of links", put_in(&end(links), replaces_entry.clone(), at), Comes::Never(|why| matches!(why, WhyUnfit::SecondReplaces(_) | WhyUnfit::ReplacesOutOfPlace(_)))),
        ("the `replaces` moved", { let (moved, last) = (beside.last().unwrap().clone(), served(rig, beside.last().unwrap())); let entry = replaces_entry.clone(); both(vec![link(&replaces, move |one| *one = last.clone()), link(&moved, move |one| *one = entry.clone())]) }, Comes::Never(|why| matches!(why, WhyUnfit::ReplacesOutOfPlace(_)))),
        ("a link put in, in a document that is spelled", put_in(&end(links), to_the_old.clone(), at), Comes::Unfit),
        ("one put in, in the project", put_in(&end(tree), to_the_old.clone(), at), Comes::Unfit),
        ("a link in a document that is not spelled", put_in(&end(&another), to_the_old.clone(), at), Comes::Signed),
        ("a document more in the row", { let more = another.clone(); row(at, move |one| one["docs"].as_array_mut().unwrap().push(json!(more))) }, Comes::Signed),
        ("a document more in the row, with a link there", { let more = another.clone(); both(vec![row(at, move |one| one["docs"].as_array_mut().unwrap().push(json!(more))), put_in(&end(&another), to_the_old.clone(), at)]) }, Comes::Unfit),
        ("an older version in the row", { let more = first.files["a.txt"].version.clone(); row(at, move |one| one["docs"].as_array_mut().unwrap().insert(1, json!(more))) }, Comes::Signed),
        ("the document of links not in the row", { let less = links.to_string(); row(at, move |one| one["docs"].as_array_mut().unwrap().retain(|doc| *doc != less)) }, Comes::Met(|met| matches!(met, Met::NoLinkToTheSeal(_)))),
        ("a version not in the row", { let less = file.clone(); row(at, move |one| one["docs"].as_array_mut().unwrap().retain(|doc| *doc != less)) }, Comes::Met(|met| matches!(met, Met::RowLeavesOut(_)))),
        ("the record's document not in the row", { let less = made.record.clone(); row(at, move |one| one["docs"].as_array_mut().unwrap().retain(|doc| *doc != less)) }, Comes::Signed),
        ("another project first in the row", { let other = another.clone(); row(at, move |one| one["docs"].as_array_mut().unwrap().insert(0, json!(other))) }, Comes::Met(|met| matches!(met, Met::RowOfAnother(_)))),
        ("another owner", { let all = [tree.to_string(), file.clone()]; both(all.iter().map(|doc| meta(doc, |one| one["owner"] = json!("1.0.1.2"))).collect()) }, Comes::Met(|met| matches!(met, Met::OwnerElsewhere(_)))),
        ("a spoiled signature", row(at, |one| { let sig = one["attest"]["sig"].as_str().unwrap().to_string(); let last = if sig.ends_with('0') { "1" } else { "0" }; one["attest"]["sig"] = json!(format!("{}{last}", &sig[..sig.len() - 1])) }), Comes::Unfit),
        ("a short signature", row(at, |one| one["attest"]["sig"] = json!("00ff")), Comes::Unfit),
        ("the signature of another landing", { let of = of_first["attest"].clone(); row(at, move |one| one["attest"] = of.clone()) }, Comes::Unfit),
        ("no signature", row(at, |one| one["attest"] = Value::Null), Comes::Met(|met| matches!(met, Met::SignatureLost(_)))),
        ("no record of the row", row(at, |one| (one["op"], one["docs"], one["time"]) = (Value::Null, Value::Null, Value::Null)), Comes::Met(|met| matches!(met, Met::OperationLost(_)))),
        ("nor its documents alone", row(at, |one| one["docs"] = Value::Null), Comes::Met(|met| matches!(met, Met::OperationLost(_)))),
        ("the record's words out of their order", { let (one, two) = (format!("{}.0.1.4", made.record), format!("{}.0.1.3", made.record)); addresses(&record, move |each| (each[2], each[3]) = (one.clone(), two.clone())) }, Comes::Met(|met| matches!(met, Met::OutOfOrder(_)))),
        ("the record's words from another start", { let doc = made.record.clone(); addresses(&record, move |each| (0..each.len()).for_each(|n| each[n] = format!("{doc}.0.1.{}", n + 2))) }, Comes::Met(|met| matches!(met, Met::BeginsTooHigh { .. }))),
        ("two words at one address", { let (one, other) = (made.quoted[&file].0.clone(), made.files["run.sh"].version.clone()); addresses(&other, move |each| each[0] = one.clone()) }, Comes::Met(|met| matches!(met, Met::OneAddressTwoWords(_)))),
        ("a million million places", meta(&file, |one| (one["placed"], one["own_count"], one["stretches"][0]["placed"]) = (json!("1000000000000"), json!("1000000000000"), json!("1000000000000"))), Comes::Met(|met| matches!(met, Met::TermsDisagree(_)))),
    ];
    let mut wrong = Vec::new();
    for (what, lie, comes) in table {
        let board = rig.lying(lie);
        let judged = word(&board, &state);
        let right = match (&comes, &judged.word) {
            (Comes::Signed, Word::Signed(_)) => true,
            (Comes::Unfit, Word::Unsigned(WhatWasThere::OverALanding(unfit))) => unfit.why == WhyUnfit::FitsNoKey && unfit.a_link_may_be_kept_back && unfit.digest.as_ref().is_some_and(|digest| digest.len() == 64) && unfit.keys.is_none_or(|keys| keys > 0),
            (Comes::Never(why), Word::Unsigned(WhatWasThere::OverALanding(unfit))) => why(&unfit.why) && !unfit.a_link_may_be_kept_back && unfit.digest.is_none(),
            (Comes::Met(is), Word::NotDeterminable(told)) => is(&told.met),
            _ => false,
        };
        if !right {
            wrong.push(format!("{what}: {:?}", judged.word));
        }
        // No other thing of the landing has a better word than its state has.
        for other in [&file, &sealed, &piece, &record, &made.record, &replaces] {
            let other = word(&board, other);
            if is_signed(&other) != is_signed(&judged) && !matches!(&other.word, Word::NotDeterminable(_)) {
                wrong.push(format!("{what}, by {}: {:?}", other.asked, other.word));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // A row that names what is none of the landing's shows it once the signature does not
    // fit: a public document where nothing of it stands, and for whoever may read those a
    // second private one beside the staging draft.
    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    for (more, token) in [(&another, None), (&draft, Some(&rig.token))] {
        let names = |spoils: bool| {
            let more = more.clone();
            rig.lying(row(at, move |one| {
                one["docs"].as_array_mut().unwrap().push(json!(more));
                if spoils {
                    one["attest"]["sig"] = json!("00ff");
                }
            }))
        };
        assert!(is_signed(&Reader::new(&names(false), token).word_of(&state).unwrap()), "{more}");
        let board = names(true);
        assert_eq!(met(&Reader::new(&board, token).word_of(&state).unwrap()), &Met::RowNamesToo(more.clone()));
    }

    // What stands at its position and is not spelled is covered by nothing.
    let stray = end(&another);
    let judged = word(&rig.lying(put_in(&stray, to_the_old, at)), &stray);
    assert_eq!(met(&judged), &Met::NotOfTheLanding { state: Some(state.clone()) });
    let (version, document) = (first.files["still.txt"].version.clone(), another.clone());
    let judged = word(&rig.lying(meta(&version, move |one| one["at"] = json!(at))), &version);
    assert_eq!(met(&judged), &Met::NotOfTheLanding { state: Some(state.clone()) });
    let judged = word(&rig.lying(meta(&document, move |one| one["at"] = json!(at))), &document);
    assert_eq!(met(&judged), &Met::NotOfTheLanding { state: Some(state.clone()) });
    // A page that no landing made is no act, as ever.
    assert_eq!(met(&rig.word(&another)), &Met::NotPutTogether(Other::Document));
    assert_ne!(first_state, state);
}

/// Each link of a landing kept back in turn, with other links behind it in its document and
/// with none: where something shows it the landing cannot be told, and where nothing does it
/// reads unsigned, and it is said that one may have been kept back. Where the link of an
/// older act is missing in front of it, it reads signed all the same.
#[test]
fn a_link_kept_back_is_no_fault_of_the_owners_where_it_shows() {
    let ground = Ground::new();
    let rig = &ground.rig;
    let first = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let made = ground.lands(&first, &of(&[("a.txt", Some("two\n"))]));
    let landing = landing_of(&rig.word(&made.state));
    let links: Vec<String> = made.wrote.iter().filter(|one| one.contains(".0.2.")).cloned().collect();
    assert_eq!(links.len(), 6, "{links:?}");
    for behind in [false, true] {
        if behind {
            for home in [&ground.tree, &ground.links] {
                rig.names(home, &[], &[home], T_NOTE, None);
            }
        }
        for hides in &links {
            let board = rig.lying(hidden(hides));
            let judged = word(&board, if *hides == made.state { &made.files["a.txt"].version } else { &made.state });
            let (home, number) = hides.rsplit_once(".0.2.").unwrap();
            let (number, last) = (number.parse::<u64>().unwrap(), links.iter().filter(|one| one.starts_with(&format!("{home}.0.2."))).count());
            let is_last = links.iter().filter(|one| one.starts_with(&format!("{home}.0.2."))).next_back() == Some(hides);
            assert!(last >= 2);
            match &judged.word {
                Word::NotDeterminable(told) => {
                    assert!(behind || !is_last || !hides.starts_with(&ground.links), "{hides}, {number}: {:?}", told.met);
                    assert!(matches!(&told.met, Met::LinkMissing(one) if one == hides) || matches!(told.met, Met::NoReplaces(_) | Met::NoLinkToTheSeal(_)), "{hides}: {:?}", told.met);
                    assert_eq!(told.side, Side::Board);
                }
                // The last of a document, nothing behind it, and no other link names it.
                Word::Unsigned(_) => {
                    assert!(!behind && is_last && hides.starts_with(&ground.links), "{hides}: {judged:?}");
                    assert!(unfit(&judged).a_link_may_be_kept_back);
                }
                word => panic!("{hides} kept back: {word:?}"),
            }
        }
        // All of one document.
        let of_links: Vec<Told> = links.iter().filter(|one| one.starts_with(&ground.links)).map(|one| hidden(one)).collect();
        assert!(matches!(met(&word(&rig.lying(both(of_links)), &made.state)), Met::NoLinkToTheSeal(_) | Met::LinkMissing(_)));
        // The link of the act before, in front of the landing's first.
        let first_of = landing.links.iter().find(|one| one.home == ground.tree).unwrap().address.clone();
        let (home, number) = first_of.rsplit_once(".0.2.").unwrap();
        let before = format!("{home}.0.2.{}", number.parse::<u64>().unwrap() - 1);
        assert!(is_signed(&word(&rig.lying(hidden(&before)), &made.state)), "{before}");
    }
}

/// A landing that puts words of a file in again, some that an older version had and the one
/// beneath dropped, says that nobody looked by which word they first went out; and a board
/// that serves one of them under another's address is found.
#[test]
fn words_of_a_file_put_in_again_are_held_to_their_addresses() {
    let ground = Ground::new();
    let rig = &ground.rig;
    // `a.txt` holds new words of its own in two versions, and loses most of them.
    let stands = ground.first.files["a.txt"].clone();
    let own = |n: u64| format!("{}.0.1.{n}", stands.document);
    let second = rig.publishes(&Publishes { doc: Some(&stands.document), base: Some((&stands.version, 11)), runs: vec![Placed::Own(own(1), b"al")], ..Publishes::default() });
    let parts = |draft: &str| {
        json!([
            {"make": "record", "draft": draft, "ispans": [frames::shot_ispan(draft, &format!("{draft}.0.1.1"), 3)]},
            {"make": "version", "doc": stands.document, "base": second, "base_extent": "2", "stretches": [{"start": "3", "width": "0", "count": "1"}], "ispans": [frames::shot_ispan(&stands.document, &own(4), 2)]},
            {"make": "link", "home": ground.tree, "from": {"addrs": []}, "to": {"addrs": [{"part": 1}, stands.name]}, "ty": {"addrs": [T_PIECE]}},
            {"make": "link", "home": ground.tree, "from": {"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}}, "to": {"addrs": [{"part": 2}]}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": ground.first.state},
            {"make": "link", "home": ground.links, "from": {"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}}, "to": {"addrs": [second]}, "ty": {"addrs": [T_SEALED_FOR]}},
        ])
    };
    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    rig.type_in(&draft, None, "why");
    let (tree, links) = (addr(&ground.tree), addr(&ground.links));
    let base = addr(&second);
    let spans = [T_PIECE, T_SNAPSHOT, T_SEALED_FOR, &second, &stands.name].map(|one| unit_span(&addr(one)));
    let span = |n: usize| vec![LandedEnd::Span(&spans[n])];
    let word_one = || vec![LandedEnd::Words { document: 1, ordinal: 1, width: 1 }];
    let of_link = |home: &Address, ty, from, to, replaces| LandedLink { home: LinkHome::Standing(home.clone()), ty, from, to, replaces };
    let landing = Landing {
        tree: &tree,
        account: addr(ACCOUNT),
        documents: vec![MadeDocument { first_version: Some([b"w", b"h", b"y"].iter().map(|one| ShotSegmentPiece::Value(*one)).collect()) }],
        versions: vec![NextVersion { file: addr(&stands.document), base: ShotBase { member: &base, extent: 2 }, pieces: vec![ShotSegmentPiece::Value(b"h"), ShotSegmentPiece::Value(b"a"), ShotSegmentPiece::Stretch { start: 3, width: 0 }] }],
        links: vec![
            of_link(&tree, span(0), vec![], vec![LandedEnd::NextVersion(addr(&stands.document)), LandedEnd::Span(&spans[4])], None),
            of_link(&tree, span(1), word_one(), vec![LandedEnd::Link { home: LinkHome::Standing(tree.clone()), number: 1 }], Some(addr(&ground.first.state))),
            of_link(&links, span(2), word_one(), span(3), None),
        ],
    };
    let body = entry_body_land(&landing, usize::MAX).unwrap();
    let state = address_of(&rig.signed(json!({"op": "land", "tree": ground.tree, "parts": parts(&draft)}), &ground.tree, &body));
    let judged = rig.word(&state);
    let landing = landing_of(&judged);
    let file = landing.versions.iter().find(|version| !version.made_the_document).unwrap();
    assert_eq!(file.places, [Place::Words { at: 3, chain: format!("{}.0.1", stands.document), first: 4, values: vec![b"h".to_vec(), b"a".to_vec()], new: false }]);
    assert!(file.beside.kept.is_some() && file.beside.before == Before::ReadNotJudged, "{:?}", file.beside);
    assert!(signed(&judged).beside.kept.is_some());
    // The same word under the address of another one that the file once had.
    let other = own(7);
    let board = rig.lying(addresses(&file.version, move |each| each[2] = other.clone()));
    assert_eq!(met(&word(&board, &state)), &Met::OneAddressTwoWords(own(7)));
}

/// A row that the board made again from its journal names no operation, and whether its
/// signature is served or not, nothing of the landing reads signed or unsigned.
#[test]
fn a_landing_whose_row_lost_its_record_is_neither_signed_nor_unsigned() {
    let mut ground = Ground::new();
    let made = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    ground.rig._daemon.take().unwrap().shutdown();
    std::fs::remove_file(ground.rig.dir.path().join("board/commits.log")).expect("the rows' file");
    let daemon = spawn(&ground.rig.dir.path().join("board"), true);
    let again = board(daemon.port());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while matches!(&word(&again, &made.state).word, Word::NotDeterminable(told) if told.met == Met::RowsBeingMade) {
        assert!(std::time::Instant::now() < deadline, "the rows are made again");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let owner = bare(&again, 1);
    for token in [None, Some(&owner)] {
        let reader = Reader::new(&again, token);
        for address in made.wrote.iter().filter(|one| **one != made.record) {
            let judged = reader.word_of(address).unwrap();
            let Word::NotDeterminable(told) = &judged.word else { panic!("{address}: {judged:?}") };
            assert!(matches!(told.met, Met::OperationLost(_) | Met::RecordLost(_) | Met::RecordLostAndUnfit(_) | Met::NotPutTogether(Other::Document)), "{address}: {told:?}");
        }
        let judged = reader.word_of(&made.state).unwrap();
        let Word::NotDeterminable(told) = &judged.word else { unreachable!() };
        if told.met == Met::OperationLost(made.at) {
            assert_eq!((told.side, told.way_on, told.again), (Side::Board, WayOn::OperatorRestoresOrAuthorAnew, Again::Lasts));
        }
    }
}

/// A request that fails, whichever, gives no word, and the same reader asked again gives
/// the one that it would have given. The board stands as it stood.
#[test]
fn a_request_that_fails_gives_no_word_on_a_landing() {
    let ground = Ground::new();
    let made = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let stood = ground.rig.board.health().unwrap().log_position();
    let (honest, sent) = ground.rig.door(None, |_, _, _| {});
    let expected = Reader::new(&honest, None).words_of(&made.wrote).unwrap();
    for cut in 0..sent.load(Ordering::SeqCst) {
        let (board, _) = ground.rig.door(Some(cut), |_, _, _| {});
        let reader = Reader::new(&board, None);
        assert!(matches!(reader.words_of(&made.wrote), Err(skep_client::Halt::Dial(_))), "request {cut}");
        assert_eq!(reader.words_of(&made.wrote).unwrap(), expected, "after request {cut}");
    }
    assert_eq!(ground.rig.board.health().unwrap().log_position(), stood);
}

/// A key retired since is told beside the word; where the keys were read before, the answer
/// says as of when. A landing by a key that was retired before it is none of the owner's,
/// and a disavowal leaves nothing signed.
#[test]
fn a_retired_key_is_told_and_as_of_when_the_keys_were_read() {
    let ground = Ground::new();
    let rig = &ground.rig;
    let (home, full) = (skep_client::address::doc_1_of(ACCOUNT), wire_session(rig.board, 1, &rig.signer));
    let second = signer_from_seed(&[61; 32]);
    let entry = [Enrollment::new(HybridSigner::public_key(&second).clone(), false, Some("second".into())).unwrap()];
    wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &entry).expect("enrolled");
    let hand = super::super::keys::hand(rig, ACCOUNT, 1, second);
    let key = Fingerprint::of(HybridSigner::public_key(&hand.signer));
    let Ground { rig: owner, tree, links, first } = ground;
    let ground = Ground { rig: hand, tree, links, first };
    let made = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let reader = ground.guest();
    let as_of = |judged: &Judged| match &signed(judged).covers {
        Covers::Landing { keys_as_of, .. } => *keys_as_of,
        other => panic!("{other:?}"),
    };
    let before = reader.word_of(&made.state).unwrap();
    assert_eq!((signed(&before).key, signed(&before).retired), (key, Retired::No));
    let retires = wire_retire(ground.rig.board, &full, &owner.signer, &home, ACCOUNT, &[key]).expect("retired");
    let since = owner.link(&retires).at.unwrap();
    // The same reader has the keys from before, and says so.
    let stale = reader.word_of(&made.sealed.as_ref().unwrap().0).unwrap();
    assert!(signed(&stale).retired == Retired::No && as_of(&stale) < since, "{stale:?}");
    let fresh = ground.guest().word_of(&made.state).unwrap();
    assert!(signed(&fresh).retired == Retired::Since(since) && as_of(&fresh) >= since, "{fresh:?}");

    // Served as if it had been retired before, it is no key of the owner's.
    let at = made.at - 1;
    let judged = word(&owner.lying(link(&retires, move |one| one["at"] = json!(at))), &made.state);
    assert_eq!((unfit(&judged).why.clone(), unfit(&judged).keys), (WhyUnfit::FitsNoKey, Some(3)), "the device's key and both anchors were tried");

    let disavowal = owner.names(&home, &[], &[&made.state], T_DISAVOWAL, None);
    assert_eq!(met(&ground.guest().word_of(&made.state).unwrap()), &Met::Disavowals(vec![disavowal.clone()]));
    assert_eq!(met(&reader.word_of(&made.state).unwrap()), &Met::Disavowals(vec![disavowal]), "a landing that was read is asked about all the same");
}
