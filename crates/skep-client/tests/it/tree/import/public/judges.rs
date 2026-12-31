//! A project published with a record of its judges in it: the file comes in as any
//! other, and names nobody (CHANGE-SETS-1206).

use skep_client::board::Token;
use skep_client::change::judges::{Judges, Met, PersonFile, PATH};
use skep_client::change::whose::{Brought, Change, Is, Nobody, Unread, Whose, WhyNot, Yes};

use super::*;

/// Whose word counts in the current state of `tree`, as a stranger or `token`'s bearer
/// reads it.
fn whose(bench: &Bench, token: Option<&Token>, tree: &str) -> Whose {
    let board = bench.board();
    let mut reader = skep_client::tree::read::Reader::new(&board, token);
    let found = reader.current(tree).expect("the current state");
    Whose::read(&mut reader, &found).expect("whose word counts")
}

/// Of a project that an agent published with the import itself the person is the one whose
/// agent it is.
#[test]
fn the_person_of_a_published_project_is_told_by_its_owner() {
    alone_of(module_path!(), "the_person_of_a_published_project_is_told_by_its_owner", || {
        let bench = Bench::new();
        let space = skep_client::derive::principal_of(&bench.board(), "1.0.1.1").expect("the read").expect("the claim makes one");
        let agent = bench.an_agent(space);
        let at = bench.folder("made", &[("a.txt", b"a\n")]);
        let wanted = publishes(&at, &committed(&at));
        let hand = || Hand { signer: Some(Arc::new(bench.agents_key())), ..Hand::holding(&agent.device, agent.principal) };
        let (planned, _) = bench.made_as(&wanted, passes(), &mut hand());
        let yes = planned.plan.as_ref().expect("a plan").digest().expect("a digest");
        let (answer, _) = bench.made_as(&with_yes(&wanted, &yes), passes(), &mut hand());
        let whose = whose(&bench, None, answer.tree.as_deref().expect("a project"));
        assert_eq!((whose.owner.as_str(), whose.person.as_str(), whose.judges()), ("1.0.1.1.1", ACCOUNT, Err(Nobody::NoRecord)));
    });
}

/// A good record, one that a later build wrote, and none: each project is published, and
/// of each it is told that no judge counts and why, where the person does. In a look
/// nobody but them counts either.
#[test]
fn a_record_that_came_in_with_an_import_names_nobody() {
    alone_of(module_path!(), "a_record_that_came_in_with_an_import_names_nobody", || {
        let bench = Bench::new();
        let judge = "1.0.1.1.3";
        let good = Judges {
            judges: vec![judge.to_string(), "1.0.1.1.4".to_string()],
            auditor: Some("1.0.1.1.5".to_string()),
            person_files: vec![PersonFile { path: "a.txt".to_string(), document: "1.0.1.0.70".to_string() }],
            person_folders: vec!["keys".to_string()],
        };
        let later = good.text().replace("\"schema\": 1", "\"schema\": 2");
        let no_landing = Nobody::NotBrought(Brought::NotLanded { without_yes: None });
        let cases = [
            ("good", Some(good.text()), no_landing),
            ("later", Some(later), Nobody::Unread(Unread::Unknown(Met::Schema(Some("2".to_string()))))),
            ("none", None, Nobody::NoRecord),
        ];
        let change = Change { maker: "1.0.1.1.4".to_string(), ..Change::default() };
        for (name, record, nobody) in cases {
            let mut files: Vec<(&str, &[u8])> = vec![("a.txt", b"a\n")];
            files.extend(record.as_ref().map(|text| (PATH, text.as_bytes())));
            let at = bench.folder(name, &files);
            let commit = committed(&at);
            let (answer, _) = published(&bench, &publishes(&at, &commit));
            let whose = whose(&bench, None, answer.tree.as_deref().expect("a project"));
            assert_eq!((whose.judges(), whose.person.as_str()), (Err(nobody.clone()), ACCOUNT), "{name}");
            let word = whose.word_of(&bench.board(), judge, &change).unwrap();
            assert_eq!((word.is, word.yes, word.no_counts), (Is::Another, Yes::DoesNot(vec![WhyNot::Nobody(nobody)]), false), "{name}");
            let word = whose.word_of(&bench.board(), ACCOUNT, &change).unwrap();
            assert!(word.is == Is::ThePersons && matches!(word.yes, Yes::Counts { .. }) && word.no_counts, "{name}");
            if name == "good" {
                assert_eq!(whose.record.expect("a record").says, Ok(good.clone()), "it reads back the same");
                let (look, _) = bench.landed(&look_at(&at));
                let whose = self::whose(&bench, Some(&bench.bare), look.tree.as_deref().expect("a look"));
                assert_eq!(whose.judges(), Err(Nobody::NotBrought(Brought::Look)));
            }
        }
    });
}
