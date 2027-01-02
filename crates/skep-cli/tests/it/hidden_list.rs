//! WHAT THE COMMANDS SAY WHERE THE BOARD HIDES THE LIST OF JUDGES, by `skep change show`, `skep
//! judge` and `skep land`, with `--dry-run` and without, over a project that an import made and whose state is divided
//! into pieces otherwise than skep divides one: that it is not known whether the project has the
//! list, and never that it has none, in words and as a document; and, where the project has moved
//! since the change was sealed, that the board shows none and nobody looked further; and of a
//! change that has landed, that it is in, and not known whether a word on it would have counted.

use serde_json::{json, Value};
use skep_client::address::parse_address;
use skep_client::board::frames::{self, T_PIECE};
use skep_client::board::{acked_addr, Answer};
use skep_client::change::judges::{Judges, PATH};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_identity::{entry_body_make_link, unit_span, EntrySlot, LinkSlots};

use crate::change::{begun, later_state_of, publishes, signed};
use crate::common::{s, skep, Passing, Run};
use crate::handing_in::sealed_at;
use crate::import::{document_of, op_of, Stand};
use crate::judging::{agent, digest_in, look, Agent};
use crate::showing::{as_a_guest, causes};

/// How a project's states are divided here.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cut {
    /// As the import divided the first.
    Skeps,
    /// The list's name in a piece that the shown file of the top folder does not lead to.
    Beside,
    /// The list's name behind a name of another folder, in one piece.
    Behind,
}

/// How the board hides the list.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    /// It gives other words for the path.
    OtherWords,
    /// It leads the name's link to one word less.
    Shorter,
    /// It serves another thing at the link's address.
    Another,
    /// It serves nothing there.
    NotServed,
    /// It shows the piece that names it without it.
    LeftOut,
    /// It shows neither its name nor its version, so that what is left reads as a state.
    BothLeftOut,
}

const WAYS: [Way; 6] = [Way::OtherWords, Way::Shorter, Way::Another, Way::NotServed, Way::LeftOut, Way::BothLeftOut];

/// A project with a list, a change of it by an agent, and whoever judges.
struct Bench {
    stand: Stand,
    project: String,
    maker: Agent,
    judge: Agent,
    /// The link that gives the list its path, and its version; and the piece that names each.
    list: String,
    version: String,
    piece: String,
    of_versions: String,
    seal: String,
    read: String,
}

fn piece(stand: &Stand, project: &str, names: &[&str]) -> String {
    let of = |address: &str| parse_address(address).unwrap();
    let to: Vec<_> = names.iter().map(|name| unit_span(&of(name))).collect();
    let body = entry_body_make_link(LinkSlots { from: EntrySlot(&[]), to: EntrySlot(&to), ty: EntrySlot(&[unit_span(&of(T_PIECE))]) });
    stand.asked(|board, token| acked_addr(&signed(&stand.store, board, token, frames::make_link(project, &[], names, T_PIECE, None), project, &body)).unwrap().to_string())
}

/// Takes every span that is one of `names` out of the ends of whatever links `answer` holds,
/// but of a link that leads to one of them alone.
fn leaves_out(answer: &mut Value, names: &[&str]) {
    match answer {
        Value::Array(all) if all.len() > 1 && all.iter().all(|one| one["start"].is_string()) => all.retain(|one| !names.iter().any(|name| one["start"] == json!(name))),
        Value::Array(all) => all.iter_mut().for_each(|one| leaves_out(one, names)),
        Value::Object(all) => all.values_mut().for_each(|one| leaves_out(one, names)),
        _ => {}
    }
}

impl Bench {
    fn new(cut: Cut) -> Bench {
        let stand = Stand::new();
        let folder = stand.folder("project", &[("a.txt", b"red\ngreen\n"), ("docs/b.txt", b"b\n"), ("src/c.txt", b"c\n"), (PATH, Judges::default().text().as_bytes())]);
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        let [maker, judge] = ["maker", "judge"].map(|name| agent(&stand, name));
        let mut bench = Bench { stand, project, maker, judge, list: String::new(), version: String::new(), piece: String::new(), of_versions: String::new(), seal: String::new(), read: String::new() };
        bench.cuts(cut);
        bench.seals("a.txt", "red", "blue");
        bench
    }

    /// Hands in a change of the file at `path`, `new` in the place of `old`, and looks at it.
    fn seals(&mut self, path: &str, old: &str, new: &str) {
        let change = begun(&self.by(&self.maker, &["change", "new", "--hidden", "-m", "Mend the door", "--tree", &self.project]));
        assert_eq!(self.by(&self.maker, &["edit-text", path, "--change", &change, "--old", old, "--new", new]).code, 0);
        let told = document_of(&self.by(&self.maker, &["seal", "-m", "It stuck.", "--change", &change, "--dry-run", "--json"]));
        self.seal = sealed_at(&self.by(&self.maker, &["seal", "-m", "It stuck.", "--change", &change, &format!("--yes={}", digest_in(&told))]));
        self.read = digest_in(&look(&self.stand, &self.seal));
    }

    fn by(&self, who: &Agent, args: &[&str]) -> Run {
        who.runs(&self.stand, args)
    }

    /// Gives the project another state of the same files, divided so.
    fn cuts(&mut self, cut: Cut) {
        let (stand, project) = (&self.stand, self.project.as_str());
        let (held, mut pieces) = stand.asked(|board, token| {
            let found = Reader::new(board, Some(token)).current(project).unwrap();
            let held: Vec<(String, String, String)> = found.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some((file.path.clone(), file.version.clone().unwrap(), file.link.clone())) } else { None }).collect();
            (held, found.state.namers().clone().into_iter().collect::<Vec<_>>())
        });
        let of = |path: &str| held.iter().find(|(own, ..)| own == path).map(|(_, version, link)| (version.as_str(), link.as_str())).unwrap();
        let [(a, a_name), (b, b_name), (c, c_name), (list, list_name)] = ["a.txt", "docs/b.txt", "src/c.txt", PATH].map(of);
        let mut makes = |names: &[&str]| {
            let link = piece(stand, project, names);
            pieces.push((link.clone(), names.iter().map(|name| name.to_string()).collect()));
            link
        };
        let all = match cut {
            Cut::Skeps => None,
            Cut::Beside => Some(vec![a.to_string(), makes(&[a_name]), makes(&[list_name]), makes(&[b, c, list]), makes(&[b_name]), makes(&[c_name])]),
            Cut::Behind => Some(vec![makes(&[a, b, c, list]), makes(&[a_name]), makes(&[b_name, list_name]), makes(&[c_name])]),
        };
        let mut named = Vec::new();
        let (_, state) = stand.asked(|board, token| later_state_of(&stand.store, board, token, project, |names| {
            named = all.unwrap_or(names);
            named.clone()
        }));
        // The last of the pieces that name it is the one of this state.
        pieces.retain(|(piece, _)| named.contains(piece));
        pieces.push((state, named));
        let above = |name: &str| pieces.iter().find(|(_, names)| names.iter().any(|own| own == name)).unwrap().0.clone();
        (self.piece, self.of_versions) = (above(list_name), above(list));
        (self.list, self.version) = (list_name.to_string(), list.to_string());
    }

    /// Has the board hide the list so from here on.
    fn hides(&self, way: Way) {
        let (board, _) = self.stand.past_the_door();
        let (list, version, piece, of_versions) = (self.list.clone(), self.version.clone(), self.piece.clone(), self.of_versions.clone());
        self.stand.under(move |_, body| {
            let op = op_of(body);
            let Ok(asked) = serde_json::from_slice::<Value>(body) else { return Passing::On };
            let is_told = match way {
                Way::OtherWords => ["retrieve_i", "retrieve_v"].contains(&op.as_str()),
                // The snapshot is served among those of its project too.
                Way::BothLeftOut if body.windows(13).any(|part| part == b"\"values\":true") => true,
                _ => op == "read_link" && asked["links"].as_array().unwrap().iter().any(|link| [&list, &piece, &of_versions].iter().any(|one| *link == json!(one))),
            };
            if !is_told {
                return Passing::On;
            }
            let Answer::Document(mut answer) = board.op(None, &asked).unwrap() else { panic!("closed") };
            if way == Way::OtherWords {
                let text = answer.to_string();
                return if text.contains(".skep-judges.json") { Passing::Answered(200, text.replace(".skep-judges.json", ".skep-judged.json")) } else { Passing::On };
            }
            if way == Way::BothLeftOut {
                leaves_out(&mut answer, &[&list, &version]);
                return Passing::Answered(200, answer.to_string());
            }
            for (one, link) in answer["links"].as_array_mut().into_iter().flatten().zip(asked["links"].as_array().unwrap()) {
                if *link == json!(piece) && way == Way::LeftOut {
                    one["link"]["slots"][1].as_array_mut().unwrap().retain(|span| span["start"] != json!(list));
                }
                if *link != json!(list) {
                    continue;
                }
                match way {
                    Way::Shorter => {
                        for (field, by) in [("start", 1i64), ("width", -1)] {
                            let span = &mut one["link"]["slots"][0][0][field];
                            let (front, last) = span.as_str().unwrap().rsplit_once('.').unwrap();
                            let next = format!("{front}.{}", last.parse::<i64>().unwrap() + by);
                            *span = json!(next);
                        }
                    }
                    Way::Another => one["link"]["slots"][0] = json!([]),
                    Way::NotServed => *one = json!({"link": null, "at": null, "retracted_at": null}),
                    Way::OtherWords | Way::LeftOut | Way::BothLeftOut => {}
                }
            }
            Passing::Answered(200, answer.to_string())
        });
    }

    /// What each command says, by its name: the run in words and the one as a document.
    fn says(&self) -> Vec<(&'static str, Run, Run)> {
        let judges = |word: &str, more: &[&str]| self.by(&self.judge, &[&["judge", &self.seal, word, "-m", "Because.", "--read", &self.read], more].concat());
        let lands = |more: &[&str]| skep(&[&["land", &self.seal, "--board", &self.stand.at, "--dir", s(&self.stand.store)], more].concat(), &[], None);
        vec![
            ("change show", as_a_guest(&self.stand, &[&self.seal]), as_a_guest(&self.stand, &[&self.seal, "--json"])),
            ("judge --accept", judges("--accept", &[]), judges("--accept", &["--json"])),
            ("judge --decline", judges("--decline", &[]), judges("--decline", &["--json"])),
            ("land --dry-run", lands(&["--dry-run"]), lands(&["--dry-run", "--json"])),
            ("land", lands(&[]), lands(&["--json"])),
        ]
    }
}

/// What no answer may say of a list that is not shown.
const AS_IF_NONE: [&str; 7] = ["it keeps nothing out", "names no judge who counts", "project names no judge:", "it has no file", "Nobody counts as a judge in this project yet", "by saying yes to a change of that file", "A judge counts only once"];

/// Holds one answer to what has to be said where the list is hidden.
#[track_caller]
fn is_told(what: &str, command: &str, words: &Run, document: &Run, bench: &Bench, moved: bool) {
    let text = format!("{}{}", words.out, words.err);
    println!("── {what}: {command}: exit {} and {}\n{text}", words.code, document.code);
    for part in AS_IF_NONE {
        assert!(!text.contains(part) && !document.out.contains(part), "{what}: {command} says «{part}»: {text}");
    }
    let Ok(told) = serde_json::from_str::<Value>(&document.out) else { panic!("{what}: {command}: {document:?}") };
    if told["causes"].is_null() {
        // Nothing was told of the change, since the state does not read at all.
        assert!(words.code != 0 && document.code != 0, "{what}: {command}: {text}");
        return;
    }
    let causes = causes(&told);
    assert!(!causes.contains(&"no_judge"), "{what}: {command}: {causes:?}");
    let cause = |is: &str| told["causes"].as_array().unwrap().iter().find(|cause| cause["is"] == is).unwrap_or_else(|| panic!("{what}: {command}: no {is}: {causes:?}"));
    if moved {
        let cause = cause("list_of_judges_not_shown");
        assert_eq!(cause["signatures_looked_at"], false, "{cause}");
        assert!(text.contains("the board shows no file `.skep-judges.json` in the project's state") && text.contains("no signature was looked at for that"), "{text}");
    } else {
        let address = cause("list_of_judges_not_known")["not_shown"].as_str().unwrap().to_string();
        assert!(text.contains(&address) && cause("state_not_signed")["things"].as_array().unwrap().iter().any(|thing| thing["address"] == json!(address)), "{what}: {command}: {address}: {text}");
        assert!([&bench.list, &bench.piece, &bench.of_versions].contains(&&address) || !address.contains(".0.2."), "{address}");
        assert!(text.contains("could not be determined") && text.contains("Until that is known no yes counts as a judge's"), "{text}");
    }
    if command == "judge --decline" {
        assert!(text.contains("Whether this no counts is not known"), "{text}");
    }
    if command.starts_with("judge") {
        assert!(told["counts"] == false && !told["does_not_count"].to_string().contains("names no judge"), "{told}");
    }
}

fn hidden_in(cut: Cut) {
    let mut bench = Bench::new(cut);
    for (command, words, _) in bench.says() {
        println!("── {cut:?}, honest: {command}: exit {}\n{}{}", words.code, words.out, words.err);
    }
    for way in WAYS {
        bench.hides(way);
        for (command, words, document) in bench.says() {
            is_told(&format!("{cut:?}, {way:?}"), command, &words, &document, &bench, false);
        }
    }
    // The project moves on, and the list is hidden in its new state.
    bench.stand.under(|_, _| Passing::On);
    bench.cuts(cut);
    for way in [Way::OtherWords, Way::Shorter, Way::BothLeftOut] {
        bench.hides(way);
        for (command, words, document) in bench.says() {
            is_told(&format!("{cut:?}, moved, {way:?}"), command, &words, &document, &bench, true);
        }
    }
}

/// A change landed by a judge's yes, and the board hides the list in the state that its landing
/// made: it is told as in the project, and of a word on it by whom the list can name that it is
/// not known whether it would have counted. A maker's yes on their own change never would.
#[test]
fn a_word_on_a_change_that_has_landed_is_not_told_as_one_of_no_judge() {
    let bench = crate::landing::Bench::new();
    let stand = &bench.stand;
    let [maker, judge] = ["maker", "judge"].map(|name| agent(stand, name));
    bench.gets_its_judge(&judge);
    let seal = bench.sealed(&|args| maker.runs(stand, args), "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    let state = crate::lands::landed(&bench.on(&["land", &seal]));
    let read = digest_in(&look(stand, &seal));
    let (board, _) = stand.past_the_door();
    stand.under(move |_, body| {
        let Ok(asked) = serde_json::from_slice::<Value>(body) else { return Passing::On };
        if !["retrieve_i", "retrieve_v"].contains(&op_of(body).as_str()) {
            return Passing::On;
        }
        let Answer::Document(answer) = board.op(None, &asked).unwrap() else { panic!("closed") };
        let text = answer.to_string();
        if text.contains(".skep-judges.json") { Passing::Answered(200, text.replace(".skep-judges.json", ".skep-judged.json")) } else { Passing::On }
    });
    let run = bench.on(&["land", &seal]);
    assert!(run.code == 0 && run.out == format!("unchanged {state}\n"), "{run:?}");
    let (open, never) = ("Whether this word would have counted is not known: the board shows no file by which the project names its judges, and no signature was looked at for that.", "This word would not have counted either: ");
    for (who, word, said, not_said) in [(&judge, "--decline", open, never), (&judge, "--ask", open, never), (&maker, "--decline", open, never), (&maker, "--accept", never, open)] {
        let run = who.runs(stand, &["judge", &seal, word, "-m", "Too late.", "--read", &read]);
        assert!(run.out.contains("THE CHANGE HAS LANDED: ") && run.out.contains(said) && !run.out.contains(not_said) && !run.out.contains("names no judge"), "{word}: {run:?}");
    }
}

/// A change of the list itself, which the board hides: nobody is told that the project has no
/// such file, and whoever would land it that it is not known.
#[test]
fn a_change_of_a_hidden_list_says_that_it_is_not_known_what_stands_there() {
    let mut bench = Bench::new(Cut::Beside);
    bench.seals(PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", bench.judge.account));
    bench.hides(Way::Shorter);
    for (command, words, document) in bench.says() {
        let text = format!("{}{}", words.out, words.err);
        println!("── {command}: exit {}\n{text}", words.code);
        assert!(words.code != 0 && document.code != 0 && !AS_IF_NONE.iter().any(|part| text.contains(part)), "{command}: {text}");
        if !command.starts_with("land") {
            assert!(text.contains("does not have so, as far as the board shows it"), "{command}: {text}");
            continue;
        }
        let told = document_of(&document);
        let cause = told["causes"].as_array().unwrap().iter().find(|cause| cause["is"] == "files_not_known").unwrap_or_else(|| panic!("{told}"));
        assert_eq!((&cause["files"], causes(&told).contains(&"state_not_signed")), (&json!([PATH]), true), "{told}");
        assert!(text.contains(&format!("Whether the project has a file at {PATH} is not known")) && text.contains("Whoever runs the board mends that") && text.contains(&bench.list), "{text}");
    }
}

#[test]
fn a_hidden_list_is_told_as_not_known_in_skeps_own_cut() {
    hidden_in(Cut::Skeps);
}

#[test]
fn a_hidden_list_is_told_as_not_known_where_its_name_stands_beside() {
    hidden_in(Cut::Beside);
}

#[test]
fn a_hidden_list_is_told_as_not_known_behind_a_name_of_another_folder() {
    hidden_in(Cut::Behind);
}
