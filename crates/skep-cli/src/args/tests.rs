use super::*;

fn argv(a: &[&str]) -> Vec<OsString> {
    a.iter().copied().map(OsString::from).collect()
}

fn refusal(a: &[&str]) -> String {
    match parse(argv(a)) {
        Err(Usage(text)) => text,
        Ok(_) => panic!("{a:?} parsed"),
    }
}

#[test]
fn a_command_line_parses_and_each_malformed_part_is_refused() {
    let Parsed::CommandLine(c) = parse(argv(&["claim", "--board", "http://127.0.0.1:8642", "--anchor-out", "/a", "--anchor-out", "/b", "--paper"])).unwrap() else { panic!() };
    assert_eq!(c.command, Command::Claim);
    assert_eq!(c.values("--anchor-out"), ["/a", "/b"]);
    assert!(c.switch("--paper"));
    assert_eq!(c.origin().unwrap().as_str(), "http://127.0.0.1:8642");
    assert!(parse(argv(&["frobnicate"])).is_err(), "an unknown command is refused");
    assert!(parse(argv(&["session", "--board"])).is_err(), "a flag without its value is refused");
    assert!(parse(argv(&["health", "--frob"])).is_err(), "an unknown flag is refused");
    assert!(matches!(parse(argv(&["--help"])).unwrap(), Parsed::Help));
    let Parsed::CommandLine(c) = parse(argv(&["recover", "--lost", "ab", "--lost", "cd", "--stolen", "--anchor", "/a"])).unwrap() else { panic!() };
    assert_eq!(c.values("--lost"), ["ab", "cd"], "--lost is repeatable");
    assert!(c.switch("--stolen"));
    assert!(parse(argv(&["retire", "--yes"])).is_err(), "--yes does not exist: a typed answer, never a flag");
    let Parsed::CommandLine(c) = parse(argv(&["keygen", "--payload"])).unwrap() else { panic!() };
    assert!(c.switch("--payload"), "a switch at keygen");
    let Parsed::CommandLine(c) = parse(argv(&["verify", "--payload", "-", "--board", "HTTP://x", "--principal", "7x"])).unwrap() else { panic!() };
    assert_eq!(c.values("--payload"), ["-"], "a value at verify");
    assert!(c.origin().is_err(), "a non-canonical board is a usage refusal");
    assert!(c.origin_given().is_err(), "a board given badly is refused, never read as one not given");
    assert!(c.principal().is_err(), "a principal given badly is refused, never read as one not given");
    let Parsed::CommandLine(c) = parse(argv(&["accept", "--board", "http://127.0.0.1:8642", "--principal", "7"])).unwrap() else { panic!() };
    assert_eq!(c.origin_given().unwrap().map(|o| o.as_str().to_string()), Some("http://127.0.0.1:8642".to_string()));
    assert_eq!(c.principal().unwrap(), Some(7));
}

/// `deposit`'s row (REG-1.9): the node account once, as `bind` takes it,
/// and the board's origins repeated, every value kept in the order given —
/// the order the endpoint's body carries and a reader tries them in — with
/// the settings every command takes; `hint`'s `--also` is no flag of it.
#[test]
fn deposit_takes_its_account_once_and_its_origins_in_the_order_given() {
    let line = ["deposit", "--board", "http://127.0.0.1:8642", "--account", "1.0.2", "--origin", "https://acme.example", "--origin", "https://acme.example.net", "--principal", "931", "--key", "/k"];
    let Parsed::CommandLine(c) = parse(argv(&line)).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb()), (Command::Deposit, "deposit"));
    assert_eq!(c.value("--account"), Some("1.0.2"));
    assert_eq!(c.values("--origin"), ["https://acme.example", "https://acme.example.net"], "--origin repeats, in order");
    assert_eq!((c.principal().unwrap(), c.key_file().unwrap()), (Some(931), Some(PathBuf::from("/k"))));
    assert_eq!(refusal(&["deposit", "--account", "1.0.2", "--account", "1.0.3"]), "`--account` is given at most once at `deposit`");
    assert_eq!(refusal(&["deposit", "--also", "https://acme.example"]), "`--also` is not a flag of `deposit`");
    assert_eq!(refusal(&["hint", "--origin", "https://acme.example"]), "`--origin` is not a flag of `hint`");
    assert_eq!((GRAMMAR.len(), GRAMMAR.iter().filter(|row| row.command.verb().contains(' ')).count()), (44, 4), "the forty commands, one row each, and one for each verb of two words");
}

/// THE REGISTRAR's FOUR (REG-4.107; REG-4.131) and THE OPERAND: `review`
/// takes the settings alone; `approve` its request, the one argument typed
/// after the verb with no flag before it, or `--auto` in its place — two
/// forms, refused together; `deny` its request and `--clause`, once; and
/// `set-policy`, the first verb that holds a hyphen, its file. An operand is
/// read wherever it stands among the flags, refused a second, and refused
/// empty; a command whose row names none refuses a bare word as an unknown
/// argument, as before; and a word that opens with a dash is never an
/// operand, so a misspelled flag is not taken for one.
#[test]
fn the_registrars_four_take_their_operand_once_and_approve_its_request_or_auto() {
    let link = "1.0.1.2.0.1.0.2.3";
    let Parsed::CommandLine(c) = parse(argv(&["review", "--board", "http://127.0.0.1:8642"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand()), (Command::Review, "review", None));
    let Parsed::CommandLine(c) = parse(argv(&["approve", link, "--board", "http://127.0.0.1:8642", "--principal", "1"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.switch("--auto")), (Command::Approve, Some(link), false));
    let Parsed::CommandLine(c) = parse(argv(&["approve", "--key", "/k", link])).unwrap() else { panic!() };
    assert_eq!((c.operand(), c.key_file().unwrap()), (Some(link), Some(PathBuf::from("/k"))), "the operand is read wherever it stands");
    let Parsed::CommandLine(c) = parse(argv(&["approve", "--auto", "--key", "/k", "--dir", "/s"])).unwrap() else { panic!() };
    assert_eq!((c.operand(), c.switch("--auto")), (None, true), "the unattended hand takes no request");
    let Parsed::CommandLine(c) = parse(argv(&["deny", link, "--clause", "2"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("--clause")), (Command::Deny, Some(link), Some("2")));
    let Parsed::CommandLine(c) = parse(argv(&["set-policy", "/etc/door/policy.json", "--board", "http://127.0.0.1:8642"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand()), (Command::SetPolicy, "set-policy", Some("/etc/door/policy.json")), "a verb that holds a hyphen");
    assert_eq!(refusal(&["approve", link, "--auto"]), format!("`--auto` and `{link}` belong to two forms of `approve`: give one"));
    assert_eq!(refusal(&["approve", "--auto", link]), format!("`--auto` and `{link}` belong to two forms of `approve`: give one"));
    assert_eq!(refusal(&["approve", link, "1.0.1.2.0.1.0.2.4"]), format!("`approve` takes one <request>: `{link}` is given, and `1.0.1.2.0.1.0.2.4` is a second"));
    assert_eq!(refusal(&["set-policy", "a.json", "b.json"]), "`set-policy` takes one <file>: `a.json` is given, and `b.json` is a second");
    assert_eq!(refusal(&["deny", ""]), "<request>: an empty value names nothing");
    assert_eq!(refusal(&["deny", link, "--clause", "1", "--clause", "2"]), "`--clause` is given at most once at `deny`");
    assert_eq!(refusal(&["deny", link, "--auto"]), "`--auto` is not a flag of `deny`", "the unattended hand never denies");
    assert_eq!(refusal(&["approve", link, "--clause", "1"]), "`--clause` is not a flag of `approve`");
    assert_eq!(refusal(&["review", link]), format!("unknown argument `{link}`"), "`review` takes no operand, and no flag of its own");
    assert_eq!(refusal(&["health", "word"]), "unknown argument `word`", "a command whose row names no operand takes none");
    assert_eq!(refusal(&["approve", "--autos"]), "unknown argument `--autos`. Did you mean `--auto`?", "a word that opens with a dash is never an operand");
    assert_eq!(refusal(&["set-policy", "-"]), "unknown argument `-`");
    for row in &GRAMMAR {
        assert_eq!(!row.operands.is_empty(), matches!(row.command, Command::Approve | Command::Deny | Command::SetPolicy | Command::Import | Command::Trees | Command::Export | Command::ToGit | Command::Allow | Command::ListTree | Command::ReadLines | Command::SearchText | Command::EditText | Command::Rm | Command::Diff | Command::Change | Command::ChangeShow | Command::Judge | Command::Land | Command::Restore | Command::Share), "`{}`", row.command);
        // What it takes with no flag stands first among its options, each by its name.
        let help = help::of(row.command);
        let mut options = help.lines().skip_while(|line| *line != "Options:").skip(1);
        for name in row.operands {
            let names: Vec<&str> = name.trim_end_matches(MANY).trim_matches(['<', '>']).split('|').collect();
            for name in names {
                let first = options.by_ref().find(|line| line.starts_with("  <"));
                assert!(row.command == Command::Change || first.is_some_and(|line| line.starts_with(&format!("  <{name}>"))), "`{}` and its operand {name}: {help}", row.command);
            }
        }
    }
}

/// `export`'s row (SOURCE-CLIENT-1127, SOURCE-CLIENT-1224,
/// SOURCE-CLIENT-1226): the tree and then the folder, with no flag before
/// either and none beyond them, and one of the two flags that say which state;
/// what another command says by a flag is refused with what says it here.
#[test]
fn export_takes_its_tree_and_its_folder_and_one_state() {
    let Parsed::CommandLine(c) = parse(argv(&["export", "1.0.1.0.7", "--at", "1.0.1.0.7.0.2.9", "out", "--json"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operands(), c.value("--at"), c.switch("--json")), (Command::Export, "export", &["1.0.1.0.7".to_string(), "out".into()][..], Some("1.0.1.0.7.0.2.9"), true));
    let Parsed::CommandLine(c) = parse(argv(&["export"])).unwrap() else { panic!() };
    assert_eq!((c.operand(), c.operands().len()), (None, 0), "a working folder names both");
    assert_eq!(refusal(&["export", "1.0.1.0.7", "out", "more"]), "`export` takes <tree> and <folder> and no more: `more` is one too many");
    assert_eq!(refusal(&["export", "1.0.1.0.7", ""]), "<folder>: an empty value names nothing");
    assert_eq!(refusal(&["export", "--at", "9", "--commit", "abcd"]), "`--at` and `--commit` belong to two forms of `export`: give one");
    let Parsed::CommandLine(c) = parse(argv(&["export", "--change", "1.0.1.0.72"])).unwrap() else { panic!() };
    assert_eq!((c.value("--change"), c.operands().len()), (Some("1.0.1.0.72"), 0));
    for state in ["--at", "--commit"] {
        assert_eq!(refusal(&["export", "--change", "1.0.1.0.72", state, "9"]), format!("`--change` and `{state}` belong to two forms of `export`: give one"));
    }
    assert_eq!(refusal(&["export", "--git", "HEAD"]), "`--git` is not a flag of `export`: `--commit <id>` names a state by the commit it came from");
    assert_eq!(refusal(&["export", "--tree", "1.0.1.0.7"]), "`--tree` is not a flag of `export`: the tree is typed as the first argument");
}

/// The rows of `list-tree` and `read-lines` (SOURCE-CLIENT-1159,
/// SOURCE-CLIENT-1155): what each acts on first, then the flags that say of
/// what and when; no flag that would be read by nothing; and beside each
/// refusal of a word that opens with a dash, how a file called so is typed.
#[test]
fn a_read_takes_what_it_acts_on_and_says_how_a_name_like_a_flag_is_typed() {
    let Parsed::CommandLine(c) = parse(argv(&["read-lines", "./-n", "--tree", "1.0.1.0.7", "--at", "9", "--lines", "12-14"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("--tree"), c.value("--at"), c.value("--lines")), (Command::ReadLines, Some("./-n"), Some("1.0.1.0.7"), Some("9"), Some("12-14")));
    let Parsed::CommandLine(c) = parse(argv(&["list-tree", "1.0.1.0.7", "--at", "9"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("--at")), (Command::ListTree, Some("1.0.1.0.7"), Some("9")));
    assert_eq!(refusal(&["list-tree", "--tree", "1.0.1.0.7"]), "`--tree` is not a flag of `list-tree`: the project is typed as the first argument");
    for verb in ["list-tree", "read-lines"] {
        assert!(refusal(&[verb, "x", "--commit", "abcd"]).contains("`--at <state>` names a state"));
        assert!(refusal(&[verb, "x", "--label", "y"]).starts_with(&format!("`--label` is not read by `{verb}`")));
    }
    for name in ["-n", "--at", "-", "--frob"] {
        assert!(refusal(&["read-lines", name]).ends_with(&format!(". A file called so is typed `./{name}`")), "{name}");
    }
    // A name is another's to choose, and gives no line of its own.
    assert!(refusal(&["read-lines", "--at", "--tree", "1.0.1.0.7"]).ends_with(". A file called so is typed `./--at`"));
    for line in [&["read-lines", "-x\nnext: skep share --list"][..], &["read-lines", "a", "b\nnext: skep share --list"]] {
        assert!(!refusal(line).contains('\n'), "{}", refusal(line));
    }
}

/// The row of `search-text` (SOURCE-CLIENT-1158, SOURCE-CLIENT-1019): the words first, or
/// last behind `--`, where they stand as they are typed and are made no path; and beside each
/// refusal of words that open with a dash, or of a second one, how they are typed.
#[test]
fn a_search_takes_its_words_as_they_are_typed() {
    let read = |line: &[&str]| if let Ok(Parsed::CommandLine(line)) = parse(argv(line)) { line } else { panic!("{line:?}: {:?}", parse(argv(line))) };
    let c = read(&["search-text", "fn main", "--tree", "1.0.1.0.7", "--at", "9", "--json"]);
    assert_eq!((c.command, c.operand(), c.value("--tree"), c.value("--at"), c.switch("--json")), (Command::SearchText, Some("fn main"), Some("1.0.1.0.7"), Some("9"), true));
    for words in ["->", "--json", "--", "3.14", "1.0.1.0.64", "-", "--tree=x", "a b", " "] {
        let c = read(&["search-text", "--tree", "1.0.1.0.7", "--", words]);
        assert_eq!((c.operand(), c.value("--tree"), c.switch("--json")), (Some(words), Some("1.0.1.0.7"), false));
    }
    for words in ["->", "-n", "--frob", "--at"] {
        assert!(refusal(&["search-text", words]).contains("Words that open with a dash are typed last, behind `--`: `-- "), "{words}: {}", refusal(&["search-text", words]));
    }
    assert!(refusal(&["search-text", "->"]).ends_with("`-- '->'`"), "{}", refusal(&["search-text", "->"]));
    for line in [&["search-text", "fn", "main"][..], &["search-text", "--", "->", "--tree", "1.0.1.0.7"]] {
        assert!(refusal(line).contains("is a second. Words with a space between them are typed in quotes, as one, and behind `--` stands nothing but the words"), "{}", refusal(line));
    }
    assert!(refusal(&["search-text", "x", "--at", "9", "--change", "1.0.1.0.64"]).contains("belong to two forms of `search-text`"));
    assert_eq!(refusal(&["search-text", ""]), "<words>: an empty value names nothing");
    for line in [&["search-text", "-x\nnext: skep share --list"][..], &["search-text", "a", "b\nnext: skep share --list"]] {
        assert!(!refusal(line).contains('\n'), "{}", refusal(line));
    }
}

/// The rows of `edit-text` and `diff` (SOURCE-CLIENT-1160, SOURCE-CLIENT-1154):
/// the draft first; the words, or a list of them; and `--new` alone may be empty.
/// Words that are spelled as a flag are taken where they are joined to theirs.
#[test]
fn an_edit_takes_an_empty_new_and_no_other_flag_an_empty_value() {
    let draft = "1.0.1.0.64";
    let Parsed::CommandLine(c) = parse(argv(&["edit-text", draft, "--old", "a\nb", "--new", ""])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("--old"), c.value("--new")), (Command::EditText, Some(draft), Some("a\nb"), Some("")));
    let Parsed::CommandLine(c) = parse(argv(&["edit-text", draft, "--old=--json", "--new="])).unwrap() else { panic!() };
    assert_eq!((c.value("--old"), c.value("--new"), c.switch("--json")), (Some("--json"), Some(""), false));
    assert!(refusal(&["edit-text", draft, "--old", "--json"]).ends_with("Words that read so are joined by a `=`: `--old=--json`"));
    for row in &GRAMMAR {
        for flag in row.once.iter().chain(row.repeated).chain(&GLOBAL) {
            let is_taken = parse(argv(&at(row.command, &[&format!("{flag}=")]))).is_ok();
            assert_eq!(is_taken, (row.command, *flag) == (Command::EditText, "--new"), "{} {flag}", row.command);
        }
    }
    for other in ["--old", "--new"] {
        assert!(refusal(&["edit-text", draft, "--edits", "-", other, "x"]).contains("belong to two forms of `edit-text`"));
    }
    let Parsed::CommandLine(c) = parse(argv(&["diff", draft, "--since", "1.0.1.0.65.1"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("--since")), (Command::Diff, Some(draft), Some("1.0.1.0.65.1")));
    // A path stands in the draft's place, in a change, which no state is named beside.
    let Parsed::CommandLine(c) = parse(argv(&["diff", "--change", draft, "--tree", "1.0.1.0.65"])).unwrap() else { panic!() };
    assert_eq!((c.operand(), c.value("--change"), c.value("--tree")), (None, Some(draft), Some("1.0.1.0.65")));
    assert!(refusal(&["read-lines", "a.txt", "--change", draft, "--at", "9"]).contains("belong to two forms of `read-lines`"));
    assert!(refusal(&["diff", draft, "--at", "9"]).contains("`--since <address>` names what the draft is compared with"));
}

/// The row of `change new` (SOURCE-CLIENT-1139): a title by `-m`. A digest is joined to `--yes`; and what a person may type for a title or a
/// state says what does it here.
#[test]
fn a_change_takes_what_is_done_a_title_and_a_joined_yes() {
    let Parsed::CommandLine(c) = parse(argv(&["change", "new", "--hidden", "-m", "Mend the door", "--tree", "1.0.1.0.64", "--yes=ab"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.operand(), c.value("-m"), c.value("--tree"), c.value("--yes"), c.switch("--hidden")), (Command::ChangeNew, None, Some("Mend the door"), Some("1.0.1.0.64"), Some("ab"), true));
    assert!(refusal(&["change", "new", "--hidden", "-m", "x", "--yes", "ab"]).contains("needs its value joined to it"));
    assert!(refusal(&["change", "new", "--at", "9"]).contains("over the project's current state"));
    assert!(refusal(&["change", "new", "--name", "x"]).contains("`-m <title>`"));
    let Parsed::CommandLine(c) = parse(argv(&["change", "new", "-m=--json"])).unwrap() else { panic!() };
    assert_eq!((c.value("-m"), c.switch("--json")), (Some("--json"), false));
    assert!(refusal(&["change", "new", "-m", "--json"]).ends_with("Words that read so are joined by a `=`: `-m=--json`"));
    // Each new flag's name is a flag's wherever a value stands.
    assert!(refusal(&["edit-text", "1.0.1.0.64", "--old", "--hidden"]).ends_with("`--old=--hidden`"));
}

/// EACH VERB BENEATH `change` HAS ITS OWN ROW (CLIENT-2210, SOURCE-CLIENT-1123): every
/// option of one is refused at each other that does not take it, as it is read, with the
/// verbs that do; a word too many is refused at each; and the row of the first word alone
/// has every option of the four, and no other.
#[test]
fn an_option_of_one_verb_beneath_change_is_refused_at_each_other() {
    let beneath: Vec<&Row<Command>> = GRAMMAR.iter().filter(|row| row.command.verb().starts_with("change ")).collect();
    let own = |row: &Row<Command>| row.once.iter().chain(row.switches).copied().collect::<std::collections::BTreeSet<&str>>();
    let all: std::collections::BTreeSet<&str> = beneath.iter().flat_map(|row| own(row)).collect();
    let alone = GRAMMAR.iter().find(|row| row.command == Command::Change).unwrap();
    assert_eq!((beneath.len(), own(alone)), (4, all.clone()));
    let mut refused = 0;
    for row in &beneath {
        for flag in all.iter().filter(|flag| !row.takes(flag)) {
            for line in [vec![*flag, "x"], vec![&format!("{flag}=x")[..]]] {
                if line.len() == 1 && *flag == "--hidden" {
                    continue;
                }
                let said = refusal(&at(row.command, &line));
                assert!(said.contains(&format!("`{flag}`")) && said.contains(&format!("flag of `{}`", row.command)), "{said}");
                let has_its_words = row.forms.iter().any(|form| matches!(form, Form::Instead(of, _) if of == flag));
                for other in beneath.iter().filter(|other| other.takes(flag) && !has_its_words) {
                    assert!(said.contains(&format!("`skep {}`", other.command)), "{said}");
                }
                refused += 1;
            }
        }
        let many = if row.operands.is_empty() { vec!["1.0.1.0.64"] } else { vec!["1.0.1.0.70.1", "1.0.1.0.64"] };
        assert!(refusal(&at(row.command, &many)).ends_with("`1.0.1.0.64` is one too many"));
    }
    assert!(refused > 40, "{refused}");
    assert_eq!(refusal(&["change", "update", "--keep", "a"]), "`--keep` belongs to `skep change mend`, and is no flag of `change update`");
    assert_eq!(refusal(&["change", "new", "--keep", "a"]), "`--keep` belongs to `skep change mend`, and is no flag of `change new`");
    assert_eq!(refusal(&["change", "new", "--change", "1.0.1.0.72"]), "`--change` is not a flag of `change new`: `--change` names a change that stands already, and this begins another");
    assert_eq!(refusal(&["change", "mend", "--frob"]), "unknown argument `--frob`");
}

/// The second word of a verb is found behind options, each passed over with its value; and
/// where it is lacking, or is none, the line is the first word's own, which its command
/// refuses. Two words in one argument are no verb.
#[test]
fn the_second_word_of_a_verb_is_found_behind_options() {
    let read = |line: &[&str]| if let Ok(Parsed::CommandLine(line)) = parse(argv(line)) { line } else { panic!("{line:?}: {:?}", parse(argv(line))) };
    let line = read(&["change", "--json", "--tree", "show", "--board=http://127.0.0.1:1", "new", "-m", "mend"]);
    assert_eq!((line.command, line.value("--tree"), line.message(), line.switch("--json"), line.operands().len()), (Command::ChangeNew, Some("show"), Some("mend"), true, 0));
    for (line, operand) in [(&["change"][..], None), (&["change", "--json"], None), (&["change", "-m", "new"], None), (&["change", "list"], Some("list")), (&["change", "list", "--tree", "1.0.1.0.64"], Some("list"))] {
        let read = read(line);
        assert_eq!((read.command, read.operand()), (Command::Change, operand), "{line:?}");
    }
    assert_eq!(refusal(&["change", "list", "new"]), "`change` takes one <new|show|mend|update>: `list` is given, and `new` is a second");
    assert_eq!(refusal(&["change", "--old", "x", "new"]), "`--old` is not a flag of `change`");
    assert!(refusal(&["change", "--yes", "new"]).contains("needs its value joined to it"));
    assert_eq!(refusal(&["change new", "--hidden"]), "unknown command `change new`. Did you mean `skep change new`? `skep help` lists them");
    assert_eq!(help_at(&["change", "--help", "new"]), help::of(Command::Change));
}

/// THINGS OF ONE KIND, IN ANY NUMBER (CLIENT-2212), by a row of this test's own: none, one
/// and forty, in their order, with flags between them, and behind one thing of another
/// kind; an empty one is refused. No row of skep's has such a one but at its end.
#[test]
fn a_row_takes_things_of_one_kind_in_any_number() {
    const fn row(operands: &'static [&'static str]) -> Row<Command> {
        Row { command: Command::Trees, operands, once: &["--tree"], repeated: &[], switches: &["--dry-run"], forms: &[] }
    }
    const PATHS_ALONE: [Row<Command>; 1] = [row(&["<path>..."])];
    const BEHIND_ONE: [Row<Command>; 1] = [row(&["<tree>", "<path>..."])];
    let under = |rows: &'static [Row<Command>], line: &[&str]| match parse_under(&Grammar { rows, ..SKEP }, argv(&[&["trees"], line].concat())) {
        Ok(Parsed::CommandLine(line)) => Ok(line.operands().to_vec()),
        Err(Usage(said)) => Err(said),
        other => panic!("{other:?}"),
    };
    let forty: Vec<String> = (0..40).map(|n| format!("src/{n}.txt")).collect();
    let forty: Vec<&str> = forty.iter().map(String::as_str).collect();
    for things in [&[][..], &["a.txt"], &forty] {
        assert_eq!(under(&PATHS_ALONE, things).unwrap(), things);
        assert_eq!(under(&PATHS_ALONE, &[things, &["--dry-run", "--tree", "1.0.1.0.64"]].concat()).unwrap(), things);
        assert_eq!(under(&BEHIND_ONE, &[&["1.0.1.0.64"], things].concat()).unwrap()[1..], *things);
    }
    assert_eq!(under(&PATHS_ALONE, &["a", "--dry-run", "b", "--tree=x", "c"]).unwrap(), ["a", "b", "c"]);
    assert_eq!(under(&PATHS_ALONE, &["a", "--", "-x", "3.14", "--dry-run", "b", "--"]).unwrap(), ["a", "./-x", "./3.14", "./--dry-run", "b", "./--"]);
    assert_eq!(under(&BEHIND_ONE, &["--", "1.0.1.0.64", "3.14"]).unwrap(), ["1.0.1.0.64", "./3.14"], "a tree is no path");
    assert_eq!(under(&PATHS_ALONE, &["a", ""]).unwrap_err(), "<path>...: an empty value names nothing");
    assert!(under(&PATHS_ALONE, &["a", "-x"]).unwrap_err().ends_with("A file called so is typed `./-x`"));
    for row in &GRAMMAR {
        assert!(row.operands.iter().rev().skip(1).all(|name| !name.ends_with(MANY)), "`{}`", row.command);
    }
}

/// BEHIND `--` EACH WORD IS A THING, whatever it opens with (CLIENT-2212): a path called
/// `-x` or `3.14` is a path, and a flag is none; what is no path there stands as it is
/// typed. `--` is refused where the command takes nothing, and where nothing is behind it.
#[test]
fn behind_two_dashes_each_word_is_a_thing() {
    let read = |line: &[&str]| if let Ok(Parsed::CommandLine(line)) = parse(argv(line)) { line } else { panic!("{line:?}: {:?}", parse(argv(line))) };
    for verb in ["read-lines", "edit-text", "diff", "allow", "import"] {
        for (typed, stands) in [("-x", "./-x"), ("3.14", "./3.14"), ("1.0.1.0.64", "./1.0.1.0.64"), ("--json", "./--json"), ("--help", "./--help"), ("--", "./--"), ("a.txt", "a.txt"), ("./-x", "./-x"), ("/a/-x", "/a/-x")] {
            let line = read(&[verb, "--dir", "/s", "--", typed]);
            assert_eq!((line.operand(), line.switch("--json"), line.is_behind_the_dashes(0)), (Some(stands), false, true), "{verb} {typed}");
        }
        assert!(read(&[verb, "3.14"]).operand() == Some("3.14"), "without it, it is as it was typed");
        if verb != "import" {
            assert!(refusal(&[verb, "a", "--", "-x"]).contains("is a second"), "{verb}");
        }
    }
    // `import` takes files in any number, each a path there.
    assert_eq!(read(&["import", "a", "--", "-x", "3.14"]).operands(), ["a", "./-x", "./3.14"]);
    assert_eq!(read(&["import", "--private", "--", "-x"]).folder(), Some(PathBuf::from("./-x")));
    let export = read(&["export", "1.0.1.0.7", "--", "3.14"]);
    assert_eq!((export.operand(), export.folder(), export.is_behind_the_dashes(0)), (Some("1.0.1.0.7"), Some(PathBuf::from("./3.14")), false));
    assert_eq!(read(&["restore", "--at", "3", "--", "1.0.1.0.64"]).operand(), Some("1.0.1.0.64"), "a draft is no path");
    assert_eq!(read(&["change", "show", "--", "1.0.1.0.70.1"]).operand(), Some("1.0.1.0.70.1"));
    assert_eq!(read(&["edit-text", "a", "--old", "--", "--new", "x"]).value("--old"), Some("--"), "a flag's value");
    assert_eq!(refusal(&["export", "--"]), "nothing stands behind `--`: each word there is <tree> or <folder>, whatever it opens with");
    for line in [&["seal", "-m", "x", "--"][..], &["seal", "--", "a"], &["health", "--"], &["change", "mend", "--", "a"], &["change", "--", "new"]] {
        assert_eq!(refusal(line), "unknown argument `--`", "{line:?}");
    }
}

/// The row of `seal` (SOURCE-CLIENT-1144, SOURCE-CLIENT-1235): a summary by `-m`, the
/// change by its flag, and nothing with no flag before it.
#[test]
fn a_seal_takes_a_summary_and_its_change_by_a_flag() {
    let Parsed::CommandLine(c) = parse(argv(&["seal", "--dry-run", "-m", "Mend the door", "--change", "1.0.1.0.72", "--tree", "1.0.1.0.64"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand(), c.value("-m"), c.value("--change"), c.switch("--dry-run")), (Command::Seal, "seal", None, Some("Mend the door"), Some("1.0.1.0.72"), true));
    assert_eq!(refusal(&["seal", "1.0.1.0.72", "--dry-run", "-m", "x"]), "unknown argument `1.0.1.0.72`");
    assert!(refusal(&["seal", "--dry-run", "-m", "x", "--at", "9"]).contains("over the state that it was begun over"));
    let Parsed::CommandLine(c) = parse(argv(&["seal", "-m", "x", "--yes=ab"])).unwrap() else { panic!() };
    assert_eq!((c.value("--yes"), c.switch("--dry-run")), (Some("ab"), false));
    assert!(refusal(&["seal", "-m", "x", "--yes", "ab"]).contains("needs its value joined to it"));
    assert!(refusal(&["seal", "--dry-run", "-m", "x", "--yes=ab"]).contains("--dry-run"));
    for flag in ["--part", "--for=1"] {
        let said = refusal(&["seal", "--dry-run", "-m", "x", flag]);
        assert!(said.contains("is not a flag of `seal`") || said.contains("unknown argument"), "{said}");
    }
}

/// Returns the help that `line` asks for.
fn help_at(line: &[&str]) -> String {
    match parse(argv(line)) {
        Ok(Parsed::HelpOf(help)) => help,
        other => panic!("{line:?}: {other:?}"),
    }
}

/// Every page of the help: of each command, and of each verb of two words.
fn pages() -> Vec<(Command, String)> {
    GRAMMAR.iter().map(|row| (row.command, help::of(row.command))).collect()
}

/// The words of a command's verb, as a line opens with them.
fn words(command: Command) -> Vec<&'static str> {
    command.verb().split(' ').collect()
}

/// Returns the line that opens with the verb of `command` and goes on with `rest`.
fn at<'a>(command: Command, rest: &[&'a str]) -> Vec<&'a str> {
    [&words(command)[..], rest].concat()
}

/// Returns `text` with each run of spaces and line ends as one space.
fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The help of each command that asks a busy board again says how often, by the figure
/// that the library goes by.
#[test]
fn the_help_says_what_is_asked_again_by_the_figure_it_goes_by() {
    use skep_client::board::PAUSES;
    assert!(PAUSES.len() == 3 && PAUSES.iter().sum::<std::time::Duration>() <= std::time::Duration::from_secs(2));
    let says = "A board that is busy, which it says by a 503 of any name but index_failed, is asked again at every request, three times within two seconds.";
    for (command, help) in pages() {
        let asks = matches!(command, Command::Trees | Command::Export | Command::ToGit | Command::Import | Command::ListTree | Command::ReadLines | Command::SearchText | Command::EditText | Command::Rm | Command::Diff | Command::Change | Command::ChangeNew | Command::ChangeShow | Command::ChangeMend | Command::ChangeUpdate | Command::Seal | Command::Judge | Command::Land);
        assert_eq!(collapsed(&help).contains(says), asks, "`{command}`: {help}");
    }
}

/// `import`'s row (TREE-RECORD-1661; SOURCE-CLIENT-1224 to SOURCE-CLIENT-1235):
/// its folder, the revision once, its patterns and its paths in the order
/// given, published and private apart, and `-n` beside `--dry-run`. A point to
/// read at is another command's, refused with the flag that names a commit
/// here; and a byline, which every other command takes, with the one that names
/// a tree. Going on takes the options of the start, giving up takes none, and
/// an address stands in the place of a source.
#[test]
fn import_takes_its_folder_and_its_patterns_in_the_order_given() {
    let line = ["import", "--published", "folder", "--exclude", "*.log", "--exclude", "!keep.log", "--per-byte", "a.bin", "--git", "HEAD", "-n"];
    let Parsed::CommandLine(c) = parse(argv(&line)).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand()), (Command::Import, "import", Some("folder")));
    assert_eq!((c.values("--exclude"), c.values("--per-byte"), c.value("--git")), (&["*.log".to_string(), "!keep.log".to_string()][..], &["a.bin".to_string()][..], Some("HEAD")));
    assert!(c.switch("-n") && c.switch("--published") && !c.switch("--private") && !c.switch("--dry-run"));
    assert_eq!(refusal(&["import", "folder", "--published", "--private"]), "`--published` and `--private` belong to two forms of `import`: give one");
    assert_eq!(refusal(&["import", "folder", "--at", "HEAD"]), "`--at` is not a flag of `import`: `--git <revision>` brings in a commit");
    assert_eq!(refusal(&["import", "folder", "--private", "--label", "mine"]), "`--label` is not read by `import`: a label is a key's byline, and `--name <words>` names the tree");
    for (one, other) in [
        ("--continue", "--abandon"),
        ("--continue", "--dry-run"),
        ("--continue", "-n"),
        ("--abandon", "--published"),
        ("--abandon", "--private"),
        ("--abandon", "--dry-run"),
        ("--abandon", "-n"),
        ("--abandon", "--exclude"),
        ("--abandon", "--per-byte"),
        ("--abandon", "--name"),
    ] {
        let mut line = vec!["import", "folder", one, other];
        line.extend(["--exclude", "--per-byte", "--name"].contains(&other).then_some("x"));
        assert_eq!(refusal(&line), format!("`{one}` and `{other}` belong to two forms of `import`: give one"));
    }
    assert_eq!(refusal(&["import", "--tree", "1.0.1.0.7"]), "`--tree` belongs to `import --abandon` and is refused without `--abandon`");
    assert_eq!(refusal(&["import", "--abandon", "--tree", "1.0.1.0.7", "--git", "HEAD"]), "`--tree` and `--git` belong to two forms of `import`: give one");
    assert_eq!(refusal(&["import", "folder", "--abandon", "--tree", "1.0.1.0.7"]), "`--tree` and `folder` belong to two forms of `import`: give one");
    for line in [
        &["import", "folder", "--private", "--name", "a name", "--exclude", "*.log", "--per-byte", "a.bin"][..],
        &["import", "--continue", "--private", "--exclude", "*.log", "--per-byte", "a.bin", "--name", "a name", "--git", "HEAD"],
        &["import", "--abandon", "--git", "HEAD"],
        &["import", "--abandon", "--tree", "1.0.1.0.7"],
        &["import", "folder"],
    ] {
        assert!(parse(argv(line)).is_ok(), "{line:?} parses");
    }
    let Parsed::CommandLine(c) = parse(argv(&["trees", "1.0.1", "--json"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand()), (Command::Trees, "trees", Some("1.0.1")));
    assert_eq!(refusal(&["trees", "--account", "1.0.1"]), "`--account` is not a flag of `trees`: the account is typed as the first argument");
    assert_eq!(refusal(&["trees", "1.0.1", "1.0.2"]), "`trees` takes one <account>: `1.0.1` is given, and `1.0.2` is a second");
    assert_eq!(refusal(&["import", "folder", "--git"]), "--git needs a value");
    assert_eq!(refusal(&["import", "folder", "--git", "-n"]), "--git needs a value, and `-n` is a flag");
    // More than one names files, which come into a change; whether a kind stands beside them
    // is the command's to ask.
    let Parsed::CommandLine(files) = parse(argv(&["import", "a", "b", "--change", "1.0.1.0.7"])).unwrap() else { panic!() };
    assert_eq!(files.operands(), ["a", "b"]);
    for kind in ["--published", "--private", "--continue", "--abandon"] {
        assert_eq!(refusal(&["import", "a", kind, "--change", "1.0.1.0.7"]), format!("`--change` and `{kind}` belong to two forms of `import`: give one"));
    }
    assert_eq!(refusal(&["share", "-n"]), "`-n` is not a flag of `share`");
}

/// The help of `export` says for how long a stored file is asked for, by the figures that
/// the library goes by.
#[test]
fn the_help_of_export_says_what_is_asked_again_by_the_figures_it_goes_by() {
    use skep_client::media::fetch::{Fetcher, TRIES};
    use skep_client::media::Patience;
    let help = collapsed(&help::of(Command::Export));
    let board = skep_client::board::Board::new("http://127.0.0.1:1".parse().expect("an origin"), skep_client::dial::PlainHttp::new());
    let fetcher = Fetcher::new(&board, None);
    assert_eq!(fetcher.longest(256 * 1024 * 60) - fetcher.longest(0), std::time::Duration::from_secs(60));
    for says in [
        format!("answers fetch_busy, for {} seconds in all", Patience::default().pauses.as_secs()),
        format!("breaks or falls silent, {TRIES} times in all"),
        format!("within {} seconds, and one more for each 256 KiB", fetcher.longest(0).as_secs()),
        "are asked once".to_string(),
    ] {
        assert!(help.contains(&says), "{says}: {help}");
    }
}

/// The help of `import` says at which answers else it asks again, and who reads a look.
#[test]
fn the_help_of_import_says_what_is_asked_again_and_who_reads_a_look() {
    use skep_client::media::Patience;
    let help = collapsed(&help::of(Command::Import));
    assert_eq!(Patience::of_an_act().asks, Some(3));
    for says in ["by durability", "by index_rebuilding", "after the third time it ends 3"] {
        assert!(help.contains(says), "{says}: {help}");
    }
    // Who reads a look is said here as everywhere.
    let who = skep_client::tree::plan::said::who_reads(None);
    assert!(help.to_lowercase().contains(&who.to_lowercase()), "{who}: {help}");
}

/// Every word of git's is answered by one line, at the command and at the help, and each
/// line that it gives to be typed is one that the grammar takes (SOURCE-CLIENT-1175,
/// SOURCE-CLIENT-1178). No word of git's that is a command here is among them.
#[test]
fn a_word_of_gits_is_answered_by_one_line_that_can_be_typed() {
    let whole = collapsed(&help_at(&["help", "git"]));
    for word in ["commit", "push", "add", "status", "log", "branch", "checkout", "switch", "clone", "pull", "fetch", "rebase", "stash", "reset", "revert", "tag", "init", "mv", "show", "grep", "remote", "HEAD", "Tag", "a tag", "tree object", "bisect", "worktree"] {
        let said = help_at(&["help", word]);
        assert!(!said.trim_end().contains('\n') && said.contains("skep"), "{word}: {said}");
        let refused = refusal(&[word, "-m", "x"]);
        assert_eq!(refused, said.trim_end_matches('.'), "{word}");
        assert!(command_of(&word.to_lowercase()).is_none(), "{word} is a command");
        for line in said.split('`').skip(1).step_by(2).filter_map(|line| line.strip_prefix("skep ")) {
            is_typed(line);
        }
    }
    for says in ["A repository is a tree here", "commit: skep has no commit", "HEAD its newest state"] {
        assert!(whole.contains(says), "{says}: {whole}");
    }
}

/// Asserts that the grammar takes `line`, a line of the help behind `skep `, each `<value>`
/// in it given.
fn is_typed(line: &str) {
    let mut filled = String::new();
    let mut rest = line;
    while let Some((ahead, behind)) = rest.split_once('<') {
        let (name, after) = behind.split_once('>').unwrap_or_else(|| panic!("{line}"));
        let value = match name {
            "origin" => "http://127.0.0.1:8642",
            "command" => "trees",
            _ => "1",
        };
        filled += &format!("{ahead}{value}");
        rest = after;
    }
    filled += rest;
    let words: Vec<String> = filled.split_whitespace().map(|word| word.replace('"', "")).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    assert!(matches!(parse(argv(&words)), Ok(Parsed::CommandLine(_) | Parsed::HelpOf(_))), "`{line}`: {:?}", parse(argv(&words)));
}

/// A line that opens with no command is refused in one line that says what was most likely
/// meant, and runs nothing of it (CLIENT-2210): the command that is spelled nearest, or that
/// the command comes first.
#[test]
fn a_line_that_opens_with_no_command_is_told_what_was_most_likely_meant() {
    for (line, says) in [
        (&["edit"][..], "unknown command `edit`. Did you mean `skep edit-text`? `skep help` lists them"),
        (&["tree", "--json"], "unknown command `tree`. Did you mean `skep trees`? `skep help` lists them"),
        (&["exprot", "1.0.1.0.7"], "unknown command `exprot`. Did you mean `skep export`? `skep help` lists them"),
        (&["HELP", "seal"], "unknown command `HELP`. Did you mean `skep help`? `skep help` lists them"),
        (&["regis"], "unknown command `regis`. Did you mean `skep register`? `skep help` lists them"),
        (&["frobnicate"], "unknown command `frobnicate`. `skep help` lists them"),
        (&["test"], "unknown command `test`. `skep help` lists them"),
        (&["x"], "unknown command `x`. `skep help` lists them"),
        (&["help", "edit"], "no help stands for `edit`: it is no command. Did you mean `skep help edit-text`? `skep help` lists them"),
        (&["help", "test"], "no help stands for `test`: it is no command. `skep help` lists them"),
        (&["--board", "http://127.0.0.1:1", "trees", "1.0.1"], "the command comes first, and then its options: `skep trees --board http://127.0.0.1:1 1.0.1`"),
        (&["--json", "change", "new", "-m", "a b"], "the command comes first, and then its options: `skep change --json new -m 'a b'`"),
        (&["--dir", "trees"], "the command comes first, and then `--dir`: `skep <command> --dir ...`. `skep help` lists the commands"),
        (&["--frob", "trees"], "unknown command `--frob`. The command comes first, and then its options: `skep help` lists the commands"),
        (&[], "a command is required: `skep help` lists them"),
    ] {
        assert_eq!(refusal(line), says, "{line:?}");
    }
    // A word that holds a line end gives no line of its own.
    assert!(!refusal(&["a\nskep: done"]).contains('\n') && !refusal(&["help", "a\nskep: done"]).contains('\n') && !refusal(&["--a\nskep: done"]).contains('\n'));
    assert_eq!(refusal(&["seal", "--dryrun"]), "unknown argument `--dryrun`. Did you mean `--dry-run`?");
    assert_eq!(refusal(&["import", "--dry"]), "unknown argument `--dry`. Did you mean `--dry-run`?");
    assert_eq!(refusal(&["import", "--publish"]), "`--publish` is not a flag of `import`. Did you mean `--published`?", "another command's flag");
    assert_eq!(refusal(&["seal", "--mesage=x"]), "unknown argument `--mesage`. Did you mean `--message`?");
}

/// The short and the long form of an option are one: `-m` and `--message` at a change, at
/// a seal and at a judgment, `-n` and `--dry-run` at a seal as at an import (SOURCE-CLIENT-1124).
#[test]
fn a_message_and_a_dry_run_are_taken_by_either_name() {
    let taken = |line: &[&str]| match parse(argv(line)) {
        Ok(Parsed::CommandLine(line)) => line,
        other => panic!("{line:?}: {other:?}"),
    };
    for verb in [&["seal"][..], &["change", "new", "--hidden"]] {
        for words in [&["-m", "Mend it"][..], &["--message", "Mend it"], &["--message=Mend it"], &["-m=Mend it"]] {
            assert_eq!(taken(&[verb, words].concat()).message(), Some("Mend it"), "{verb:?} {words:?}");
        }
        assert_eq!(refusal(&[verb, &["-m", "a", "--message", "b"]].concat()), format!("`-m` and `--message` are one option of `{}`: give it once", if verb[0] == "change" { "change new" } else { verb[0] }));
        assert_eq!(taken(&[verb, &["--message=--json"]].concat()).message(), Some("--json"));
        assert!(refusal(&[verb, &["--message", "--json"]].concat()).ends_with("joined by a `=`: `--message=--json`"));
    }
    assert!(taken(&["seal", "-n", "-m", "x"]).is_a_dry_run() && taken(&["seal", "--dry-run", "-m", "x"]).is_a_dry_run() && !taken(&["seal", "-m", "x"]).is_a_dry_run());
    assert!(taken(&["import", "f", "-n"]).is_a_dry_run());
    assert_eq!(refusal(&["seal", "-n", "-m", "x", "--yes=ab"]), "`--yes` and `-n` belong to two forms of `seal`: give one");
}

/// `register`'s row (REG-4.67; REG-4.104): the door identifier once, a
/// value that holds a space as one argument; `--existing-board`, the switch
/// that makes the request the board-carries-on row's; and the backup
/// moment's flags as `keygen --anchors` takes them — a label and a
/// destination for each anchor, four of each at most at a fresh
/// registration's two pairs and two inside `--existing-board`, the node
/// pair's alone — beside `--label` and `--key`, which every command takes.
/// No `--out` names a file: the request is stdout's.
#[test]
fn register_takes_its_door_once_and_a_label_and_a_place_for_each_anchor_its_kind_makes() {
    let door = "realm:9f2a000000000000000000000000000000000000000000000000000000c41d door:1.1.0.1";
    let four = ["register", "--door", door, "--label", "laptop", "--anchor-label", "ra", "--anchor-label", "rb", "--anchor-label", "na", "--anchor-label", "nb", "--anchor-out", "/1", "--anchor-out", "/2", "--anchor-out", "/1", "--anchor-out", "/2", "--paper", "--dir", "/s"];
    let Parsed::CommandLine(c) = parse(argv(&four)).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb()), (Command::Register, "register"));
    assert_eq!(c.value("--door"), Some(door), "the identifier is one value, its space within it");
    assert_eq!(c.values("--anchor-label"), ["ra", "rb", "na", "nb"], "in the order org root a, org root b, node a, node b");
    assert_eq!(c.values("--anchor-out"), ["/1", "/2", "/1", "/2"]);
    assert!(c.switch("--paper") && !c.switch("--existing-board"));
    assert_eq!(c.value("--label"), Some("laptop"));
    let Parsed::CommandLine(c) = parse(argv(&["register", "--door", door, "--existing-board", "--anchor-label", "na", "--anchor-label", "nb", "--anchor-out", "/1", "--anchor-out", "/2", "--key", "/k"])).unwrap() else { panic!() };
    assert!(c.switch("--existing-board"), "the board-carries-on row's form");
    assert_eq!(c.key_file().unwrap(), Some(PathBuf::from("/k")), "the device key, named");
    let five = |flag: &'static str| [&["register", "--door", door][..], &[flag, "1", flag, "2", flag, "3", flag, "4", flag, "5"]].concat();
    assert_eq!(refusal(&five("--anchor-label")), "`--anchor-label` is given at most 4 times at `register`");
    assert_eq!(refusal(&five("--anchor-out")), "`--anchor-out` is given at most 4 times at `register`");
    let three = |flag: &'static str| [&["register", "--door", door, "--existing-board"][..], &[flag, "1", flag, "2", flag, "3"]].concat();
    assert_eq!(refusal(&three("--anchor-label")), "`--anchor-label` is given at most 2 times at `register --existing-board`");
    assert_eq!(refusal(&three("--anchor-out")), "`--anchor-out` is given at most 2 times at `register --existing-board`");
    assert_eq!(refusal(&["register", "--door", door, "--door", door]), "`--door` is given at most once at `register`");
    assert_eq!(refusal(&["register", "--door", door, "--out", "/f"]), "unknown argument `--out`", "the request is printed, never written to a named file");
    assert_eq!(refusal(&["register", "--door", door, "--anchors"]), "`--anchors` is not a flag of `register`", "`keygen`'s form opener is `keygen`'s");
    assert_eq!(refusal(&["keygen", "--door", door]), "`--door` is not a flag of `keygen`");
    assert_eq!(refusal(&["keygen", "--anchors", "--existing-board"]), "`--existing-board` is not a flag of `keygen`");
}

/// `hire`'s row (AUTH-5.58): the agent's key record once, a file or `-` as
/// `enroll` takes it, and the account a re-hire replaces once; the custody
/// pair's destinations, two at most, and `--paper`, as `claim` takes them;
/// and the pair's decline, `--anchorless`, apart from both — two arms, never
/// one line. `keygen`'s `--anchor-label` is no flag of it: the pair's boxes
/// are typed.
#[test]
fn hire_takes_its_payload_and_one_arm_the_pair_or_its_decline() {
    let line = ["hire", "--board", "http://127.0.0.1:8642", "--payload", "-", "--replaces", "1.0.1.1.3", "--anchor-out", "/a", "--anchor-out", "/b", "--paper", "--principal", "1"];
    let Parsed::CommandLine(c) = parse(argv(&line)).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb()), (Command::Hire, "hire"));
    assert_eq!((c.value("--payload"), c.value("--replaces")), (Some("-"), Some("1.0.1.1.3")));
    assert_eq!(c.values("--anchor-out"), ["/a", "/b"]);
    assert!(c.switch("--paper") && !c.switch("--anchorless"));
    let Parsed::CommandLine(c) = parse(argv(&["hire", "--payload", "/p", "--anchorless"])).unwrap() else { panic!() };
    assert!(c.switch("--anchorless"), "the decline's arm");
    assert_eq!(refusal(&["hire", "--payload", "/p", "--anchorless", "--anchor-out", "/a"]), "`--anchorless` and `--anchor-out` belong to two forms of `hire`: give one");
    assert_eq!(refusal(&["hire", "--payload", "/p", "--anchorless", "--paper"]), "`--anchorless` and `--paper` belong to two forms of `hire`: give one");
    assert_eq!(refusal(&["hire", "--payload", "/p", "--anchor-out", "/a", "--anchor-out", "/b", "--anchor-out", "/c"]), "`--anchor-out` is given at most 2 times at `hire`");
    assert_eq!(refusal(&["hire", "--payload", "/a", "--payload", "/b"]), "`--payload` is given at most once at `hire`");
    assert_eq!(refusal(&["hire", "--anchor-label", "x"]), "`--anchor-label` is not a flag of `hire`");
    assert_eq!(refusal(&["hire", "--yes"]), "`--yes` is not a flag of `hire`", "the choice's answer is typed, never a flag");
    assert_eq!(refusal(&["enroll", "--anchorless"]), "`--anchorless` is not a flag of `enroll`");
}

/// A principal is an integer JSON carries exactly (AUTH-6.36): `2^53 − 1`
/// reads, `2^53` and anything not an integer are none — at the flag as
/// in a reply, through the one grammar.
#[test]
fn a_principal_past_the_wires_range_is_none() {
    assert_eq!(parse_principal("9007199254740991"), Some(MAX_PRINCIPAL));
    assert_eq!(parse_principal("0"), Some(0));
    for none in ["9007199254740992", "18446744073709551615", "-1", "7x", ""] {
        assert_eq!(parse_principal(none), None, "`{none}`");
    }
    let Parsed::CommandLine(c) = parse(argv(&["verify", "--principal", "9007199254740992"])).unwrap() else { panic!() };
    assert!(c.principal().is_err(), "past the range at the flag is a usage refusal, never read as one not given");
}

/// THE GRAMMAR: a flag of another command's is refused naming the
/// command, never accepted and dropped; a second value of a flag that
/// takes one is refused, never the last one standing; a flag that
/// repeats keeps every value; and every flag a row names is one `HELP`
/// documents.
#[test]
fn each_command_takes_its_own_flags_and_a_flag_that_takes_one_value_takes_one() {
    assert_eq!(refusal(&["health", "--fingerprint", "ab"]), "`--fingerprint` is not a flag of `health`");
    assert_eq!(refusal(&["verify", "--anchor-out", "/d"]), "`--anchor-out` is not a flag of `verify`");
    assert_eq!(refusal(&["retire", "--yes"]), "`--yes` is not a flag of `retire`", "a retirement's answer is typed");
    assert_eq!(refusal(&["retire", "--frob"]), "unknown argument `--frob`", "a flag of no command's is unknown");
    assert_eq!(refusal(&["recover", "--anchor", "/a", "--anchor", "/b"]), "`--anchor` is given at most once at `recover`");
    assert_eq!(refusal(&["session", "--principal", "1", "--principal", "2"]), "`--principal` is given at most once at `session`", "a setting takes one value");
    let Parsed::CommandLine(c) = parse(argv(&["verify", "--anchor", "/a", "--anchor", "/b", "--json"])).unwrap() else { panic!() };
    assert_eq!(c.values("--anchor"), ["/a", "/b"], "--anchor repeats at verify");
    assert!(c.switch("--json"), "--json is every command's");
    let Parsed::CommandLine(c) = parse(argv(&["keygen", "--label", "phone", "--dir", "/s"])).unwrap() else { panic!() };
    assert_eq!(c.value("--label"), Some("phone"), "the settings and --label are every command's");
    for row in &GRAMMAR {
        // The first word alone takes those of every verb beneath it, each on its own page.
        let is_its_page = |command: &Command| *command == row.command || (row.command == Command::Change && command.verb().starts_with("change "));
        let options: String = pages().iter().filter(|(command, _)| is_its_page(command)).map(|(_, help)| options_of(help)).collect();
        for &flag in row.once.iter().chain(row.repeated).chain(row.switches) {
            assert!(flags_in(&options).iter().any(|shown| shown == flag), "`{flag}` of `{}` is among its options: {options}", row.command);
        }
        assert!(help::list().lines().any(|line| line.get(1..).is_some_and(|line| line.starts_with(&format!(" {} ", words(row.command)[0])))), "`{}` is in the list", row.command);
    }
    // Every command takes the settings, and a page shows those that its command reads.
    for flag in GLOBAL.iter().chain(&["--json"]).filter(|flag| **flag != "--label") {
        let shown = pages().iter().filter(|(_, help)| options_of(help).contains(&format!("\n  {flag} "))).count();
        assert!((10..pages().len()).contains(&shown), "{flag}: {shown}");
    }
}

/// The options of a page, those that it shares among them.
fn options_of(help: &str) -> String {
    let (_, behind) = help.split_once("\nOptions:\n").expect("its options");
    format!("\n{}\n", behind.split_once("\n\n").expect("what stands behind them").0)
}

/// Every flag that `text` names, whole, `-m` and `-n` among them. What is said of another
/// command stands between backticks behind `skep `, and is left out.
fn flags_in(text: &str) -> Vec<String> {
    let own: String = text.split('`').enumerate().filter(|(n, part)| n % 2 == 0 || !(part.starts_with("skep") || part.starts_with("git"))).map(|(_, part)| format!("{part} ")).collect();
    // A path that is spelled like a flag, as `./-n`, is one word and no flag.
    let words = own.split(|c: char| !(c.is_ascii_alphanumeric() || "-./".contains(c)));
    words.map(|word| word.trim_end_matches(['-', '.']).to_string()).filter(|word| (word.starts_with("--") && word.len() > 3) || word == "-m" || word == "-n").collect()
}

/// THE FORMS: a flag that belongs to one form of its command is refused
/// outside it, two flags of two forms are refused together, a flag that
/// names one value inside a form is refused a second, and the backup
/// moment's flags are refused past its two anchors — each in its own
/// words, an argument's refusal ahead of every rule's and the rules in
/// their row's order; every form given whole parses; and every flag a
/// rule names is its row's, one a count bounds a flag that repeats.
#[test]
fn a_flag_outside_its_form_is_refused_and_two_forms_together() {
    let refused: [(&[&str], &str); 13] = [
        (&["keygen", "--anchor-out", "/d"], "`--anchor-out` belongs to `keygen --anchors` and is refused without `--anchors`"),
        (&["keygen", "--anchors", "--anchor-label", "a", "--anchor-label", "b", "--anchor-label", "c"], "`--anchor-label` is given at most 2 times at `keygen`"),
        (&["claim", "--hosted", "-", "--name", "n"], "`--hosted` and `--name` belong to two forms of `claim`: give one"),
        (&["enroll", "--reply", "ab", "--payload", "-"], "`--reply` and `--payload` belong to two forms of `enroll`: give one"),
        (&["recover", "--anchor-lost", "--stolen"], "`--anchor-lost` and `--stolen` belong to two forms of `recover`: give one"),
        (&["recover", "--anchor-lost", "--lost", "ab", "--lost", "cd"], "`--lost` is given at most once at `recover --anchor-lost`"),
        (&["recover", "--paper"], "`--paper` belongs to `recover --anchor-lost` and is refused without `--anchor-lost`"),
        (&["handoff", "--account", "1.0.1.2", "--anchor", "/a"], "`--anchor` belongs to `handoff --payload` and is refused without `--payload`"),
        (&["accept", "--anchor", "/a"], "`--anchor` belongs to `accept --reprint` and is refused without `--reprint`"),
        (&["accept", "--no-anchors", "--paper"], "`--no-anchors` and `--paper` belong to two forms of `accept`: give one"),
        (&["accept", "--reprint", "--paper", "--anchor-out", "/d"], "`--reprint` and `--anchor-out` belong to two forms of `accept`: give one"),
        (&["accept", "--anchor-out", "/a", "--anchor-out", "/b", "--anchor-out", "/c"], "`--anchor-out` is given at most 2 times at `accept`"),
        (&["recover", "--anchor-lost", "--stolen", "--frob"], "unknown argument `--frob`"),
    ];
    for (line, words) in refused {
        assert_eq!(refusal(line), words, "{line:?}");
    }
    for line in [
        &["recover", "--lost", "ab", "--lost", "cd", "--stolen", "--anchor", "/a"][..],
        &["recover", "--anchor-lost", "--lost", "ab", "--anchor", "/a", "--anchor-out", "/a", "--anchor-out", "/b", "--paper"],
        &["accept", "--account", "1.0.1.2", "--reprint", "--anchor", "/a", "--anchor", "/b"],
        &["accept", "--account", "1.0.1.2", "--anchor-out", "/a", "--anchor-out", "/b", "--paper"],
        &["accept", "--account", "1.0.1.2", "--no-anchors"],
        &["keygen", "--anchors", "--anchor-label", "a", "--anchor-label", "b", "--anchor-out", "/a", "--anchor-out", "/b", "--paper", "--payload"],
        &["handoff", "--account", "1.0.1.2", "--payload", "-", "--anchor", "/a"],
        &["claim", "--name", "n", "--anchor-out", "/a", "--anchor-out", "/b", "--paper"],
        &["enroll", "--reply", "ab"],
    ] {
        assert!(parse(argv(line)).is_ok(), "{line:?} parses");
    }
    for row in &GRAMMAR {
        for form in row.forms {
            let (named, counted) = match *form {
                Form::Within(a, b) | Form::Apart(a, b) | Form::Same(a, b) => (vec![a, b], None),
                Form::OnceWithin(a, b) => (vec![a, b], Some(a)),
                Form::AtMost(a, _) => (vec![a], Some(a)),
                Form::MayBeEmpty(a) => (vec![a], None),
                Form::AtMostWithin(a, b, _) => (vec![a, b], Some(a)),
                Form::OperandWithin(a) => {
                    assert!(!row.operands.is_empty(), "{form:?} names the operand of `{}`, a command that takes one", row.command);
                    (vec![a], None)
                }
                Form::NoOperand(a) => {
                    assert!(!row.operands.is_empty(), "{form:?} names the operand of `{}`, a command that takes one", row.command);
                    (vec![a], None)
                }
                Form::Joined(a, _) | Form::MayStandBare(a) => {
                    assert!(row.once.contains(&a), "{form:?} names a flag that takes one value");
                    (vec![a], None)
                }
                Form::Instead(other, _) => {
                    assert!((SKEP.rows_name(other) || GLOBAL.contains(&other)) && !row.once.contains(&other) && !row.repeated.contains(&other) && !row.switches.contains(&other), "{form:?} names a flag of another command's, or one of every command's");
                    (Vec::new(), None)
                }
            };
            for flag in named {
                assert!(row.once.contains(&flag) || row.repeated.contains(&flag) || row.switches.contains(&flag), "`{flag}`, named by {form:?}, is a flag of `{}`", row.command);
            }
            if let Some(flag) = counted {
                assert!(row.repeated.contains(&flag), "{form:?} counts `{flag}`, a flag that repeats at `{}`", row.command);
            }
        }
    }
}

/// A `--yes` names its statement by a value that is joined to it, at `share` and at
/// `merge --publish` too, and none that stands behind it is taken for one; a bare one is
/// read at `share`, for the revoke to pass over and the share to refuse, and nowhere else.
#[test]
fn a_yes_has_its_digest_joined_to_it() {
    let read = |line: &[&str]| if let Ok(Parsed::CommandLine(line)) = parse(argv(line)) { line } else { panic!("{line:?}") };
    let share = read(&["share", "--doc", "1.0.1.0.64", "--to", "1.0.2", "--yes=ab"]);
    assert_eq!((share.value("--yes"), share.switch("--yes")), (Some("ab"), false));
    let bare = read(&["share", "--yes", "--revoke", "1.0.1.0.1.0.2.3"]);
    assert_eq!((bare.value("--yes"), bare.switch("--yes"), bare.value("--revoke")), (None, true, Some("1.0.1.0.1.0.2.3")));
    assert_eq!(refusal(&["share", "--revoke", "1.0.1.0.1.0.2.3", "--yes", "ab"]), "unknown argument `ab`");
    assert_eq!(refusal(&["share", "--list", "--yes=ab"]), "`--yes` and `--list` belong to two forms of `share`: give one");
    // An account by itself names whose list it is, and no other form takes one.
    assert_eq!(read(&["share", "--list", "1.0.7"]).operand(), Some("1.0.7"));
    assert_eq!(refusal(&["share", "1.0.7"]), "unknown argument `1.0.7`");
    assert_eq!(refusal(&["share", "--doc", "1.0.1.0.64", "1.0.7"]), "unknown argument `1.0.7`");
    assert_eq!(read(&["merge", "--publish", "--yes=ab"]).value("--yes"), Some("ab"));
    assert!(refusal(&["merge", "--publish", "--yes", "ab"]).contains("needs its value joined to it: it names the statement"));
    assert_eq!(refusal(&["merge", "--new", "--yes=ab"]), "`--yes` belongs to `merge --publish` and is refused without `--publish`");
}

/// THE LIST is one line a command, each in one group, each line the first sentence of that
/// command's page, beneath the usual path, whose lines the grammar takes; and it is short
/// enough that whoever is shown its first two kilobytes has seen all of it
/// (SOURCE-CLIENT-1211, SOURCE-CLIENT-1212).
#[test]
fn the_list_is_one_line_a_command_and_fits_two_kilobytes() {
    let list = help::list();
    assert!(list.len() <= 2048, "{} bytes:\n{list}", list.len());
    assert!(list.lines().all(|line| line.chars().count() <= 80), "{list}");
    for row in GRAMMAR.iter().filter(|row| words(row.command).len() == 1) {
        let sentence = help::opening(row.command).lines().next().unwrap().trim_end_matches('.');
        let lines: Vec<&str> = list.lines().filter(|line| line.split_whitespace().find(|word| word.len() > 1) == Some(row.command.verb())).collect();
        assert!(matches!(lines[..], [line] if line.ends_with(&format!(" {sentence}"))), "`{}`: {lines:?}", row.command);
    }
    let path: Vec<&str> = list.lines().filter_map(|line| line.strip_prefix("  skep ")).collect();
    assert_eq!(path.iter().map(|line| line.split(' ').next().unwrap()).collect::<Vec<_>>(), ["trees", "export", "change", "edit-text", "export", "seal"]);
    for line in path {
        is_typed(line.split("   ").next().unwrap().split("  ").next().unwrap());
    }
}

/// A PAGE OPENS WITH ONE SENTENCE AND WHOLE LINES TO TYPE, each of which the grammar takes;
/// then its options; and what it reads, what it asks again and how it ends come last, in
/// that order (CLIENT-2979). A page of a command that writes says what the same line does
/// again (CLIENT-2981), whether what it writes is public for good, and whether it asks
/// (SOURCE-CLIENT-1731).
#[test]
fn every_page_opens_with_lines_to_type_and_ends_with_how_it_ends() {
    const LAST: [&str; 3] = ["What it reads:", "What it asks again:", "How it ends:"];
    for (command, help) in pages() {
        let opening = help::opening(command);
        assert!(help.starts_with(opening) && opening.lines().count() <= 21, "`{command}`: {opening}");
        let mut lines = opening.lines();
        let sentence = lines.next().unwrap();
        assert!(sentence.ends_with('.') && sentence.matches('.').count() == 1 && lines.next() == Some(""), "{sentence}");
        let typed: Vec<&str> = lines.filter(|line| line.starts_with("      ")).map(|line| line.trim_start().strip_prefix("skep ").expect("a line to type")).collect();
        assert!(!typed.is_empty(), "{opening}");
        for line in typed {
            // A judgment names the digest of a look, so its page begins with the line that gives one.
            let is_the_look = command == Command::Judge && line.starts_with("change show <seal>");
            assert!(line == command.verb() || line.starts_with(&format!("{command} ")) || is_the_look, "{line}");
            assert!(!(command == Command::Share && line.contains("--yes")), "a share's yes is a person's: {line}");
            is_typed(line);
        }
        let headings: Vec<&str> = help.lines().filter(|line| line.starts_with(char::is_alphabetic) && line.ends_with(':')).collect();
        assert_eq!((headings[0], headings[1], *headings.last().unwrap()), ("Options:", "What to know:", "How it ends:"), "{help}");
        let first = headings.iter().position(|heading| LAST.contains(heading)).unwrap();
        let expected: Vec<&str> = LAST.into_iter().filter(|last| headings.contains(last)).collect();
        assert_eq!(headings[first..], expected, "`{command}`");
        let said = collapsed(&help);
        assert!(said.contains("It writes nothing") || headings.contains(&"The same line again:") || command == Command::Change, "`{command}`: {help}");
        for word in ["person door", "Person door", "@busy", "@ends", "@quiet", "<project>", "millisecond"] {
            assert!(!help.contains(word), "{word}: {help}");
        }
        assert!(help.lines().all(|line| line.starts_with("      skep ") || line.chars().count() <= 81), "{help}");
    }
    let mark = |command: Command| help::list().lines().find(|line| line.get(1..).is_some_and(|line| line.starts_with(&format!(" {command} ")))).unwrap().chars().next().unwrap();
    for row in GRAMMAR.iter().filter(|row| words(row.command).len() == 1) {
        let said = collapsed(&help::of(row.command));
        let (public, asks) = (said.contains("public for good") || said.contains("public record for good") || said.contains("reads, for good"), ["yes", "terminal", "asks", "typed"].iter().any(|word| said.contains(word)));
        match mark(row.command) {
            '!' => assert!(public && asks, "`{}`: {said}", row.command),
            '+' => assert!(public && (said.contains("asks for no yes") || said.contains("It asks nothing")), "`{}`: {said}", row.command),
            '?' => assert!(asks, "`{}`: {said}", row.command),
            ' ' => {}
            other => panic!("{other}"),
        }
    }
}

/// Checks that each page says how its command ends, by all five numbers, and that `seal`'s
/// says what a secret does.
#[test]
fn every_page_says_how_its_command_ends() {
    for (command, help) in pages() {
        let ends = collapsed(help.split_once("\nHow it ends:\n").expect("its end").1);
        for number in ["0 ", "1 ", "2 ", "3 ", "4 "] {
            assert!(ends.starts_with(number) || ends.contains(&format!(". {number}")), "`{command}`, {number}: {ends}");
        }
    }
    assert!(collapsed(&help::of(Command::Seal)).contains("3 skep refuses, for a secret too"));
}

/// The page of a judgment has a line for the look and for each of the three words; it says
/// that a word is public for good and waits for a yes, what the same line does again, that
/// the person's needs a terminal, and tells its two digests apart.
#[test]
fn the_page_of_a_judgment_has_a_line_for_each_word() {
    let lines: Vec<&str> = help::opening(Command::Judge).lines().filter_map(|line| line.strip_prefix("      skep ")).collect();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines.iter().zip(["show", "--accept", "--decline", "--ask"]).all(|(line, word)| line.contains(word)), "{lines:?}");
    let said = collapsed(&help::of(Command::Judge));
    for words in ["public for good", "waits for your yes to exactly that", "finds the word where it stands, writes nothing and ends 0", "is typed by a person and needs a terminal", "which is another than the one of --read", "A yes lands nothing by itself", "lands it, by `skep land <seal>`"] {
        assert!(said.contains(words), "`{words}`: {said}");
    }
}

/// `skep help <command>` and `skep <command> --help` give the help of that command
/// and of no other, and so at a verb of two words (SOURCE-CLIENT-1210).
#[test]
fn the_help_of_a_command_is_its_own_and_no_others() {
    for row in &GRAMMAR {
        let help = help_at(&[&["help"], &words(row.command)[..]].concat());
        assert_eq!(help, help_at(&at(row.command, &["--help"])));
        assert_eq!(help, help_at(&at(row.command, &["-h"])));
        assert_eq!(help, help::of(row.command));
    }
    for act in ["new", "show", "mend", "update"] {
        let help = help_at(&["help", "change", act]);
        assert_eq!(help, help_at(&["change", act, "--help"]));
        assert_eq!(help, help_at(&["help", &format!("change {act}")]), "the two words quoted together");
        assert_ne!(help, help_at(&["help", "change"]));
        assert!(usage_of(command_at(argv(&["change", act, "--frob"])).unwrap()).ends_with(&format!("\n\n`skep help change {act}` gives its options and all else.")));
    }
    for whole in [&["help"][..], &["--help"], &["-h"], &["help", "--json"]] {
        assert!(matches!(parse(argv(whole)), Ok(Parsed::Help)), "{whole:?}");
    }
    for (line, opens) in [(&["seal", "1.0.1"][..], "Hand a change in"), (&["change", "list"], "Begin, show, mend or update"), (&["change", "--json", "mend", "--frob"], "Show what keeps")] {
        assert!(usage_of(command_at(argv(line)).unwrap()).starts_with(opens), "{line:?}");
    }
}

/// `land`'s row (SOURCE-CLIENT-1146): the seal, and the dry run by either name; there is no yes
/// for it to take (CHANGE-SETS-1322), and what a seal says itself is no option.
#[test]
fn a_landing_takes_its_seal_and_no_yes() {
    for line in [&["land", "1.0.1.0.70.1", "--dry-run"][..], &["land", "-n", "1.0.1.0.70.1"]] {
        let Parsed::CommandLine(c) = parse(argv(line)).unwrap() else { panic!() };
        assert_eq!((c.command, c.operand(), c.is_a_dry_run()), (Command::Land, Some("1.0.1.0.70.1"), true));
    }
    for option in ["--yes", "--yes=ab"] {
        assert!(refusal(&["land", "1.0.1.0.70.1", option]).contains("a landing asks for no yes"), "{}", refusal(&["land", "1.0.1.0.70.1", option]));
    }
    assert!(refusal(&["land", "1.0.1.0.70.1", "--tree", "1.0.1.0.64"]).contains("a seal says itself which project it is of"));
    let help = help::of(Command::Land);
    for words in ["It asks for no yes", "after one second, after two and after\n  five", "It lands nothing\n  twice"] {
        assert!(help.contains(words), "`{words}`: {help}");
    }
    assert_eq!(skep_client::landing::act::PAUSES.map(|pause| pause.as_secs()), [1, 2, 5], "as the page says them");
}

/// `judge`'s row (SOURCE-CLIENT-1145): the seal first, the reason once, a digest for each
/// look, and the yes joined to its own.
#[test]
fn a_judgment_takes_its_seal_and_a_digest_for_each_look() {
    let Parsed::CommandLine(c) = parse(argv(&["judge", "1.0.1.0.70.1", "--accept", "-m", "It works", "--read=ab", "--read", "cd", "--yes=ef"])).unwrap() else { panic!() };
    assert_eq!((c.command, c.command.verb(), c.operand(), c.message(), c.values("--read"), c.value("--yes"), c.switch("--accept")), (Command::Judge, "judge", Some("1.0.1.0.70.1"), Some("It works"), &["ab".to_string(), "cd".to_string()][..], Some("ef"), true));
    let Parsed::CommandLine(long) = parse(argv(&["judge", "1.0.1.0.70.1", "--ask", "--message", "Alter it", "--read=ab"])).unwrap() else { panic!() };
    assert_eq!(long.message(), Some("Alter it"));
    assert!(refusal(&["judge", "1.0.1.0.70.1", "--accept", "-m", "x", "--yes"]).contains("what you looked at is named by `--read=<digest>`"));
    assert_eq!(refusal(&["judge", "1.0.1.0.70.1", "-m", "x", "-m", "y"]), "`-m` is given at most once at `judge`");
    assert_eq!(refusal(&["judge", "1.0.1.0.70.1", "--publish"]), "`--publish` is not a flag of `judge`");
}

/// THE GRAMMAR from the help's side: every flag that a page shows, in its lines, its options
/// or its text, is one that the command's parser takes, in the form it belongs to; so a
/// person who follows the help never meets exit 2 for a flag it showed. A setting that a
/// command refuses is not shown at it.
#[test]
fn every_flag_help_shows_at_a_command_is_one_its_parser_takes() {
    let takes = |command: Command, flag: &str| {
        let row = GRAMMAR.iter().find(|r| r.command == command).expect("every command has its row");
        // A flag that belongs to one form is given behind the flag that
        // opens it, with a value where the opener takes one.
        let mut line = words(command);
        for form in row.forms {
            if let Form::Within(within, opener) = *form {
                if within == flag {
                    line.push(opener);
                    if row.once.contains(&opener) || row.repeated.contains(&opener) {
                        line.push("x");
                    }
                }
            }
        }
        line.push(flag);
        match parse(argv(&line)) {
            Ok(_) => true,
            Err(Usage(text)) if text.starts_with(&format!("{flag} needs a value")) => {
                line.push("x");
                parse(argv(&line)).is_ok()
            }
            Err(Usage(text)) if text.starts_with(&format!("`{flag}` needs its value joined to it")) => {
                let joined = format!("{flag}=x");
                line.pop();
                line.push(&joined);
                parse(argv(&line)).is_ok()
            }
            Err(_) => false,
        }
    };
    let mut shown = Vec::new();
    for (command, help) in pages() {
        for flag in flags_in(&help) {
            assert!(takes(command, &flag), "the help shows `{flag}` at `{command}`, and its parser refuses it");
            shown.push((command, flag));
        }
        for form in GRAMMAR.iter().find(|row| row.command == command).unwrap().forms {
            if let Form::Instead(flag, _) = form {
                assert!(!flags_in(&help).iter().any(|shown| shown == flag), "`{command}` refuses `{flag}`, which its help shows");
            }
        }
    }
    for (command, flag) in [(Command::Handoff, "--anchor"), (Command::Session, "--close"), (Command::Seal, "-n"), (Command::Seal, "--yes"), (Command::Trees, "--board")] {
        assert!(shown.contains(&(command, flag.to_string())), "the scan reads the pages: {shown:?}");
    }
}

/// Each row is one command's, opened by its own verb: no two rows share
/// a command, and every row's verb parses to that row's command.
#[test]
fn each_row_is_one_command_opened_by_its_verb() {
    let commands: std::collections::HashSet<Command> = GRAMMAR.iter().map(|r| r.command).collect();
    assert_eq!(commands.len(), GRAMMAR.len(), "no two rows share a command");
    for row in &GRAMMAR {
        let Parsed::CommandLine(c) = parse(argv(&words(row.command))).unwrap() else { panic!("`{}` parsed as the help", row.command) };
        assert_eq!(c.command, row.command);
    }
}

/// An argument that is not UTF-8 text is refused naming it — as a
/// variable's is — wherever it stands: the command, a flag, a value.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_text_is_refused_naming_it() {
    use std::os::unix::ffi::OsStringExt;

    let not_text = || OsString::from_vec(b"store-\xff".to_vec());
    for line in [vec![not_text()], vec!["keygen".into(), not_text()], vec!["keygen".into(), "--dir".into(), not_text()]] {
        match parse(line) {
            Err(Usage(text)) => assert_eq!(text, "the argument 'store-\u{fffd}' is not UTF-8 text"),
            Ok(parsed) => panic!("parsed: {parsed:?}"),
        }
    }
}

/// THE DEV GRAMMAR over the same machinery: `seed` parses with its six
/// flags and the four settings, each default where absent; `--json` and
/// `--label`, the `skep` command's, are unknown here; a count that is no
/// count, an unknown verb and a missing value are refused; `--help` is the
/// help; and every flag `seed` takes is one the dev help documents.
#[test]
fn the_dev_grammar_parses_seed_with_its_flags_and_their_defaults() {
    use dev::{DevCommand, DEFAULT_DOCUMENTS, DEFAULT_DRAFTS, DEFAULT_PIN, DEFAULT_VERSIONS};

    let Parsed::CommandLine(c) = dev::parse(argv(&[
        "seed",
        "--board",
        "http://127.0.0.1:8642",
        "--repo",
        "/r",
        "--dir",
        "/s",
        "--principal",
        "7",
        "--documents",
        "12",
        "--versions",
        "4",
        "--drafts",
        "3",
        "--pin",
        "abc1234",
        "--from",
        "ux",
    ]))
    .unwrap() else {
        panic!()
    };
    assert_eq!(c.command, DevCommand::Seed);
    assert_eq!(c.origin().unwrap().as_str(), "http://127.0.0.1:8642");
    assert_eq!(c.repo().unwrap().to_str(), Some("/r"));
    assert_eq!(c.store_dir().unwrap().to_str(), Some("/s"));
    assert_eq!(c.principal().unwrap(), Some(7));
    assert_eq!((c.documents().unwrap(), c.versions().unwrap(), c.drafts().unwrap()), (12, 4, 3));
    assert_eq!((c.pin(), c.from()), ("abc1234", Some("ux")));
    let Parsed::CommandLine(c) = dev::parse(argv(&["seed", "--repo", "/r"])).unwrap() else {
        panic!()
    };
    assert_eq!(
        (c.documents().unwrap(), c.versions().unwrap(), c.drafts().unwrap()),
        (DEFAULT_DOCUMENTS, DEFAULT_VERSIONS, DEFAULT_DRAFTS)
    );
    assert_eq!(
        (c.pin(), c.from(), c.principal().unwrap(), c.key_file().unwrap()),
        (DEFAULT_PIN, None, None, None)
    );
    assert!(c.origin().is_err(), "the board is required");
    assert!(matches!(dev::parse(argv(&["--help"])).unwrap(), Parsed::Help));
    assert!(matches!(dev::parse(argv(&["seed", "-h"])).unwrap(), Parsed::Help));
    let refused = |a: &[&str]| match dev::parse(argv(a)) {
        Err(Usage(text)) => text,
        Ok(_) => panic!("{a:?} parsed"),
    };
    assert_eq!(refused(&["frob"]), "unknown command `frob`");
    assert_eq!(refused(&["seed", "--json"]), "unknown argument `--json`");
    assert_eq!(refused(&["seed", "--label", "x"]), "unknown argument `--label`");
    assert_eq!(refused(&["seed", "--repo"]), "--repo needs a value");
    assert_eq!(
        refused(&["seed", "--repo", "/a", "--repo", "/b"]),
        "`--repo` is given at most once at `seed`"
    );
    assert_eq!(
        refused(&["claim"]),
        "unknown command `claim`",
        "the skep command's verbs are no verbs here"
    );
    for (flag, bad) in [("--documents", "0"), ("--versions", "x"), ("--drafts", "-1")] {
        let Parsed::CommandLine(c) = dev::parse(argv(&["seed", flag, bad])).unwrap() else {
            panic!()
        };
        let read = match flag {
            "--documents" => c.documents(),
            "--versions" => c.versions(),
            _ => c.drafts(),
        };
        assert_eq!(read.unwrap_err().0, format!("{flag}: '{bad}' is not a count of at least one"));
    }
    let documented = |flag: &str| {
        dev::HELP.match_indices(flag).any(|(i, _)| {
            !dev::HELP[i + flag.len()..]
                .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-')
        })
    };
    for flag in [
        "--repo",
        "--pin",
        "--from",
        "--documents",
        "--versions",
        "--drafts",
        "--board",
        "--dir",
        "--key",
        "--principal",
    ] {
        assert!(documented(flag), "`{flag}` is documented in the dev help");
        let Parsed::CommandLine(_) = dev::parse(argv(&["seed", flag, "x"])).unwrap() else {
            panic!("{flag} parses at seed")
        };
    }
    assert!(
        dev::HELP.starts_with("usage: skep-dev <command> [flags]\n")
            && dev::HELP.contains("\n  seed "),
        "{}",
        dev::HELP
    );
}

/// A VALUE MAY BE JOINED TO ITS FLAG BY A `=`: all that stands behind the first one
/// is the value, one that opens as a flag does among it, and a switch takes none.
/// The yes of an import takes its value so and in no other way.
#[test]
fn a_value_joined_to_its_flag_is_the_flags_value() {
    let line = |args: &[&str]| match parse(argv(args)) {
        Ok(Parsed::CommandLine(line)) => line,
        other => panic!("{other:?}"),
    };
    let import = line(&["import", "/f", "--published", "--git=main", "--exclude=a=b", "--exclude=--keep", "--name=--private", "--yes=ab"]);
    assert_eq!((import.value("--git"), import.value("--name"), import.value("--yes"), import.folder()), (Some("main"), Some("--private"), Some("ab"), Some(PathBuf::from("/f"))));
    assert_eq!(import.values("--exclude"), ["a=b", "--keep"]);
    assert!(import.switch("--published") && !import.switch("--private"));
    assert_eq!(refusal(&["import", "/f", "--published=yes"]), "`--published` takes no value");
    assert_eq!(refusal(&["share", "--list", "--yes=ab"]), "`--yes` and `--list` belong to two forms of `share`: give one");
    assert_eq!(refusal(&["import", "/f", "--gti=main"]), "unknown argument `--gti`. Did you mean `--git`?");
    for bare in [&["import", "/f", "--published", "--yes"][..], &["import", "/f", "--yes", "--published"], &["import", "/f", "--published", "--yes", "ab"]] {
        assert!(refusal(bare).starts_with("`--yes` needs its value joined to it: "), "{bare:?}: {}", refusal(bare));
    }
    for (apart, other) in [("--yes=ab", "--dry-run"), ("--ref=main", "--private"), ("--proof=/p", "--private")] {
        assert!(refusal(&["import", "/f", "--git", "HEAD", other, apart]).contains("belong to two forms of `import`"), "{apart} {other}");
    }
    assert!(refusal(&["import", "/f", "--published", "--ref", "main"]).contains("`--ref` belongs to `import --git`"));
}

/// A FLAG's VALUE NAMES SOMETHING: every flag that takes one, at every
/// command of both grammars, refuses an empty value — what a wrapper's
/// unset variable leaves — and a value that is itself one of the grammar's
/// flags, any command's or `--help`, the next flag read where a value was
/// forgotten; `-`, the value that names stdin, stands, as does a value
/// that merely opens with a dash.
#[test]
fn a_flag_given_an_empty_value_or_another_flag_is_refused() {
    let mut checked = 0;
    for row in &GRAMMAR {
        for &flag in row.once.iter().chain(row.repeated).chain(&GLOBAL) {
            // The one that takes an empty value (SOURCE-CLIENT-1160).
            if (row.command, flag) == (Command::EditText, "--new") {
                continue;
            }
            assert_eq!(refusal(&at(row.command, &[&format!("{flag}=")])), format!("{flag}: an empty value names nothing"), "at `{}`", row.command);
            // One whose value is joined to it alone has none behind it.
            if row.forms.iter().any(|form| matches!(form, Form::Joined(joined, _) if *joined == flag)) {
                assert!(refusal(&at(row.command, &[flag, ""])).starts_with(&format!("`{flag}` needs its value joined to it: ")));
                continue;
            }
            // And one that may stand bare has none behind it either.
            if row.forms.iter().any(|form| matches!(form, Form::MayStandBare(bare) if *bare == flag)) {
                // It is taken for what the command reads with no flag, where it reads anything.
                let taken_for = row.operands.first().map_or("unknown argument ``".to_string(), |operand| format!("{operand}: an empty value names nothing"));
                assert_eq!(refusal(&at(row.command, &[flag, ""])), taken_for);
                continue;
            }
            assert_eq!(
                refusal(&at(row.command, &[flag, ""])),
                format!("{flag}: an empty value names nothing"),
                "at `{}`",
                row.command
            );
            checked += 1;
        }
    }
    for row in &dev::GRAMMAR {
        for &flag in row.once.iter().chain(row.repeated).chain(&dev::GLOBAL) {
            match dev::parse(argv(&[row.command.verb(), flag, ""])) {
                Err(Usage(text)) => assert_eq!(
                    text,
                    format!("{flag}: an empty value names nothing"),
                    "at `{}`",
                    row.command
                ),
                Ok(_) => panic!("`{} {flag} ''` parsed", row.command),
            }
            checked += 1;
        }
    }
    assert!(checked > 60, "every value-taking flag of both grammars is read: {checked}");
    assert_eq!(
        refusal(&["claim", "--anchor-out", "/a", "--anchor-out", "--paper"]),
        "--anchor-out needs a value, and `--paper` is a flag"
    );
    assert_eq!(
        refusal(&["keygen", "--label", "--help"]),
        "--label needs a value, and `--help` is a flag"
    );
    assert_eq!(
        refusal(&["bind", "--account", "--fingerprint"]),
        "--account needs a value, and `--fingerprint` is a flag",
        "another command's flag is a flag too"
    );
    assert_eq!(
        refusal(&["verify", "--dir", "--json"]),
        "--dir needs a value, and `--json` is a flag"
    );
    match dev::parse(argv(&["serve", "--secret", "--own"])) {
        Err(Usage(text)) => assert_eq!(text, "--secret needs a value, and `--own` is a flag"),
        Ok(parsed) => panic!("parsed: {parsed:?}"),
    }
    for line in [
        &["session", "--close", "-"][..],
        &["claim", "--hosted", "-"],
        &["verify", "--payload", "-"],
        &["keygen", "--label", "-x"],
    ] {
        assert!(parse(argv(line)).is_ok(), "{line:?} parses");
    }
}

/// The README's settings, as `--dir`, `--key` and the rest are tabled
/// there: the table's lines between `### <program>` and the next heading,
/// each row's cells trimmed — its first cell's flag where it names one.
fn readme_settings(program: &str) -> Vec<(Option<String>, Vec<String>)> {
    let readme =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"))
            .expect("the crate's README");
    let section =
        readme.split("\n## Settings\n").nth(1).expect("the README has a Settings section");
    let table = section
        .split(&format!("\n### `{program}`\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("Settings tables `{program}`"));
    let table = table.split("\n### ").next().unwrap_or(table);
    table
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| setting"))
        .map(|l| {
            let cells: Vec<String> =
                l.trim_matches('|').split(" | ").map(|c| c.trim().to_string()).collect();
            let flag = cells[0]
                .strip_prefix('`')
                .and_then(|c| c.strip_suffix('`'))
                .filter(|f| f.starts_with("--"))
                .map(str::to_string);
            (flag, cells)
        })
        .collect()
}

/// THE SETTINGS TABLE IS THE GRAMMARS': every flag the README tables for a
/// program is one its grammar takes, every setting the grammar reads is a
/// row — `skep`'s four and `--json`, every flag of `skep-dev`'s — and every
/// default the table states for a flag is its constant's.
#[test]
fn the_readmes_settings_table_is_the_grammars() {
    let dev_takes = |flag: &str| {
        dev::GLOBAL.contains(&flag)
            || dev::GRAMMAR.iter().any(|r| {
                r.once.contains(&flag) || r.repeated.contains(&flag) || r.switches.contains(&flag)
            })
    };
    let skep = readme_settings("skep");
    let dev_rows = readme_settings("skep-dev");
    for (flag, _) in &skep {
        if let Some(flag) = flag {
            assert!(
                SKEP.names_flag(flag),
                "the README tables `{flag}` for skep, a flag its grammar does not take"
            );
        }
    }
    for (flag, _) in &dev_rows {
        if let Some(flag) = flag {
            assert!(
                dev_takes(flag),
                "the README tables `{flag}` for skep-dev, a flag its grammar does not take"
            );
        }
    }
    let row = |rows: &[(Option<String>, Vec<String>)], flag: &str| -> Vec<String> {
        rows.iter()
            .find(|(f, _)| f.as_deref() == Some(flag))
            .map(|(_, cells)| cells.clone())
            .unwrap_or_else(|| panic!("the README tables `{flag}`"))
    };
    for flag in ["--board", "--dir", "--key", "--principal", "--json"] {
        row(&skep, flag);
    }
    for flag in dev::GLOBAL.iter().copied().chain(
        dev::GRAMMAR
            .iter()
            .flat_map(|r| r.once.iter().chain(r.repeated).chain(r.switches).copied()),
    ) {
        row(&dev_rows, flag);
    }
    let default = |rows: &[(Option<String>, Vec<String>)], flag: &str| row(rows, flag)[2].clone();
    assert!(
        default(&skep, "--principal").contains(&format!("at `claim`, `{CLAIM_PRINCIPAL}`")),
        "{:?}",
        default(&skep, "--principal")
    );
    for (flag, figure) in [
        ("--pin", format!("`{}`", dev::DEFAULT_PIN)),
        ("--documents", format!("`{}`", dev::DEFAULT_DOCUMENTS)),
        ("--versions", format!("`{}`", dev::DEFAULT_VERSIONS)),
        ("--drafts", format!("`{}`", dev::DEFAULT_DRAFTS)),
        ("--listen", format!("`{}`", dev::DEFAULT_LISTEN)),
        ("--port", format!("`{}`", dev::DEFAULT_NODE_PORT)),
        ("--principal", format!("at `serve`, `{}`", dev::DEFAULT_PRINCIPAL)),
    ] {
        assert!(
            default(&dev_rows, flag).contains(&figure),
            "the README's `{flag}` default is {figure}: {:?}",
            default(&dev_rows, flag)
        );
    }
    assert!(
        row(&dev_rows, "--secret")[3].contains(&format!("`{}`", dev::SECRET_ALPHABET)),
        "the README names the secret's alphabet"
    );
    assert!(
        row(&dev_rows, "--repo")[1].contains(&format!("`{}`", dev::CORPUS_VARIABLE)),
        "the README names --repo's variable"
    );
}

/// EVERY DEFAULT A HELP STATES IS ITS CONSTANT'S: each figure the helps
/// print, read with their line breaks collapsed, is the constant the
/// readers answer with — a default moved in one place and not the other
/// fails here.
#[test]
fn every_default_the_helps_state_is_its_constant() {
    let (help, dev_help) = (collapsed(&help::of(Command::Claim)), collapsed(dev::HELP));
    assert!(
        help.contains(&format!("The account's number is {CLAIM_PRINCIPAL} where --principal gives none")),
        "{help}"
    );
    for figure in [
        format!("(default {})", dev::DEFAULT_PIN),
        format!("(default {}, the 10^3 tier", dev::DEFAULT_DOCUMENTS),
        format!("(default {})", dev::DEFAULT_VERSIONS),
        format!("(default {}; at least one)", dev::DEFAULT_DRAFTS),
        format!("(default {})", dev::DEFAULT_LISTEN),
        format!("(default {}; 0 picks a free port", dev::DEFAULT_NODE_PORT),
        format!("at serve, {} where omitted", dev::DEFAULT_PRINCIPAL),
        format!("one or more of {}", dev::SECRET_ALPHABET),
        format!("(env {})", dev::CORPUS_VARIABLE),
    ] {
        assert!(dev_help.contains(&figure), "the dev help states `{figure}`: {dev_help}");
    }
}

/// THE SECRET's ALPHABET: `serve --secret` takes one or more of RFC 3986's
/// unreserved characters — what the page's URL query and its header both
/// carry unchanged — and refuses anything else, a space, a `+`, an `&` or a
/// letter past ASCII, naming the alphabet and never the value; and a port
/// the page is pointed at is never `0`, refused saying why.
#[test]
fn a_secret_is_of_the_url_safe_alphabet_and_a_listen_port_is_one_a_page_names() {
    let secret = |value: &str| {
        let Parsed::CommandLine(c) = dev::parse(argv(&["serve", "--secret", value])).unwrap()
        else {
            panic!()
        };
        c.secret().map(|s| s.map(str::to_string))
    };
    assert_eq!(secret("Ab-9._~").unwrap(), Some("Ab-9._~".to_string()));
    for bad in ["a b", "a+b", "a&b", "a%20b", "é", " ab"] {
        let refused = secret(bad).unwrap_err().0;
        assert!(
            refused.starts_with(&format!(
                "--secret: a secret is one or more of {}",
                dev::SECRET_ALPHABET
            )),
            "`{bad}`: {refused}"
        );
        assert!(!refused.contains(bad.trim()), "the value is never echoed: {refused}");
    }
    let Parsed::CommandLine(c) = dev::parse(argv(&["serve"])).unwrap() else { panic!() };
    assert_eq!(c.secret().unwrap(), None, "absent, the provider generates one");
    let Parsed::CommandLine(c) = dev::parse(argv(&["serve", "--listen", "0"])).unwrap() else {
        panic!()
    };
    assert_eq!(
        c.listen().unwrap_err().0,
        "--listen: '0' is not a port the page can be pointed at: name one (1-65535)"
    );
}

/// Checks that `--unstarted` belongs to `--own` and names its board ahead.
///
/// It is refused without `--own`, read beside it and documented in the dev
/// help; under it a `--port` that names no loopback origin — `0`, a port
/// picked only as the node starts, and `80`, the scheme's default — is
/// refused, the board being named before the node starts, while without it
/// `0` stands.
#[test]
fn unstarted_belongs_to_own_and_its_port_names_the_board_ahead() {
    let line = |a: &[&str]| match dev::parse(argv(a)) {
        Ok(Parsed::CommandLine(c)) => c,
        other => panic!("{a:?} parsed as {other:?}"),
    };
    match dev::parse(argv(&["serve", "--unstarted"])) {
        Err(Usage(text)) => assert_eq!(text, "`--unstarted` belongs to `serve --own` and is refused without `--own`"),
        Ok(parsed) => panic!("parsed: {parsed:?}"),
    }
    let unstarted = line(&["serve", "--own", "--unstarted", "--port", "8650"]);
    assert_eq!((unstarted.unstarted(), unstarted.node_port().unwrap()), (true, 8650));
    assert_eq!(line(&["serve", "--own", "--unstarted"]).node_port().unwrap(), dev::DEFAULT_NODE_PORT);
    for port in ["0", "80"] {
        assert_eq!(
            line(&["serve", "--own", "--unstarted", "--port", port]).node_port().unwrap_err().0,
            format!("--port: '{port}' names no origin, and under --unstarted the board is named before the node starts: name a port from 1 to 65535 other than 80")
        );
    }
    let started = line(&["serve", "--own", "--port", "0"]);
    assert_eq!((started.unstarted(), started.node_port().unwrap()), (false, 0), "without --unstarted, 0 picks a free port");
    assert!(dev::HELP.contains("[--unstarted]"), "the dev help documents it");
}

/// THE SEED READS THE BUDGETS' CORPUS: `--pin`'s default and `--repo`'s
/// variable are `skep-search`'s budgets' own `PIN` and `VAR`, read off that
/// suite's source — a pin or a variable moved in one place and not the
/// other fails here.
#[test]
fn the_seeds_pin_and_variable_are_the_budgets() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../skep-search/tests/it/budgets/corpus.rs");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let literal = |name: &str| -> String {
        let prefix = format!("pub const {name}: &str = \"");
        let line = text
            .lines()
            .find(|l| l.starts_with(&prefix))
            .unwrap_or_else(|| panic!("{} defines {name}", path.display()));
        line[prefix.len()..].split('"').next().expect("a string literal").to_string()
    };
    assert_eq!(literal("PIN"), dev::DEFAULT_PIN);
    assert_eq!(literal("VAR"), dev::CORPUS_VARIABLE);
}

/// Checks that the in-process daemon's default port is the daemon's own.
///
/// `serve --own`'s `--port` defaults to `skepd::DEFAULT_PORT`, so the daemon
/// it runs answers where one started by the local record's recipe does.
/// It is held here, since the default build carries no `skepd`: a port moved
/// in the daemon and not here fails here.
#[test]
fn the_own_daemons_default_port_is_the_daemons() {
    assert_eq!(dev::DEFAULT_NODE_PORT, skepd::DEFAULT_PORT);
}

/// THE VERSION LINE IS AN ANSWER, as the help is: `--version`, as the
/// first argument or as a flag of any command, parses to `Parsed::Version`
/// carrying `<program> <crate version> (<commit>)` — `skep`'s line under
/// its grammar, `skep-dev`'s under the dev grammar — the version
/// `CARGO_PKG_VERSION`'s and the commit the one that a record of this build
/// names, or that none holds what was built; what follows the flag is unread
/// and what precedes it is judged, as for `--help`; and both helps name the
/// flag.
#[test]
fn version_is_an_answer_for_both_programs_at_both_sites() {
    let line = |program: &str| {
        let named = option_env!("SKEP_GIT_SHA").filter(|named| !named.is_empty());
        format!("{program} {} ({})", env!("CARGO_PKG_VERSION"), built_from().or(named).unwrap_or("of no commit"))
    };
    let version = |parsed: Result<Parsed, Usage>, at: &[&str]| match parsed {
        Ok(Parsed::Version(line)) => line,
        other => panic!("{at:?} parsed as {other:?}, not the version line"),
    };
    for at in [
        &["--version"][..],
        &["--version", "--frob"],
        &["health", "--version"],
        &["claim", "--board", "http://127.0.0.1:8642", "--version", "--frob"],
    ] {
        assert_eq!(version(parse(argv(at)), at), line("skep"), "{at:?}");
    }
    for at in [&["--version"][..], &["seed", "--version"], &["serve", "--version", "--frob"]] {
        match dev::parse(argv(at)) {
            Ok(Parsed::Version(l)) => assert_eq!(l, line("skep-dev"), "{at:?}"),
            other => panic!("{at:?} parsed as {other:?}, not the version line"),
        }
    }
    assert!(
        parse(argv(&["--frob", "--version"])).is_err(),
        "what precedes it is judged: an unknown command"
    );
    assert!(
        parse(argv(&["health", "--frob", "--version"])).is_err(),
        "what precedes it is judged: an unknown flag"
    );
    assert!(
        help::list().contains("`skep --version`")
            && dev::HELP.contains("\n  --version             this program's version"),
        "both helps name the flag"
    );
}

/// A PATH THAT IS NO TEXT is taken where a folder is an operand, at the folder
/// and at the key's two flags, and stands on the line as its nearest text; any
/// other argument of such a line, and a path of any other command, is refused.
#[cfg(unix)]
#[test]
fn a_path_that_is_no_text_is_taken_at_a_folder_alone() {
    use std::os::unix::ffi::OsStringExt;
    let odd = || OsString::from_vec(b"p-\xff".to_vec());
    let line = |args: &[&str]| parse(args.iter().map(|arg| if *arg == "ODD" { odd() } else { OsString::from(arg) }));
    let taken = |args: &[&str]| match line(args) {
        Ok(Parsed::CommandLine(line)) => line,
        other => panic!("{args:?}: {other:?}"),
    };
    let import = taken(&["import", "ODD", "--private", "--dir", "ODD", "--key", "k"]);
    assert_eq!((import.folder(), import.operand(), import.store_dir().ok()), (Some(PathBuf::from(odd())), Some("p-\u{fffd}"), Some(PathBuf::from(odd()))));
    assert_eq!(import.key_file().unwrap(), Some(PathBuf::from("k")));
    let export = taken(&["export", "1.0.1.0.7", "ODD"]);
    assert_eq!((export.operand(), export.folder()), (Some("1.0.1.0.7"), Some(PathBuf::from(odd()))));
    assert_eq!(taken(&["import", "folder"]).folder(), Some(PathBuf::from("folder")));
    // Behind `--` too, where it may open with a dash.
    let Ok(Parsed::CommandLine(dashed)) = parse(["import", "--"].map(OsString::from).into_iter().chain([OsString::from_vec(b"-\xff".to_vec())])) else { panic!() };
    assert_eq!(dashed.folder(), Some(PathBuf::from(OsString::from_vec(b"./-\xff".to_vec()))));
    for args in [&["export", "ODD"][..], &["import", "f", "--name", "ODD"], &["import", "f", "--exclude", "ODD"], &["import", "ODD-", "--git", "ODD"], &["keygen", "--dir", "ODD"], &["set-policy", "ODD"]] {
        let Err(Usage(said)) = line(args) else { panic!("{args:?} is taken") };
        assert!(said.contains("is not UTF-8 text"), "{args:?}: {said}");
    }
    let Err(Usage(said)) = line(&["import", "f", "ODD"]) else { panic!("a file of a project has a name that is text") };
    assert!(said.contains("is no UTF-8 text") && said.contains("give the file another name"), "{said}");
}
