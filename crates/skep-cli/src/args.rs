//! Flag parsing in the daemon's style: the grammars and the settings.
//!
//! The style is `skepd/src/main.rs`'s `parse_args` and `from_env`. A
//! command line opens with its [`Command`], one of §2.1's thirteen,
//! `merge`, the fourteenth (the merge record's §6), `share`, the
//! fifteenth (PUB-5.29; PUB-5.108), `restore`, the sixteenth (B3-S7),
//! `hint`, the seventeenth (REG-3.2), `resolve`, the eighteenth
//! (REG-3.7), `deposit`, the nineteenth (REG-1.9), `hire`, the
//! twentieth (AUTH-5.58), `register`, the twenty-first (REG-4.67), or one
//! of the registrar's four — `review`, `approve`, `deny` and `set-policy`,
//! the twenty-second to the twenty-fifth (REG-4.107) — or `import`, the
//! twenty-sixth (TREE-RECORD-1708), or `trees`, the twenty-seventh
//! (SOURCE-CLIENT-1129), or `allow`, the twenty-ninth
//! (SOURCE-CLIENT-1687), or `export`, the twenty-eighth
//! (SOURCE-CLIENT-1127), or `list-tree`, the thirtieth
//! (SOURCE-CLIENT-1159), or `read-lines`, the thirty-first
//! (SOURCE-CLIENT-1155), or `edit-text`, the thirty-second
//! (SOURCE-CLIENT-1160), or `diff`, the thirty-third (SOURCE-CLIENT-1154),
//! or `change`, the thirty-fourth (SOURCE-CLIENT-1139), `seal`, the
//! thirty-fifth (SOURCE-CLIENT-1144), `judge`, the thirty-sixth
//! (SOURCE-CLIENT-1145), `to-git`, the thirty-seventh (TREE-RECORD-2045), `rm`,
//! the thirty-eighth (SOURCE-CLIENT-1137), `land`, the thirty-ninth (SOURCE-CLIENT-1146),
//! or `search-text`, the fortieth (SOURCE-CLIENT-1158), and is judged against `GRAMMAR`, one
//! row per command, and one for each verb of two words, as `change new`, which is
//! judged by its own row and by none of its neighbours' (CLIENT-2210); each is
//! documented by a page of its own (`args/help.rs`): a flag in no
//! row, a flag of another command's, a missing value, a value that is
//! empty or is itself one of the grammar's flags, a second value of a flag
//! that takes one, a flag outside the form of its command that reads it,
//! and two forms at once are usage refusals (§2.3's exit 2 — the flag's
//! shape alone), and so is an argument that is not UTF-8 text, refused as
//! a variable's is. What stands behind `--` is a thing that the command takes,
//! whatever it opens with, and a path where the command takes a path
//! (CLIENT-2212). Every setting a flag carries is read through
//! `Line::setting`, the one place a flag beats its environment variable,
//! and its reader — named for what it answers, an origin, a store's
//! directory, a key file's path, a principal — answers the refusal and the
//! absence apart: `Ok(None)` for a setting given nowhere (or the reader's
//! default, or a refusal of its own where it requires the setting), `Err`
//! for one given badly, a variable whose value is not UTF-8 text among
//! them, so no command reads a refused value as an absent one. A variable
//! set empty is unset — the way a shell unsets one for a single run —
//! while a flag given an empty value is refused, but for `edit-text --new`, whose
//! empty words take others out (SOURCE-CLIENT-1160): an empty value, or a flag
//! where the value stands, is what a wrapper's unset variable leaves on its
//! line, and read as absent it would fall to a default the line never
//! named, read as given it would name the working directory. The
//! environment names are §9 item 21's: `SKEP_BOARD`, `SKEP_KEYSTORE`,
//! `SKEP_KEY`, `SKEP_PRINCIPAL`, `SKEP_SESSION` — read here and nowhere
//! else in the crate, `SKEP_SESSION` by `session_env` alone, the one
//! setting no flag carries (`tests/it/tidy.rs`) — and beside them
//! `merge`'s `SKEP_MERGE_KIND` (`Line::merge_kind`), the `SKEP_TREE` of
//! `export`, `list-tree` and `read-lines` (`Line::tree_named`), `resolve`'s
//! `SKEP_ROOT_HINT` (`Line::root_hint`) and the dev binary's
//! `SKEP_SEARCH_CORPUS`, each read here by the same rule ([`dev`]). The
//! crate's README tables every setting both programs read — its flag, its
//! variable, its default, when it is checked and where it is read — and
//! this file's unit tests hold the table's flags to the grammars and its
//! defaults to their constants.
//!
//! The dev binary's grammar is the same machinery over its own rows
//! ([`dev`]): `skep-dev`'s root declares this file as its `args` too, so a
//! flag beats its variable in one spelling for both programs, and the
//! settings stay this file's. Its two verbs: `seed`, and `serve`, the dev
//! provider over the shell's core. Both grammars answer `--help` and
//! `--version` where they meet them — as the first argument, or as a flag
//! — the version line composed here, where the program's name is known.

use std::collections::HashMap;
use std::env::{self, VarError};
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use skep_client::address::{is_address_text, parse_address};
use skep_client::board::Token;
use skep_client::resolve::RootHint;
use skep_client::sheet::shell_word;
use skep_client::Origin;

// Each by its own path, since the dev binary's root loads this file by one.
#[path = "args/help.rs"]
mod help;

/// The variable that names the board where `--board` does not.
pub const BOARD_VARIABLE: &str = "SKEP_BOARD";

/// The variable that names the principal where `--principal` does not.
pub const PRINCIPAL_VARIABLE: &str = "SKEP_PRINCIPAL";

/// The variable that names the key store where `--dir` does not.
pub const STORE_VARIABLE: &str = "SKEP_KEYSTORE";

/// The variable that names the tree where the line and the folder do not.
pub const TREE_VARIABLE: &str = "SKEP_TREE";

/// A usage refusal: what is wrong with the command line.
///
/// It is one sentence, the first thing that is said at §2.3's exit 2; at a line that
/// names a command the opening of its help stands beneath it.
#[derive(Debug)]
pub struct Usage(pub String);

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// The parse's answer: the help, the version line, or a command line.
///
/// A command line is the `skep` command's ([`CommandLine`]) from
/// [`parse`], the dev binary's from [`dev::parse`].
#[derive(Debug)]
pub enum Parsed<C = Command> {
    Help,
    /// The help of one command, which `help <command>` and the command's own
    /// `--help` ask for, or what skep says of git's words: its text.
    HelpOf(String),
    /// `--version`: the line [`version_line`] renders for the program.
    ///
    /// The program is the one whose grammar read the flag, and the root
    /// prints the line as data.
    Version(String),
    CommandLine(Line<C>),
}

/// Returns the commit that this program was built from, as a record names it
/// (TREE-RECORD-1726); `None` where no commit holds what was built: a tree with
/// changes of its own, or sources that stand in no repository.
///
/// The build script read it as the program was built (`build.rs`).
pub fn built_from() -> Option<&'static str> {
    Some(env!("SKEP_BUILT_FROM")).filter(|commit| !commit.is_empty())
}

/// Returns the `--version` line: `<program> <crate version> (<commit>)`, or
/// `(of no commit)` where none holds what was built.
///
/// The commit is the one that a record written by this program names
/// ([`built_from`]), so whoever holds a record can tell whether this is the build
/// that wrote it. A release's four programs answer one line, which
/// `scripts/release-check.sh` holds them to: `scripts/release-pack.sh` names the
/// tree's commit to the build through `SKEP_GIT_SHA`, twelve characters, and the
/// Dockerfile's builder does from its `REVISION` build argument, cut the same way.
/// Where that variable names no commit, as a release rehearsed over a changed tree
/// has it, the line gives its words as the other programs do, and a record says that
/// it is of no commit.
fn version_line(program: &str) -> String {
    let named = option_env!("SKEP_GIT_SHA").filter(|named| !named.is_empty());
    format!("{program} {} ({})", env!("CARGO_PKG_VERSION"), built_from().or(named).unwrap_or("of no commit"))
}

/// Returns as much of `text`, an argument, as a refusal repeats.
fn clipped(text: &str) -> &str {
    text.char_indices().nth(64).map_or(text, |(at, _)| &text[..at])
}

/// One of the forty commands, or a verb of two words beneath one: what a
/// command line opens with.
///
/// The forty are `client.md` §2.1's thirteen, `merge`, the fourteenth
/// (the merge record's §6), `share`, the fifteenth (PUB-5.29; PUB-5.108),
/// `restore`, the sixteenth (B3-S7; `client.md` §4b.1's `history.restore`
/// row), `hint`, the seventeenth (REG-3.2: a registry's root hint, read
/// off its board), `resolve`, the eighteenth (REG-3.7: the board a
/// cross-board address lives on, found through the registry),
/// `deposit`, the nineteenth (REG-1.9: a board's endpoint, deposited at
/// its node account), `hire`, the twentieth (AUTH-5.58: an agent
/// hired, the owner's side of the ceremony), `register`, the
/// twenty-first (REG-4.67: an applicant's registration request, its keys
/// made and the request signed on the applicant's own device), and the
/// registrar's four at a registry's door (REG-4.107): `review`, the
/// twenty-second (the requests at the door, read off the board), `approve`,
/// the twenty-third (a request approved, by an officer's hand or the
/// unattended one), `deny`, the twenty-fourth (a request denied under a
/// clause of the door's policy) and `set-policy`, the twenty-fifth (the
/// door's policy published as its next version; REG-4.131), `import`, the
/// twenty-sixth (SOURCE-CLIENT-1126: a folder or a commit brought in as a
/// private tree, a commit published as a project, or the plan of either),
/// `trees`, the twenty-seventh (SOURCE-CLIENT-1129: the trees an account
/// holds), `export`, the twenty-eighth (SOURCE-CLIENT-1127: a tree written
/// into a folder), `allow`, the twenty-ninth (SOURCE-CLIENT-1687: one
/// exact value let past the check for secrets by its owner, or stopped again),
/// `list-tree`, the thirtieth (SOURCE-CLIENT-1159: the paths of a tree),
/// `read-lines`, the thirty-first (SOURCE-CLIENT-1155: the lines of a file),
/// `edit-text`, the thirty-second (SOURCE-CLIENT-1160: exact words of a draft, or of
/// a project's file in a change, put in the place of others), `diff`, the
/// thirty-third (SOURCE-CLIENT-1154: what a draft or a change changed), `change`, the
/// thirty-fourth (SOURCE-CLIENT-1139: a change of a project begun), `seal`, the
/// thirty-fifth (SOURCE-CLIENT-1144: a change handed in, for good), `judge`, the
/// thirty-sixth (SOURCE-CLIENT-1145: a word on a change that was handed in), `to-git`,
/// the thirty-seventh (TREE-RECORD-2045: landings put into git, each as one commit),
/// `rm`, the thirty-eighth (SOURCE-CLIENT-1137: files taken out of a project in a change),
/// `land`, the thirty-ninth (SOURCE-CLIENT-1146: a change that was handed in put into its
/// project), and `search-text`, the fortieth (SOURCE-CLIENT-1158: the lines of a project that
/// hold some words).
/// Beneath `change` stand four verbs of two words (SOURCE-CLIENT-1123): `change new`,
/// `change show` (SOURCE-CLIENT-1142), `change mend` (SOURCE-CLIENT-1588) and
/// `change update` (SOURCE-CLIENT-1601). `Change` itself is the first word with none of
/// them behind it, which does nothing but say what they are.
/// A command is
/// what `GRAMMAR`'s rows are keyed by, and what `main` dispatches on, one
/// arm each, which the compiler holds exhaustive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Command {
    Keygen,
    Claim,
    Session,
    Fingerprint,
    Verify,
    Health,
    Bind,
    Enroll,
    Recover,
    Retire,
    Rotate,
    Handoff,
    Accept,
    Merge,
    Share,
    Restore,
    Hint,
    Resolve,
    Deposit,
    Hire,
    Register,
    Review,
    Approve,
    Deny,
    SetPolicy,
    Import,
    Trees,
    Export,
    ToGit,
    Allow,
    ListTree,
    ReadLines,
    SearchText,
    EditText,
    Rm,
    Diff,
    Change,
    ChangeNew,
    ChangeShow,
    ChangeMend,
    ChangeUpdate,
    Seal,
    Judge,
    Land,
}

impl Command {
    /// Returns the verb as a command line spells it.
    pub fn verb(self) -> &'static str {
        match self {
            Command::Keygen => "keygen",
            Command::Claim => "claim",
            Command::Session => "session",
            Command::Fingerprint => "fingerprint",
            Command::Verify => "verify",
            Command::Health => "health",
            Command::Bind => "bind",
            Command::Enroll => "enroll",
            Command::Recover => "recover",
            Command::Retire => "retire",
            Command::Rotate => "rotate",
            Command::Handoff => "handoff",
            Command::Accept => "accept",
            Command::Merge => "merge",
            Command::Share => "share",
            Command::Restore => "restore",
            Command::Hint => "hint",
            Command::Resolve => "resolve",
            Command::Deposit => "deposit",
            Command::Hire => "hire",
            Command::Register => "register",
            Command::Review => "review",
            Command::Approve => "approve",
            Command::Deny => "deny",
            Command::SetPolicy => "set-policy",
            Command::Import => "import",
            Command::Trees => "trees",
            Command::Export => "export",
            Command::ToGit => "to-git",
            Command::Allow => "allow",
            Command::ListTree => "list-tree",
            Command::ReadLines => "read-lines",
            Command::SearchText => "search-text",
            Command::EditText => "edit-text",
            Command::Rm => "rm",
            Command::Diff => "diff",
            Command::Change => "change",
            Command::ChangeNew => "change new",
            Command::ChangeShow => "change show",
            Command::ChangeMend => "change mend",
            Command::ChangeUpdate => "change update",
            Command::Seal => "seal",
            Command::Judge => "judge",
            Command::Land => "land",
        }
    }
}

/// The verb, as every refusal that names the command spells it.
impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.verb())
    }
}

/// One command line: the command, its flags and their values, its switches.
///
/// The command is the verb it opened with, a [`Command`] of the `skep`
/// program or a [`dev::DevCommand`] of `skep-dev`; a flag that repeats
/// keeps every value, in order. The readers below are one spelling for
/// both programs.
#[derive(Debug)]
pub struct Line<C> {
    pub command: C,
    values: HashMap<String, Vec<String>>,
    switches: Vec<String>,
    /// The command's operands, those its row takes that were given, in order.
    operands: Vec<String>,
    /// How many of them stand ahead of `--`, where the line has one.
    ahead: Option<usize>,
    /// Each path that is no text, by the flag or the operand it was given at:
    /// what stands for it above is only its nearest text, for a person.
    paths: HashMap<String, PathBuf>,
}

/// The operand that is a folder's path.
const FOLDER: &str = "<folder>";

/// The operand of `import` behind its first: files that are to come into a change, each by
/// its path. The first of them stands in the folder's place.
const FILES: &str = "<file>...";

/// The operand that is the path of a file in a project, which may be called
/// anything.
const PATH: &str = "<path>";

/// The operand of `search-text`: words that are sought, which may be any.
const WORDS: &str = "<words>";

/// The operand of `rm`: paths of files in a change of their project, in any number.
const PATHS_OF_FILES: &str = "<path>...";

/// The operand that is the path of a file in a change of its project, or a draft's
/// address.
const PATH_OR_DRAFT: &str = "<path|draft>";

/// The operand that is a draft's address, or the path of a file or a folder here.
const DRAFT_OR_PATH: &str = "<draft|path>";

/// What stands behind the name of an operand that is given in any number, none
/// among it, as in `<path>...`: the last of its row.
const MANY: &str = "...";

/// The arguments that may be a path which is no text, at a command whose
/// operand is a folder: a disk like Linux's keeps such names, and a line that
/// this program prints over such a folder has to be one that it reads.
const PATHS: [&str; 4] = [FOLDER, "--dir", "--key", "--proof"];

/// The `skep` command's line: its command, and its flags.
pub type CommandLine = Line<Command>;

/// The flags every command takes, each taking one value.
///
/// They are `client.md` §2.2's "All commands", declared globally there:
/// the four settings and `--label`, a byline and no setting. `--json`, the
/// switch §2.2 declares beside them, is every command's too.
const GLOBAL: [&str; 5] = ["--board", "--dir", "--key", "--principal", "--label"];

/// One command's row: its flags and the rules its forms hold them to.
///
/// The flags are those beyond the program's global ones.
struct Row<C> {
    command: C,
    /// The arguments the command takes with no flag before them, in their
    /// order, each as its refusals and the help name it; empty where it takes
    /// none.
    ///
    /// The first is the thing the command acts on — a request, a file, a tree
    /// — where a person types the verb and then its object; `export` alone
    /// takes a second, the folder the tree is written to. The last may be things of
    /// one kind in any number ([`MANY`]; CLIENT-2212). That one is required, or at
    /// least one, is the command's judgment.
    operands: &'static [&'static str],
    /// The flags that take one value.
    once: &'static [&'static str],
    /// The flags that take a value and repeat, every value kept in order.
    repeated: &'static [&'static str],
    /// The switches beside the program's own.
    switches: &'static [&'static str],
    /// The rules the command's forms hold its row's flags to.
    ///
    /// Each names flags of this row, or a global one (`serve`'s `--own`
    /// apart from `--board`), so no flag reaches a run whose form drops it.
    forms: &'static [Form],
}

/// One rule a form of a command holds its row's flags to.
///
/// It is judged once the whole line is read: a run reads a flag only in
/// the form it belongs to, so a flag outside its form, or beside another
/// form's, would be accepted and dropped (§2.3's exit 2 refuses it
/// instead).
#[derive(Clone, Copy, Debug)]
enum Form {
    /// The flag belongs to the form the second flag opens.
    ///
    /// It is refused without the second.
    Within(&'static str, &'static str),
    /// The two flags belong to two forms of the command: refused together.
    Apart(&'static str, &'static str),
    /// Inside the form the second flag opens, the first names one value.
    OnceWithin(&'static str, &'static str),
    /// The flag is given at most this many times.
    ///
    /// The backup moment exports two anchors a pair, and reads a label and
    /// a destination for each (§4.2): two at a single-pair door, four at a
    /// fresh registration's two pairs (REG-4.103).
    AtMost(&'static str, usize),
    /// Inside the second flag's form, the first is given this often at most.
    ///
    /// A registration whose board carries on generates the node pair
    /// alone, two anchors (REG-4.104).
    AtMostWithin(&'static str, &'static str, usize),
    /// The flag opens a form that takes no operand: refused beside one.
    ///
    /// `approve --auto` answers the whole queue, and names no request.
    NoOperand(&'static str),
    /// The command's operand belongs to the form that the flag opens: without it the line
    /// takes none, and one is refused as any argument is that nothing reads.
    ///
    /// `share --list <account>` names whose list it is, and no other form of it takes an
    /// account by itself (PUB-3069).
    OperandWithin(&'static str),
    /// The flag is another command's, or one of every command's that this
    /// one does not read: its refusal says what does here what a person may
    /// have meant by it.
    ///
    /// `import` is given a revision of git's by `--git`, where the reads of a
    /// state are given a point by `--at` (SOURCE-CLIENT-1227); and a tree's
    /// name by `--name`, `--label` being a byline (SOURCE-CLIENT-1550).
    Instead(&'static str, &'static str),
    /// The flag's value is joined to it by `=` and never stands behind it: its
    /// refusal, where it is bare, says what the value is.
    ///
    /// `import --yes=<digest>` names the statement that it answers, and a bare
    /// `--yes` names none (SOURCE-CLIENT-1294).
    Joined(&'static str, &'static str),
    /// The flag's value may be empty.
    ///
    /// `edit-text --new ''` takes the old words out (SOURCE-CLIENT-1160). No
    /// other flag is given one.
    MayBeEmpty(&'static str),
    /// The two are one option, by its short and its long name: given once, by either.
    ///
    /// `-m` is short for `--message` (SOURCE-CLIENT-1124).
    Same(&'static str, &'static str),
    /// The flag may stand bare, and is a switch then; its value is joined to it by `=`
    /// and never stands behind it.
    ///
    /// `share --yes=<digest>` names the statement that it answers, and `share --revoke`
    /// takes a bare one too, which changes nothing there (SOURCE-CLIENT-1726).
    MayStandBare(&'static str),
}

impl Form {
    /// Returns the refusal `line` meets where it breaks this rule.
    ///
    /// It answers `None` where the line keeps the rule. The flag of a
    /// [`Form::Instead`] is on a line that is read whole only where it is one
    /// of every command's: any other is refused as it is read.
    fn refusal<C: Copy + fmt::Display>(self, line: &Line<C>) -> Option<Usage> {
        let command = line.command;
        let text = match self {
            Form::Within(flag, opener) if line.given(flag) && !line.given(opener) => format!("`{flag}` belongs to `{command} {opener}` and is refused without `{opener}`"),
            Form::Apart(a, b) if line.given(a) && line.given(b) => format!("`{a}` and `{b}` belong to two forms of `{command}`: give one"),
            Form::Same(short, long) if line.given(short) && line.given(long) => format!("`{short}` and `{long}` are one option of `{command}`: give it once"),
            Form::OnceWithin(flag, opener) if line.values(flag).len() > 1 && line.given(opener) => format!("`{flag}` is given at most once at `{command} {opener}`"),
            Form::AtMost(flag, most) if line.values(flag).len() > most => format!("`{flag}` is given at most {most} times at `{command}`"),
            Form::AtMostWithin(flag, opener, most) if line.values(flag).len() > most && line.given(opener) => {
                format!("`{flag}` is given at most {most} times at `{command} {opener}`")
            }
            Form::NoOperand(flag) if line.given(flag) && !line.operands.is_empty() => {
                format!("`{flag}` and `{}` belong to two forms of `{command}`: give one", line.operand().unwrap_or_default())
            }
            Form::OperandWithin(opener) if !line.given(opener) && !line.operands.is_empty() => format!("unknown argument `{}`", line.operand().unwrap_or_default()),
            Form::Instead(flag, words) if line.given(flag) => format!("`{flag}` is not read by `{command}`: {words}"),
            // A bare one is refused as it is read, and an empty one taken so.
            _ => return None,
        };
        Some(Usage(text))
    }
}

/// What says which state a read is of, where a commit was given.
const NO_COMMIT: &str = "`--at <state>` names a state, by its address or by a position of the board";

/// What the value of a `--yes` is.
pub const GIVEN_WITH_IT: &str = "it names the statement that it answers, as `--yes=<digest>`, by the digest that is given with it";

/// What a label is, where nothing takes one.
const NO_LABEL: &str = "a label is a key's byline, and nothing here is given one";

/// The grammar: the forty commands, and the four verbs of two words beneath
/// `change`, each with its flags and its forms.
///
/// The commands are `client.md` §2.1's in set, `merge`, `share`, `restore`,
/// `hint`, `resolve`, `deposit`, `hire`, `register`, `review`, `approve`,
/// `deny`, `set-policy`, `import`, `trees`, `export`, `allow`, `list-tree`,
/// `read-lines`, `edit-text`, `diff`, `change`, `seal`, `judge`, `to-git`, `rm`, `land` and `search-text`, each with the flags
/// §2.2 gives it and its page of the help documents, and the rules its forms hold them to —
/// the forms the record's synopses draw: `keygen --anchors` (§2.2), `claim`'s
/// notebook walk or `--hosted` (§4.5), `enroll`'s walk or `--reply`,
/// `recover`'s device arm or `--anchor-lost` (§4a.6), `handoff --payload`
/// (§4c.2), `accept`'s pair, its decline (`--no-anchors`) or `--reprint`
/// (§4c.1), whose synopsis requires the `--account` it reads nowhere, `merge`'s
/// three sides, two apart (`--alternative`, `--draft` with `--base` inside it,
/// `--fork`), its three landings apart (`--publish`, `--into`, `--new`) and its
/// two take-backs (`--undo`, `--withdraw`), each apart from the other and from
/// every side, `--doc`, `--base`, `--head` and the landings, with
/// `--withdrawal` inside `--undo` (skep #870), the merge record's §6 synopsis,
/// and `share`'s four forms apart — a share (`--doc` or `--whole-account`, two
/// apart, with `--to` or `--privash`, two apart), `--revoke` and `--list`, each
/// apart from every flag of the others, and its operand, the account whose list `--list`
/// gives. `--payload` takes a value where it
/// names a file or `-`, and is a switch at `keygen` and `fingerprint`, where it
/// prints. `--yes` names by its digest the statement that it answers, at each
/// command whose act waits for a yes to one (SOURCE-CLIENT-1291), and stands
/// bare at `share --revoke` alone; a retirement's confirmation is a typed answer at
/// the terminal, never a flag (AUTH-5.46). `restore`'s row is its operand, the
/// draft, `--at`, the position it is put back to, and
/// `--as-of`, the one its caller read it at (SOURCE-CLIENT-1164,
/// SOURCE-CLIENT-1225), each once; `hint`'s is `--also`, which repeats, each
/// value a further origin of the registry in the order given, and `--fork`,
/// once, in the one form the command has;
/// `resolve`'s is `--address`, the cross-board address, and `--root-hint`, the
/// registry's root-hint line, a setting (`Line::root_hint`), each once, in the
/// one form the command has; `deposit`'s is `--account`, the node account,
/// once, as `bind` takes it, and `--origin`, which repeats, each value an
/// origin of the board in the order a reader tries them, in the one form the
/// command has; `hire`'s is `--payload`, the agent's key record, a file or `-`
/// as `enroll` takes it, and `--replaces`, the agent's account a re-hire
/// replaces, each once, with its two arms apart — the custody pair, the
/// default, with the backup moment's `--anchor-out` and `--paper` as `claim`
/// and `accept` take them, or its decline, `--anchorless` (AUTH-5.58 step 3);
/// `register`'s is `--door`, the door identifier, once, and `--existing-board`,
/// the switch that makes the request the board-carries-on row's, with the
/// backup moment's `--anchor-label`, `--anchor-out` and `--paper` as `keygen
/// --anchors` takes them — four of each at most, the org root pair's a and b
/// and then the node pair's, and two inside `--existing-board`, the node pair's
/// alone (REG-4.103, REG-4.104); `review`'s row is empty, the command taking
/// the settings alone; `approve`'s is its operand, the request by its link's
/// address, or `--auto`, the unattended hand, which answers the whole queue and
/// takes no operand — two forms apart; `deny`'s is its operand, the request,
/// and `--clause`, the ground's position, once; and `set-policy`'s is its
/// operand, the policy's file; `import`'s are its operand, the folder, or in its place
/// files in any number with the change that they come into, `--change`; `--git`,
/// the revision whose commit comes in, once, `--exclude` and `--per-byte`,
/// which repeat, each pattern and each path in the order given, `--published`
/// and `--private`, two apart, `--dry-run`, whose short form is `-n`, `--name`,
/// the tree's label, once, and the two ways out of an import that stopped,
/// apart: `--continue`, which goes by the options it was started with, and
/// `--abandon`, which takes none of them and, inside it, `--tree`, an address
/// in the place of the folder; `trees`' is its operand, the account; `export`'s
/// is its two operands, the tree and the folder, and `--at` and `--commit`,
/// once each and apart: which state is written; `to-git`'s is its operand, the project or a
/// landing of it, `--branch`, once, and `--dry-run`, whose short form is `-n`; `list-tree`'s is its operand,
/// the project, and `--at`; and `read-lines`' is its operand, the path or an
/// address, and `--tree`, `--at` and `--lines`, once each, with `--change`, apart from
/// `--at`; `search-text`'s is its operand, the words, and the same but for `--lines`; `edit-text`'s is its operand, a path or a draft, and
/// `--old` with `--new`, whose value alone of all may be empty, apart from
/// `--edits`, with `--tree` and `--change`; `rm`'s are its operands, paths in any number, with
/// `--tree` and `--change`; `diff`'s is its operand, a path or a draft,
/// and `--since`, `--tree` and `--change`; `change new`'s is `-m`, the title, `--tree`, `--for`,
/// `--yes` and `--hidden`; `change show`'s is its operand, the seal; `change mend`'s is
/// `--change` and `--tree`, with `--keep` or `--anew`, and `--as-of`; `change update`'s is
/// `--change` and `--tree`; and `change`'s, of the first word alone, is what has to stand
/// behind it, with every option of the four, so that such a line is told that its verb is
/// lacking, and not that an option of that verb is unknown; and `seal`'s is `-m`, the summary, `--tree`, `--change`, and `--yes`
/// apart from `--dry-run`, whose short form is `-n`; `land`'s is its operand, the seal, with
/// `--dry-run`. `-m` is short for `--message` at both. An operand is the one argument
/// a command takes with no flag before it: the thing its verb acts on, read
/// where a row names one and refused a second. That a side and `--doc` are
/// required at `merge`, a reader at `share`, the draft and `--at` at `restore`, the board
/// at `hint`, the address and the root hint at `resolve`, the account and an
/// origin at `deposit`, the payload at `hire`, the door at `register`, a
/// request or `--auto` at `approve`, the request and the clause at `deny`, the
/// file at `set-policy`, and the folder at an `import` that makes a tree, is
/// the command's judgment, as `retire` judges its `--fingerprint`: no form says
/// "one of".
const GRAMMAR: [Row<Command>; 44] = [
    Row {
        command: Command::Keygen,
        operands: &[],
        once: &[],
        repeated: &["--anchor-label", "--anchor-out"],
        switches: &["--payload", "--anchors", "--paper"],
        forms: &[
            Form::Within("--anchor-label", "--anchors"),
            Form::Within("--anchor-out", "--anchors"),
            Form::Within("--paper", "--anchors"),
            Form::AtMost("--anchor-label", 2),
            Form::AtMost("--anchor-out", 2),
        ],
    },
    Row {
        command: Command::Claim,
        operands: &[],
        once: &["--name", "--hosted"],
        repeated: &["--anchor-out"],
        switches: &["--paper"],
        forms: &[Form::Apart("--hosted", "--name"), Form::Apart("--hosted", "--anchor-out"), Form::Apart("--hosted", "--paper"), Form::AtMost("--anchor-out", 2)],
    },
    Row { command: Command::Session, operands: &[], once: &["--close"], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Fingerprint, operands: &[], once: &["--select"], repeated: &[], switches: &["--payload"], forms: &[] },
    Row { command: Command::Verify, operands: &[], once: &["--payload"], repeated: &["--anchor"], switches: &[], forms: &[] },
    Row { command: Command::Health, operands: &[], once: &[], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Bind, operands: &[], once: &["--account", "--payload"], repeated: &["--anchor"], switches: &[], forms: &[] },
    Row { command: Command::Enroll, operands: &[], once: &["--payload", "--reply"], repeated: &[], switches: &[], forms: &[Form::Apart("--reply", "--payload")] },
    Row {
        command: Command::Recover,
        operands: &[],
        once: &["--anchor"],
        repeated: &["--lost", "--anchor-out"],
        switches: &["--stolen", "--anchor-lost", "--paper"],
        forms: &[
            Form::Within("--anchor-out", "--anchor-lost"),
            Form::Within("--paper", "--anchor-lost"),
            Form::Apart("--anchor-lost", "--stolen"),
            Form::OnceWithin("--lost", "--anchor-lost"),
            Form::AtMost("--anchor-out", 2),
        ],
    },
    Row { command: Command::Retire, operands: &[], once: &["--fingerprint"], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Rotate, operands: &[], once: &["--payload"], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Handoff, operands: &[], once: &["--account", "--payload", "--anchor"], repeated: &[], switches: &[], forms: &[Form::Within("--anchor", "--payload")] },
    Row {
        command: Command::Accept,
        operands: &[],
        once: &["--account"],
        repeated: &["--anchor-out", "--anchor"],
        switches: &["--paper", "--no-anchors", "--reprint"],
        forms: &[
            Form::Within("--anchor", "--reprint"),
            Form::Apart("--reprint", "--anchor-out"),
            Form::Apart("--reprint", "--paper"),
            Form::Apart("--reprint", "--no-anchors"),
            Form::Apart("--no-anchors", "--anchor-out"),
            Form::Apart("--no-anchors", "--paper"),
            Form::AtMost("--anchor-out", 2),
        ],
    },
    Row {
        command: Command::Merge,
        operands: &[],
        once: &["--doc", "--alternative", "--draft", "--base", "--fork", "--head", "--kind", "--journal", "--into", "--retries", "--as-of", "--undo", "--withdraw", "--withdrawal", "--yes"],
        repeated: &["--resolve", "--window", "--leave-out", "--keep-private"],
        switches: &["--publish", "--new", "--no-dedup", "--retype"],
        forms: &[
            Form::Apart("--alternative", "--draft"),
            Form::Apart("--alternative", "--fork"),
            Form::Apart("--draft", "--fork"),
            Form::Within("--base", "--draft"),
            Form::Apart("--publish", "--into"),
            Form::Apart("--publish", "--new"),
            Form::Apart("--into", "--new"),
            // The report that the choices of a line were read from.
            Form::Within("--as-of", "--resolve"),
            // The yes is to what a publication would make public, and to nothing else.
            Form::Joined("--yes", GIVEN_WITH_IT),
            Form::Within("--yes", "--publish"),
            // The window parts' answers are the shot's alone.
            Form::Within("--window", "--publish"),
            Form::Within("--leave-out", "--publish"),
            Form::Within("--keep-private", "--publish"),
            // The two take-backs: each apart from the composition's flags,
            // its landings and the other.
            Form::Apart("--undo", "--withdraw"),
            // A withdrawal's undo names the withdrawal it takes back.
            Form::Within("--withdrawal", "--undo"),
            Form::Apart("--undo", "--doc"),
            Form::Apart("--undo", "--alternative"),
            Form::Apart("--undo", "--draft"),
            Form::Apart("--undo", "--fork"),
            Form::Apart("--undo", "--base"),
            Form::Apart("--undo", "--head"),
            Form::Apart("--undo", "--into"),
            Form::Apart("--undo", "--publish"),
            Form::Apart("--undo", "--new"),
            Form::Apart("--withdraw", "--doc"),
            Form::Apart("--withdraw", "--alternative"),
            Form::Apart("--withdraw", "--draft"),
            Form::Apart("--withdraw", "--fork"),
            Form::Apart("--withdraw", "--base"),
            Form::Apart("--withdraw", "--head"),
            Form::Apart("--withdraw", "--into"),
            Form::Apart("--withdraw", "--publish"),
            Form::Apart("--withdraw", "--new"),
        ],
    },
    Row {
        command: Command::Share,
        operands: &["<account>"],
        once: &["--doc", "--to", "--revoke", "--yes"],
        repeated: &[],
        switches: &["--whole-account", "--privash", "--list"],
        forms: &[
            // An account by itself is whose list it is.
            Form::OperandWithin("--list"),
            // A revoke takes it in either form, and goes by neither.
            Form::MayStandBare("--yes"),
            Form::Apart("--doc", "--whole-account"),
            Form::Apart("--to", "--privash"),
            Form::Apart("--doc", "--revoke"),
            Form::Apart("--whole-account", "--revoke"),
            Form::Apart("--to", "--revoke"),
            Form::Apart("--privash", "--revoke"),
            Form::Apart("--doc", "--list"),
            Form::Apart("--whole-account", "--list"),
            Form::Apart("--to", "--list"),
            Form::Apart("--privash", "--list"),
            Form::Apart("--revoke", "--list"),
            Form::Apart("--yes", "--list"),
        ],
    },
    Row { command: Command::Restore, operands: &["<draft>"], once: &["--at", "--as-of"], repeated: &[], switches: &[], forms: &[Form::Instead("--draft", "the draft is typed as the first argument")] },
    Row { command: Command::Hint, operands: &[], once: &["--fork"], repeated: &["--also"], switches: &[], forms: &[] },
    Row { command: Command::Resolve, operands: &[], once: &["--address", "--root-hint"], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Deposit, operands: &[], once: &["--account"], repeated: &["--origin"], switches: &[], forms: &[] },
    Row {
        command: Command::Hire,
        operands: &[],
        once: &["--payload", "--replaces"],
        repeated: &["--anchor-out"],
        switches: &["--anchorless", "--paper"],
        forms: &[Form::Apart("--anchorless", "--anchor-out"), Form::Apart("--anchorless", "--paper"), Form::AtMost("--anchor-out", 2)],
    },
    Row {
        command: Command::Register,
        operands: &[],
        once: &["--door"],
        repeated: &["--anchor-label", "--anchor-out"],
        switches: &["--existing-board", "--paper"],
        forms: &[
            Form::AtMostWithin("--anchor-label", "--existing-board", 2),
            Form::AtMostWithin("--anchor-out", "--existing-board", 2),
            Form::AtMost("--anchor-label", 4),
            Form::AtMost("--anchor-out", 4),
        ],
    },
    Row { command: Command::Review, operands: &[], once: &[], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::Approve, operands: &["<request>"], once: &[], repeated: &[], switches: &["--auto"], forms: &[Form::NoOperand("--auto")] },
    Row { command: Command::Deny, operands: &["<request>"], once: &["--clause"], repeated: &[], switches: &[], forms: &[] },
    Row { command: Command::SetPolicy, operands: &["<file>"], once: &[], repeated: &[], switches: &[], forms: &[] },
    Row {
        command: Command::Import,
        operands: &[FOLDER, FILES],
        once: &["--git", "--name", "--tree", "--ref", "--yes", "--proof", "--change"],
        repeated: &["--exclude", "--per-byte"],
        switches: &["--published", "--private", "--allow-dirty", "--dry-run", "-n", "--continue", "--abandon"],
        forms: &[
            // Files come into a change that is open; each of these makes a tree, or ends one.
            Form::Apart("--change", "--published"),
            Form::Apart("--change", "--private"),
            Form::Apart("--change", "--git"),
            Form::Apart("--change", "--continue"),
            Form::Apart("--change", "--abandon"),
            Form::Apart("--published", "--private"),
            Form::Apart("--continue", "--abandon"),
            Form::Apart("--continue", "--dry-run"),
            Form::Apart("--continue", "-n"),
            // What is given up is a tree, whatever it was made under.
            Form::Apart("--abandon", "--published"),
            Form::Apart("--abandon", "--private"),
            Form::Apart("--abandon", "--dry-run"),
            Form::Apart("--abandon", "-n"),
            Form::Apart("--abandon", "--exclude"),
            Form::Apart("--abandon", "--per-byte"),
            Form::Apart("--abandon", "--name"),
            // An address stands in the place of a source.
            Form::Within("--tree", "--abandon"),
            Form::Apart("--tree", "--git"),
            Form::NoOperand("--tree"),
            Form::Joined("--yes", "it names the statement that it answers, as `--yes=<digest>`, by the digest that the plan gives"),
            // A look follows no branch and is proven nowhere; and a plan alone is given
            // no yes.
            Form::Apart("--yes", "--dry-run"),
            Form::Apart("--yes", "-n"),
            Form::Apart("--ref", "--private"),
            Form::Apart("--ref", "--abandon"),
            Form::Within("--ref", "--git"),
            // A commit is as it is, a look takes a folder as it stands anyway, and what a
            // continue was begun with its record says.
            Form::Apart("--allow-dirty", "--git"),
            Form::Apart("--allow-dirty", "--private"),
            Form::Apart("--allow-dirty", "--continue"),
            Form::Apart("--allow-dirty", "--abandon"),
            Form::Within("--allow-dirty", "--published"),
            Form::Apart("--proof", "--private"),
            Form::Apart("--proof", "--abandon"),
            Form::Instead("--at", "`--git <revision>` brings in a commit"),
            Form::Instead("--label", "a label is a key's byline, and `--name <words>` names the tree"),
        ],
    },
    Row { command: Command::Trees, operands: &["<account>"], once: &[], repeated: &[], switches: &[], forms: &[Form::Instead("--account", "the account is typed as the first argument")] },
    Row {
        command: Command::Export,
        operands: &["<tree>", "<folder>"],
        once: &["--at", "--commit", "--change", "--seal"],
        repeated: &[],
        switches: &[],
        forms: &[
            Form::Apart("--at", "--commit"),
            Form::Apart("--change", "--at"),
            Form::Apart("--change", "--commit"),
            Form::Apart("--seal", "--at"),
            Form::Apart("--seal", "--commit"),
            Form::Apart("--seal", "--change"),
            Form::Instead("--git", "`--commit <id>` names a state by the commit it came from"),
            Form::Instead("--tree", "the tree is typed as the first argument"),
            Form::Instead("--label", "a label is a key's byline, and the folder's name is typed as the second argument"),
        ],
    },
    Row {
        command: Command::ToGit,
        operands: &["<tree|landing>"],
        once: &["--branch"],
        repeated: &[],
        switches: &["--dry-run", "-n"],
        forms: &[
            Form::Instead("--tree", "the project, or one landing of it, is typed as the first argument"),
            Form::Instead("--at", "a landing is typed as the first argument, by the address of the state that it made"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    Row {
        command: Command::ListTree,
        operands: &["<tree>"],
        once: &["--at"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Instead("--tree", "the project is typed as the first argument"), Form::Instead("--commit", NO_COMMIT), Form::Instead("--git", NO_COMMIT), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::ReadLines,
        operands: &[PATH],
        once: &["--tree", "--at", "--lines", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Apart("--at", "--change"), Form::Instead("--commit", NO_COMMIT), Form::Instead("--git", NO_COMMIT), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::SearchText,
        operands: &[WORDS],
        once: &["--tree", "--at", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Apart("--at", "--change"), Form::Instead("--commit", NO_COMMIT), Form::Instead("--git", NO_COMMIT), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::EditText,
        operands: &[PATH_OR_DRAFT],
        once: &["--old", "--new", "--edits", "--tree", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Apart("--edits", "--old"), Form::Apart("--edits", "--new"), Form::MayBeEmpty("--new"), Form::Instead("--draft", "the draft is typed as the first argument"), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::Rm,
        operands: &[PATHS_OF_FILES],
        once: &["--change", "--tree"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Instead("--at", "a file is taken out in a change, over the state that the change is over"), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::Diff,
        operands: &[PATH_OR_DRAFT],
        once: &["--since", "--tree", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Instead("--draft", "the draft is typed as the first argument"), Form::Instead("--at", "`--since <address>` names what the draft is compared with"), Form::Instead("--label", NO_LABEL)],
    },
    // No line of it is run: the verb is lacking, or is none (`commands::change`).
    Row {
        command: Command::Change,
        operands: &["<new|show|mend|update>"],
        once: &["-m", "--message", "--tree", "--for", "--yes", "--change", "--keep", "--anew", "--as-of"],
        repeated: &[],
        switches: &["--hidden"],
        forms: &[
            Form::Joined("--yes", GIVEN_WITH_IT),
            Form::Instead("--at", "a change is begun over the project's current state and moved to it"),
            Form::Instead("--name", "the title is given by `-m <title>`, as it is begun"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    // `--for` is taken so that the refusal can say that it is not built.
    Row {
        command: Command::ChangeNew,
        operands: &[],
        once: &["-m", "--message", "--tree", "--for", "--yes"],
        repeated: &[],
        switches: &["--hidden"],
        forms: &[
            Form::Joined("--yes", GIVEN_WITH_IT),
            Form::Same("-m", "--message"),
            Form::Instead("--change", "`--change` names a change that stands already, and this begins another"),
            Form::Instead("--at", "a change is begun over the project's current state"),
            Form::Instead("--name", "the title is given by `-m <title>`"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    Row {
        command: Command::ChangeShow,
        operands: &["<seal>"],
        once: &[],
        repeated: &[],
        switches: &[],
        forms: &[
            Form::Instead("-m", "`-m` belongs to another act on a change, and a seal has its title and its summary"),
            Form::Instead("--message", "`--message` belongs to another act on a change, and a seal has its title and its summary"),
            Form::Instead("--change", "a seal says itself which change it is of"),
            Form::Instead("--tree", "a seal says itself which project it is of"),
            Form::Instead("--at", "a seal says itself which state it is over"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    Row {
        command: Command::ChangeMend,
        operands: &[],
        once: &["--change", "--tree", "--keep", "--anew", "--as-of"],
        repeated: &[],
        switches: &[],
        forms: &[
            Form::Apart("--keep", "--anew"),
            Form::Instead("--at", "`change mend` is told by `--as-of` when you were shown a file"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    Row {
        command: Command::ChangeUpdate,
        operands: &[],
        once: &["--change", "--tree"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Instead("--at", "a change is moved to the project's current state"), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::Seal,
        operands: &[],
        once: &["-m", "--message", "--tree", "--change", "--yes"],
        repeated: &[],
        switches: &["--dry-run", "-n"],
        forms: &[
            Form::Same("-m", "--message"),
            Form::Joined("--yes", GIVEN_WITH_IT),
            // It hands nothing in, and asks for no yes.
            Form::Apart("--yes", "--dry-run"),
            Form::Apart("--yes", "-n"),
            Form::Instead("--at", "a change is sealed over the state that it was begun over"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    // How many of the three words stand on the line its command counts: exactly one.
    Row {
        command: Command::Judge,
        operands: &["<seal>"],
        once: &["-m", "--message", "--yes"],
        repeated: &["--read"],
        switches: &["--accept", "--decline", "--ask"],
        forms: &[
            Form::Same("-m", "--message"),
            Form::Joined("--yes", "it names the statement that it answers, as `--yes=<digest>`, by the digest that is given with that; what you looked at is named by `--read=<digest>`"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    // A landing asks for no yes (CHANGE-SETS-1322).
    Row {
        command: Command::Land,
        operands: &["<seal>"],
        once: &[],
        repeated: &[],
        switches: &["--dry-run", "-n"],
        forms: &[
            Form::Instead("--yes", "a landing asks for no yes: the words had theirs as the change was handed in, and as it was judged"),
            Form::Instead("-m", "the seal has its title and its summary, and the record of a landing leads to it"),
            Form::Instead("--message", "the seal has its title and its summary, and the record of a landing leads to it"),
            Form::Instead("--change", "a landing is of a seal, which `skep seal` gave its address"),
            Form::Instead("--tree", "a seal says itself which project it is of"),
            Form::Instead("--at", "a change lands over the state that it was made over"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    // No `--yes`: it would be a word an agent gives itself (SOURCE-CLIENT-1689).
    Row {
        command: Command::Allow,
        operands: &[DRAFT_OR_PATH],
        once: &["--git", "--lines", "--dead-since"],
        repeated: &[],
        switches: &["--undo"],
        forms: &[Form::Apart("--undo", "--dead-since")],
    },
];

/// One program's grammar: its name, its rows, its global flags and switches.
///
/// The name is the one its version line opens with; the global flags are
/// those every command takes with one value — the settings among them —
/// and the switches those every command takes.
struct Grammar<C: 'static> {
    program: &'static str,
    rows: &'static [Row<C>],
    global: &'static [&'static str],
    every: &'static [&'static str],
    /// The help of one of its commands; `None` where the program has one help for all
    /// of them.
    help_of: Option<fn(C) -> String>,
    /// What `help` says of a word that is none of its commands.
    help_of_a_word: fn(&str) -> Result<String, Usage>,
    /// The refusal of a line whose first word is none of its commands, by that word
    /// and what stands behind it.
    unknown: fn(&str, Vec<OsString>) -> Usage,
}

impl<C> Grammar<C> {
    /// Returns whether `text` is a flag one of the grammar's rows names.
    fn rows_name(&self, text: &str) -> bool {
        self.rows.iter().any(|row| row.takes(text))
    }

    /// Returns whether `text` is one of the grammar's flags.
    ///
    /// A flag is a row's, every command's, or `--help`, `-h` and
    /// `--version`, which the grammar answers as the first argument or as a
    /// flag.
    fn names_flag(&self, text: &str) -> bool {
        ["--help", "-h", "--version"].contains(&text)
            || self.global.contains(&text)
            || self.every.contains(&text)
            || self.rows_name(text)
    }
}

impl<C: fmt::Display> Grammar<C> {
    /// Returns the row of `verb`, of one word or two.
    fn row(&self, verb: &str) -> Option<&'static Row<C>> {
        self.rows.iter().find(|row| row.command.to_string() == verb)
    }

    /// Returns the row of a line that opens with `first`, whose other arguments are
    /// `behind`: of its verb of two words, whose second is then taken out of `behind`,
    /// where the line has one, and else of `first`.
    fn opened(&self, first: &str, behind: &mut Vec<OsString>) -> Option<&'static Row<C>> {
        let row = self.row(first).filter(|_| !first.contains(' '))?;
        let Some((at, of_two)) = self.beneath(row, behind) else { return Some(row) };
        behind.remove(at);
        Some(of_two)
    }

    /// Returns where in `behind` the second word of a verb stands whose first word is
    /// `row`'s, and the row of the two; `None` where the first word with none behind it is
    /// not one of these.
    ///
    /// Options may stand between the two, as in `change --json new`. Each is passed over as
    /// `row` takes it, with its value; one that `row` does not take, or that asks for the
    /// help or the version, is that row's to answer.
    fn beneath(&self, row: &Row<C>, behind: &[OsString]) -> Option<(usize, &'static Row<C>)> {
        let mut at = 0;
        loop {
            let word = behind.get(at)?;
            if !word.as_encoded_bytes().starts_with(b"-") {
                return Some((at, self.row(&format!("{} {}", row.command, word.to_str()?))?));
            }
            let (flag, joined) = split_at_the_sign(word.clone(), row.once);
            let flag = flag.to_str()?;
            let is_bare = joined.is_none();
            if row.once.contains(&flag) || row.repeated.contains(&flag) || self.global.contains(&flag) {
                if is_bare && row.forms.iter().any(|form| matches!(*form, Form::Joined(of, _) if of == flag)) {
                    return None;
                }
                at += usize::from(is_bare);
            } else if !(row.switches.contains(&flag) || self.every.contains(&flag)) {
                return None;
            }
            at += 1;
        }
    }

    /// Returns whether verbs of two words stand beneath `row`'s, whose second word is then
    /// no thing that it takes.
    fn has_verbs_beneath(&self, row: &Row<C>) -> bool {
        let first = format!("{} ", row.command);
        self.rows.iter().any(|other| other.command.to_string().starts_with(&first))
    }

    /// Returns the verbs that take `flag` beneath the first word of `row`'s own, each as it
    /// is typed; `None` where `row`'s has one word, or where none of them takes it.
    fn neighbours_with(&self, row: &Row<C>, flag: &str) -> Option<String> {
        let own = row.command.to_string();
        let (first, _) = own.split_once(' ')?;
        let verbs = self.rows.iter().filter(|other| other.takes(flag)).map(|other| other.command.to_string());
        let verbs: Vec<String> = verbs.filter(|verb| verb.split_once(' ').is_some_and(|(of, _)| of == first)).map(|verb| format!("`{} {verb}`", self.program)).collect();
        (!verbs.is_empty()).then(|| verbs.join(" and "))
    }
}

impl<C> Row<C> {
    /// Returns whether `flag` is one of the row's own.
    fn takes(&self, flag: &str) -> bool {
        self.once.contains(&flag) || self.repeated.contains(&flag) || self.switches.contains(&flag)
    }

    /// Returns the name of the operand that comes next behind `given` ones, where the
    /// command takes one more.
    fn next_operand(&self, given: usize) -> Option<&'static str> {
        self.operands.get(given).or_else(|| self.operands.last().filter(|name| name.ends_with(MANY))).copied()
    }
}

impl<C: fmt::Display> Row<C> {
    /// Returns the refusal of `arg`, an operand past the `given` ones that the command
    /// takes.
    fn one_too_many(&self, given: &[String], arg: &str) -> Usage {
        let (command, is_of_two) = (&self.command, self.command.to_string().contains(' '));
        Usage(match (self.operands, given) {
            ([], _) if is_of_two => format!("`skep {command}` takes nothing behind it but its flags: `{}` is one too many", repeated(arg)),
            ([], _) => format!("unknown argument `{arg}`"),
            ([name], [first]) if is_of_two => format!("`skep {command}` takes one {name}: `{}` is given, and `{}` is one too many", repeated(first), repeated(arg)),
            ([WORDS], [first]) => format!("`{command}` takes one {WORDS}: `{}` is given, and `{}` is a second. Words with a space between them are typed in quotes, as one, and behind `--` stands nothing but the words", echoed(self.operands, first), echoed(self.operands, arg)),
            ([name], [first]) => format!("`{command}` takes one {name}: `{}` is given, and `{}` is a second", echoed(self.operands, first), echoed(self.operands, arg)),
            _ => format!("`{command}` takes {} and no more: `{arg}` is one too many", self.operands.join(" and ")),
        })
    }
}

/// The `skep` command's grammar.
///
/// It holds [`GRAMMAR`]'s rows, [`GLOBAL`]'s flags and `--json`.
const SKEP: Grammar<Command> =
    Grammar { program: "skep", rows: &GRAMMAR, global: &GLOBAL, every: &["--json"], help_of: Some(help::of), help_of_a_word, unknown };

/// Returns what `skep help` prints: every command by one line, and the usual path.
pub fn list() -> String {
    help::list()
}

/// Returns the help of `command`, as `skep help` prints it.
#[cfg(test)]
pub fn help_of(command: Command) -> String {
    help::of(command)
}

/// Returns what stands beneath a line that names `command` and is refused: the opening
/// of its help, and where the rest is (SOURCE-CLIENT-1213, CLIENT-2979).
pub fn usage_of(command: Command) -> String {
    format!("{}\n`skep help {command}` gives its options and all else.", help::opening(command))
}

/// Returns `word` as a refusal repeats it: on one line, whatever it holds.
fn repeated(word: &str) -> String {
    let word = clipped(word);
    if word.contains(char::is_control) { shell_word(word) } else { word.to_string() }
}

/// Returns the help of a word that is no command of `skep`'s: what stands for it where
/// it is git's, and all of git's words at `git` (SOURCE-CLIENT-1210, SOURCE-CLIENT-1220).
///
/// # Errors
///
/// Any other word, with the command that is spelled nearest.
fn help_of_a_word(word: &str) -> Result<String, Usage> {
    if word == "git" {
        return Ok(help::git());
    }
    help::of_gits(word).ok_or_else(|| {
        let near = help::nearest(word, GRAMMAR.iter().map(|row| row.command.verb())).map_or_else(String::new, |near| format!(" Did you mean `skep help {near}`?"));
        Usage(format!("no help stands for `{}`: it is no command.{near} `skep help` lists them", repeated(word)))
    })
}

/// Returns the refusal of a line of `skep` that opens with `first`, which is no command:
/// one sentence that says what was most likely meant (CLIENT-2210, SOURCE-CLIENT-1175).
/// Nothing that it guesses is run.
fn unknown(first: &str, behind: Vec<OsString>) -> Usage {
    if first.starts_with('-') {
        return Usage(comes_first(first, &behind));
    }
    if let Some(gits) = help::of_gits(first) {
        return Usage(gits.trim_end_matches('.').to_string());
    }
    let near = help::nearest(first, GRAMMAR.iter().map(|row| row.command.verb()).chain(["help"])).map_or_else(String::new, |near| format!(" Did you mean `skep {near}`?"));
    Usage(format!("unknown command `{}`.{near} `skep help` lists them", repeated(first)))
}

/// Returns what is said of a line whose options stand ahead of its command: the line as
/// it is typed, where a command stands on it.
fn comes_first(first: &str, behind: &[OsString]) -> String {
    let words: Option<Vec<&str>> = std::iter::once(Some(first)).chain(behind.iter().map(|word| word.to_str())).collect();
    let words = words.unwrap_or_default();
    // The value of an option is no command.
    let at = (1..words.len()).find(|at| command_of(words[*at]).is_some() && !GLOBAL.contains(&words[*at - 1]));
    let known = SKEP.names_flag(first.split('=').next().unwrap_or(first));
    match at {
        Some(at) if known => {
            let moved: Vec<String> = std::iter::once(words[at]).chain(words[..at].iter().copied()).chain(words[at + 1..].iter().copied()).map(shell_word).collect();
            format!("the command comes first, and then its options: `skep {}`", moved.join(" "))
        }
        _ if known => format!("the command comes first, and then `{}`: `skep <command> {} ...`. `skep help` lists the commands", repeated(first), repeated(first)),
        _ => format!("unknown command `{}`. The command comes first, and then its options: `skep help` lists the commands", repeated(first)),
    }
}

/// Returns the command that `verb`, one word, names.
fn command_of(verb: &str) -> Option<Command> {
    SKEP.opened(verb, &mut Vec::new()).map(|row| row.command)
}

/// Returns the command that the line `argv` names, behind the program's name, whether the
/// rest of it reads or not.
pub fn command_at(argv: impl IntoIterator<Item = OsString>) -> Option<Command> {
    let mut argv = argv.into_iter();
    let first = argv.next()?;
    SKEP.opened(first.to_str()?, &mut argv.collect()).map(|row| row.command)
}

/// Parses the `skep` command line after the program's name.
///
/// The line is as the platform carries it, read by [`parse_under`] under
/// the command's own grammar.
///
/// # Errors
///
/// Returns the [`Usage`] refusal `parse_under` meets.
pub fn parse(argv: impl IntoIterator<Item = OsString>) -> Result<Parsed, Usage> {
    parse_under(&SKEP, argv)
}

/// Parses a command line after the program's name under `grammar`.
///
/// The line is as the platform carries it: each argument is taken as UTF-8
/// text, or refused naming it, but for the paths of [`PATHS`] at a command
/// that takes a folder.
///
/// A flag that takes a value takes it as the next argument or joined to it by a
/// `=`, as `--board=<origin>`: what stands after the first `=` is the value, whole,
/// so one that opens as a flag does can be given so.
///
/// Behind `--` each argument is an operand, whatever it opens with (CLIENT-2212). Where
/// the command takes a path there it is one: what would else be taken for an address, as
/// `3.14`, or for a flag stands on the line with `./` ahead of it, as a person types it
/// without the `--` ([`as_a_path`]). Where the command takes no operand, or nothing stands
/// behind it, `--` is refused: it is then what an unset variable of a wrapper's leaves.
///
/// # Errors
///
/// Returns a [`Usage`] refusal. The line is judged in two passes, and where
/// several refusals hold the first met speaks:
///
/// 1. Each argument as it is read, against its command's row — a flag's
///    value among it, refused where it is missing, empty or is itself one
///    of the grammar's flags, `-` standing; any argument refused where it
///    is not UTF-8 text, names no command or an unknown one, gives a
///    second value to a flag that takes one, or is a flag of another
///    command's or of no row.
/// 2. Then, the line read whole, the rules of the row's forms, in the
///    row's order.
fn parse_under<C: Copy + fmt::Display>(
    grammar: &Grammar<C>,
    argv: impl IntoIterator<Item = OsString>,
) -> Result<Parsed<C>, Usage> {
    let mut argv = argv.into_iter();
    let text = |arg: OsString| arg.into_string().map_err(|arg| Usage(format!("the argument '{}' is not UTF-8 text", arg.to_string_lossy())));
    let Some(first) = argv.next().map(text).transpose()? else {
        return Err(Usage(format!("a command is required: `{} help` lists them", grammar.program)));
    };
    let help_of = |command: C| grammar.help_of.map_or(Parsed::Help, |of| Parsed::HelpOf(of(command)));
    if first == "--help" || first == "-h" || first == "help" {
        // What the help is asked of: a command, one word or two, quoted together or not;
        // or a word of git's.
        let asked = argv.next().map(text).transpose()?.filter(|of| !of.starts_with('-'));
        let Some(asked) = asked else { return Ok(Parsed::Help) };
        let (of, behind) = asked.split_once(' ').map_or((asked.as_str(), None), |(of, behind)| (of, Some(behind.to_string())));
        return match grammar.row(of) {
            Some(row) => {
                let second = behind.map_or_else(|| argv.next().map(text).transpose(), |behind| Ok(Some(behind)))?;
                let of_two = second.and_then(|second| grammar.row(&format!("{of} {second}")));
                Ok(help_of(of_two.unwrap_or(row).command))
            }
            None => (grammar.help_of_a_word)(&asked).map(Parsed::HelpOf),
        };
    }
    if first == "--version" {
        return Ok(Parsed::Version(version_line(grammar.program)));
    }
    let mut behind: Vec<OsString> = argv.collect();
    let Some(row) = grammar.opened(&first, &mut behind) else {
        return Err((grammar.unknown)(&first, behind));
    };
    let mut argv = behind.into_iter();
    // Of a verb of two words the first has what each beneath it takes, `-m` among it.
    let once = grammar.row(&first).map_or(row.once, |first| first.once);
    let mut paths = HashMap::new();
    let mut line = Line { command: row.command, values: HashMap::new(), switches: Vec::new(), operands: Vec::new(), ahead: None, paths: HashMap::new() };
    // Keeps a path that is no text, given at `at`, and returns what stands for
    // it on the line.
    let mut path = |at: &str, arg: OsString| match arg.into_string() {
        Err(arg) if row.operands.contains(&FOLDER) && PATHS.contains(&at) => {
            let shown = arg.to_string_lossy().into_owned();
            paths.insert(at.to_string(), PathBuf::from(arg));
            Ok(shown)
        }
        Ok(arg) => Ok(arg),
        Err(arg) if at == FILES => Err(Usage(format!("the name '{}' is no UTF-8 text, and a file of a project has one that is: give the file another name", arg.to_string_lossy()))),
        Err(arg) => text(arg),
    };
    let takes_things = !row.operands.is_empty() && !grammar.has_verbs_beneath(row);
    while let Some(arg) = argv.next() {
        if arg == "--" && line.ahead.is_none() && takes_things {
            if argv.len() == 0 {
                return Err(Usage(format!("nothing stands behind `--`: each word there is {}, whatever it opens with", row.operands.join(" or "))));
            }
            line.ahead = Some(line.operands.len());
            continue;
        }
        if line.ahead.is_some() || !arg.as_encoded_bytes().starts_with(b"-") {
            let name = row.next_operand(line.operands.len());
            let arg = if line.ahead.is_some() && name.is_some_and(is_a_path) { as_a_path(arg) } else { arg };
            let arg = path(name.unwrap_or_default(), arg)?;
            if let Some(name) = name.or(row.operands.last().copied()).filter(|_| arg.is_empty()) {
                return Err(Usage(format!("{name}: an empty value names nothing")));
            }
            if name.is_none() {
                return Err(row.one_too_many(&line.operands, &arg));
            }
            line.operands.push(arg);
            continue;
        }
        let (arg, joined) = split_at_the_sign(arg, once);
        let arg = path("", arg)?;
        let flag = arg.as_str();
        if joined.is_some() && (["--help", "-h", "--version"].contains(&flag) || grammar.every.contains(&flag) || row.switches.contains(&flag)) {
            return Err(Usage(format!("`{arg}` takes no value")));
        }
        if flag == "--help" || flag == "-h" {
            return Ok(help_of(row.command));
        }
        if flag == "--version" {
            return Ok(Parsed::Version(version_line(grammar.program)));
        }
        if grammar.every.contains(&flag) || row.switches.contains(&flag) {
            line.switches.push(arg);
            continue;
        }
        let repeats = row.repeated.contains(&flag);
        if repeats || row.once.contains(&flag) || grammar.global.contains(&flag) {
            let is_joined = joined.is_some();
            if !is_joined && row.forms.iter().any(|form| matches!(*form, Form::MayStandBare(of) if of == flag)) {
                line.switches.push(arg);
                continue;
            }
            let bare = row.forms.iter().find_map(|form| match *form {
                Form::Joined(of, words) if of == flag && !is_joined => Some(words),
                _ => None,
            });
            if let Some(words) = bare {
                return Err(Usage(format!("`{arg}` needs its value joined to it: {words}")));
            }
            let Some(value) = joined.or_else(|| argv.next()) else {
                return Err(Usage(format!("{arg} needs a value{}", or_a_path(row.operands, &arg))));
            };
            let value = path(&arg, value)?;
            let may_be_empty = row.forms.iter().any(|form| matches!(*form, Form::MayBeEmpty(of) if of == arg));
            if value.is_empty() && !may_be_empty {
                return Err(Usage(format!("{arg}: an empty value names nothing")));
            }
            if !is_joined && grammar.names_flag(&value) {
                return Err(Usage(format!("{arg} needs a value, and `{value}` is a flag{}{}", or_joined(row.once, &arg, &value), or_a_path(row.operands, &arg))));
            }
            if !repeats && line.values.contains_key(&arg) {
                return Err(Usage(format!("`{arg}` is given at most once at `{}`", row.command)));
            }
            line.values.entry(arg).or_default().push(value);
            continue;
        }
        // The one of the command's own that is spelled nearest to a flag that is not.
        let own = row.once.iter().chain(row.repeated).chain(row.switches).chain(grammar.global).chain(grammar.every).copied();
        let near = help::nearest(flag, own).filter(|_| flag.starts_with("--")).map_or_else(String::new, |near| format!(". Did you mean `{near}`?"));
        if grammar.rows_name(flag) {
            let instead = row.forms.iter().find_map(|form| match *form {
                Form::Instead(other, words) if other == flag => Some(format!(": {words}")),
                _ => None,
            });
            if let Some(verbs) = grammar.neighbours_with(row, flag).filter(|_| instead.is_none()) {
                return Err(Usage(format!("`{arg}` belongs to {verbs}, and is no flag of `{}`", row.command)));
            }
            return Err(Usage(format!("`{}` is not a flag of `{}`{}{}", echoed(row.operands, &arg), row.command, instead.unwrap_or(near), or_a_path(row.operands, &arg))));
        }
        return Err(Usage(format!("unknown argument `{}`{near}{}", echoed(row.operands, &arg), or_a_path(row.operands, &arg))));
    }
    line.paths = paths;
    match row.forms.iter().find_map(|form| form.refusal(&line)) {
        Some(refusal) => Err(refusal),
        None => Ok(Parsed::CommandLine(line)),
    }
}

/// Returns `arg` as a refusal repeats it: at a command whose operand is a file's
/// path, or words that are sought, as one word of a shell's line, since these may be
/// another's and hold a line end, by which they would pass for a line of skep's.
fn echoed(operands: &[&str], arg: &str) -> String {
    if operands.iter().any(|name| [PATH, WORDS].contains(&name.trim_end_matches(MANY))) { shell_word(arg) } else { arg.to_string() }
}

/// Returns whether the operand `name`, one or in any number, is a path wherever it is
/// given behind `--`.
fn is_a_path(name: &str) -> bool {
    name == FILES || [PATH, PATH_OR_DRAFT, DRAFT_OR_PATH, FOLDER].contains(&name.trim_end_matches(MANY))
}

/// Returns `path`, given behind `--`, as it is typed without that: with `./` ahead of it
/// where it would else be taken for a flag or an address.
pub fn as_a_path(path: OsString) -> OsString {
    let is_taken_otherwise = path.as_encoded_bytes().starts_with(b"-") || path.to_str().is_some_and(|path| is_address_text(path) || parse_address(path).is_some());
    if !is_taken_otherwise {
        return path;
    }
    let mut typed = OsString::from("./");
    typed.push(path);
    typed
}

/// Returns how a file is typed that is called `arg`, an argument that opens with
/// a dash, at a command whose operand is a file's path, and how such words are sought;
/// nothing at any other.
fn or_a_path(operands: &[&str], arg: &str) -> String {
    if operands.contains(&WORDS) && arg.starts_with('-') {
        return format!(". Words that open with a dash are typed last, behind `--`: `-- {}`", shell_word(arg));
    }
    if operands.iter().any(|name| name.trim_end_matches(MANY) == PATH) && arg.starts_with('-') { format!(". A file called so is typed `{}`", shell_word(&format!("./{arg}"))) } else { String::new() }
}

/// Returns how words are given that are spelled as a flag of skep's, at the
/// flags that take any words; nothing at any other.
fn or_joined(once: &[&str], arg: &str, value: &str) -> String {
    if ["--old", "--new", "-m", "--message"].iter().any(|flag| *flag == arg && once.contains(flag)) { format!(". Words that read so are joined by a `=`: `{arg}={value}`") } else { String::new() }
}

/// Parts an argument that opens as a flag does at its first `=`, where it has one: one
/// of two dashes, or one of one that is of `once`, those that take a value.
fn split_at_the_sign(arg: OsString, once: &[&str]) -> (OsString, Option<OsString>) {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = arg.as_bytes();
    match bytes.iter().position(|byte| *byte == b'=').filter(|at| bytes.starts_with(b"--") || once.iter().any(|flag| flag.as_bytes() == &bytes[..*at])) {
        Some(at) => (OsString::from_vec(bytes[..at].to_vec()), Some(OsString::from_vec(bytes[at + 1..].to_vec()))),
        None => (arg, None),
    }
}

impl<C> Line<C> {
    /// Returns whether a switch was given.
    pub fn switch(&self, flag: &str) -> bool {
        self.switches.iter().any(|s| s == flag)
    }

    /// Returns the command's operand, the first where it takes two, where one
    /// was given.
    ///
    /// It is the argument typed after the verb with no flag before it —
    /// `approve`'s and `deny`'s request, `set-policy`'s file, `import`'s
    /// folder, `read-lines`' path. That a command requires it is the command's judgment.
    pub fn operand(&self) -> Option<&str> {
        self.operands.first().map(String::as_str)
    }

    /// Returns every operand that was given, in the order of the command's
    /// row: `export`'s tree and folder, or things of one kind in any number.
    pub fn operands(&self) -> &[String] {
        &self.operands
    }

    /// Returns whether the operand at `at`, counted from none, stands behind `--`, and so
    /// is a path where the command could take it for something else too.
    pub fn is_behind_the_dashes(&self, at: usize) -> bool {
        self.ahead.is_some_and(|ahead| at >= ahead)
    }

    /// Returns the path that a flag of [`PATHS`] was given.
    pub fn path(&self, flag: &str) -> Option<PathBuf> {
        self.paths.get(flag).cloned().or_else(|| self.value(flag).map(PathBuf::from))
    }

    /// Returns whether a flag was given: a switch, or a flag with its value.
    fn given(&self, flag: &str) -> bool {
        self.switch(flag) || self.values.contains_key(flag)
    }

    /// Returns every value a flag that repeats was given, in order.
    ///
    /// The slice is lent: a caller that keeps the values copies them.
    pub fn values(&self, flag: &str) -> &[String] {
        self.values.get(flag).map(Vec::as_slice).unwrap_or_default()
    }

    /// Returns the value a flag that takes one was given: the flag alone.
    ///
    /// A setting is read through its own reader below, which consults the
    /// variable. The value is lent, like the slice [`Line::values`]
    /// answers.
    pub fn value(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).and_then(|v| v.first()).map(String::as_str)
    }

    /// Returns a setting: the flag's value, else its variable's.
    ///
    /// A flag beats its variable (the daemon's `from_env` precedence,
    /// stated once). A variable set empty is unset.
    ///
    /// # Errors
    ///
    /// A variable whose value is not UTF-8 text is refused ([`env_text`]),
    /// never read as unset.
    fn setting(&self, flag: &str, var: &str) -> Result<Option<String>, Usage> {
        match self.value(flag) {
            Some(v) => Ok(Some(v.to_owned())),
            None => env_text(var),
        }
    }

    /// Returns a setting that is a path, as [`Line::setting`] does.
    ///
    /// # Errors
    ///
    /// [`Line::setting`]'s.
    fn path_set(&self, flag: &str, var: &str) -> Result<Option<PathBuf>, Usage> {
        match self.path(flag) {
            Some(path) => Ok(Some(path)),
            None => Ok(env_text(var)?.map(PathBuf::from)),
        }
    }

    /// Returns the board's origin where `--board` or `SKEP_BOARD` is set.
    ///
    /// It is a canonical origin; `None` where neither is set.
    ///
    /// # Errors
    ///
    /// Anything else than a canonical origin is a usage refusal, exit 2
    /// before any socket opens (§7; the daemon's `NotCanonical` phrase), as
    /// is a variable whose value is not UTF-8 text.
    pub fn origin_given(&self) -> Result<Option<Origin>, Usage> {
        let Some(text) = self.setting("--board", BOARD_VARIABLE)? else { return Ok(None) };
        text.parse::<Origin>().map(Some).map_err(|e| Usage(format!("--board: '{text}' is {e}")))
    }

    /// Returns the board's origin from `--board` / `SKEP_BOARD`, required.
    ///
    /// It is [`Line::origin_given`]'s answer.
    ///
    /// # Errors
    ///
    /// Returns [`Line::origin_given`]'s refusals, and the absence of both
    /// is a usage refusal of its own.
    pub fn origin(&self) -> Result<Origin, Usage> {
        self.origin_given()?.ok_or_else(|| Usage("--board (or SKEP_BOARD) is required".into()))
    }

    /// Returns the key store's directory, else `~/.skep`.
    ///
    /// It is `--dir` / `SKEP_KEYSTORE`; the default (§6; §9 item 10) stands
    /// under an absolute home — a home set empty, or to a relative path, is
    /// none: it would root the store, and every seed it holds, in whatever
    /// directory the run started in.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where neither is set and no absolute home
    /// stands to default `~/.skep` from, and where the variable's value is
    /// not UTF-8 text.
    pub fn store_dir(&self) -> Result<PathBuf, Usage> {
        self.store_dir_if_any()?.ok_or_else(|| Usage("--dir (or SKEP_KEYSTORE) is required: no home directory to default ~/.skep from".into()))
    }

    /// Returns the key store's directory as [`Line::store_dir`] does, and
    /// `None` where none is named and no absolute home stands to have one in.
    ///
    /// It is for a command that signs nothing and only compares: with no store
    /// there is no key to compare with.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn store_dir_if_any(&self) -> Result<Option<PathBuf>, Usage> {
        Ok(match self.path_set("--dir", STORE_VARIABLE)? {
            Some(dir) => Some(dir),
            None => skep_client::store::default_store_dir().filter(|d| d.is_absolute()),
        })
    }

    /// Returns the key store's directory where the variable names one, whatever the line
    /// itself says.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn store_by_variable(&self) -> Result<Option<PathBuf>, Usage> {
        Ok(env_text(STORE_VARIABLE)?.map(PathBuf::from))
    }

    /// Returns each folder that this person's keys may stand in: the store that the
    /// line goes by, one that the variable names though the line names another, and the
    /// one of their home folder (SOURCE-CLIENT-1788). None of them need stand.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn key_stores(&self) -> Result<Vec<PathBuf>, Usage> {
        let named = [self.path("--dir"), self.store_by_variable()?, skep_client::store::default_store_dir().filter(|dir| dir.is_absolute())];
        let mut stores: Vec<PathBuf> = named.into_iter().flatten().collect();
        stores.dedup();
        Ok(stores)
    }

    /// Returns the path of one key file: `--key` / `SKEP_KEY` (AUTH-5.67 (1)).
    ///
    /// It is a path, never a fingerprint or a label (§2.2); `None` where
    /// neither is set.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn key_file(&self) -> Result<Option<PathBuf>, Usage> {
        self.path_set("--key", "SKEP_KEY")
    }

    /// Returns the principal `--principal` / `SKEP_PRINCIPAL` names.
    ///
    /// It is read by [`parse_principal`].
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the value is not a principal (a
    /// non-negative integer no greater than [`MAX_PRINCIPAL`]), or the
    /// variable's is not UTF-8 text.
    pub fn principal(&self) -> Result<Option<u64>, Usage> {
        match self.setting("--principal", PRINCIPAL_VARIABLE)? {
            None => Ok(None),
            Some(v) => {
                parse_principal(&v).map(Some).ok_or_else(|| Usage(format!("--principal: '{v}' is not a principal (a non-negative integer no greater than {MAX_PRINCIPAL})")))
            }
        }
    }
}

impl Line<Command> {
    /// Returns the words that go with the act: a change's title, a seal's summary, by
    /// `-m` or `--message`.
    pub fn message(&self) -> Option<&str> {
        self.value("-m").or_else(|| self.value("--message"))
    }

    /// Returns whether the line asks for what the act would do, by `--dry-run` or `-n`.
    pub fn is_a_dry_run(&self) -> bool {
        self.switch("--dry-run") || self.switch("-n")
    }

    /// Returns the folder that is an operand of the line, whatever its name is
    /// made of: `import`'s one and `export`'s second.
    pub fn folder(&self) -> Option<PathBuf> {
        let row = GRAMMAR.iter().find(|row| row.command == self.command)?;
        let at = row.operands.iter().position(|name| *name == FOLDER)?;
        self.paths.get(FOLDER).cloned().or_else(|| self.operands.get(at).map(PathBuf::from))
    }

    /// Returns the folder that `--proof` names, whatever its name is made of.
    pub fn proof(&self) -> Option<PathBuf> {
        self.paths.get("--proof").cloned().or_else(|| self.value("--proof").map(PathBuf::from))
    }

    /// Returns the tree that `SKEP_TREE` names, as text: what a verb on a tree
    /// is on where neither its line nor a working folder names one
    /// (SOURCE-CLIENT-1001, SOURCE-CLIENT-1003).
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn tree_named(&self) -> Result<Option<String>, Usage> {
        self.setting("--tree", TREE_VARIABLE)
    }

    /// Returns the merge record kind's type address, as text (`merge`).
    ///
    /// It is `--kind` / `SKEP_MERGE_KIND`, the command's to parse; `None`
    /// where neither is set. The kind's commons row is interim and unpinned
    /// (the merge record's decision 9), so the caller names it.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where the variable's value is not UTF-8 text.
    pub fn merge_kind(&self) -> Result<Option<String>, Usage> {
        self.setting("--kind", "SKEP_MERGE_KIND")
    }

    /// Returns the registry's root hint, required (`resolve`).
    ///
    /// It is `--root-hint` / `SKEP_ROOT_HINT`: the one line a reader finds
    /// a registry by, its origins in the order they are tried and its realm
    /// (REG-3.2), read as the resolver reads one (`RootHint::parse`). The
    /// setting has no default: the hint a build ships with is a launch
    /// decision (REG-3.72), so every run names its registry.
    ///
    /// # Errors
    ///
    /// Returns a usage refusal where neither is set; where the line is no
    /// root hint, in the resolver's own words for it; and where the
    /// variable's value is not UTF-8 text.
    pub fn root_hint(&self) -> Result<RootHint, Usage> {
        let Some(line) = self.setting("--root-hint", "SKEP_ROOT_HINT")? else {
            return Err(Usage(
                "--root-hint (or SKEP_ROOT_HINT) is required: the registry's root-hint line, as `skep hint` prints it for the registry's board — there is no default".into(),
            ));
        };
        RootHint::parse(&line).map_err(|e| Usage(format!("--root-hint: {e}")))
    }
}

/// The largest principal a board registers and a client can say back.
///
/// It is `2^53 − 1`, the top of the range a JSON number carries exactly
/// (AUTH-6.36's clause) — the bound the library mints under (AUTH-5.20) and
/// reads a key file's `principal` member under. Past it, on a board that
/// seated the id anyway, the anchor files a claim writes for it could never
/// be read back, while the board showed a healthy account.
pub const MAX_PRINCIPAL: u64 = (1 << 53) - 1;

/// The principal `skep claim` gives the account it makes by default.
///
/// It is `1` at both arms where `--principal` is omitted, §2.2's
/// recommended default (§9 item 9) — the figure `skep-client`'s notebook
/// walk defaults to as well, which the command hands the principal whole.
pub const CLAIM_PRINCIPAL: u64 = 1;

/// Returns the principal `text` spells, else `None`.
///
/// It is the one grammar of a principal, at the flag, its variable and a
/// reply's `principal` line: a non-negative integer no greater than
/// [`MAX_PRINCIPAL`].
pub fn parse_principal(text: &str) -> Option<u64> {
    text.parse::<u64>().ok().filter(|n| *n <= MAX_PRINCIPAL)
}

/// Returns the token in `SKEP_SESSION`, which `session --close -` ends.
///
/// It is ended where it is set — its stdin then unread — and is the one
/// setting no flag carries: a token is never an argv value (§2.2;
/// AUTH-4.53; §9 item 29).
///
/// # Errors
///
/// A value that is no session token is a setting given badly, refused here
/// as one not UTF-8 text is.
pub fn session_env() -> Result<Option<Token>, Usage> {
    let Some(text) = env_text("SKEP_SESSION")? else { return Ok(None) };
    Token::parse(&text).map(Some).ok_or_else(|| Usage("SKEP_SESSION: the value is not a session token (32 lowercase hex)".into()))
}

/// Returns a `SKEP_*` variable's text, `None` where it is unset or set empty.
///
/// # Errors
///
/// A value that is not UTF-8 text is refused in the daemon's words — a
/// setting that cannot be read is never one not given.
fn env_text(var: &str) -> Result<Option<String>, Usage> {
    match env::var(var) {
        Ok(text) => Ok(Some(text).filter(|t| !t.is_empty())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(Usage(format!("{var}: the value is not UTF-8 text"))),
    }
}

/// The dev binary's grammar: `skep-dev`'s verb and flags.
///
/// It is over the machinery above, and lives in this file and not in the
/// dev root's tree because the settings are this file's (§9 item 21: every
/// `SKEP_*` variable is read here and nowhere else — `SKEP_SEARCH_CORPUS`,
/// the search budgets' own variable, among them, since the tool reads it
/// too) and so is the one spelling of a flag beating its variable. The
/// `skep` target compiles it too and reads none of it, which the lint
/// allowance says.
#[allow(dead_code)]
pub mod dev {
    use std::ffi::OsString;
    use std::fmt;
    use std::path::PathBuf;

    use skep_client::Origin;

    use super::{parse_under, Form, Grammar, Line, Parsed, Row, Usage, STORE_VARIABLE};

    /// `skep-dev`'s verbs: `seed`, and `serve`, the dev provider.
    ///
    /// `serve` is the shell's core served to a page over loopback; the
    /// fixture recorder is a later one, in this binary, so the dev tools
    /// grow verbs as the daemon's two operator tools do.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DevCommand {
        Seed,
        Serve,
    }

    impl DevCommand {
        /// Returns the verb as a command line spells it.
        pub fn verb(self) -> &'static str {
            match self {
                DevCommand::Seed => "seed",
                DevCommand::Serve => "serve",
            }
        }
    }

    impl fmt::Display for DevCommand {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.verb())
        }
    }

    /// The dev binary's line: its verb and its flags.
    pub type DevLine = Line<DevCommand>;

    /// The commit `--pin` defaults to: the search budgets' pin.
    ///
    /// It is the design repository's `b17656e9`, so a seed and the budgets
    /// read one corpus — `skep-search`'s `tests/it/budgets/corpus.rs`
    /// `PIN`, which a unit test holds this to.
    pub const DEFAULT_PIN: &str = "b17656e9";

    /// The variable `--repo` beats: the search budgets' own.
    ///
    /// So one checkout serves the budgets and a seed — `skep-search`'s
    /// `tests/it/budgets/corpus.rs` `VAR`, which a unit test holds this to.
    pub const CORPUS_VARIABLE: &str = "SKEP_SEARCH_CORPUS";

    /// The documents `--documents` defaults to: the 10³ tier.
    ///
    /// The tier is the first thousand documents of the cut.
    pub const DEFAULT_DOCUMENTS: usize = 1_000;

    /// `--versions`'s default: every twentieth document gets a second version.
    pub const DEFAULT_VERSIONS: usize = 20;

    /// `--drafts`'s default: ten drafts past the tier.
    pub const DEFAULT_DRAFTS: usize = 10;

    /// `serve --listen`'s default: the provider's loopback port.
    ///
    /// It is the one the dev provider record's example names (its §3.2).
    pub const DEFAULT_LISTEN: u16 = 8742;

    /// `serve --port`'s default under `--own`: the daemon's own default port.
    ///
    /// It is `skepd::DEFAULT_PORT`, so the in-process daemon answers where one
    /// started by the local record's recipe (`RUNBOOK.md` §3) does. A unit
    /// test holds it there, since the default build and the sidecar's carry
    /// no `skepd` to read it from.
    pub const DEFAULT_NODE_PORT: u16 = 8642;

    /// `serve`'s principal where `--principal` is omitted.
    ///
    /// It is the one `skep claim` gives the account it makes by default
    /// ([`super::CLAIM_PRINCIPAL`]), so a bare session binds as the claimant
    /// of a board claimed without naming one.
    pub const DEFAULT_PRINCIPAL: u64 = super::CLAIM_PRINCIPAL;

    /// The admission secret's alphabet: RFC 3986's unreserved characters.
    ///
    /// It is spelled as `--secret`'s refusal and the help name it, the one
    /// set the page's URL query and its `Skep-Provider` header both carry
    /// unchanged.
    pub const SECRET_ALPHABET: &str = "A-Z a-z 0-9 - . _ ~";

    /// The settings every verb takes: the `skep` command's four.
    ///
    /// Not `--label`, which writes a byline this tool never writes, and not
    /// `--json`: the tool prints one JSON object always at `seed`, and the
    /// secret alone at `serve`.
    pub(super) const GLOBAL: [&str; 4] = ["--board", "--dir", "--key", "--principal"];

    /// The dev grammar: `seed` and its six flags, `serve` and its flags.
    ///
    /// `seed`'s flags each take one value and are each read in the one form
    /// the verb has; `serve`'s are the one page origin admitted, the listen
    /// port, the per-run secret, the session mode, the script, and under
    /// `--own` the in-process daemon's four (`--data-dir`, `--port`,
    /// `--no-local-trust`, `--unstarted`), which belong to that form alone
    /// and stand apart from `--board`, the running board's.
    pub(super) const GRAMMAR: [Row<DevCommand>; 2] = [
        Row {
            command: DevCommand::Seed,
            operands: &[],
            once: &["--repo", "--pin", "--from", "--documents", "--versions", "--drafts"],
            repeated: &[],
            switches: &[],
            forms: &[],
        },
        Row {
            command: DevCommand::Serve,
            operands: &[],
            once: &["--page-origin", "--listen", "--secret", "--session", "--script", "--data-dir", "--port"],
            repeated: &[],
            switches: &["--own", "--no-local-trust", "--unstarted"],
            forms: &[
                Form::Within("--data-dir", "--own"),
                Form::Within("--port", "--own"),
                Form::Within("--no-local-trust", "--own"),
                Form::Within("--unstarted", "--own"),
                Form::Apart("--own", "--board"),
            ],
        },
    ];

    const DEV: Grammar<DevCommand> =
        Grammar { program: "skep-dev", rows: &GRAMMAR, global: &GLOBAL, every: &[], help_of: None, help_of_a_word: no_help, unknown: |first, _| Usage(format!("unknown command `{first}`")) };

    /// Returns the refusal of a help that is asked for a word that is no verb.
    fn no_help(word: &str) -> Result<String, Usage> {
        Err(Usage(format!("no help stands for `{}`: it is no command", super::clipped(word))))
    }

    /// The help text: the two verbs, and the flags each takes.
    ///
    /// It is the grammar above, documented beside it.
    pub const HELP: &str = "\
usage: skep-dev <command> [flags]

  seed         fill a RUNNING, CLAIMED board with a prose corpus: the
               documents cut from a git repository at a pinned commit land
               as editions under the claimant's account, the backticked
               `.md` cites among them as citation links (a ghost document
               where the cited file is outside the set), every k-th
               document gets a second version (a paragraph appended, a
               paragraph removed, a sentence changed, in rotation), drafts
               past the tier follow with the first windowed by the first
               edition, and a keyless second account gets a draft the
               claimant cannot read; one JSON object on stdout; a manifest
               beside the key store makes a second run add nothing and a
               killed run resume — the one write it had in flight made
               again, so a mint or a shot of it may land twice; the first
               run fixes the seed — the board, the account, the principal,
               the pin, the cut rule, --from and the three counts — so a
               later run naming any other is refused, naming each
               difference, and a different seed takes a fresh board
  serve        serve the shell's core to a page in a browser over loopback
               HTTP and server-sent events (the dev provider): the bridge's
               calls at POST /bridge/<call>, its events at GET
               /bridge/events, the person's answers at /bridge/answer and
               /bridge/cancel, the log at /bridge/log, the declarations at
               /bridge/shapes, the script seam at /bridge/script; ONE page
               origin admitted, with a per-run secret the page carries as
               ?provider=<secret> and echoes in the Skep-Provider header;
               the session bare as the claimant, which reads alone — every
               write in it refused — or signed with a dev key, which writes;
               the secret alone on stdout; stops cleanly when stdin closes
               (Ctrl-D at a terminal) — an interrupt skips the clean stop

flags (a flag beats its env variable; a variable set empty is unset):
  --board <origin>      the board, a canonical origin (env SKEP_BOARD)
  --dir <path>          the key store (env SKEP_KEYSTORE): at seed, default
                        ~/.skep; at serve no default — required under
                        --session signed, under bare a throwaway in the
                        system temp dir, removed at the clean stop
  --key <path>          one key file, bypassing the store's lookup (env
                        SKEP_KEY): read at seed, where an anchor file is
                        refused; refused at serve
  --principal <n>       the principal (env SKEP_PRINCIPAL): at seed, may be
                        omitted where the store holds one binding at the
                        board; at serve, 1 where omitted
  --version             this program's version and the commit it was
                        built from, one line on stdout
  seed:     --repo <path>       the repository (env SKEP_SEARCH_CORPUS)
            [--pin <commit>]    the commit read (default b17656e9)
            [--from <path>]     cut the `.md` files under this path alone
                                (the rule is then cut-v2, else cut-v1)
            [--documents <n>]   the documents cut as editions (default
                                1000, the 10^3 tier; 10000 the 10^4 tier)
            [--versions <k>]    a second version of every k-th document
                                (default 20)
            [--drafts <n>]      drafts past the tier, the first windowed
                                (default 10; at least one)
  serve:    --page-origin <origin>  the ONE origin admitted (required)
            --session bare|signed   the session mode (required; bare reads
                                alone, signed writes and needs --dir with
                                the principal's key)
            [--listen <port>]   the provider's loopback port (default 8742)
            [--secret <text>]   the admission secret, one or more of
                                A-Z a-z 0-9 - . _ ~, the characters the
                                page's URL and header carry unchanged: a
                                fixed one keeps the page's URL across
                                restarts, else one is generated anew each
                                run and printed once on stdout — a command
                                line is visible to every user of this
                                machine (ps): where others use it, let the
                                provider generate the secret
            [--script <file>]   the dev arm's answers for the SECRET and
                                CONSENT moments, one per line, read once,
                                at start; absent, the auto arm answers and
                                says so
            and the board: --board <origin>, a running daemon; or, in a
            build with the dev-hooks feature, --own  [--data-dir <dir>]
            [--port <p>] (default 8642; 0 picks a free port, named on
            stderr)  [--no-local-trust]  [--unstarted] — the daemon run
            in-process with its test hooks, its fault doors at POST
            /bridge/fault/<door>; started at launch, or under --unstarted
            left unstarted until the bridge's node.start, the notebook
            door's act, a claim's cancel stopping it again unclaimed

exit codes: 0 done, 1 the board refused, 2 usage, 3 halt and surface,
4 transport. stdout carries one JSON object (seed) or the secret
(serve); stderr carries talk.
";

    /// Parses the `skep-dev` command line after the program's name.
    ///
    /// It is the one grammar over the dev rows.
    ///
    /// # Errors
    ///
    /// Returns the [`Usage`] refusal `parse_under` meets.
    pub fn parse(argv: impl IntoIterator<Item = OsString>) -> Result<Parsed<DevCommand>, Usage> {
        parse_under(&DEV, argv)
    }

    impl Line<DevCommand> {
        /// Returns the repository's path: `--repo` / `SKEP_SEARCH_CORPUS`.
        ///
        /// The variable is [`CORPUS_VARIABLE`]; the path is required.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where neither is set, or where the
        /// variable's value is not UTF-8 text.
        pub fn repo(&self) -> Result<PathBuf, Usage> {
            self.setting("--repo", CORPUS_VARIABLE)?
                .map(PathBuf::from)
                .ok_or_else(|| Usage("--repo (or SKEP_SEARCH_CORPUS) is required".into()))
        }

        /// Returns `--pin`, else [`DEFAULT_PIN`].
        pub fn pin(&self) -> &str {
            self.value("--pin").unwrap_or(DEFAULT_PIN)
        }

        /// Returns `--from`: the subtree the cut reads, where given.
        pub fn from(&self) -> Option<&str> {
            self.value("--from")
        }

        /// Returns `--documents`: the documents cut as editions, at least one.
        ///
        /// It is [`DEFAULT_DOCUMENTS`] where absent.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is not a count of at
        /// least one.
        pub fn documents(&self) -> Result<usize, Usage> {
            self.count("--documents", DEFAULT_DOCUMENTS)
        }

        /// Returns `--versions`, a period of at least one.
        ///
        /// Every so-many-th document gets a second version;
        /// [`DEFAULT_VERSIONS`] where absent.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is not a count of at
        /// least one.
        pub fn versions(&self) -> Result<usize, Usage> {
            self.count("--versions", DEFAULT_VERSIONS)
        }

        /// Returns `--drafts`: the drafts past the tier, at least one.
        ///
        /// The first is the windowed one; [`DEFAULT_DRAFTS`] where absent.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is not a count of at
        /// least one.
        pub fn drafts(&self) -> Result<usize, Usage> {
            self.count("--drafts", DEFAULT_DRAFTS)
        }

        /// Returns a count flag: a positive integer.
        ///
        /// It is the default where absent.
        ///
        /// # Errors
        ///
        /// A value that is no count is a usage refusal.
        fn count(&self, flag: &str, default: usize) -> Result<usize, Usage> {
            match self.value(flag) {
                None => Ok(default),
                Some(v) => {
                    v.parse::<usize>().ok().filter(|n| *n >= 1).ok_or_else(|| {
                        Usage(format!("{flag}: '{v}' is not a count of at least one"))
                    })
                }
            }
        }

        /// Returns `--dir` / `SKEP_KEYSTORE` where either is set: no default.
        ///
        /// `serve` never consults `~/.skep` — the dev key store is the one
        /// `--dir` names, required under `signed`, else a bare run's
        /// throwaway directory.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the variable's value is not UTF-8
        /// text.
        pub fn store_dir_given(&self) -> Result<Option<PathBuf>, Usage> {
            self.path_set("--dir", STORE_VARIABLE)
        }

        /// Returns `serve --page-origin`: the one origin the provider admits.
        ///
        /// It is required, and a canonical origin.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the flag is absent or names no
        /// canonical origin.
        pub fn page_origin(&self) -> Result<Origin, Usage> {
            let text = self.value("--page-origin").ok_or_else(|| Usage("--page-origin is required: the one origin the provider admits".into()))?;
            text.parse::<Origin>().map_err(|e| Usage(format!("--page-origin: '{text}' is {e}")))
        }

        /// Returns `serve --listen`, else [`DEFAULT_LISTEN`].
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is no port a page can be
        /// pointed at (`port_flag`).
        pub fn listen(&self) -> Result<u16, Usage> {
            self.port_flag("--listen", DEFAULT_LISTEN)
        }

        /// Returns `serve --port` (under `--own`), else [`DEFAULT_NODE_PORT`].
        ///
        /// `0` is a free port, which the in-process daemon's line names on
        /// talk. Under `--unstarted` the board is named before the node
        /// starts, so the port is one its loopback origin names: never `0`,
        /// and never `80`, the scheme's default, which a canonical origin
        /// leaves out.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is not a port, or, under
        /// `--unstarted`, names no origin.
        pub fn node_port(&self) -> Result<u16, Usage> {
            let port = match self.value("--port") {
                None => DEFAULT_NODE_PORT,
                Some(v) => v.parse::<u16>().map_err(|_| Usage(format!("--port: '{v}' is not a port")))?,
            };
            if self.unstarted() && Origin::parse(&format!("http://127.0.0.1:{port}")).is_none() {
                return Err(Usage(format!(
                    "--port: '{port}' names no origin, and under --unstarted the board is named before the node starts: name a port from 1 to 65535 other than 80"
                )));
            }
            Ok(port)
        }

        /// Returns a port a page is pointed at: 1–65535, never `0`.
        ///
        /// `0` would bind a port the page's URL could not name ahead of the
        /// run.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value is no such port.
        fn port_flag(&self, flag: &str, default: u16) -> Result<u16, Usage> {
            match self.value(flag) {
                None => Ok(default),
                Some(v) => v.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| Usage(format!("{flag}: '{v}' is not a port the page can be pointed at: name one (1-65535)"))),
            }
        }

        /// Returns `serve --secret`, where given.
        ///
        /// A secret is one or more of [`SECRET_ALPHABET`], since the page
        /// carries the secret in its URL's `?provider=` query — which a
        /// reader decodes (`+`, `%XX`) and cuts (`&`, `#`) — and echoes it in
        /// a header whose value is trimmed, so a secret holding any other
        /// character admits no page.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the value holds another character.
        /// The refusal names the alphabet and never the value: stderr
        /// carries no secret.
        pub fn secret(&self) -> Result<Option<&str>, Usage> {
            let unreserved =
                |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
            match self.value("--secret") {
                None => Ok(None),
                Some(s) if !s.is_empty() && s.bytes().all(unreserved) => Ok(Some(s)),
                Some(_) => Err(Usage(format!(
                    "--secret: a secret is one or more of {SECRET_ALPHABET}, the characters the page's URL and its header carry unchanged; the value given holds another (it is not echoed)"
                ))),
            }
        }

        /// Returns `serve --session`, required: `bare` or `signed`.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where the flag is absent or names neither.
        pub fn session_mode(&self) -> Result<SessionArm, Usage> {
            match self.value("--session") {
                Some("bare") => Ok(SessionArm::Bare),
                Some("signed") => Ok(SessionArm::Signed),
                Some(other) => Err(Usage(format!("--session: '{other}' is neither bare nor signed"))),
                None => Err(Usage("--session bare|signed is required: both arms stand, and a run names one".into())),
            }
        }

        /// Returns `serve --script`, where given.
        pub fn script(&self) -> Option<PathBuf> {
            self.value("--script").map(PathBuf::from)
        }

        /// Returns whether `serve --own` was given.
        pub fn own(&self) -> bool {
            self.switch("--own")
        }

        /// Returns `serve --data-dir` (under `--own`), required there.
        ///
        /// # Errors
        ///
        /// Returns a usage refusal where it is absent.
        pub fn data_dir(&self) -> Result<PathBuf, Usage> {
            self.value("--data-dir").map(PathBuf::from).ok_or_else(|| Usage("--data-dir is required with --own: the in-process daemon's board directory".into()))
        }

        /// Returns whether `serve --no-local-trust` (under `--own`) was given.
        pub fn no_local_trust(&self) -> bool {
            self.switch("--no-local-trust")
        }

        /// Returns whether `serve --unstarted` (under `--own`) was given.
        ///
        /// The in-process daemon is then left unstarted at launch, for the
        /// bridge's `node.start`, the notebook door's act (L1).
        pub fn unstarted(&self) -> bool {
            self.switch("--unstarted")
        }
    }

    /// `serve --session`'s two arms.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SessionArm {
        Bare,
        Signed,
    }
}

#[cfg(test)]
mod tests;
