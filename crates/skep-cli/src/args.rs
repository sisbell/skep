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
//! or `change`, the thirty-fourth (SOURCE-CLIENT-1139), and is judged against `GRAMMAR`, one
//! row per command beside `HELP`, the text that documents it: a flag in no
//! row, a flag of another command's, a missing value, a value that is
//! empty or is itself one of the grammar's flags, a second value of a flag
//! that takes one, a flag outside the form of its command that reads it,
//! and two forms at once are usage refusals (§2.3's exit 2 — the flag's
//! shape alone), and so is an argument that is not UTF-8 text, refused as
//! a variable's is. Every setting a flag carries is read through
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

use skep_client::board::Token;
use skep_client::resolve::RootHint;
use skep_client::sheet::shell_word;
use skep_client::Origin;

// By its own path, since the dev binary's root loads this file by one.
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
/// It is one sentence, which §2.3's exit 2 prints above the program's
/// help.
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
    /// `--help` ask for, or what skep says of a word of git's: its text.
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

/// One of the thirty-four commands: the verb a command line opens with.
///
/// The thirty-four are `client.md` §2.1's thirteen, `merge`, the fourteenth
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
/// thirty-third (SOURCE-CLIENT-1154: what a draft or a change changed), and `change`, the thirty-fourth (SOURCE-CLIENT-1139: a change
/// of a project begun).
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
    Allow,
    ListTree,
    ReadLines,
    EditText,
    Diff,
    Change,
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
            Command::Allow => "allow",
            Command::ListTree => "list-tree",
            Command::ReadLines => "read-lines",
            Command::EditText => "edit-text",
            Command::Diff => "diff",
            Command::Change => "change",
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
    /// Each path that is no text, by the flag or the operand it was given at:
    /// what stands for it above is only its nearest text, for a person.
    paths: HashMap<String, PathBuf>,
}

/// The operand that is a folder's path.
const FOLDER: &str = "<folder>";

/// The operand that is the path of a file in a project, which may be called
/// anything.
const PATH: &str = "<path>";

/// The operand that is the path of a file in a change of its project, or a draft's
/// address.
const PATH_OR_DRAFT: &str = "<path|draft>";

/// The arguments that may be a path which is no text, at a command whose
/// operand is a folder: a disk like Linux's keeps such names, and a line that
/// this program prints over such a folder has to be one that it reads.
const PATHS: [&str; 4] = [FOLDER, "--dir", "--key", "--proof"];

/// The `skep` command's line: one of the thirty-four, and its flags.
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
    /// takes a second, the folder the tree is written to.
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
            Form::OnceWithin(flag, opener) if line.values(flag).len() > 1 && line.given(opener) => format!("`{flag}` is given at most once at `{command} {opener}`"),
            Form::AtMost(flag, most) if line.values(flag).len() > most => format!("`{flag}` is given at most {most} times at `{command}`"),
            Form::AtMostWithin(flag, opener, most) if line.values(flag).len() > most && line.given(opener) => {
                format!("`{flag}` is given at most {most} times at `{command} {opener}`")
            }
            Form::NoOperand(flag) if line.given(flag) && !line.operands.is_empty() => {
                format!("`{flag}` and `{}` belong to two forms of `{command}`: give one", line.operand().unwrap_or_default())
            }
            Form::Instead(flag, words) if line.given(flag) => format!("`{flag}` is not read by `{command}`: {words}"),
            // A bare one is refused as it is read, and an empty one taken so.
            _ => return None,
        };
        Some(Usage(text))
    }
}

/// What says which state a read is of, where a commit was given.
const NO_COMMIT: &str = "`--at <state>` names a state, by its address or by a position of the board";

/// What a label is, where nothing takes one.
const NO_LABEL: &str = "a label is a key's byline, and nothing here is given one";

/// The grammar: the thirty-four commands, each with its flags and its forms.
///
/// The commands are `client.md` §2.1's in set, `merge`, `share`, `restore`,
/// `hint`, `resolve`, `deposit`, `hire`, `register`, `review`, `approve`,
/// `deny`, `set-policy`, `import`, `trees`, `export`, `allow`, `list-tree`,
/// `read-lines`, `edit-text`, `diff` and `change`, each with the flags
/// §2.2 gives it and `HELP` documents, and the rules its forms hold them to —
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
/// apart from every flag of the others. `--payload` takes a value where it
/// names a file or `-`, and is a switch at `keygen` and `fingerprint`, where it
/// prints. `--yes` is in `share`'s row alone, standing for the typed answer
/// where no terminal stands; a retirement's confirmation is a typed answer at
/// the terminal, never a flag (AUTH-5.46). `restore`'s row is its two flags,
/// `--draft` and `--at`, each once, in the one form the command has; `hint`'s
/// is `--also`, which repeats, each value a further origin of the registry in
/// the order given, and `--fork`, once, in the one form the command has;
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
/// operand, the policy's file; `import`'s is its operand, the folder, `--git`,
/// the revision whose commit comes in, once, `--exclude` and `--per-byte`,
/// which repeat, each pattern and each path in the order given, `--published`
/// and `--private`, two apart, `--dry-run`, whose short form is `-n`, `--name`,
/// the tree's label, once, and the two ways out of an import that stopped,
/// apart: `--continue`, which goes by the options it was started with, and
/// `--abandon`, which takes none of them and, inside it, `--tree`, an address
/// in the place of the folder; `trees`' is its operand, the account; `export`'s
/// is its two operands, the tree and the folder, and `--at` and `--commit`,
/// once each and apart: which state is written; `list-tree`'s is its operand,
/// the project, and `--at`; and `read-lines`' is its operand, the path or an
/// address, and `--tree`, `--at` and `--lines`, once each, with `--change`, apart from
/// `--at`; `edit-text`'s is its operand, a path or a draft, and
/// `--old` with `--new`, whose value alone of all may be empty, apart from
/// `--edits`, with `--tree` and `--change`; `diff`'s is its operand, a path or a draft,
/// and `--since`, `--tree` and `--change`; and `change`'s is its
/// operand, what is done, and `-m`, the title, `--tree`, `--for`, `--yes` and
/// `--hidden`. An operand is the one argument
/// a command takes with no flag before it: the thing its verb acts on, read
/// where a row names one and refused a second. That a side and `--doc` are
/// required at `merge`, a reader at `share`, both flags at `restore`, the board
/// at `hint`, the address and the root hint at `resolve`, the account and an
/// origin at `deposit`, the payload at `hire`, the door at `register`, a
/// request or `--auto` at `approve`, the request and the clause at `deny`, the
/// file at `set-policy`, and the folder at an `import` that makes a tree, is
/// the command's judgment, as `retire` judges its `--fingerprint`: no form says
/// "one of".
const GRAMMAR: [Row<Command>; 34] = [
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
        once: &["--doc", "--alternative", "--draft", "--base", "--fork", "--head", "--kind", "--journal", "--into", "--retries", "--as-of", "--undo", "--withdraw", "--withdrawal"],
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
        operands: &[],
        once: &["--doc", "--to", "--revoke"],
        repeated: &[],
        switches: &["--whole-account", "--privash", "--list", "--yes"],
        forms: &[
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
    Row { command: Command::Restore, operands: &[], once: &["--draft", "--at"], repeated: &[], switches: &[], forms: &[] },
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
        operands: &["<folder>"],
        once: &["--git", "--name", "--tree", "--ref", "--yes", "--proof"],
        repeated: &["--exclude", "--per-byte"],
        switches: &["--published", "--private", "--allow-dirty", "--dry-run", "-n", "--continue", "--abandon"],
        forms: &[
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
        once: &["--at", "--commit", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[
            Form::Apart("--at", "--commit"),
            Form::Apart("--change", "--at"),
            Form::Apart("--change", "--commit"),
            Form::Instead("--git", "`--commit <id>` names a state by the commit it came from"),
            Form::Instead("--tree", "the tree is typed as the first argument"),
            Form::Instead("--label", "a label is a key's byline, and the folder's name is typed as the second argument"),
        ],
    },
    Row {
        command: Command::ListTree,
        operands: &["<project>"],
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
        command: Command::EditText,
        operands: &[PATH_OR_DRAFT],
        once: &["--old", "--new", "--edits", "--tree", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Apart("--edits", "--old"), Form::Apart("--edits", "--new"), Form::MayBeEmpty("--new"), Form::Instead("--draft", "the draft is typed as the first argument"), Form::Instead("--label", NO_LABEL)],
    },
    Row {
        command: Command::Diff,
        operands: &[PATH_OR_DRAFT],
        once: &["--since", "--tree", "--change"],
        repeated: &[],
        switches: &[],
        forms: &[Form::Instead("--draft", "the draft is typed as the first argument"), Form::Instead("--at", "`--since <address>` names what the draft is compared with"), Form::Instead("--label", NO_LABEL)],
    },
    // `--for` is taken so that the refusal can say that it is not built.
    Row {
        command: Command::Change,
        operands: &["new"],
        once: &["-m", "--tree", "--for", "--yes"],
        repeated: &[],
        switches: &["--hidden"],
        forms: &[
            Form::Joined("--yes", "it names the statement that it answers, as `--yes=<digest>`, by the digest that is given with it"),
            Form::Instead("--at", "a change is begun over the project's current state"),
            Form::Instead("--name", "the title is given by `-m <title>`"),
            Form::Instead("--label", NO_LABEL),
        ],
    },
    // No `--yes`: it would be a word an agent gives itself (SOURCE-CLIENT-1689).
    Row {
        command: Command::Allow,
        operands: &["<draft>"],
        once: &["--git", "--lines", "--dead-since"],
        repeated: &[],
        switches: &["--undo"],
        forms: &[Form::Apart("--undo", "--dead-since")],
    },
];

/// The help text: the thirty-four commands and the flags each takes.
///
/// Each command is as the design writes it, and the text is the grammar
/// above, documented beside it.
pub const HELP: &str = "\
usage: skep <command> [flags]

`skep help <command>` gives the help of one command alone, with its flags.

  keygen       generate one DEVICE key into the store; --payload prints its
               enrollment record; --anchors runs the door-side backup moment
  claim        claim a board: the notebook walk (a person door), or
               --hosted <payload|-> the dark claim for a hosted customer
  session      open a CONTENT-scoped signed session and print the token;
               --close - ends the token in SKEP_SESSION where it is set
               (stdin then unread), else the one read from stdin
  fingerprint  list the store's keys, or the one --select or --key names
               (never both); --payload, --json
  verify       the pre-check as a command: the origin arm, the key arm, and
               with --payload/--anchor the whole-set compare; exit 0/3
  health       GET /health verbatim on stdout; the derived mode on stderr
  bind         land the three facts of an enroll hop, a handoff or a
               hosted signup here; a genesis another hand wrote is
               compared whole (--anchor, or asked), then the account's
               first signed session runs where one is owed
  enroll       the hop's signed-in half: enroll another device's payload
               from a full session this command opens (a person door);
               --reply <fp-prefix> re-derives the three facts, no write
  recover      the recovery ceremony (a person door): import one anchor,
               enroll this store's device key, retire the lost one;
               --stolen the thief copy; --anchor-lost the paper-loss arm
  retire       retire a device key from a full session this command opens,
               after the preview and a typed answer (a person door)
  rotate       replace this device's key in one gesture: enroll the new
               key, write the trail, retire the old (a person door)
  handoff      the giver's walk: --account delegates and prints the
               address; with --payload the genesis (a person door)
  accept       the recipient's beat at a handed-off address: the device
               key and the anchor pair, the record for the giver (a
               person door); --reprint re-composes the record, no write
  merge        merge an alternative into its document's head: the base,
               the head and the side read at one position, the merged
               list and its gaps composed under the rules and reported as
               one JSON document on stdout; --publish lands it as the next
               version with its record once every gap has a choice (while
               one is open nothing is published), asking first at every
               window part of the merged text (no answer given for you),
               --into sets a draft's whole text to the merged text in one
               write — what the draft held is replaced and named, and
               --undo <draft> puts it back while nothing else is written
               there (refused whole where the draft changed since; a draft
               that carries this merge already keeps what was written in
               it) — --new in a fresh draft staged from the head, or in
               the draft your landing of this merge stands in; a newer
               version published since is told; --undo puts a draft back
               as it stood before a merge landed in it (with --withdrawal
               it puts back the merge a withdrawal took out), --withdraw
               takes the merge out of a draft and keeps the words; a draft
               of another account is refused (another account's fork goes
               as --fork); no person door
  share        share a draft (--doc <D>) or your whole account
               (--whole-account) with ONE account (--to <account>); or
               --privash one draft: open it to every account on this
               board, never a guest, until you revoke; --revoke <grant>
               withdraws a share (the reader keeps what it fetched);
               --list what you shared, what is shared with you and what
               is privashed here. The draft that holds the new words of
               your changes of a project is shared with nobody by itself:
               it says why, and names each file's own draft, which can be;
               the statement before the act, then a
               typed confirmation at a terminal — --yes stands for it
               elsewhere; one JSON document on stdout; no person door
  restore      put a draft back as it stood at an earlier position: the
               state read as of --at is set as the draft's whole
               arrangement in one write, words a publication since made
               public coming back as the published words they became;
               refused where the draft changed between the read and the
               write; a merge the draft carries stands, and is said; one
               JSON document on stdout, naming the position that puts the
               restore back; no person door
  hint         print a registry's root hint, read off its board as a
               guest (no key, no session): the line a reader is given to
               find this registry; it is a setting the reader can change;
               the board's origin first, then each --also, then the realm,
               the fingerprint of the key set the board's claimant
               enrolled at its genesis, and with --fork the fork point of
               a forked lineage; one line on stdout; no person door
  resolve      find the board a cross-board address lives on, through the
               registry the root-hint setting names: the address is one
               global tumbler, its node field the prefix the registry
               binds, and the rest is read at that board; the registry is
               read as a guest (no key, no session) into a mirror kept
               beside the key store, read afresh to the registry's head
               at every run; BOUND prints one line on stdout, the origin
               to dial, then the address in that board's local form, the
               prefix swapped for 1; every other named state — the prefix
               unregistered, retired, bound and not reachable, the hop
               not made — is said on stderr, nothing on stdout, exit 3;
               --json one object on stdout at every state; no person door
  deposit      tell the registry where your board is: deposit the endpoint
               of a registered board at its node account (--account), on
               the board that account is on (--board), naming the board's
               own origin (--origin, repeated in the order a reader tries
               them); the account's home page is made first where it is
               missing, born published; a later deposit names the one it
               replaces, and nothing is erased; the record is signed by a
               key of the node account's own set, the board owner's — the
               service that hosts a board holds no such key and signs
               nothing; stdout carries the endpoint's address, and under
               it the address of the one it replaces; no person door
  hire         hire an agent (a person door): make its account beneath
               the space for your agents and write its first key record
               — the agent's own working key, read from --payload as
               `skep keygen --payload` printed it on the agent's host,
               beside two custody sheets this command makes for you to
               keep; what the agent will be able to do is stated first;
               you compare the key's fingerprint with the agent's host
               and type its first group; the agent's home page is then
               made, and only then its principal printed — the number
               the agent's program takes as a setting; --anchorless hires
               with no custody sheets, once its costs are stated and
               typed; --replaces <address> names the agent's account
               this one replaces, and a key that account already held is
               refused; a run that stopped part way is resumed by
               running it again, and makes no second account
  register     ask a registry for your org's place in it (a person door):
               make the keys on this device and print the signed request
               the registry's door takes — your org's own root pair and
               its node pair, four anchor sheets, each written, read back
               and verified before anything is printed, beside this
               store's device key: the one it holds is named and no second
               is made, and where it holds none one is made after the
               sheets; --existing-board is for an org that already has
               its board: the node pair alone, two sheets, and the device
               key that board's key set already holds, taken as this
               store's own and not checked; --door names the one door the
               request is for and is checked for its form alone — no
               board is read, no connection opened, nothing written to
               any board; file one sheet of each pair to a place, never
               both sheets of one; stdout carries the request as one line
               to pipe, copy or redirect, never edited, and each key's
               name and fingerprint are said beside it for the comparison
               with whoever approves it; a request serves its one door,
               and its sheets belong to that one application
  review       list the requests at your registry's door, read off its
               board as a guest (no key, no session): three blocks on
               stdout — WAITING, APPROVED AND NOT COLLECTED, CLOSED — each
               request by its link address, the name approve and deny
               take, with its kind, its time, the approval check's
               verdict or its answer, and each key's label beside its
               fingerprint; the door's identifier and the policy standing
               are said on stderr; a door with no policy lists nothing;
               it writes nothing; no person door
  approve      approve a request at your registry's door (a person door):
               skep approve <request>, the request's link address as
               review prints it; the approval's check is run again, and
               where it passes you compare the request's keys and type
               the first 8 hex of its device key's fingerprint; then, in
               order, the org's node account is made and given the
               request's node keys, the next prefix is bound to it and
               read back, and the approved answer is written on the
               request's thread; where the check fails the request is
               answered refused, with its fault, and nothing else is
               written; at an open door alone — at an invitation-only or
               an n-vouches door it is refused, naming the mode; a run
               that stopped part way is resumed by running it again, and
               makes no second account, binding or answer; where another
               of your consoles took the request first, this one sends no
               answer and retires a prefix it bound; with --auto
               the unattended hand instead: it runs until stopped, reads
               the queue every 10 seconds and approves or refuses each
               waiting request under this key, the registrar's labeled
               device key; it takes no request, needs no terminal, and
               refuses to start unless the policy is open admission
               approved by auto; SIGINT or SIGTERM stops it between two
               requests, never inside one
  deny         deny a request at your registry's door (a person door):
               skep deny <request> under --clause, the position of a
               ground in the policy standing, counted from 1; the answer
               cites the policy's version and the clause, and says
               nothing of the applicant; you type the first 8 hex of the
               request's device key's fingerprint to confirm; an
               officer's act, at every admission mode
  set-policy   publish your registry's door policy (a person door): skep
               set-policy <file>, the policy as one canonical JSON
               object; the file is checked first — at most 16384 bytes,
               an admission policy as every reader parses one, and no
               secret in it that skep knows — and a file that fails is
               refused before anything is asked or written;
               the door's policy document is made where it is missing,
               and the file is published as its next version, which you
               confirm by typing publish; where the version standing
               already holds the file, nothing is published
  import       bring a project's files in as a tree, published or private.
               PUBLISHED: skep import <folder> --published makes a project
               that anyone who can read the board reads for good, of the
               folder as it stands; with --git <revision> of a git commit in
               its place, the whole repository at <folder> as that commit has
               it. It shows its whole plan and waits for a yes to exactly
               that: the word publish typed at a terminal, or on the line
               --yes=<digest>, the digest that the plan gives. Off a terminal
               with no digest it writes nothing, answers the plan with its
               digest and ends 3. Where anything of it has moved since, it is
               stated again, and an old digest ends restated.
               What goes out: all of it is looked through for secrets, at the
               plan and again before the first public write, and a match
               publishes nothing. Before the project has its state all of it
               is read back as a stranger reads it, and written out into a
               folder of its own, among the system's temporary files or where
               --proof <folder> says, which is tried before anything is sent
               and taken away at the end; both are held to the source.
               A folder in git that holds what its commit does not, an edit or
               a new file, is refused before the yes, with each named;
               --allow-dirty takes it as it stands. That flag is no yes and
               lets no secret by. No word is public before every word is
               gathered, and a file that changes meanwhile stops it, with
               nothing public. The folder gets a .skep-folder, which says
               which project was made of it, and no other file there is
               changed. Afterwards its files are skep's to write, by skep
               export, and no edit made there is lost; where the project
               follows a branch they stay git's to write. Nothing is published
               as the space of an account's agents.
               The branch: a commit's project follows the branch that the
               revision goes through, or the one that --ref names, and none
               where the commit is named by its id or a tag; a folder's
               follows the branch that HEAD is on where the folder is all of
               that commit and nothing else, and else none.
               Afterwards: nothing in this build changes a project once it
               stands. A file that should not have gone out stays readable for
               good: where it holds a secret, make that useless where it was
               issued, at once.
               PRIVATE: skep import <folder> --private makes a look, for
               reading and not for work: you, your agents, the accounts above
               and beneath yours, anyone you ever grant it, anything running
               on the machine this board runs on, where the board trusts that
               machine, and whoever runs this board can read it; it publishes
               nothing. It says its plan, writes the tree, and reads it back
               against the files. It asks nothing, but where another account
               holds a grant of your whole account and would read the look at
               once: it names that account then and waits for the word import,
               or for the plan's digest by --yes=. It leaves a .skep-folder in
               the folder that says which look was made of it, on which board
               and by whom; the folder stays yours to work in, and no export
               writes into it. What the look brings in stays on the board for
               good. Run again where nothing has changed it writes nothing on
               the board, and where something has it makes another look beside
               the first; a file that changes before the first write has the
               plan shown again, once.
               ONE THAT STOPPED is gone on with by --continue, or given up by
               --abandon. A look, and a project of which a word is public, can
               be gone on with: a commit's from any clone that holds the
               commit, a folder's at its own path and with the files that it
               still needs as they were, under the options it was started
               with, which the line need not give; no word goes out twice. A
               file that is new by then is left out and named. A project of
               which nothing was public is begun anew by the same line. To
               give one up says first what stays for good, and of a project
               waits for a yes; what was public stays so. A start over a
               source of which such an import stopped, or is still at work,
               writes nothing, says what stands and what has changed, and
               leaves the choice to you. Wherever a published one ends it says
               what is public.
               Interrupted once it sends or writes, it makes no other write
               and says what stands; a second interrupt ends it at once.
               --dry-run prints the plan and ends as the act would: a row a
               file, a row a path left out with the reason, what goes by
               upload, and what a person would not guess; nothing is then
               written, on a board or in the folder.
               With neither kind it would bring files into a tree that stands,
               which does not stand yet: in the folder of a project it says
               what stands, and writes the .skep-folder again where that is
               lost.
               Your keys: no import takes a folder that a person's keys stand
               in, your home folder mostly, nor one above it; one beneath can
               be imported. Nothing in a folder called .skep or .skep-folder
               comes in, nor, of a folder, a .DS_Store that no commit holds.
               Which files: in a git repository a folder is read by git's own
               set, its .gitignore files, its info/exclude and your own git
               settings: what git tracks comes in, and what it neither tracks
               nor ignores; and a .skepignore is read over both, whichever act
               made the folder, unless the repository ignores it and tracks
               nothing in it; where git fails, or says a word beside its list,
               the import stops. In a folder of no repository the .gitignore
               and .skepignore files in it are gone by, and none of git's
               other lists. --git brings in a commit whole, as git stores it,
               less what the .skepignore files in it leave out.
               No form of it starts a program that a repository's settings or
               attributes name, a filter among them: of a file with a filter
               it says that nobody knows whether it was edited.
               Each secret found is told by its place and its kind: a private
               import goes on, and a --dry-run with --published ends 3 as the
               act would.
               A board that is busy, which it says by a 503 of any name but
               index_failed, or that could not store a write, which it says by
               durability, or that does not look words through yet, by
               index_rebuilding, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds, and at the requests that
               send a file or fetch one after 200, 400 and 800; still busy
               then, it ends stopped, 3, with the way on. On a board that
               takes no uploads an import that has a file to send is refused,
               with the line that goes on without it.
               Which board and as whom, where the line does not say, is what
               the .skep-folder of the folder that it names says, then the
               variables; no person door
  trees        list the trees of your account, or of the one given: the
               position it was read at, and a row a tree, its address,
               whether it is published, how far it came, the day it was made
               and its label; a private tree is listed to whoever may read
               it, and a tree whose import stopped with where it stopped,
               and, of your own, with the line that goes on with it and
               where that is typed, and the one that gives it up; the board
               and the person are those of the folder you stand in where the
               line names none; no person door
  export       write a tree out into a folder: skep export <tree>
               [<folder>], every file of its current state byte for byte as
               the board stores it, in a new or an empty folder, or in a new
               one here called what the tree is, or in the folder that a
               published project was made of, where that follows no branch;
               the folder is output, for a
               build or a test to run on, and an edit made there is not kept
               in skep; a .skep-folder in it says what it is a copy of, so
               typed in that folder, or beneath it, skep export alone brings
               it up to date: only what differs is written, a file the tree
               no longer has is removed, one deleted there is written again;
               a file that somebody edited or made there is never deleted: in
               the way of the tree's it is moved whole under
               .skep-folder/aside with the version it was made from, and
               named first, and out of its way it is left and named; whatever keeps the folder from being
               brought to the state whole is found and said before any of it
               is touched; with --change <change>, in a folder of the project,
               it writes a change of yours, laid over the state that the change
               is over: the folder is in that change from then on, so that skep
               export alone writes there what the change has by then, and no
               later state of the project; a change of which an edit was
               stopped, or is at work, is not written, and the file is named; a
               folder is in one change, and another one, or the project without
               it, goes into a new folder; a run that was stopped is finished by the same
               line; a board that is busy, which it says by a 503 of any name
               but index_failed, is asked again at every read of the tree,
               three times, after 200, 500 and 1000 milliseconds; at a stored
               file's fetch, where it answers fetch_busy, after pauses that
               begin at 200 milliseconds and double up to 5 seconds, 28 times,
               for 120 seconds in all; the fetch is made anew too where its
               line breaks or falls silent, 3 times in all; the requests that
               open the session and the first read, of the board's chain, are
               asked once, so a board that is busy at one of them stops the
               run; and a fetch that is not over within the time that its file
               is given, 775 seconds and one more for each 256 KiB, stops it
               too, and so does an answer whose head is not whole within 52
               seconds and one more for each 256 KiB, or a refusal that is
               not within 30; a published tree is read with no key; which kind the tree
               is it says, and what changes it: a published one is changed
               through skep, and a private one is a look, in which nothing is;
               it writes nothing on the board; no person door
  list-tree    give every path of a project: skep list-tree <project>, its
               address as trees lists it, as it stands now, or with --at as
               it stood; a line that names the project, the state and the
               position that it was read at, and a row a path: file, runs
               (a file that may be run) or symlink, and then the path as a
               shell takes it, of a symlink with what it leads to
               What it reads: the project, its states, the links and names
               of the one, and whether its owner lists it, each kind by
               lists of up to 4096; so some ten requests for a few thousand
               paths, and never one a path; and with a key the six that
               open and close a session
               In the project's folder, which export or import made, and
               beneath it, no project need be named, and each path is
               spelled from where you stand; the board and the person are
               then the folder's where the line names none. A line that
               names another project or another board is read as outside of
               the folder
               A board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds; no other answer is
               asked for again, and one that does not come ends the read
               It ends 0 where the whole list is given, one of no path among
               them; 1 where the board refuses, a project that you may not
               read among it; 2 where the line is wrong or names no project;
               3 where skep refuses, as at an import that stopped, at a
               state of another project or at a position that the board has
               not reached, where the board stays busy, and where whoever
               reads the output goes away; 4 where no answer came. No part
               of a list is given but where the output was cut
               A published project is read with no key; it writes nothing;
               no person door
  read-lines   give the lines of one file with their numbers, as skep holds
               it: skep read-lines <path> --tree <project>, or in the
               project's folder skep read-lines <path>, from where you
               stand; or skep read-lines <address>, by the address of a
               version or of a draft, with no project named; --lines gives
               some of them, and --at reads the file as it stood
               With --change <change> the file is given as that change of yours
               has it, edited or not, and it says which; that needs a key.
               Where the record of the folder names the change, --change can be
               left out, and --at reads the project. It says too where the
               change is not whole, and where the project has a later state
               than the change is over
               First comes a line that names the file, the project, the
               state, the version and the position that it was read at; then
               a row a line, its number, a tab and its words. A line ends at
               a line feed alone. A sign that a terminal acts on or does not
               show is written by its number, as <U+001B>, with * before the
               line's number; --json has the words themselves, in text, or
               in text_hex where they are no UTF-8
               What reads as an address is taken for one, and what opens
               with a dash for a flag: a file called so is typed with ./
               before it, as ./1.0.1.0.9 or ./-n
               What it reads: what list-tree does, which an address needs
               nothing of; and of the one file how long it is, and its words
               131072 bytes a request. The words of a private look are read
               as they stand now, and again where they changed meanwhile,
               five times at most; it keeps no earlier ones
               Where the file in your folder is not what is given, or is not
               there, it says so
               A board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds; no other answer is
               asked for again, and one that does not come ends the read
               It ends 0 where all that was asked for is given; 1 where the
               board refuses, what you may not read among it; 2 where the
               line is wrong or names no project; 3 where skep refuses: a
               path with nothing at it, a folder, a symlink, a file that is
               no text, a project's own address, lines that the file does not have, those that it has
               being given first, a state of another project or a position
               that the board has not reached; and 3 too where the board
               stays busy or whoever reads the output goes away; 4 where no
               answer came
               A published project is read with no key; it writes nothing;
               no person door
  edit-text    put exact words in the place of others, in a file of a project or
               in a private draft: skep edit-text <path> --change <change> --old
               <words> --new <words>, in the project's folder from where you
               stand, or with --tree <project> from its root; or skep edit-text
               <draft> --old <words> --new <words>, the draft by its address. The
               old words stand exactly once in it, or nothing is written, and how
               often they stand is said. Give enough of the words around them;
               they may run over several lines. An empty --new takes the old
               words out. Words that are spelled as a flag of skep's are joined
               by a =, as --old=--json
               --edits <file> makes a list of such edits, or --edits - one from
               standard input: in their order, each on what those before it
               leave, and all of them in one write or none. A list is JSON,
               each sign of it in UTF-8, a line end within words as \\n and a
               double quote as \\\":
               [{\"old\": \"a red door\", \"new\": \"a green door\"},
                {\"old\": \" and a bell\", \"new\": \"\"}]
               What nobody changed keeps its place and its address, and each
               link on it leads there still, the words between two edits too
               A file of a project is edited in a change alone, one of yours that
               skep change new began; where the record of the folder names it,
               --change can be left out. The project stays as it is, for
               everybody, nothing of the edit is public, and the file in your
               folder is not touched. The file is the one of the state that the
               change is over, also where your folder shows another, and a
               second edit goes on from the first. Where a line was stopped half
               way the change is not whole: it says so, with the file, and the
               same line typed again finishes it. Where another run wrote in the
               same file meanwhile and the change does not count this edit yet,
               it says that and ends 3. Nothing is written in a change that holds
               something this build does not know
               It shows the lines that changed as diff does, and the line that
               puts a draft back, or takes an edit out of a change. Nothing is
               written into what is published, into another account's draft, into
               a private look, or where the draft changed between the read and
               the write
               What it reads: six requests to open and close a session, some five
               that tell whether the draft is a look's, and the draft, 131072
               bytes a request; and it writes once. In a change it reads the
               project's state and the change's document too, some twenty
               requests, and writes three times, at a file's first edit five. A
               board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times, after
               200, 500 and 1000 milliseconds. Where no answer comes to the
               write, the same request goes out once more, which is said: the
               board takes it once at most
               It ends 0 where the edit is in, or the new words are the old
               ones; 1 where the board refuses, as another account's draft or
               one that changed meanwhile; 2 where the line is wrong; 3 where it
               is refused by skep, where the edit is in and whoever reads the
               output goes away, and where it is in a file's draft and the
               change does not count it yet; 4 where no answer came: it says that nothing
               was written, or that this is not known. The same line can be
               typed again: where its edit is in, nothing is written, it says
               so and ends 3
               It publishes nothing and asks for no yes; no person door
  diff         show all that a change did, or that a draft changed: skep diff
               --change <change>, every file of that change against the state
               that it is over, and skep diff <path> --change <change> one of
               them, in the project's folder from where you stand, or with
               --tree <project> from its root. Where the record of the folder
               names the change, --change can be left out. It tells nothing of
               files that were edited in a folder by hand. It says where the
               change is not whole, and where the project has a later state by
               now
               Or skep diff <draft>, by its address, against the version that it
               was made from, or with --since <address> against another version,
               a mark or a draft. A draft that was made from nothing has no such
               version: --since is then asked for, and nothing is picked
               First comes a line that names the two, the position and how
               many lines are new, gone and moved. Beneath it each part that
               changed stands under a line that opens with @@, with two lines
               around it: + is a line that is new, - one that is gone, > one
               that was moved here with its words the same, < says where lines
               went that were moved, and a line that opens with a space is
               unchanged. Behind the sign is the line's number, in the draft
               or, at -, in the other; then a tab and the words. Every line is
               shown. Where the two share no word none is, and it says how each
               is read. A sign that a terminal acts on is written by its
               number, as <U+001B>, with * before the line's number; --json
               has the words themselves
               It says too what the lines do not show: which were moved, and
               which were typed again word for word, on whose old words a link
               does not lead here
               What it reads: six requests to open and close a session, some
               ten for the two texts and what was published of them, and the
               words, 131072 bytes a request. A board that is busy, which it
               says by a 503 of any name but index_failed, is asked again at
               every request, three times, after 200, 500 and 1000
               milliseconds
               It ends 0 where all is shown, or nothing changed; 1 where the
               board refuses; 2 where the line is wrong; 3 where skep refuses,
               as where no version is known to compare with, and where whoever
               reads the output goes away; 4 where no answer came
               It writes nothing; no person door
  change       begin a change of a project, in private: skep change new
               --hidden -m <title>, in the project's folder or with --tree
               <project>. A change is one piece of work on the project's files,
               and the place that later edits of them go into. The title says
               what it is for, in one line
               --hidden is required: nobody else is told of the change, not its
               title, nor whose it is. Without it a change is one that everybody
               sees from its start, and with --for it names the issue that it is
               for: neither is built yet, and each is refused, with the line that
               works
               It is over the project's current state, also where your folder
               shows an older one. The folder is not touched, and is not in the
               change
               Before it writes it says the title, the project and the account
               whose name the change bears; the changes that you have open there
               already, of which the new one holds nothing; who can read it all
               the same: the accounts above and beneath yours, every agent of
               yours among them, whoever runs the board, and each account that
               you shared your whole account with. Where there is one of those it
               waits for the word begin, typed at a terminal, or for
               --yes=<digest>, the digest that it gives
               Its files are edited by edit-text, and shown by diff and
               read-lines, each given the address of the change; the answer has
               the line for a first edit. In the project's folder it gives the
               line of skep export too that writes the change into that folder,
               to be built and tested there
               What it cannot do yet: this build seals no change and lands none.
               Until a later build does, it stays private: no publication, no merge
               and no share by itself lets out its title or its new words
               It is refused in a private look, where the project follows a git
               branch, and where its import has not ended
               What it prints is begun and the address of the change, by which
               later commands name it. The same line typed again begins another
               What it reads: six requests to open and close a session, some
               twenty of the project, its state and your account, and three for
               each change that you have open there; and it writes four times,
               the first time in a project six. A board that is busy, which it
               says by a 503 of any name but index_failed, is asked again at
               every request, three times, after 200, 500 and 1000 milliseconds.
               Where no answer comes to a write, the same request goes out once
               more: the board takes it once at most
               It ends 0 where the change is begun; 1 where the board refuses;
               2 where the line is wrong or names no project; 3 where skep
               refuses, and where it waits for a yes; 4 where no answer came: it
               says that no change was begun, or that this is not known
               It publishes nothing; no person door
  allow        let ONE exact value past the check for secrets, where it is
               no secret or is a dead one (a person door): skep allow
               <draft>, or a file's or a folder's path; you never type the
               value: each one found there is listed by its kind and its
               places, you pick one by its number, are told that every act
               may then give it out, from any file and in any project, and
               that what goes out so is public for good, and type allow;
               any other value is stopped as before; what is written is a
               public line
               signed by you that names the value by a fingerprint and
               never spells it, and every act that gives the value out
               names that line; it counts for you and every agent of
               yours, so an agent's account writes none; --undo stops the
               value again from then on, and what went out meanwhile stays
               public, by the address of any line for it, or by what
               holds the value: the line that counts for it is taken back
               and named; it asks no yes and needs no terminal but where
               it finds several

flags (a flag beats its env variable; a variable set empty is unset):
  --board <origin>      the board, a canonical origin (env SKEP_BOARD)
  --dir <path>          the key store (env SKEP_KEYSTORE; default ~/.skep)
  --key <path>          one key file, bypassing the store's lookup (env
                        SKEP_KEY): read at session, verify, bind,
                        fingerprint, merge, share, restore, deposit,
                        register, approve, deny, set-policy, import,
                        trees, list-tree, read-lines, edit-text, diff,
                        change, export, allow and accept --reprint, an anchor file
                        refused where the key signs; at register it names
                        the device key, where the store holds several; at
                        approve --auto it names the registrar's labeled
                        device key;
                        refused where enroll, retire and hire sign, their
                        walks taking none yet; not consulted elsewhere
  --principal <n>       the principal (env SKEP_PRINCIPAL), read at
                        session, verify, enroll, recover, retire, rotate,
                        handoff, hire, merge, share, restore, import,
                        trees, list-tree, read-lines, edit-text, diff,
                        change, allow and export (at an
                        import's plan beside a board alone; at export,
                        list-tree, read-lines, edit-text, diff and change in a
                        working folder, the one its record names where omitted) — where omitted, the store's one binding at the
                        board (a store that has hired holds its agents'
                        lines too, and then names its own); at bind, the
                        reply's where omitted; at claim, the new account's
                        id, 1 where omitted; at deposit, the one the board
                        seats at --account where omitted; at approve, deny
                        and set-policy, the one the board seats at its
                        claimant, the door's own account, where omitted;
                        not consulted elsewhere
  --label <text>        a byline (keygen, rotate, accept; at register, of
                        the device key it makes, refused where the store
                        already holds one; refused at import, where --name
                        names the tree, and refused at export, whose folder
                        is typed; refused at list-tree,
                        refused at read-lines, refused at edit-text,
                        refused at diff and refused at change, which name nothing)
  --json                one JSON document on stdout (verify, health,
                        fingerprint, resolve, import, trees, list-tree,
                        read-lines, edit-text, diff, change, export; merge, share, restore and allow print one always, so the flag
                        changes nothing there)
  --version             this program's version and the commit it was
                        built from, the one that a record it writes names;
                        or that no commit holds what was built; one line on
                        stdout
  keygen:   [--payload]  [--anchors, and with it  [--paper]
            [--anchor-label <l>]... (two at most)
            [--anchor-out <dir>]... (one per anchor, two at most)]
  claim:    [--name <display name>]  [--anchor-out <dir>]... (two at
            most)  [--paper]; or --hosted <payload|-> without them
  session:  --close -
  fingerprint: [--select <fp-prefix|label>, or --key <path>; never both]
            [--payload]
  verify:   --payload <file|->  --anchor <path> (once per anchor)
  bind:     --account <address>  --payload <reply|->  --anchor <path>
  enroll:   --payload <file|->; or --reply <fp-prefix> without it
  recover:  [--anchor <path>]  [--lost <fp-prefix>]...  [--stolen]; or
            --anchor-lost  [--anchor <path>]  [--lost <fp-prefix>]
            [--anchor-out <dir>]... (two at most)  [--paper]
  retire:   --fingerprint <fp-prefix>
  rotate:   [--label <l>]  [--payload <file|->]
  handoff:  --account <address>  [--payload <file|->  [--anchor <path>]]
  accept:   --account <address>  [--label <l>], and the pair
            ([--anchor-out <dir>]... (two at most)  [--paper]) or its
            decline (--no-anchors); or --reprint  [--anchor <path>]...
  merge:    --doc <D>  --kind <address> (env SKEP_MERGE_KIND; the merge
            record kind's type address)  and one side: --alternative
            <D.k.m>, or --draft <S> [--base <D.k>], or --fork <F>
            (another account's fork of a published version of D,
            readable to you — a draft of D's owner's own account is
            refused here and goes as --draft; its base is read up
            from where the board records it standing: the version a
            landing into it last moved it to, else the one it was
            forked from)
            [--head <D.h>] (else the
            feed's last trunk version)  [--journal <J>] (a private
            document of yours, else the account's private journal: a
            merge record is kept only in a private document, so a
            published one is refused before any write and no
            publication publishes a record; what a merge makes public
            is its version and, at a published daughter, the claim
            riding its shot)  [--resolve <gap>=<choice>]... (a gap
            that nobody settled is told with every choice it has and how
            each reads; nothing is published while one is open: that ends
            3. A choice: keep:<side> (the whole of what that side has
            there)  both  order:<side>,<side>...  omit  as_it_reads
            (what a draft that carries the merge has there now)
            after:<address>  before:<address> (into a draft alone); a
            side is its index as the report numbers it; words of your own
            are put there with the tools, in the draft that --new makes)
            [--as-of <P>] (the position of the report the choices were
            read from, its as_of: a line that lands needs it, and takes
            no choice where the head or a side has changed since)
            [--no-dedup]  [--retype]
            [--retries <n>]  [--publish, or --into <draft> (the draft's
            whole text set to the merged text, what it held replaced and
            named: --undo <draft> puts it back while nothing else is
            written there, and restore after that; one that carries this
            merge already keeps what was written in it), or --new];
            with none it composes and prints; at --publish each window
            part of the merged text is answered by name, none for you
            (the refusal lists them and exits 1, publishing nothing):
            [--window <E.j>]... windows words a record names as
            published in <E.j>, [--leave-out <E.j or origin>]... leaves
            words out, [--keep-private <origin>]... keeps words behind a
            placeholder. A passage of a change that is not handed in is
            published by no answer: --leave-out leaves it out (without it
            the merge ends 3, publishing nothing); or --undo <S>  --kind
            <address>  [--journal <J>] without them (the draft back as it
            stood before the merge landed, its base restored, the merge
            taken out — refused where the draft changed since); or
            --undo <S>  --withdrawal <P>  --kind <address>  [--journal
            <J>] (the merge the withdrawal at position P took out put back
            as it stood — refused where the draft changed since); or
            --withdraw <S>  --kind <address>  [--journal <J>] without
            them (the merge taken out, the words kept, the draft's next
            version an ordinary one)
  share:    --doc <D> --to <account>; or --whole-account --to <account>;
            or --doc <D> --privash; or --revoke <grant>; or --list; and
            [--yes] at a share, a privash or a revoke, required where
            stdin and stderr are not both a terminal
  restore:  --draft <S>  --at <n> (a commit position before the draft's
            current one, as the change feed and the acknowledgments
            number them)
  hint:     --board <origin>  [--also <origin>]... (a further origin of
            the same registry, tried after those before it: written as
            given, and never dialed)  [--fork <address>] (the address of
            the fork's succession record; never inferred)
  resolve:  --address <address> (one global tumbler, as the wire spells
            it; a bare prefix resolves the prefix alone)  --root-hint
            <line> (env SKEP_ROOT_HINT; required, and no default: the
            registry's root-hint line as `skep hint` prints it, its
            origins in the order they are tried, then realm:<64 hex>)
            [--dir <path>] (the mirror is kept under the key store, in
            registry/<the realm's 64 hex>/)
  deposit:  --board <origin> (the board the node account is on: the
            registry's)  --account <address> (the node account, in that
            board's own form)  --origin <origin>... (the origin your
            board answers at, then each further one, in the order a
            reader tries them: written as given, and none dialed)
            [--principal <n>]  [--key <path>] (else the store's key for
            that board and principal)
  hire:     --payload <file|->  [--replaces <address>], and the custody
            pair ([--anchor-out <dir>]... (two at most)  [--paper]) or its
            decline (--anchorless)
  register: --door <identifier> (one quoted string, as the door
            publishes it: realm:<64 lowercase hex> door:<address>, with
            fork:<address> between the two on a forked lineage)
            [--existing-board]  [--label <l>] (the device key's, where
            one is made)  [--key <path>] (the device key, named)
            [--paper]  [--anchor-label <l>]...  [--anchor-out <dir>]...
            (four of each at most, in the order org root a, org root b,
            node a, node b; with --existing-board two, node a and node b)
  review:   --board <origin> (the registry's board; nothing else is read)
  approve:  <request> (the request's link address, as review prints it)
            --board <origin>  [--principal <n>]  [--key <path>]; or
            --auto without a request (the unattended hand: the key the
            registrar's labeled device key, the key store a folder this
            run is handed, never one it assumes)
  deny:     <request>  --clause <n> (the ground's position in the policy
            standing, from 1)  --board <origin>  [--principal <n>]
            [--key <path>]
  set-policy: <file> (the policy, one canonical JSON object of at most
            16384 bytes)  --board <origin>  [--principal <n>]
            [--key <path>]
  import:   <folder> (or any folder of a repository, beside --git)
            --private | --published  [--dry-run] (or -n: the plan alone, no
            board required)  [--git <revision>] (a branch, a tag, an id or
            HEAD, whose commit comes in and not the folder as it
            stands)  [--name <words>] (the tree's label, else the
            folder's or the repository's own name)  [--exclude
            <pattern>]... (one line of an ignore file each, the last that
            matches deciding, and all of them read after every ignore
            file)  [--per-byte <path>]... (a file that is not text, taken
            a byte at a time and sent by no upload)  [--board <origin>]
            (else the one that the .skep-folder in the folder names)
            [--principal <n>]  [--key <path>]; with --published
            [--allow-dirty] (a folder in git as it stands, with what its
            commit does not hold)  [--ref <branch>] (beside --git, the
            branch that the project follows)
            [--yes=<digest>] (the yes to the plan with that digest)
            [--proof <folder>] (where the folder of the proof is made); or
            [<folder>]  --continue  [--git <revision>]  [--yes=<digest>]
            [--proof <folder>] (an option that it is given and that is not
            the first start's stops it);
            or [<folder>]  --abandon  [--git <revision>]  [--yes=<digest>];
            or --abandon --tree <address>  [--yes=<digest>] (any import of
            yours that stopped, by the address of its tree)
  trees:    <account> (its address; else your own)  [--board <origin>]
            (in a folder with a record the board that it names)
            [--principal <n>]  [--key <path>]
  export:   <tree> (its address, as trees lists it; in a working folder the
            folder's own; else env SKEP_TREE)  [<folder>] (in a working
            folder that one, else a new one here)  [--at <state>] (a state's
            address, or a position of the board, whose state then it was), or
            [--commit <id>] (the state that came from that git commit, by its
            id or the first digits of it), or [--change <change>] (its address,
            as change new gives it; in a folder of its project, over its own
            state; else the one that the folder is in)  [--board <origin>] (in a
            working folder the board its record names)  [--principal <n>]  [--key
            <path>]
  list-tree: <project> (its address, as trees lists it; in its folder the
            folder's own; else env SKEP_TREE)  [--at <state>] (a state's
            address, or a position of the board, whose state then it was)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  read-lines: <path> (from the project's root, or in its folder from where
            you stand), or an address  [--tree <project>] (in its folder the
            folder's own; else env SKEP_TREE)  [--at <state>] (as at
            list-tree)  [--lines <n> | <n>-<m>] (those lines alone, counted
            from 1)  [--change <change>] (as that change has it, not beside
            --at)  [--board <origin>]  [--principal <n>]  [--key <path>]
  edit-text: <path|draft> (a path as at read-lines, or a draft's address)
            [--change <change>] (at a path: its address, as change new gave
            it; else the one that the folder's record names)
            [--tree <project>] (at a path)  --old <words>
            --new <words> (empty takes the old ones out), or --edits <file|->
            (a list of such pairs)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  diff:     <path|draft> (as at edit-text; with a change it can be left out,
            for every file of it)  [--change <change>]  [--tree <project>]
            [--since <address>] (at a draft: a version, a mark or a draft;
            else the version that the draft was made from)
            [--board <origin>] (as at edit-text)  [--principal <n>]
            [--key <path>]
  change:   new  --hidden  -m <title> (one line)  [--tree <project>] (its address,
            as trees lists it; in its folder the folder's own; else env
            SKEP_TREE)  [--yes=<digest>] (the yes to what is said, where another
            account would read the change at once)  [--for <issue>] (not built
            yet)  [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  allow:    <draft> (its address), or <path> (a file or a folder here), or
            <path> --git <revision> (as that commit stores it, from the
            repository's root)  [--lines <n> | <n>-<m>] (the values that
            start there alone)  [--dead-since <yyyy-mm-dd>] (the secret was
            made useless, and since when); or --undo with the line's
            address, or with any of those that holds the value;
            [--board <origin>]  [--principal <n>]  [--key <path>]

git's words beside skep's, at an import and at an export:
  repository   the tree
  commit       a snapshot and its record
  tree object  a piece
  checkout     export
  pull         export and sync, the two acts it covers; sync does not
               stand yet
  revert       revert, of one landed change, which keeps every later one,
               and beside it undo, which takes back every later state too;
               neither stands yet
  HEAD         the current snapshot
  a branch     the one ref a tree follows
  a tag        a release

exit codes: 0 done, 1 the board refused, 2 usage, 3 halt and surface,
4 transport. 3 is also the end of an act that the check for secrets
stopped: it found one in what the act would publish, or could not judge
all of it, and nothing was published. stdout carries data; stderr carries
talk. A retirement's confirmation is typed at the terminal, and allow's
too, and no --yes stands for either. share takes a bare --yes, for a share, a
privash or a revoke off a terminal; import takes --yes=<digest>, for a
published import, its --continue and its --abandon, and for a private one
that another account would read at once, as change does, and never a bare one.
Any flag's value may be joined to it by a =, as --board=<origin>.
";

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
    /// The help of one of its commands; `None` where the program has one help for
    /// all of them.
    help_of: Option<fn(C) -> String>,
    /// What it says of a word that is none of its commands, where it says anything.
    help_of_a_word: fn(&str) -> Option<String>,
}

impl<C> Grammar<C> {
    /// Returns whether `text` is a flag one of the grammar's rows names.
    fn rows_name(&self, text: &str) -> bool {
        self.rows.iter().any(|r| {
            r.once.contains(&text) || r.repeated.contains(&text) || r.switches.contains(&text)
        })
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

/// The `skep` command's grammar.
///
/// It holds [`GRAMMAR`]'s rows, [`GLOBAL`]'s flags and `--json`.
const SKEP: Grammar<Command> =
    Grammar { program: "skep", rows: &GRAMMAR, global: &GLOBAL, every: &["--json"], help_of: Some(help::of), help_of_a_word: help::of_gits };

/// Returns the help of `command` alone, as `skep help <command>` prints it.
pub fn help_of(command: Command) -> String {
    help::of(command)
}

/// Returns the command that `verb` names.
pub fn command_of(verb: &str) -> Option<Command> {
    GRAMMAR.iter().map(|row| row.command).find(|command| command.verb() == verb)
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
        return Err(Usage("a command is required".into()));
    };
    let help_of = |command: C| grammar.help_of.map_or(Parsed::Help, |of| Parsed::HelpOf(of(command)));
    if first == "--help" || first == "-h" || first == "help" {
        // What the help is asked of: a command, or a word of git's.
        let Some(of) = argv.next().map(text).transpose()?.filter(|of| !of.starts_with('-')) else { return Ok(Parsed::Help) };
        return match grammar.rows.iter().find(|row| row.command.to_string() == of) {
            Some(row) => Ok(help_of(row.command)),
            None => (grammar.help_of_a_word)(&of).map(Parsed::HelpOf).ok_or_else(|| Usage(format!("no help stands for `{}`: it is no command", clipped(&of)))),
        };
    }
    if first == "--version" {
        return Ok(Parsed::Version(version_line(grammar.program)));
    }
    let Some(row) = grammar.rows.iter().find(|r| r.command.to_string() == first) else {
        return Err(Usage(format!("unknown command `{first}`")));
    };
    let mut paths = HashMap::new();
    let mut line = Line { command: row.command, values: HashMap::new(), switches: Vec::new(), operands: Vec::new(), paths: HashMap::new() };
    // Keeps a path that is no text, given at `at`, and returns what stands for
    // it on the line.
    let mut path = |at: &str, arg: OsString| match arg.into_string() {
        Err(arg) if row.operands.contains(&FOLDER) && PATHS.contains(&at) => {
            let shown = arg.to_string_lossy().into_owned();
            paths.insert(at.to_string(), PathBuf::from(arg));
            Ok(shown)
        }
        Ok(arg) => Ok(arg),
        Err(arg) => text(arg),
    };
    while let Some(arg) = argv.next() {
        let at = row.operands.get(line.operands.len()).filter(|_| !arg.as_encoded_bytes().starts_with(b"-"));
        let (arg, joined) = split_at_the_sign(arg, row.once);
        let arg = path(at.copied().unwrap_or_default(), arg)?;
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
        if grammar.rows_name(flag) {
            let instead = row.forms.iter().find_map(|form| match *form {
                Form::Instead(other, words) if other == flag => Some(format!(": {words}")),
                _ => None,
            });
            return Err(Usage(format!("`{}` is not a flag of `{}`{}{}", echoed(row.operands, &arg), row.command, instead.unwrap_or_default(), or_a_path(row.operands, &arg))));
        }
        // An operand: an argument that opens with no dash, where the
        // command's row takes one more.
        if let Some(last) = row.operands.last().filter(|_| !flag.starts_with('-')) {
            let name = row.operands.get(line.operands.len()).unwrap_or(last);
            if flag.is_empty() {
                return Err(Usage(format!("{name}: an empty value names nothing")));
            }
            if line.operands.len() == row.operands.len() {
                return Err(Usage(match &line.operands[..] {
                    [first] => format!("`{}` takes one {name}: `{}` is given, and `{}` is a second", row.command, echoed(row.operands, first), echoed(row.operands, &arg)),
                    _ => format!("`{}` takes {} and no more: `{arg}` is one too many", row.command, row.operands.join(" and ")),
                }));
            }
            line.operands.push(arg);
            continue;
        }
        return Err(Usage(format!("unknown argument `{}`{}", echoed(row.operands, &arg), or_a_path(row.operands, &arg))));
    }
    line.paths = paths;
    match row.forms.iter().find_map(|form| form.refusal(&line)) {
        Some(refusal) => Err(refusal),
        None => Ok(Parsed::CommandLine(line)),
    }
}

/// Returns `arg` as a refusal repeats it: at a command whose operand is a file's
/// path as one word of a shell's line, since the name may be another's and hold
/// a line end, by which it would pass for a line of skep's.
fn echoed(operands: &[&str], arg: &str) -> String {
    if operands.contains(&PATH) { shell_word(arg) } else { arg.to_string() }
}

/// Returns how a file is typed that is called `arg`, an argument that opens with
/// a dash, at a command whose operand is a file's path; nothing at any other.
fn or_a_path(operands: &[&str], arg: &str) -> String {
    if operands.contains(&PATH) && arg.starts_with('-') { format!(". A file called so is typed `{}`", shell_word(&format!("./{arg}"))) } else { String::new() }
}

/// Returns how words are given that are spelled as a flag of skep's, at the three
/// flags that take any words; nothing at any other.
fn or_joined(once: &[&str], arg: &str, value: &str) -> String {
    if ["--old", "--new", "-m"].iter().any(|flag| *flag == arg && once.contains(flag)) { format!(". Words that read so are joined by a `=`: `{arg}={value}`") } else { String::new() }
}

/// Parts an argument that opens as a flag does at its first `=`, where it has one: one
/// of two dashes, or one of one that is of `once`, the command's own that take a value.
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
    /// row: `export`'s tree and folder.
    pub fn operands(&self) -> &[String] {
        &self.operands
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
        Grammar { program: "skep-dev", rows: &GRAMMAR, global: &GLOBAL, every: &[], help_of: None, help_of_a_word: |_| None };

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
