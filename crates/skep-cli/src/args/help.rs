//! The help of one command, cut out of the whole help (SOURCE-CLIENT-1210).
//!
//! What a command does and which flags it has stands once, in
//! [`HELP`](super::HELP), under the command's own name. `skep help <command>` and
//! `skep <command> --help` print that part of it and no other command's, with the
//! flags that every command shares and this one reads; and ahead of it, at the
//! import and at a judgment, a whole line for each thing that people come for. A word of git's that
//! is no command of skep's is answered by its row of the table that sets the two
//! beside each other.

use super::{Command, HELP};

/// The flags that every command takes, each as one command's help says it, and
/// which commands read it.
///
/// The whole help says more of each, command by command; a test holds the two to
/// one another.
const SHARED: [(&str, &str, fn(Command) -> bool); 6] = [
    ("--board <origin>", "the board, a canonical origin (env SKEP_BOARD)", |command| !matches!(command, Command::Keygen | Command::Fingerprint | Command::Register | Command::Resolve)),
    ("--dir <path>", "the key store (env SKEP_KEYSTORE; default ~/.skep)", |command| !matches!(command, Command::Health | Command::Hint | Command::Review)),
    ("--key <path>", "one key file, in the place of the store's (env SKEP_KEY)", reads_a_key_file),
    ("--principal <n>", "the principal (env SKEP_PRINCIPAL); else the store's one at the board", reads_the_principal),
    ("--label <text>", "a byline, the name of the device's key", |command| matches!(command, Command::Keygen | Command::Rotate | Command::Accept | Command::Register)),
    ("--json", "one JSON document on stdout", |command| matches!(command, Command::Verify | Command::Health | Command::Fingerprint | Command::Resolve | Command::Import | Command::Trees | Command::ListTree | Command::ReadLines | Command::EditText | Command::Diff | Command::Change | Command::Seal | Command::Judge | Command::Export)),
];

pub(super) fn reads_a_key_file(command: Command) -> bool {
    use Command::*;
    matches!(command, Session | Verify | Bind | Fingerprint | Merge | Share | Restore | Deposit | Register | Approve | Deny | SetPolicy | Import | Trees | ListTree | ReadLines | EditText | Diff | Change | Seal | Judge | Export | Allow | Accept)
}

pub(super) fn reads_the_principal(command: Command) -> bool {
    use Command::*;
    matches!(command, Session | Verify | Enroll | Recover | Retire | Rotate | Handoff | Hire | Merge | Share | Restore | Import | Trees | ListTree | ReadLines | EditText | Diff | Change | Seal | Judge | Allow | Export | Bind | Claim | Deposit | Approve | Deny | SetPolicy)
}

/// What stands ahead of the import's own part: a line to type for each thing that
/// people come for.
const IMPORT_LEADS: &str = "  To look first, with nothing sent or written:
      skep import . --published --git HEAD --dry-run --board <origin>
  To publish a git commit as a project, which shows its plan and waits for a yes:
      skep import . --published --git HEAD --board <origin>
  To publish a folder as it stands, which does the same:
      skep import . --published --board <origin>
  To go on with one that stopped, in a clone that holds the commit, or, without
  --git, in the folder that it was begun of:
      skep import . --git HEAD --continue --board <origin>
  To give one up that stopped (what is public of it stays public):
      skep import . --git HEAD --abandon --board <origin>
  To bring a folder in as a private tree, to look at, and publish nothing:
      skep import . --private --board <origin>
";

/// What stands ahead of a judgment's own part: what it does, in one sentence, and a line
/// to type for each of the three words.
const JUDGE_LEADS: &str = "Say yes or no to a change that somebody handed in, or ask for it again with
something altered, with your reason, for everybody to read and for good.

  To look first, which gives the digest of what you were shown:
      skep change show <seal> --board <origin>
  To say yes:
      skep judge <seal> --accept -m <why> --read=<digest> --board <origin>
  To say no, that the change is not wanted:
      skep judge <seal> --decline -m <why> --read=<digest> --board <origin>
  To have it handed in again with something altered:
      skep judge <seal> --ask -m <what to alter> --read=<digest> --board <origin>
  Each of the three shows first what it would make public, and waits for a yes.
";

/// Returns the help of `command`.
pub(super) fn of(command: Command) -> String {
    let verb = command.verb();
    let mut help = format!("usage: skep {verb}{} [flags]\n\n", super::GRAMMAR.iter().filter(|row| row.command == command).flat_map(|row| row.operands).map(|operand| format!(" {operand}")).collect::<String>());
    let leads = match command {
        Command::Import => IMPORT_LEADS,
        Command::Judge => JUDGE_LEADS,
        _ => "",
    };
    if !leads.is_empty() {
        help += leads;
        help.push('\n');
    }
    help += &part(HELP, &format!("  {verb} "));
    help += "\nflags:\n";
    help += &part(HELP, &format!("  {verb}:"));
    for (flag, says, reads) in SHARED {
        if reads(command) {
            help += &format!("  {flag:<20}  {says}\n");
        }
    }
    help + "\n`skep help` lists every command, with the flags of each and the exit codes.\n"
}

/// Returns the rows of git's words beside skep's that open with `word`, whole, in
/// whichever case it was typed; `None` where it opens none.
pub(super) fn of_gits(word: &str) -> Option<String> {
    let (_, table) = HELP.split_once(GITS_WORDS)?;
    let table = table.split_once("\n\n")?.0;
    let same = |line: &str| {
        let named = line.trim_start().split("  ").next().unwrap_or_default();
        [named, named.trim_start_matches("a ").trim_start_matches("an ")].iter().any(|named| named.eq_ignore_ascii_case(word))
    };
    let (mut rows, mut within) = (String::new(), false);
    for line in table.lines() {
        within = if line.starts_with("   ") { within } else { same(line) };
        if within {
            rows += &format!("{line}\n");
        }
    }
    (!rows.is_empty()).then(|| format!("git's word beside skep's:\n{rows}"))
}

/// What the table of git's words stands under.
const GITS_WORDS: &str = "\ngit's words beside skep's, at an import and at an export:\n";

/// Returns the lines of `help` from the one that opens with `opening` to the next
/// that stands as far out as it does; nothing where none opens so.
fn part(help: &str, opening: &str) -> String {
    let mut lines = help.lines().skip_while(|line| !line.starts_with(opening));
    let first = lines.next().into_iter();
    first.chain(lines.take_while(|line| line.starts_with("   "))).map(|line| format!("{line}\n")).collect()
}
