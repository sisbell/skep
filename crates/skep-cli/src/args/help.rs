//! What `skep help` prints: the list, and one page for each command.
//!
//! A page is a text of its own under `args/help/`, and what it says of its
//! command is said there alone (SOURCE-CLIENT-1210). It opens with one sentence
//! and whole lines to type; then come the options, what to know, what the same
//! line does again, and last what the command reads, what it asks again and how it
//! ends (CLIENT-2979). The opening can be had alone ([`opening`]): it is what
//! stands beneath a line that was refused (SOURCE-CLIENT-1213). `change` has a page
//! for itself and one for each verb of two words beneath it.
//!
//! What the pages share is written here once: the options that every command takes,
//! each shown where it is read; how the runs end; and what is asked again of a busy
//! board. The list ([`list`]) is made of the pages: each command's line is its
//! page's first sentence, so the two cannot part (SOURCE-CLIENT-1211), and they
//! stand in groups (SOURCE-CLIENT-1212) beneath the usual path. A word of git's that
//! is no command is answered by one line ([`of_gits`]; SOURCE-CLIENT-1175), and a
//! word that is nobody's by the command that is spelled nearest ([`nearest`]).

use super::Command;

/// One page: what it is the help of, and its text.
struct Page {
    command: Command,
    /// The mark that the list has beside its sentence, where it has one.
    mark: &'static str,
    text: &'static str,
}

/// The marks: of a command that can make something public for good and waits for a yes
/// first, of one that can and waits for none, and of one that only asks
/// (SOURCE-CLIENT-1731).
const PUBLIC: &str = "!";
const UNASKED: &str = "+";
const ASKS: &str = "?";

const fn page(command: Command, mark: &'static str, text: &'static str) -> Page {
    Page { command, mark, text }
}

/// The pages in their groups, in the order of the list.
///
/// The groups are the design's seven, but for one that would hold nothing.
const GROUPS: [(&str, &[Page]); 7] = [
    (
        "Projects",
        &[
            page(Command::Trees, "", include_str!("help/trees.txt")),
            page(Command::ListTree, "", include_str!("help/list-tree.txt")),
            page(Command::Export, "", include_str!("help/export.txt")),
            page(Command::Import, PUBLIC, include_str!("help/import.txt")),
            page(Command::ToGit, "", include_str!("help/to-git.txt")),
        ],
    ),
    (
        "Changes",
        &[
            page(Command::Change, ASKS, include_str!("help/change.txt")),
            page(Command::ChangeNew, "", include_str!("help/change-new.txt")),
            page(Command::ChangeShow, "", include_str!("help/change-show.txt")),
            page(Command::ChangeMend, "", include_str!("help/change-mend.txt")),
            page(Command::ChangeUpdate, "", include_str!("help/change-update.txt")),
            page(Command::Seal, PUBLIC, include_str!("help/seal.txt")),
            page(Command::Judge, PUBLIC, include_str!("help/judge.txt")),
            page(Command::Land, UNASKED, include_str!("help/land.txt")),
        ],
    ),
    (
        "Texts",
        &[
            page(Command::ReadLines, "", include_str!("help/read-lines.txt")),
            page(Command::SearchText, "", include_str!("help/search-text.txt")),
            page(Command::EditText, "", include_str!("help/edit-text.txt")),
            page(Command::Rm, "", include_str!("help/rm.txt")),
            page(Command::Merge, PUBLIC, include_str!("help/merge.txt")),
            page(Command::Share, PUBLIC, include_str!("help/share.txt")),
            page(Command::Allow, PUBLIC, include_str!("help/allow.txt")),
        ],
    ),
    ("History", &[page(Command::Diff, "", include_str!("help/diff.txt")), page(Command::Restore, "", include_str!("help/restore.txt"))]),
    (
        "Keys",
        &[
            page(Command::Keygen, ASKS, include_str!("help/keygen.txt")),
            page(Command::Fingerprint, "", include_str!("help/fingerprint.txt")),
            page(Command::Claim, PUBLIC, include_str!("help/claim.txt")),
            page(Command::Verify, "", include_str!("help/verify.txt")),
            page(Command::Session, "", include_str!("help/session.txt")),
            page(Command::Enroll, PUBLIC, include_str!("help/enroll.txt")),
            page(Command::Bind, PUBLIC, include_str!("help/bind.txt")),
            page(Command::Rotate, PUBLIC, include_str!("help/rotate.txt")),
            page(Command::Retire, PUBLIC, include_str!("help/retire.txt")),
            page(Command::Recover, PUBLIC, include_str!("help/recover.txt")),
            page(Command::Hire, PUBLIC, include_str!("help/hire.txt")),
            page(Command::Handoff, PUBLIC, include_str!("help/handoff.txt")),
            page(Command::Accept, ASKS, include_str!("help/accept.txt")),
        ],
    ),
    (
        "Registries",
        &[
            page(Command::Hint, "", include_str!("help/hint.txt")),
            page(Command::Resolve, "", include_str!("help/resolve.txt")),
            page(Command::Deposit, UNASKED, include_str!("help/deposit.txt")),
            page(Command::Register, ASKS, include_str!("help/register.txt")),
            page(Command::Review, "", include_str!("help/review.txt")),
            page(Command::Approve, PUBLIC, include_str!("help/approve.txt")),
            page(Command::Deny, PUBLIC, include_str!("help/deny.txt")),
            page(Command::SetPolicy, PUBLIC, include_str!("help/set-policy.txt")),
        ],
    ),
    ("Boards", &[page(Command::Health, "", include_str!("help/health.txt"))]),
];

/// The options that every command takes, each as a page says it, and which commands
/// read it: a page shows those that its command reads.
const SHARED: [(&str, &str, fn(Command) -> bool); 5] = [
    ("--board <origin>", "the board, as http://127.0.0.1:8642 (SKEP_BOARD)", reads_the_board),
    ("--dir <folder>", "the key store (SKEP_KEYSTORE; else ~/.skep)", |command| !matches!(command, Command::Health | Command::Hint | Command::Review)),
    ("--key <file>", "one key's file, in the place of the store's (SKEP_KEY)", reads_a_key_file),
    ("--principal <number>", "the account's number at the board (SKEP_PRINCIPAL)", reads_the_principal),
    ("--json", "one JSON document on standard output", reads_json),
];

fn reads_the_board(command: Command) -> bool {
    !matches!(command, Command::Keygen | Command::Fingerprint | Command::Register | Command::Resolve)
}

fn reads_a_key_file(command: Command) -> bool {
    use Command::*;
    !matches!(command, Keygen | Claim | Health | Enroll | Recover | Retire | Rotate | Handoff | Hint | Resolve | Hire | Review)
}

fn reads_the_principal(command: Command) -> bool {
    use Command::*;
    !matches!(command, Keygen | Fingerprint | Health | Accept | Hint | Resolve | Register | Review)
}

fn reads_json(command: Command) -> bool {
    use Command::*;
    matches!(command, Verify | Health | Fingerprint | Resolve | Import | Trees | ListTree | ReadLines | SearchText | EditText | Rm | Diff | Change | ChangeNew | ChangeShow | ChangeMend | ChangeUpdate | Seal | Judge | Land | Export | ToGit)
}

/// What a page's line that opens with `@` stands for: words that several share.
const BLOCKS: [(&str, &str); 3] = [
    ("@busy", BUSY),
    ("@quiet", "What it asks again:\n  Nothing. Where the board is busy, type the line again."),
    ("@ends", ENDS),
];

/// What each exit says, for every command alike (`end_of` in `shared.rs`).
const ENDS: &str = "\
  0 done; also where nothing was left to do, and where only the session could
  not be closed. 1 the board refused, and nothing was written. 2 the line is
  wrong. 3 somebody has to look: skep refused, a person is needed, the board has
  halted its writes, or something was written, or may have been, before all was
  done; it says what stands. 4 no answer came, and nothing was written: the same
  line can be typed again.";

const BUSY: &str = "\
What it asks again:
  A board that is busy, which it says by a 503 of any name but index_failed, is
  asked again at every request, three times within two seconds.";

/// Where a page's opening ends.
const OPTIONS: &str = "\nOptions:\n";

/// The path that most people go, each step a line to type.
const PATH: &str = "\
From bug to mend:
  skep trees --board <origin>  gives <tree>
  skep export <tree> --board <origin>  then cd
  skep change new --hidden -m \"<title>\"  gives <change>
  skep edit-text <path> --change <change> --old \"<old>\" --new \"<new>\"
  skep export --change <change>
  skep seal -m \"<summary>\"
";

/// Returns the pages of every command.
fn pages() -> impl Iterator<Item = &'static Page> {
    GROUPS.iter().flat_map(|(_, pages)| *pages)
}

/// Returns the page of `command`.
fn page_of(command: Command) -> &'static Page {
    pages().find(|page| page.command == command).expect("every command has a page")
}

/// Returns the first sentence of a page.
fn sentence(page: &Page) -> &'static str {
    page.text.lines().next().unwrap_or_default()
}

/// Returns what `skep help` prints: the usual path, and every command by one line. A
/// verb of two words is on the page of its first.
pub(super) fn list() -> String {
    let mut list = format!("`skep help <command>` says more. `skep --version`: build.\n\n{PATH}\n{PUBLIC} public for good, asks first; {UNASKED} public for good; {ASKS} may ask\n");
    for (group, pages) in &GROUPS {
        list += &format!("{group}:\n");
        for page in pages.iter().filter(|page| !page.command.verb().contains(' ')) {
            list += &format!("{:1} {:<10} {}\n", page.mark, page.command.verb(), sentence(page).trim_end_matches('.'));
        }
    }
    list
}

/// Returns the help of `command`, whole.
pub(super) fn of(command: Command) -> String {
    let (opening, rest) = page_of(command).text.split_once(OPTIONS).expect("a page has its options");
    // A command may have no option of its own.
    let (own, rest) = rest.strip_prefix('\n').map(|rest| ("", rest)).or_else(|| rest.split_once("\n\n")).expect("something stands behind the options");
    let mut help = format!("{opening}{OPTIONS}");
    if !own.is_empty() {
        help += &format!("{own}\n");
    }
    for (option, says, reads) in SHARED {
        if reads(command) {
            help += &format!("  {option:<20}  {says}\n");
        }
    }
    help.push('\n');
    for line in rest.lines() {
        help += BLOCKS.iter().find(|(name, _)| *name == line).map_or(line, |(_, words)| words);
        help.push('\n');
    }
    help
}

/// Returns the opening of that help: its sentence and its lines to type.
pub(super) fn opening(command: Command) -> &'static str {
    page_of(command).text.split_once(OPTIONS).map_or("", |(opening, _)| opening)
}

/// Returns the one of `names` that is spelled nearest to `word`, where one is near:
/// a letter or two apart, by the word's length, or the one of whose parts it is, or
/// that begins with it.
pub(super) fn nearest<'a>(word: &str, names: impl Iterator<Item = &'a str> + Clone) -> Option<&'a str> {
    let word = word.to_ascii_lowercase();
    let most = match word.trim_start_matches('-').chars().count() {
        0 | 1 => 0,
        2..=5 => 1,
        _ => 2,
    };
    let near = names.clone().map(|name| (apart(&word, name), name)).filter(|(far, _)| *far <= most).min_by_key(|(far, _)| *far);
    let begins = |name: &str| word.trim_start_matches('-').len() > 2 && name.starts_with(&word);
    let has = |name: &&str| begins(name) || (!word.starts_with('-') && name.split('-').any(|part| part == word));
    near.map(|(_, name)| name).or_else(|| names.clone().find(has))
}

/// Returns how many letters have to be put in, taken out, changed or swapped with the
/// next one to make `one` of `other`.
fn apart(one: &str, other: &str) -> usize {
    let (one, other): (Vec<char>, Vec<char>) = (one.chars().take(64).collect(), other.chars().collect());
    let mut rows = vec![(0..=other.len()).collect::<Vec<usize>>()];
    for i in 1..=one.len() {
        let mut row = vec![i];
        for j in 1..=other.len() {
            let same = usize::from(one[i - 1] != other[j - 1]);
            let mut least = (rows[i - 1][j] + 1).min(row[j - 1] + 1).min(rows[i - 1][j - 1] + same);
            if i > 1 && j > 1 && one[i - 1] == other[j - 2] && one[i - 2] == other[j - 1] {
                least = least.min(rows[i - 2][j - 2] + 1);
            }
            row.push(least);
        }
        rows.push(row);
    }
    rows[one.len()][other.len()]
}

/// The words of git's that are no command of skep's, and what each comes to here:
/// what can be typed in its place, or that this build has nothing for it.
const GITS: [(&[&str], &str); 24] = [
    (&["commit"], "skep has no commit: `skep edit-text` keeps each edit in a change of yours at once, in private, and `skep seal -m \"<summary>\"` hands the change in, public for good. An edit made by hand in a folder is in neither. `skep to-git <tree> --branch <name>` puts what has landed into git, as commits"),
    (&["push"], "`skep seal -m \"<summary>\"` hands a change in, public for good. An edit made by hand in a folder is not in it"),
    (&["add"], "nothing is staged here: `skep import <file>` brings a new file of a project's folder into a change of yours, `skep edit-text` edits a file in it, and `skep import . --published` makes a project of a folder"),
    (&["status"], "`skep diff` shows what your change did, `skep change mend` what keeps it from being whole, and `skep seal --dry-run -m \"<summary>\"` what it would make public"),
    (&["log", "reflog", "shortlog"], "this build lists no history: `skep list-tree <tree> --at <position>` shows a project as it stood at a position of the board, and `skep diff` what a change did"),
    (&["show"], "`skep change show <seal>` shows a change that was handed in, and `skep read-lines <path>` a file"),
    (&["branch"], "skep has changes, and no branches of its own: `skep change new --hidden -m \"<title>\"` begins one. A branch is the one that a project follows where it was made of a git commit"),
    (&["checkout", "switch"], "`skep export <tree>` writes a project into a folder, and `skep export --change <change>` a change of yours. `skep export` alone, in that folder, writes the files there again that were edited or deleted"),
    (&["clone"], "`skep export <tree> --board <origin>` writes a project into a new folder, and `skep trees <account>` gives its address"),
    (&["pull", "fetch"], "`skep export`, in the project's folder, brings it up to date, and `skep change update` moves a change of yours to the project's newest state"),
    (&["rebase", "cherry-pick"], "`skep change update` moves a change of yours to the project's newest state"),
    (&["stash"], "nothing has to be put aside: a change keeps its edits by itself. `skep export` moves a file that was edited by hand to .skep-folder/aside, and writes the project's there"),
    (&["reset"], "nothing is staged here, and there is no commit to go back to: `skep restore <draft> --at <position> --as-of <position>` puts a draft back, and `skep export` the files of a folder"),
    (&["revert"], "this build takes no landed change back: what should be otherwise is brought in by another change. `skep restore <draft> --at <position> --as-of <position>` puts a draft back"),
    (&["tag", "describe"], "a release needs no tag: each state of a project has an address, which is its name for good, and `skep list-tree <tree>` gives the newest"),
    (&["init"], "`skep import . --private` makes a tree of a folder that you alone and those near you read, and `skep import . --published` one that is public for good"),
    (&["mv"], "this build gives no file of a project another name: `skep rm <path>` takes one out in a change, and `skep import <file>` brings a new one in, which is then another document, with none of the links on the first"),
    (&["ls-files", "ls-tree"], "`skep list-tree <tree>` lists the paths of a project"),
    (&["grep"], "`skep search-text \"<words>\" --tree <tree>` gives each line of a project that holds the words, as they are typed and as no pattern"),
    (&["blame"], "this build has nothing for it: `skep export <tree>` writes the files into a folder"),
    (&["remote"], "`--board <origin>` names the board on each line, and SKEP_BOARD for all of them: `skep health --board <origin>` shows it"),
    (&["repository", "repo"], "a repository is a tree here: `skep trees` lists yours"),
    (&["tree object"], "a tree object is a piece of a tree here, which nobody has to name: `skep list-tree <tree>` lists the paths"),
    (&["head"], "HEAD is the newest state of a project here: `skep list-tree <tree>` shows it"),
];

/// Git's other commands, which have one line together.
const GITS_OTHERS: [&str; 18] = ["am", "apply", "archive", "bisect", "bundle", "clean", "config", "format-patch", "gc", "gitk", "gui", "notes", "prune", "range-diff", "send-email", "sparse-checkout", "submodule", "worktree"];

/// Returns what skep says of a word of git's that is no command here, in whichever
/// case it was typed; `None` where it is none of git's.
pub(super) fn of_gits(word: &str) -> Option<String> {
    let word = word.to_ascii_lowercase();
    let word = word.trim_start_matches("a ");
    if let Some((_, says)) = GITS.iter().find(|(words, _)| words.contains(&word)) {
        return Some(format!("`{word}` is git's: {says}."));
    }
    GITS_OTHERS.contains(&word).then(|| format!("`{word}` is git's, and this build of skep has nothing for it. `skep help git` lists what stands for git's words."))
}

/// Returns what `skep help git` prints: each word of git's beside what stands for it.
pub(super) fn git() -> String {
    let mut help = "\
What to type in skep in the place of git's words.

  A repository is a tree here, HEAD its newest state, a commit a state with its
  record, and a tree object a piece. What bears git's name and does another thing:
  `skep restore` puts a draft back and touches no folder, `skep merge` joins the
  versions of one document, and `skep diff` prints no patch.

"
    .to_string();
    for (words, says) in GITS {
        help += &wrapped(&format!("{}: {says}.", words.join(", ")));
    }
    help
}

/// Returns `text` in lines of 80 signs at most, those behind the first further in.
fn wrapped(text: &str) -> String {
    let (mut lines, mut line) = (String::new(), " ".to_string());
    for word in text.split(' ') {
        if line.chars().count() + 1 + word.chars().count() > 80 {
            lines += &format!("{line}\n");
            line = "     ".to_string();
        }
        line += &format!(" {word}");
    }
    lines + &line + "\n"
}
