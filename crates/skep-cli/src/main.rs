//! `skep`, the command over `skep-client` (`client.md` §1.2, §2).
//!
//! It is flag parsing in the daemon's style (a flag beats its environment
//! variable), one file per command, a `Person` over the terminal, stdout
//! data and stderr talk (§2.4), §2.3's exit codes. Every ceremony is a
//! library walk with the terminal as its `Person`; `bind` and `keygen`
//! sequence the library's compositions themselves.
//!
//! **The forty commands.** `keygen`, `claim`, `session`, `fingerprint`,
//! `verify`, `health`, `bind` — the ceremonies over the library's seams:
//! `enroll`, `recover`, `retire`, `rotate`, `handoff`, `accept` — `merge`,
//! the editor's act on a daughter over `skep_client::merge` (the merge
//! record's §6), and `restore`, a draft put back as it stood at an earlier
//! position over `skep_client::history` (B3-S7), the two commands that
//! touch content — `share`, a draft or an account shared with one
//! account, a draft privashed, a share revoked and the grants listed, over
//! `skep_client::share` (PUB-5.29; PUB-5.108) — `hint`, a registry's
//! root hint read off its board as a guest and printed as one line, over
//! `skep_client::resolve` (REG-3.2) — `resolve`, the board a
//! cross-board address lives on, found through the registry that hint
//! names and a mirror of it kept beside the key store, over the same
//! module (REG-3.7, REG-3.80) — `deposit`, a registered board's
//! endpoint deposited at its node account under that account's own key,
//! its home page minted first where it is missing, over the library's
//! `first_session` and `registry_record` compositions (REG-1.9, REG-1.51,
//! REG-4.120) — `hire`, an agent hired: its account made beneath the
//! owner's agent space, its first key record composed by the owner beside
//! a custody pair, its home minted and then its principal printed, the
//! library's `hire` walk (AUTH-5.58) — `register`, an applicant's
//! registration request: the keys a registry's door asks for made on the
//! applicant's own device, their sheets verified, and the request that
//! carries them signed once by the device key and printed, with no board
//! read or written, the library's `registration` composition (REG-4.67)
//! — and the registrar's four at a registry's door, over the library's
//! `console` walk and its `policy` composition (REG-4.107; REG-4.131):
//! `review`, the requests at the door read off its board as a guest;
//! `approve`, a request approved — the node account made and keyed, its
//! prefix bound and read back, the answer written — by an officer at a
//! terminal, or with `--auto` by the unattended hand, which runs until it
//! is stopped; `deny`, a request denied under a clause of the door's
//! policy; and `set-policy`, the door's policy published as the next
//! version of its policy document — and, over `skep_client::tree`, `import`,
//! a folder or a git commit brought in as a private tree, or a commit published
//! as a project, each read back against its files, or the plan of either printed
//! and nothing written (TREE-RECORD-1708),
//! `trees`, the trees an account holds (SOURCE-CLIENT-1129), `export`, a
//! tree written into a folder and the folder brought up to date
//! (SOURCE-CLIENT-1127), `list-tree`, the paths of a tree
//! (SOURCE-CLIENT-1159), `read-lines`, the lines of one file of it
//! (SOURCE-CLIENT-1155), `edit-text`, exact words of a private draft put in the
//! place of others (SOURCE-CLIENT-1160), `diff`, what a draft changed
//! (SOURCE-CLIENT-1154), `change`, a change of a project begun
//! (SOURCE-CLIENT-1139), `seal`, a change handed in, for good
//! (SOURCE-CLIENT-1144), `judge`, a word on one, for all to read
//! (SOURCE-CLIENT-1145), `to-git`, the landings of a project put into a git
//! repository, each as one commit (TREE-RECORD-2045), `rm`, files taken out of a
//! project in a change (SOURCE-CLIENT-1137), `land`, what the landing of a change
//! would do (SOURCE-CLIENT-1146), and `search-text`, the lines of a tree that hold some
//! words (SOURCE-CLIENT-1158).
//!
//! The modules are declared in dependency order, each naming only those
//! above it (`tests/it/tidy.rs`). The crate's second binary, `skep-dev`
//! (`src/dev/main.rs`), declares `args`, `terminal` and `shared` from the
//! same files.

#![forbid(unsafe_code)]

// The forty `Command`s and the grammar — each command's flags and
// switches and the rules its forms hold them to, one row per command —
// each documented by its page of the help, and the settings, each flag beating its environment
// variable; and, in its `dev` module, the dev binary's grammar over the
// same machinery.
mod args;
// The `Person` over the terminal: `answer`, the one reader every prompt
// goes through, `talk`, the one writer of a line on stderr, rendering it
// inert, the sheet's box, and the controlling-terminal check the person
// doors make.
mod terminal;
// What both binaries share: the stops and §2.3's exit codes (`Stop`,
// `finish`), data's two writers, and the plumbing from the flags to a
// board, a store, a principal and a key.
mod shared;
// The forty commands, one file each beneath it, and what they share
// among themselves alone: the person doors' check, the payload's read, the
// anchor boxes' default, the three facts' spelling, the whole-set compare,
// the registrar's principal.
mod commands;

use std::process::exit;

use args::{Command, Parsed};

fn main() {
    let line = match args::parse(std::env::args_os().skip(1)) {
        Ok(Parsed::Help) => exit(commands::finish(commands::help())),
        Ok(Parsed::HelpOf(help)) => exit(commands::finish(shared::data_verbatim(help.as_bytes()).map_err(Into::into))),
        Ok(Parsed::Version(line)) => exit(commands::finish(shared::data(line).map_err(Into::into))),
        Ok(Parsed::CommandLine(line)) => line,
        // A line that names a command is refused with the opening of that command's help.
        Err(u) => match args::command_at(std::env::args_os().skip(1)) {
            Some(command) => exit(commands::finish_of(command, Err(u.into()))),
            None => exit(commands::finish(Err(u.into()))),
        },
    };
    let outcome = match line.command {
        Command::Keygen => commands::keygen(&line),
        Command::Claim => commands::claim(&line),
        Command::Session => commands::session(&line),
        Command::Fingerprint => commands::fingerprint(&line),
        Command::Verify => commands::verify(&line),
        Command::Health => commands::health(&line),
        Command::Bind => commands::bind(&line),
        Command::Enroll => commands::enroll(&line),
        Command::Recover => commands::recover(&line),
        Command::Retire => commands::retire(&line),
        Command::Rotate => commands::rotate(&line),
        Command::Handoff => commands::handoff(&line),
        Command::Accept => commands::accept(&line),
        Command::Merge => commands::merge(&line),
        Command::Share => commands::share(&line),
        Command::Restore => commands::restore(&line),
        Command::Hint => commands::hint(&line),
        Command::Resolve => commands::resolve(&line),
        Command::Deposit => commands::deposit(&line),
        Command::Hire => commands::hire(&line),
        Command::Register => commands::register(&line),
        Command::Review => commands::review(&line),
        Command::Approve => commands::approve(&line),
        Command::Deny => commands::deny(&line),
        Command::SetPolicy => commands::set_policy(&line),
        Command::Import => commands::import(&line),
        Command::Trees => commands::trees(&line),
        Command::ToGit => commands::to_git(&line),
        Command::ListTree => commands::list_tree(&line),
        Command::ReadLines => commands::read_lines(&line),
        Command::SearchText => commands::search_text(&line),
        Command::EditText => commands::edit_text(&line),
        Command::Rm => commands::rm(&line),
        Command::Diff => commands::diff(&line),
        Command::Change => commands::change(&line),
        Command::ChangeNew => commands::change_new(&line),
        Command::ChangeShow => commands::change_show(&line),
        Command::ChangeMend => commands::change_mend(&line),
        Command::ChangeUpdate => commands::change_update(&line),
        Command::Seal => commands::seal(&line),
        Command::Judge => commands::judge(&line),
        Command::Land => commands::land(&line),
        Command::Export => commands::export(&line),
        Command::Allow => commands::allow(&line),
    };
    exit(commands::finish_of(line.command, outcome));
}
