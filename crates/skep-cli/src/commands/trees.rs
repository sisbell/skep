//! `skep trees`, the twenty-seventh command, over `skep_client::tree::home`:
//! the trees an account holds, a row each (SOURCE-CLIENT-1129).
//!
//! **Whose.** The account that the line names, as its operand; else the
//! caller's own, which the board seats the principal at. A private tree is
//! listed to whoever may read it and to no one else, and the list says nothing
//! of one kept back. With no key at hand the board is asked as a guest, and the
//! sentence says so: a guest is answered the published trees alone.
//!
//! **Which board, and as whom.** What a flag says, then what the record of the
//! folder says that the line is typed in, or of the nearest above it, then a
//! variable (`settled`). A board that the record alone names, and that the
//! store knows nothing of, is read as a guest (SOURCE-CLIENT-1745): with no
//! account on the line, the one that holds the folder's tree is then listed. The folder of
//! another board than the one that answers there says neither whose nor as whom.
//!
//! **What it prints.** On stdout the position it was read at, `as of N`, and a
//! row a tree beneath it, in the order the board gives their designations; or
//! with `--json` one document, `{account, as_of, trees, outcome, ending}`, each
//! tree by the row an import's document gives it, a stopped one of the caller's
//! own with its `ways`. The list takes several reads, and a tree may land
//! between two of them, so the position is the oldest that any of them was
//! answered at: nothing in the list is older. On stderr one sentence, and for
//! each of the caller's own trees whose import stopped the two ways on, each as
//! a line to type; or the giving up alone where nothing ties the tree to its
//! files.
//!
//! A tree that has no state is listed all the same, with how far its import
//! came and, in the document, its newest write, by which a person tells a stop
//! from an import that is still going on (TREE-RECORD-1425). The feed is read
//! for those alone.
//!
//! A secret that stands in a tree's name is struck out of all that is printed.
//!
//! It writes nothing. A read that fails ends it with no row, so that no list
//! stands which a failed read made short; a board that is busy is asked again
//! first, as at an import, and where it stays so the list ends 3
//! (SOURCE-CLIENT-1640). It ends 4 where no answer of the board's came.

use std::path::PathBuf;

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::board::{Board, PAUSES};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::leak_gate::OwnSecrets;
use skep_client::store::FileStore;
use skep_client::tree::home::{self, stated, ways_on, with_their_folders, Listed, TypedIn, WaysOn};
use skep_client::tree::plan::said::{self, document_without_secrets, without_secrets};
use skep_client::tree::read::{Reached, Reader, Refusal};
use skep_client::tree::record::{self, Config};
use skep_client::tree::source::shown;
use skep_client::tree::typed::Settings;

use super::import::Asking;
use super::reading::{held, By, Unread};
use super::settled::{of_the_record, Settled};
use super::{clipped, data, data_verbatim, dialer, store_of, talk, Stop};
use crate::args::{CommandLine, Usage};

/// The trees of an account, each with the ways on from it where its import
/// stopped and it is the caller's own.
struct List {
    account: String,
    /// The oldest position that a read of it was answered at.
    as_of: Option<u64>,
    trees: Vec<(Listed, Option<WaysOn>)>,
}

/// As whom the board is asked.
enum Asks {
    /// As the account that the session is of.
    Signed,
    /// As a guest, for this reason.
    Guest(String),
}

/// Lists the trees of an account.
///
/// # Errors
///
/// In this order: an operand that is no account's address, a setting given
/// badly and the board named nowhere, exit 2; a folder's record that does not
/// read; the halt of the key's selection or of the handshake; what fails of a
/// read; and the halt a write stdout refuses comes to.
pub fn trees(c: &CommandLine) -> Result<(), Stop> {
    let named = account(c)?;
    let here = std::env::current_dir().map_err(|e| Halt::face("where this runs is not known", e.to_string(), "run it in a folder that stands"))?;
    let record = match record::nearest(&here) {
        Ok(record) => record,
        // The line needs nothing of a record where it names the board.
        Err(_) if c.value("--board").is_some() => None,
        Err(fault) => return Err(Halt::face("the record of this folder does not read", fault.to_string(), "name the board with --board, and the record is not gone by").into()),
    };
    let (record, board) = of_this_board(c, record)?;
    let settled = Settled::of(c, record.as_ref())?;
    let Some(origin) = settled.origin.clone() else { return Err(Usage("--board (or SKEP_BOARD) is required".into()).into()) };
    let store = store_of(c)?;
    let unknown = settled.unknown_board(Some(&store))?.is_some();
    let asking = Asking::at(c, board.unwrap_or_else(|| Board::new(origin, dialer())), settled.principal)?;
    let _patiently = asking.board.patiently();
    if let Some(warning) = plaintext_non_loopback_warning(asking.board.dialed()) {
        talk(warning);
    }
    let asks = if unknown {
        Asks::Guest("this folder's record alone names the board, and this key store has never signed in there: name the board with `--board` to sign in".to_string())
    } else if settled.principal_by_the_record && !asking.has_a_key() {
        Asks::Guest(format!("this folder's record names principal {}, whose key is not here", settled.principal.unwrap_or_default()))
    } else if named.is_some() && !asking.names_a_key()? {
        Asks::Guest("no key was named".to_string())
    } else {
        Asks::Signed
    };
    let session = if let Asks::Signed = asks { Some(asking.session().map_err(ends)?) } else { None };
    let own = session.as_ref().map(|session| session.account().to_string());
    let of_the_folder = record.as_ref().and_then(|config| account_of(&config.tree));
    let listed = match named.or_else(|| own.clone()).or(of_the_folder) {
        Some(account) => {
            let mut settings = settled.settings;
            // Typed in the folder of an import, a line needs no board; typed
            // anywhere else it does.
            settings.board.get_or_insert_with(|| asking.board.dialed().to_string());
            read(&Reader::new(&asking.board, session.as_ref().map(|session| session.token())), account, own.as_deref(), &settings).map_err(halt)
        }
        // Unreachable: with no account named a session stands, or a record
        // does.
        None => Err(Halt::face("whose trees to list is not known", "no account was named and no session was opened", "name one: `skep trees <account>`")),
    };
    // A session the board did not close lapses by itself, and the list stands.
    let closed = session.and_then(|session| session.close().err());
    let list = listed.map_err(ends)?;
    prints(c, &list, &store)?;
    for line in without_secrets(secrets(&store).beside(None), says(&list, own.as_deref(), &asks)) {
        talk(line);
    }
    if closed.is_some() {
        talk("The session was not closed, and lapses by itself.");
    }
    Ok(())
}

/// Returns what of the folder's record the list goes by, and the board where it was asked:
/// of the record of another board's folder, one made at the same address before this one say,
/// that address alone, which is said. The list is what somebody types there to find their
/// projects again.
///
/// # Errors
///
/// A record whose board is no origin; and a board that does not tell its chain.
fn of_this_board(c: &CommandLine, record: Option<(PathBuf, Config)>) -> Result<(Option<Config>, Option<Board>), Stop> {
    let Some((root, config)) = record else { return Ok((None, None)) };
    c.principal()?;
    let origin = match c.origin_given()?.filter(|_| c.value("--board").is_some()) {
        Some(origin) if origin.to_string() != config.origin => return Ok((Some(config), None)),
        _ => of_the_record(&config)?,
    };
    let board = Board::new(origin, dialer());
    let Some(anothers) = held(c, &board, (&root, &config), By::Itself, "no project was listed").map_err(Unread::stop)? else { return Ok((Some(config), Some(board))) };
    talk(format!("{} So nothing of its record is gone by here but that address.", anothers.is()));
    Ok((Some(Config { principal: None, tree: String::new(), ..config }), Some(board)))
}

fn secrets(store: &FileStore) -> OwnSecrets {
    store.own_secrets()
}

/// Returns the account the line names, where it names one.
fn account(c: &CommandLine) -> Result<Option<String>, Usage> {
    let Some(text) = c.operand() else { return Ok(None) };
    if account_of(text).as_deref() != Some(text) {
        return Err(Usage(format!("'{}' is no account's address: `skep trees [<account>]`", clipped(text))));
    }
    Ok(Some(text.to_string()))
}

/// Reads the list; the newest write of each tree whose import stopped, and the
/// ways on from it where the account is `own`, the caller's.
fn read(reader: &Reader<'_>, account: String, own: Option<&str>, settings: &Settings) -> Result<List, Refusal> {
    let mut listed = home::trees(reader, &account)?;
    let short: Vec<usize> = (0..listed.len()).filter(|k| listed[*k].came.is_stopped()).collect();
    let mut stopped: Vec<Listed> = short.iter().map(|k| listed[*k].clone()).collect();
    home::newest_writes(reader, &account, &mut stopped)?;
    let mut states = if own == Some(&account) { stated(reader, &stopped)? } else { Vec::new() };
    if own == Some(&account) {
        with_their_folders(reader, &account, &stopped, &mut states)?;
    }
    let mut ways: Vec<Option<WaysOn>> = listed.iter().map(|_| None).collect();
    for (n, k) in short.into_iter().enumerate() {
        ways[k] = states.get(n).and_then(|stated| ways_on(&stopped[n], stated.as_ref(), settings));
        listed[k] = stopped[n].clone();
    }
    Ok(List { account, as_of: reader.oldest(), trees: listed.into_iter().zip(ways).collect() })
}

/// Prints the list on stdout: as a document, or as its position and its rows.
fn prints(c: &CommandLine, list: &List, store: &FileStore) -> Result<(), Halt> {
    let secrets = secrets(store);
    let List { account, as_of, trees } = list;
    if c.switch("--json") {
        let rows: Vec<Value> = trees
            .iter()
            .map(|(tree, ways)| {
                let mut row = said::row(tree);
                row["ways"] = json!(ways.as_ref().map(ways_of));
                row
            })
            .collect();
        let mut document = json!({"account": account, "as_of": as_of, "trees": rows, "outcome": "done", "ending": "done"});
        document_without_secrets(secrets.beside(None), &mut document);
        return data_verbatim(document.to_string().as_bytes());
    }
    let position = as_of.map_or_else(|| "as of a position that the board did not say".to_string(), |at| format!("as of {at}"));
    let rows = std::iter::once(position).chain(trees.iter().map(|(tree, _)| said::line(tree))).collect();
    without_secrets(secrets.beside(None), rows).into_iter().try_for_each(data)
}

/// Returns the ways on from a tree as its row's member.
fn ways_of(ways: &WaysOn) -> Value {
    let goes_on = ways.goes_on.as_ref().map(|(typed, command)| match typed {
        TypedIn::Folder { name, commit } => json!({"command": command, "in_folder": shown(name), "as_at_commit": commit}),
        TypedIn::Clone(commit) => json!({"command": command, "in_a_clone_with": commit}),
    });
    json!({"goes_on": goes_on, "gives_up": ways.gives_up})
}

/// Returns what a failed read comes to.
fn halt(refusal: Refusal) -> Halt {
    match refusal {
        Refusal::Halt(halt) => halt,
        refusal => Halt::face("the trees were not listed", refusal.to_string(), "nothing was written; run the same line again"),
    }
}

/// Returns how a list ends that a request of it came to `halt`: the list only
/// reads, so what the board did not answer has changed nothing.
fn ends(halt: Halt) -> Stop {
    let (more, code) = match &halt {
        Halt::Refused(refused) if refused.is_busy() && refused.is_the_boards() => (format!(" It was asked again {} times, to the same end.", PAUSES.len()), 3),
        Halt::Refused(refused) if refused.status >= 500 => (String::new(), 4),
        Halt::Dial(fault) if fault.reached() => (String::new(), 4),
        _ => return halt.into(),
    };
    let what = if code == 3 { "the board is busy, so the trees were not listed".to_string() } else { format!("the trees were not listed: {}", halt.in_a_line()) };
    Stop::Ended { said: format!("{what}.{more} Nothing is changed by that: the same line can be run again."), code }
}

/// Says how many trees stand there, and the ways on from those that stopped.
///
/// `own` is the account the session is of, and `None` for a guest: only its
/// own trees can an account go on with or give up.
fn says(list: &List, own: Option<&str>, asks: &Asks) -> Vec<String> {
    let List { account, trees, .. } = list;
    let count = match trees.len() {
        0 => "no tree".to_string(),
        1 => "one tree".to_string(),
        n => format!("{n} trees"),
    };
    let mut said = vec![match (own, asks) {
        (Some(own), _) if own == account => format!("{account} holds {count}."),
        (Some(own), _) => format!("{account} holds {count} that {own} may read."),
        (None, Asks::Guest(why)) => format!("{account} holds {count} that a guest may read. The board was asked as a guest: {why}."),
        (None, Asks::Signed) => format!("{account} holds {count} that a guest may read."),
    }];
    for (tree, ways) in trees {
        let (Some(ways), Some(at)) = (ways, tree.came.stopped()) else { continue };
        let address = &tree.tree.address;
        let goes_on = match &ways.goes_on {
            Some((TypedIn::Folder { name, commit }, line)) => {
                let commit = commit.as_ref().map_or_else(String::new, |commit| format!(", which was at commit {commit}"));
                format!(" To go on with it, type `{line}` in the folder called {} that it was made of, with the files that it still needs as they were{commit}; to give it up, `{}`.", shown(name), ways.gives_up)
            }
            Some((TypedIn::Clone(commit), line)) => format!(" To go on with it, type `{line}` in a clone that holds commit {commit}; to give it up, `{}`.", ways.gives_up),
            None if tree.came == home::Came::Short(Reached::Tree) => format!(" Nothing ties it to the files it was made of, so no import goes on with it. To give it up: `{}`.", ways.gives_up),
            None => format!(" Its record does not read, so this build cannot say how it is gone on with. To give it up: `{}`.", ways.gives_up),
        };
        said.push(format!("{address} has no state: its import stopped {at}, or still goes on.{goes_on}"));
    }
    said
}
