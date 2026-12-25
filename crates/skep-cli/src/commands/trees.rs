//! `skep trees`, the twenty-seventh command, over `skep_client::tree::home`:
//! the trees an account holds, a row each (SOURCE-CLIENT-1129).
//!
//! **Whose.** The caller's own account, which the board seats the principal at,
//! or the one `--account` names. A private tree is listed to whoever may read
//! it and to no one else, and the list says nothing of one kept back. With
//! `--account` and no key at hand the board is asked as a guest, and the
//! sentence says so: a guest is answered the published trees alone.
//!
//! **What it prints.** On stdout a row a tree, in the order the board gives
//! their designations; or with `--json` one document, `{account, trees,
//! outcome, ending}`, each tree by the row an import's document gives it. On
//! stderr one sentence, which says for the trees whose import stopped how one
//! is gone on with and how it is given up.
//!
//! A tree that has no state is listed all the same, with how far its import
//! came and, in the document, its newest write, by which a person tells a stop
//! from an import that is still going on (TREE-RECORD-1425). The feed is read
//! for those alone.
//!
//! It writes nothing. A read that fails ends it with no row, by the halt's own
//! exit, so that no list stands which a failed read made short.

use serde_json::json;
use skep_client::address::account_of;
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::tree::home::{self, Listed};
use skep_client::tree::plan::said;
use skep_client::tree::read::{Reader, Refusal};

use super::import::Asking;
use super::{clipped, data, data_verbatim, talk, Stop};
use crate::args::{CommandLine, Usage};

/// Lists the trees of an account.
///
/// # Errors
///
/// In this order: an `--account` that is no account's address, and a setting
/// given badly, exit 2; the halt of the key's selection or of the handshake;
/// what fails of a read; and the halt a write stdout refuses comes to.
pub fn trees(c: &CommandLine) -> Result<(), Stop> {
    let named = account(c)?;
    let asking = Asking::of(c)?;
    if let Some(warning) = plaintext_non_loopback_warning(asking.board.dialed()) {
        talk(warning);
    }
    let session = if named.is_some() && !asking.names_a_key()? { None } else { Some(asking.session()?) };
    let own = session.as_ref().map(|session| session.account().to_string());
    let listed = match named.as_ref().or(own.as_ref()) {
        Some(account) => {
            let reader = Reader::new(&asking.board, session.as_ref().map(|session| session.token()));
            read(&reader, account).map(|listed| (account.clone(), listed)).map_err(halt)
        }
        // Unreachable: with no account named a session stands.
        None => Err(Halt::face("whose trees to list is not known", "no account was named and no session was opened", "name one with --account")),
    };
    // A session the board did not close lapses by itself, and the list stands.
    let closed = session.and_then(|session| session.close().err());
    let (account, listed) = listed?;
    if c.switch("--json") {
        let document = json!({"account": account, "trees": listed.iter().map(said::row).collect::<Vec<_>>(), "outcome": "done", "ending": "done"});
        data_verbatim(document.to_string().as_bytes())?;
    } else {
        for tree in &listed {
            data(said::line(tree))?;
        }
    }
    talk(sentence(&account, own.as_deref(), &listed));
    if closed.is_some() {
        talk("The session was not closed, and lapses by itself.");
    }
    Ok(())
}

/// Returns the account the line names, where it names one.
fn account(c: &CommandLine) -> Result<Option<String>, Usage> {
    let Some(text) = c.value("--account") else { return Ok(None) };
    if account_of(text).as_deref() != Some(text) {
        return Err(Usage(format!("--account: '{}' is no account's address", clipped(text))));
    }
    Ok(Some(text.to_string()))
}

/// Reads the list, and the newest write of each tree whose import stopped.
fn read(reader: &Reader<'_>, account: &str) -> Result<Vec<Listed>, Refusal> {
    let mut listed = home::trees(reader, account)?;
    let short: Vec<usize> = (0..listed.len()).filter(|k| listed[*k].came.is_stopped()).collect();
    let mut stopped: Vec<Listed> = short.iter().map(|k| listed[*k].clone()).collect();
    home::newest_writes(reader, account, &mut stopped)?;
    for (k, tree) in short.into_iter().zip(stopped) {
        listed[k] = tree;
    }
    Ok(listed)
}

/// Returns what a failed read comes to.
fn halt(refusal: Refusal) -> Halt {
    match refusal {
        Refusal::Halt(halt) => halt,
        refusal => Halt::face("the trees were not listed", refusal.to_string(), "nothing was written; run the same line again"),
    }
}

/// Says how many trees stand there, and the ways on from those that stopped.
///
/// `own` is the account the session is of, and `None` for a guest: only its
/// own trees can an account go on with or give up.
fn sentence(account: &str, own: Option<&str>, listed: &[Listed]) -> String {
    let trees = match listed.len() {
        0 => "no tree".to_string(),
        1 => "one tree".to_string(),
        n => format!("{n} trees"),
    };
    let mut said = match own {
        Some(own) if own == account => format!("{account} holds {trees}."),
        Some(own) => format!("{account} holds {trees} that {own} may read."),
        None => format!("{account} holds {trees} that a guest may read: no key was named, and the board was asked as a guest."),
    };
    let stopped = listed.iter().filter(|tree| tree.came.is_stopped()).count();
    if stopped > 0 && own == Some(account) {
        said.push_str(&format!(
            " The import of {} stopped: the import's own line again with `--continue` goes on with one whose files were coming in, and `skep import --abandon --tree <address>` gives one up.",
            if stopped == 1 { "one".to_string() } else { stopped.to_string() }
        ));
    }
    said
}
