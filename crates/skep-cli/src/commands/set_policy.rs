//! `skep set-policy`, the twenty-fifth command: a door's policy published
//! (REG-4.131; REG-4.139).
//!
//! A registry's door keeps its admission policy in one published document,
//! well-known document 5 of the door account, and publishing its next
//! version is the revision. `skep set-policy <file>` is that act, the
//! library's (`skep_client::ceremony::policy::set_policy`): the document is
//! created where it is missing, and the file is published as its next
//! version — the first policy and every later change alike.
//!
//! `<file>` is the policy as every reader parses it: one JSON object in its
//! canonical form, at most 16 KiB. It is read and judged first, ahead of
//! the door and of any socket, so a file that would stand as no policy —
//! too long, or one the shared parser refuses, a trailing newline among its
//! causes — is refused naming its cause and nothing is written: a door
//! whose standing version does not parse is shut. The check for secrets looks
//! through it in the same place, before the officer is asked anything, and
//! compares it with the keys of this machine's store; the library looks
//! through it once more under the session, whose token no one could know
//! before. A match at either ends the command with 3 and nothing is written,
//! unless a line of the owner's lets it pass. Whether one does only the board
//! says, to the officer's own session: so a match found in the file has the
//! session opened, ahead of the door, and the file judged by the owner's lines
//! there. Where the board gives no session or no lines, the match stops the act,
//! and why no line was held against it is said. A file that is stopped and whose
//! very words stand published already is said to be public, and where.
//!
//! What the owner lets pass is said before the officer's yes, and again in the
//! answer, with the line of each.
//!
//! A person door: the officer is told what the version says — the admission
//! mode, the approval's hand, the intake homes, the intervals and the
//! grounds — and that a published version is permanent and public, and
//! types `publish`. Where the version standing already holds exactly the
//! file's bytes nothing is published and no confirmation is asked, so a run
//! that was cut after its publication is answered by the next.
//!
//! The session is the door account's own: the principal the board seats at
//! its claimant where `--principal` is omitted, under the selected signing
//! key, content-scoped and closed on every exit. Stdout carries `policy
//! <version address>`; stderr what was done. A line with no file is a usage
//! refusal, exit 2.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use skep_client::allow::Lines;
use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::ceremony::policy::{check_policy, look_through, policy_document, public_already, read_policy, set_policy as publish, PolicyRefusal, MAX_POLICY_BYTES};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::leak_gate::{look, LinesRead, Matter, Out, OwnSecrets, Place, Stopped, Unjudged};
use skep_client::person::{Confirmation, Consent, Person};
use skep_client::sheet::render_inert;
use skep_client::store::{FileStore, KeySelector, KeyStore, Purpose};
use skep_registry::{AdmissionPolicy, ApprovalHand};

use super::{board_of, clipped, closed, data, key_named, registrar_principal, require_terminal, say_checked, select_key, stopped_at_secrets, store_of, talk, Door, Stop};
use crate::args::{CommandLine, Usage};
use crate::terminal::Terminal;

/// The word an officer types to publish a policy version.
const CONFIRMATION: &str = "publish";

pub fn set_policy(c: &CommandLine) -> Result<(), Stop> {
    let board = board_of(c)?;
    let store = store_of(c)?;
    let given = c.principal()?;
    let key_file = c.key_file()?;
    let Some(path) = c.operand() else {
        return Err(Usage("a file is required: `skep set-policy <file>`, the door's policy as one canonical JSON object".into()).into());
    };
    // The file, read to one byte past the cap and judged before the door
    // and before any socket: a file that would stand as no policy is never
    // published (REG-4.139).
    let mut text = Vec::new();
    File::open(path).and_then(|file| file.take(MAX_POLICY_BYTES as u64 + 1).read_to_end(&mut text)).map_err(|e| {
        Halt::face(format!("the policy file {path} could not be read: {e}"), "a mis-pathed file is a halt naming the path, never a fallback", "check the path; nothing was written")
    })?;
    let policy = check_policy(&text)?;
    let own = store.own_secrets();
    // Nothing found asks nothing of the board here.
    let met = look_through(&text, &own, None, Lines::none).err();
    if let Some(met) = met {
        judged_by_the_board(&board, &store, given, key_file.as_deref(), path, &text, &own, met)?;
    }
    require_terminal(Door { form: "set-policy", moments: "the policy's statement and its typed confirmation" })?;
    if let Some(w) = plaintext_non_loopback_warning(board.dialed()) {
        talk(w);
    }
    let principal = registrar_principal(&board, given)?;
    let key = select_key(key_file.as_deref(), &store, &board, principal, Purpose::Sign)?;
    let signer = store.signer(&KeySelector::Path(&key.path))?;
    let session = handshake(&board, Scope::Content, &*signer, principal, Site::Console)?;
    talk(format!("acting as principal {principal} at account {} with key {}, on the board {}", session.account(), key_named(&key), board.dialed()));
    let outcome = (|| -> Result<(), Stop> {
        // What stands, read first: a version that already holds the file
        // is answered, and no confirmation is asked for nothing.
        let chain = read_policy(&board, Some(session.token()), session.account())?;
        let unchanged = chain.versions.last().is_some_and(|head| head.text.as_deref() == Some(text.as_slice()));
        if !unchanged {
            // Under the session its own token is looked for too, and what the
            // owner lets pass is said before the yes.
            let lines = || Lines::read_for(&board, session.token(), session.account());
            let looked = look_through(&text, &own, Some(session.token()), lines).map_err(|stopped| {
                let out = public_already(&board, Some(session.token()), session.account(), &text);
                stopped_at_secrets(&in_the_file(path, &own, Stopped { out, ..stopped }))
            })?;
            let let_pass = !looked.let_pass().is_empty();
            if let_pass {
                say_checked(Some(&looked.said()));
            }
            let next = format!("{}.{}", policy_document(session.account()), chain.versions.len() + 1);
            statement(&policy, &next, &board.dialed().to_string(), chain.created, let_pass);
            let mut person = Terminal;
            let typed = person
                .confirm_typed(Consent(Confirmation { text: format!("publish this policy as {next}? type `{CONFIRMATION}` to publish it; or `no`"), expected: CONFIRMATION.to_string() }))
                .map_err(|_| Halt::face("the policy was not published: the confirmation was abandoned", "no answer was typed", "nothing was written; run it again to answer"))?;
            if !typed.trim().eq_ignore_ascii_case(CONFIRMATION) {
                return Err(Halt::face("the policy was not published: the confirmation was declined", format!("the typed answer was not `{CONFIRMATION}`"), "nothing was written").into());
            }
        }
        let set = publish(&board, &session, &*signer, &text, &own).map_err(|refused| match refused {
            PolicyRefusal::LeakGate(stopped) => stopped_at_secrets(&in_the_file(path, &own, stopped)),
            PolicyRefusal::Halt(halt) => halt.into(),
        })?;
        if set.created {
            // REG-4.131.
            talk(format!("the door's policy document {} is created: published, and found by its number", set.document));
        }
        if set.published {
            talk(format!(
                // REG-4.134.
                "the policy is published as {}, the version every act from here cites; an act already taken cites the version it stood on, which stays readable at its own address",
                set.version
            ));
        } else {
            talk(format!("the version standing, {}, already holds this file: nothing was published", set.version));
        }
        say_checked(set.said.as_ref());
        data(format!("policy {}", set.version))?;
        Ok(())
    })();
    // The session is closed on every exit.
    closed(session, outcome)
}

/// Judges a file that the check stopped by the owner's lines, which a board gives
/// to the officer's own session alone.
///
/// # Errors
///
/// The stop, exit 3, unless a line lets pass all that stopped it: with what the
/// lines let pass and what they do not, whether the same words are public
/// already, and, where no session or no lines could be had, why.
fn judged_by_the_board(board: &Board, store: &FileStore, given: Option<u64>, key_file: Option<&Path>, path: &str, text: &[u8], own: &OwnSecrets, met: Stopped) -> Result<(), Stop> {
    let unread = |why: &Stop| {
        let why = match why {
            Stop::Halt(halt) => clipped(&halt.to_string()),
            Stop::Usage(usage) => usage.to_string(),
            Stop::NotKnown(said) | Stop::Ended { said, .. } => clipped(said),
        };
        let lines = LinesRead { unread: Some(why.clone()), ..LinesRead::default() };
        stopped_at_secrets(&in_the_file(path, own, Stopped { lines, out: Out::NotKnown(why), ..met.clone() }))
    };
    let judged = || -> Result<Option<Stopped>, Stop> {
        let principal = registrar_principal(board, given)?;
        let key = select_key(key_file, store, board, principal, Purpose::Sign)?;
        let signer = store.signer(&KeySelector::Path(&key.path))?;
        let session = handshake(board, Scope::Content, &*signer, principal, Site::Console)?;
        let lines = || Lines::read_for(board, session.token(), session.account());
        let stopped = look_through(text, own, Some(session.token()), lines).err();
        let stopped = stopped.map(|stopped| Stopped { out: public_already(board, Some(session.token()), session.account(), text), ..stopped });
        // What the board said of the file stands, whether or not its session closes.
        let _ = session.close();
        Ok(stopped)
    };
    match judged() {
        Err(why) => Err(unread(&why)),
        Ok(Some(stopped)) => Err(stopped_at_secrets(&in_the_file(path, own, stopped))),
        Ok(None) => Ok(()),
    }
}

/// Returns `stopped` with each place told as a line of the file `path`, so that
/// what is told names what `skep allow` is given; as it was where the path is
/// itself what the check looks for.
fn in_the_file(path: &str, own: &OwnSecrets, mut stopped: Stopped) -> Stopped {
    if look(Matter::of_text("the path", path.as_bytes(), own)).is_err() {
        return stopped;
    }
    let failed = stopped.unjudged.iter_mut().filter_map(|one| if let Unjudged::Failed(place) = one { Some(place) } else { None });
    for place in stopped.matches.iter_mut().map(|one| &mut one.place).chain(failed) {
        if let Place::Text { line, .. } = place {
            *place = Place::File { path: path.to_string(), line: Some(*line), commit: None };
        }
    }
    stopped
}

/// Says what the version to publish states, ahead of its confirmation.
///
/// Where the owner lets a value in it pass, no text of the file's own is said: the
/// value may stand in any of them, and it is a secret still (PUB-2951).
fn statement(policy: &AdmissionPolicy, next: &str, board: &str, created: bool, let_pass: bool) {
    let own_words = |text: &str| if let_pass { "(not shown here: the file holds a value that looks like a secret)".to_string() } else { format!("`{}`", render_inert(text)) };
    let hand = match policy.approval_hand() {
        Some(ApprovalHand::Officer) => "an officer approves each request by hand".to_string(),
        Some(ApprovalHand::Unattended) => "the unattended hand approves what passes the approval's check (`skep approve --auto`), and an officer may".to_string(),
        None => format!("NO APPROVAL can be written under it: `approval` is {}, which names no hand", own_words(&policy.approval)),
    };
    let intake: Vec<String> = policy.intake.iter().map(ToString::to_string).collect();
    talk(format!(
        // REG-4.131.
        "this publishes the door's policy as {next}{}, on the board {board}: `{}` admission; {hand}; requests are read from {}; a registration is collected within {} seconds; \
         {} ground{} a denial can cite; out-of-band contact {}. A published version is PERMANENT and PUBLIC: every reader — an applicant, a guest — reads it, \
         and what is published next binds the acts taken after it, never the ones already taken.",
        if created { "" } else { ", creating the door's policy document first" },
        policy.admission.as_str(),
        if intake.is_empty() { "NO home: `intake` names none, so no request is admitted".to_string() } else { intake.join(", ") },
        policy.collection_interval.as_str(),
        policy.grounds.len(),
        if policy.grounds.len() == 1 { "" } else { "s" },
        own_words(&policy.contact)
    ));
}
