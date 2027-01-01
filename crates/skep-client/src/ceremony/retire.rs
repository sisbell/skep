//! `retire` (`client.md` §4a.4; §2.2): a device key retired.
//!
//! The retirement is made from a full session this command opens with a
//! key this store holds (AUTH-5.60 step 1: "from any other enrolled key —
//! an ungated device act", AUTH-3.65's device columns). R0's reads; the
//! prefix resolved against the enrolled list with labels from the admitted
//! read (AUTH-5.69) — more than one match a halt listing them, an anchor
//! match refused ahead of any frame naming `recover --anchor-lost` and the
//! later replacement; a full session under the store's key for
//! (`--board`, n); `first_session` first (R4's insert homes in the
//! account's doc 1, which may not stand — AUTH-5.90 (iii));
//! `preview(removed)` over the head invariant's enumeration; the typed
//! answer; one `DepositKind::Retire`; the close — or, where the retired key
//! is this session's own (AUTH-5.59 step 4's device arm), no close sent:
//! the commit ends the session atomically (AUTH-4.63) and the `closed` any
//! later request meets is AUTH-5.28's expected end in its fork (an enrolled
//! device key still held ⇒ `skep session`; none ⇒ the keyless face,
//! `skep recover` with a paper). At an account that opens by reference the
//! retirement is redirected to the set account, where the key stands as
//! that account's own (`not_holder_retirement`'s face, AUTH-3.56). Last of all
//! every run shows each share that stands of each account that the key opened
//! (CLIENT-3113; `ceremony::standing`), also where the session ended with the
//! key; and a run that names a key which is retired already shows them too,
//! before it ends by finding no such key enrolled, so the same line shows what
//! a run that was cut short did not. The store's change: none (§9 item 36). The
//! notebook-at-loss face where the store holds no key that opens a session at
//! `--board` (§4a.1).

use skep_identity::Fingerprint;

use super::say;
use crate::board::{Board, KeySet, KeySetAnswer, Scope};
use crate::ceremony::deposit::{deposit, Deposit, DepositKind, DepositOutcome};
use crate::ceremony::enumerate::head_closure;
use crate::ceremony::first_session::{first_session, FirstSessionReads};
use crate::ceremony::handshake::{handshake, Site};
use crate::ceremony::preview::{declined, preview, Preview, PreviewSite, Previewed, Row};
use crate::ceremony::reads::{r0, Act, Reads};
use crate::ceremony::standing::{show, show_as_it_stops, After};
use crate::halt::Halt;
use crate::person::Person;
use crate::sheet::render_inert;
use crate::store::{FileStore, KeySelector, KeyStore, Purpose, StoreError};

/// The command's inputs.
#[derive(Debug, Clone)]
pub struct RetireOptions {
    /// The principal whose account and store key the walk starts from.
    pub principal: u64,
    /// `--fingerprint <fp-prefix>`: a prefix of the fingerprint to retire.
    ///
    /// It is resolved against the enrolled list.
    pub fingerprint_prefix: String,
}

/// How the walk ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetireEnd {
    /// Another key's retirement: the walk sent the session's close (AUTH-4.47).
    CloseSent,
    /// The session's own key was retired: the commit ended the session.
    ///
    /// No close was sent (AUTH-4.63); the expected end's fork (AUTH-5.28) —
    /// another enrolled device key of this store stands, or none; `None` where the
    /// account's keys could not be read then ([`Retired::stopped`]).
    EndedByCommit { another_held: Option<bool> },
}

/// What was retired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retired {
    /// The account the retirement is homed at (the set account).
    pub account: String,
    /// The retired key's fingerprint.
    pub fingerprint: Fingerprint,
    /// The retired key's label, from the admitted read.
    pub label: Option<String>,
    /// How the walk ended.
    pub end: RetireEnd,
    /// Whether the act had already committed — reconciled from the records.
    pub reconciled: bool,
    /// What the run says once more at its end: of which accounts not every share that
    /// stands could be read.
    pub warnings: Vec<String>,
    /// What failed behind the retirement, which stands all the same.
    pub stopped: Option<Halt>,
}

/// Returns how the walk stands for the list of what is shared.
fn after<'a>(board: &'a Board, store: &'a FileStore, reads: &'a Reads, retired: &'a [Fingerprint]) -> After<'a> {
    After { board, store, account: &reads.walk.set_account, principal: reads.set_principal, before: &reads.walk.set, retired, enrolling: false, paper: None, agents: false }
}

/// Returns whether `prefix` names a key that `set` lists as retired.
fn names_a_retired_one(set: &KeySet, prefix: &str) -> bool {
    !prefix.is_empty() && set.retired.iter().any(|key| key.fingerprint.to_hex().starts_with(prefix))
}

/// Shows the shares that stand where the line names a key that is retired already, for a
/// run whose store gives it no key to sign with: none is needed for that. Where the
/// board does not answer, what stopped the run says enough.
fn shows_what_a_retired_key_left(board: &Board, store: &FileStore, person: &mut dyn Person, opts: &RetireOptions) {
    let Ok(reads) = r0(board, person, opts.principal, Act::Retirement, &[]) else { return };
    let prefix = opts.fingerprint_prefix.trim().to_ascii_lowercase();
    if names_a_retired_one(&reads.walk.set, &prefix) && !reads.walk.set.enrolled.iter().any(|key| key.fingerprint.to_hex().starts_with(&prefix)) {
        show(person, &after(board, store, &reads, &[]));
    }
}

/// Runs the walk.
///
/// # Errors
///
/// In the walk's order: the notebook-at-loss face where the store holds no
/// key that opens a session here, and the store's other refusals; R0's
/// halts; a prefix matching no enrolled key, behind the shares that stand where
/// it names a retired one, or more than one; an anchor
/// match, ahead of any frame; the handshake; the first session; the
/// enumeration; the preview declined or unwritable (`would_empty`); and the
/// deposit. Nothing behind the retirement is an error: it is
/// [`Retired::stopped`].
///
/// # Panics
///
/// Panics if a fingerprint's hex runs under 8 digits; it runs to 64, so the
/// slice never fails.
pub fn retire(board: &Board, store: &FileStore, person: &mut dyn Person, opts: &RetireOptions) -> Result<Retired, Halt> {
    // The store's key for (board, n); the notebook-at-loss face where none
    // opens a session here (§4a.1).
    let key = match store.select(&KeySelector::Board { origin: board.dialed(), principal: Some(opts.principal) }, Purpose::Sign) {
        Ok(key) => key,
        Err(StoreError::NoSelection { keys }) => {
            shows_what_a_retired_key_left(board, store, person, opts);
            return Err(Halt::face(
                format!("this store holds no key that opens a session at {} ({} key(s) in it, none bound to principal {})", board.dialed(), keys.len(), opts.principal),
                // AUTH-5.60.
                "on the notebook DEVICE LOSS IS BOARD LOSS: there is no session to retire from at the moment of a loss",
                "the acts at that moment are the VOLUME BACKUP already taken and `skep recover` on a restored board (a paper import); where another device of yours is signed in, retire from it",
            ))
        }
        Err(e) => {
            shows_what_a_retired_key_left(board, store, person, opts);
            return Err(e.into());
        }
    };
    let signer = store.signer(&KeySelector::Path(&key.path))?;
    let own: Vec<(Fingerprint, skep_identity::PublicKey)> = store.device_keys()?.iter().map(|k| (k.fingerprint, k.public.clone())).collect();
    // R0's reads; a retirement at a by-reference account is redirected.
    let reads = r0(board, person, opts.principal, Act::Retirement, &own)?;
    if reads.walk.by_reference() {
        say(
            person,
            "AUTH-3.56",
            format!("{} opens by reference and holds no set of its own: the retirement is made at {}, where the key stands as that account's own (`not_holder_retirement`'s redirect)", reads.account, reads.walk.set_account),
        );
    }
    let set_account = reads.walk.set_account.clone();
    // The prefix, resolved against the enrolled list with labels.
    let prefix = opts.fingerprint_prefix.trim().to_ascii_lowercase();
    let matches: Vec<_> = reads.walk.set.enrolled.iter().filter(|e| e.fingerprint.to_hex().starts_with(&prefix)).collect();
    let target = match matches.as_slice() {
        [] => {
            if names_a_retired_one(&reads.walk.set, &prefix) {
                show(person, &after(board, store, &reads, &[]));
            }
            let listed: Vec<String> = reads.walk.set.enrolled.iter().map(|e| format!("{} {} {}", e.fingerprint, if e.anchor { "ANCHOR" } else { "device" }, reads.records.label_of(&e.fingerprint).map(|l| render_inert(&l)).unwrap_or_default())).collect();
            return Err(Halt::face(
                format!("no enrolled key of {set_account} starts with `{prefix}`"),
                format!("the enrolled list:\n  {}", listed.join("\n  ")),
                "name an enrolled fingerprint's prefix",
            ));
        }
        [one] => (*one).clone(),
        many => {
            let listed: Vec<String> = many.iter().map(|e| format!("{} {}", e.fingerprint, reads.records.label_of(&e.fingerprint).map(|l| render_inert(&l)).unwrap_or_default())).collect();
            return Err(Halt::face(
                format!("`{prefix}` matches more than one enrolled key"),
                // AUTH-5.3.
                format!("neither a prefix nor a label is unique by rule:\n  {}", listed.join("\n  ")),
                "give a longer prefix; never a pick",
            ));
        }
    };
    if target.anchor {
        return Err(Halt::face(
            format!("{} is an ANCHOR, and `skep retire` retires device keys alone", target.fingerprint),
            // AUTH-3.20; AUTH-3.22.
            "an anchor's retirement needs an anchor session and is a walk of its own — refused ahead of any frame",
            "its walks: `skep recover --anchor-lost` where the paper was lost (the lost paper retired under the surviving one), and the anchor REPLACEMENT rotation, LATER with the attendant campaign",
        ));
    }
    let label = reads.records.label_of(&target.fingerprint);
    // The full session, as the set account's principal — closed on every
    // halt below by its own drop.
    let session = handshake(board, Scope::Full, &*signer, reads.set_principal, Site::Session)?;
    // `first_session` first.
    let fs_reads = FirstSessionReads::take(board, &set_account, &key.fingerprint, Some(store))?;
    first_session(board, &fs_reads, &session, &*signer, Some(store))?;
    // The enumeration and the preview.
    let closure = head_closure(board, person, &set_account, &target.fingerprint)?;
    let held: Vec<Fingerprint> = own.iter().map(|(f, _)| *f).collect();
    let rows = [Row::of(&target.fingerprint, &reads.walk.set, Some(&reads.records), &held, Some(&key.fingerprint), false)];
    let answer = preview(person, &Preview { account: &set_account, set: &reads.walk.set, rows: &rows, closure: &closure, held: &held, site: PreviewSite::Retire, own_board: reads.cell.own_board() })?;
    match answer {
        Previewed::Confirmed => {}
        Previewed::Declined => return Err(declined("retirement")),
        Previewed::Unwritable => {
            return Err(Halt::face(
                format!("the retirement of {} cannot be written: it would empty the set at {set_account}", target.fingerprint),
                // §4a.4.
                "`would_empty`: no anchor stands and this is the account's only device key — the preview said so and took no confirmation",
                "the acts that exist while this key still signs: the hop from this session (`skep keygen --payload` on the second device, `skep enroll` here, `skep bind` there), and the volume copy where the board is your own",
            ));
        }
    }
    // One retirement.
    let own_key = target.fingerprint == key.fingerprint;
    let id = format!("retire.{}", &target.fingerprint.to_hex()[..8]);
    // A retirement that did not commit leaves the session live, and its drop
    // closes it — the own key's included.
    let outcome = deposit(board, session.token(), &Deposit { home: &fs_reads.home, subject: &set_account, kind: DepositKind::Retire(vec![target.fingerprint]), hand: Some(&*signer), id: &id });
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(halt) => {
            drop(session);
            show_as_it_stops(person, after(board, store, &reads, &[]), &[], false);
            return Err(halt.into());
        }
    };
    let reconciled = matches!(outcome, DepositOutcome::Committed { .. });
    if let DepositOutcome::Committed { reason } = &outcome {
        say(person, "AUTH-5.17", format!("reconciled: {reason}"));
    }
    say(person, "§9 item 36", "the store is unchanged: the key file stays where it was, written once and never rewritten; the board's `retired` list is what the pre-check reads at the next `session` here, and the file's deletion is your act");
    let mut stopped = None;
    let end = if own_key {
        // AUTH-4.63: the commit ended this session; no close is sent.
        session.ended_by_commit();
        let another_held = match board.key_set(&set_account) {
            Ok(KeySetAnswer::Set(s)) => Some(own.iter().any(|(f, _)| *f != key.fingerprint && s.enrolled(f).is_some_and(|e| !e.anchor))),
            Ok(KeySetAnswer::NotAnAccount) => Some(false),
            Err(halt) => {
                stopped = Some(halt);
                None
            }
        };
        say(
            person,
            "AUTH-5.28",
            match another_held {
                Some(true) => "this session's own key was retired: the commit ended the session, no close is sent, and the `closed` any later request meets is the EXPECTED END — the next act is a sign-in with the key you still hold: `skep session`",
                // AUTH-5.32.
                Some(false) => "this session's own key was retired: the commit ended the session, no close is sent, and the `closed` any later request meets is the EXPECTED END; no enrolled key is held here, so the next act is the keyless face's — `skep keygen`, then `skep recover` with a paper",
                None => "this session's own key was retired: the commit ended the session, no close is sent, and the `closed` any later request meets is the EXPECTED END; whether another key of this store still opens the account could not be read, and `skep session` tells",
            },
        );
        RetireEnd::EndedByCommit { another_held }
    } else {
        let _ = session.close();
        RetireEnd::CloseSent
    };
    // Last, so that what the key wrote until its end is in it.
    let retired = [target.fingerprint];
    let shown = show(person, &after(board, store, &reads, &retired));
    Ok(Retired { account: set_account, fingerprint: target.fingerprint, label, end, reconciled, warnings: shown.warning.into_iter().collect(), stopped })
}
