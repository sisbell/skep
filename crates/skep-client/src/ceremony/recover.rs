//! `recover` (`client.md` §4a): the device arm R0–R6 as one walk.
//!
//! The walk keeps the stolen order (R4 ahead of R3, `key_set` re-read after
//! each retirement, the loop while any unaccounted non-anchor fingerprint
//! stands, completion the read after R3's commit, termination not
//! guaranteed said, and where the rounds end with a hand still enrolling each
//! key still enrolled named, and carried by one warning off the last look —
//! AUTH-5.60 step 2's own order; AUTH-5.64's residual),
//! and, in its child `loss`, the loss arm L0–L7 (`--anchor-lost`,
//! AUTH-5.59's loss arm; AUTH-5.47). R0's reads in their order and R0's
//! halts (the keyless face naming `skep keygen` then `skep recover`;
//! `claimant == null` ⇒ `skep claim`; the by-reference halt; no anchor
//! flagged ⇒ AUTH-5.16's second arm; this store's key `retired` ⇒ I4;
//! `enrolled` ⇒ resume at R4); R1 = the import (whose account first, every
//! arm); R2 the anchor session through `handshake` (the seed held per
//! §4a.3); R3 — R1's class answer first: on "an agent's" the enrollment is
//! refused and the anchored arm's containment act offered from the session
//! R2 holds (AUTH-5.64: retire the non-anchor set — one key at a time, up to
//! the most an account may hold (`MAX_ENROLLED_KEYS`) — and enroll
//! nothing, then look at the set once more: contained is said only where
//! that look finds no device key, and one still enrolled is named;
//! `first_session`'s first state alone), then on "my
//! own" the enrollment preview with a typed confirmation, then
//! `DepositKind::Enroll` of the store's device key under the imported
//! anchor's hand (the anchor grade);
//! `first_session(A, R2's session, the imported anchor)` ahead of the walk's
//! first credential write — R3's enrollment on the lost arm, R4's first
//! retirement on the stolen arm (§4a.2 R3, R4); R4 — `--lost` against
//! every entry of `enrolled`, the default the one enrolled non-anchor
//! fingerprint this store does not hold, a list picked by fingerprint with
//! labels otherwise, each `preview(removed)` + a typed answer +
//! `DepositKind::Retire` under the anchor's hand; the `closed` path's one
//! arm per E2 trigger (AUTH-5.27); R5 the mirror's close
//! (AUTH-5.54 step 3); R6 the binding appended, the three facts, and on the
//! stolen arm AUTH-5.89's recovery read over the closure and the cone
//! (every returned genesis shown with its hand and label, unattributable
//! below the floor; the witness question with its bounds, RES-184; the
//! seized class; the report per A4 cell, RES-174's rider), behind it each share
//! that stands of each account that a retired key opened (CLIENT-3112), and
//! AUTH-5.28's expected end.
//!
//! **The shares come last** (`ceremony::standing`), once the walk has retired its
//! last key: on the stolen arm, behind the containment, whose walk offers to take
//! each back while it still holds the paper key (CLIENT-2001), and on the loss arm
//! where the sheet may be in somebody's hands. A walk of these that stops once it has
//! retired a key shows them before it ends; the stolen arm does so also where the
//! key was retired before it began. Nothing that fails behind the last retirement
//! hides what was done: it is handed back in [`Recovered::stopped`].

use std::path::PathBuf;

use skep_identity::{Enrollment, Fingerprint, PublicKey};
use skep_signature::HybridSigner;

use super::say;
use crate::address::{doc_1_of, first_child};
use crate::board::{Board, KeySet, KeySetAnswer, Scope};
use crate::ceremony::deposit::{deposit, Deposit, DepositHalt, DepositKind, DepositOutcome};
use crate::ceremony::enumerate::{by_reference_cone, enroll_links_homed, head_closure};
use crate::ceremony::first_session::{first_session, mint_home, FirstSessionReads};
use crate::ceremony::handshake::{handshake, Session, Site};
use crate::ceremony::import::{import_anchor, no_artifact_face, whose_account, ImportContext, ImportOutcome, ImportedAnchor, Whose};
use crate::ceremony::preview::{declined, preview, Preview, PreviewSite, Previewed, Row};
use crate::ceremony::reads::{r0, A4Cell, Act, Reads};
use crate::ceremony::standing::{offer, show, show_as_it_stops, After};
use crate::derive::hirer_of;
use crate::derive::records::{credential_records, credential_records_from, Hand, Placed, Records};
use crate::halt::Halt;
use crate::person::{Confirmation, Consent, Person, Public, Question};
use crate::sheet::{group_hex, render_inert, Facts};
use crate::store::{Binding, FileStore, KeyFacts, KeyStore};

mod loss;

use loss::loss_arm;

/// The most keys an account's set may hold enrolled (wire.md §Credential
/// refusals, `too_many_enrolled`).
///
/// It is skepd's `MAX_ENROLLED_KEYS`, reproduced: the board refuses an
/// enrollment past it and a genesis of more, and this crate does not link the
/// daemon, whose constant this module's suite holds it equal to. The
/// containment act retires as many keys at most: every device key a set can
/// hold, though not one that a hand still enrolling adds as each is retired.
const MAX_ENROLLED_KEYS: usize = 16;

/// The command's inputs.
#[derive(Debug, Clone)]
pub struct RecoverOptions {
    /// The principal whose account the walk recovers.
    pub principal: u64,
    /// `--anchor <path>`: the kept file.
    pub anchor: Option<PathBuf>,
    /// `--lost <fp-prefix>`, once per key named lost.
    pub lost: Vec<String>,
    /// `--stolen`; `None` asks lost or stolen at the head.
    pub stolen: Option<bool>,
    /// `--anchor-lost`: the loss arm.
    pub anchor_lost: bool,
    /// `--anchor-out <dir>` (the loss arm), once per fresh anchor.
    pub anchor_out: Vec<PathBuf>,
    /// `--paper` (the loss arm).
    pub paper: bool,
    /// The machine's host name, for the fresh anchor boxes' per-run default.
    ///
    /// It serves the loss arm (§4.2 step 2).
    pub host_name: String,
    /// The date, for the same per-run default.
    pub date: String,
}

/// What the walk did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// The three facts the walk recovered at.
    pub facts: Facts,
    /// The device key enrolled (the device arm), or the fresh anchors.
    ///
    /// The fresh anchors are the loss arm's.
    pub enrolled: Vec<Fingerprint>,
    /// The fingerprints the walk retired.
    pub retired: Vec<Fingerprint>,
    /// The device key's binding line, where the walk composed one.
    ///
    /// The line is appended to the store; a store that cannot append it
    /// answers a warning carrying the line.
    pub binding_line: Option<String>,
    /// The containment act ran (an agent's account): nothing enrolled.
    ///
    /// It says that the act ran, not that it left no device key: one still
    /// enrolled at its last look is a warning, naming it.
    pub containment: bool,
    /// The recovery read's lines (AUTH-5.89; §4a.2 R6), the stolen arm's.
    ///
    /// Among them stands the report per A4 cell, where the cell has one
    /// (AUTH-5.60 step 4).
    pub recovery_read: Vec<String>,
    /// The warnings the walk raised.
    ///
    /// Among them, on the stolen arm, the containment act and the loss arm's
    /// race rounds, is one that names each key still enrolled at the walk's
    /// last look, where a hand was enrolling past the last round, and one that says
    /// of which accounts not every share that stands could be read.
    pub warnings: Vec<String>,
    /// What the walk could not do behind its last retirement, where there is such a
    /// thing: what it says it retired and enrolled stands all the same.
    ///
    /// It is the recovery read that failed or was left, or, at an agent's account, a
    /// share that the person said yes to ending and that was not ended.
    pub stopped: Option<Halt>,
}

fn abandoned() -> Halt {
    Halt::face("the walk was abandoned", "the person left", "re-run when ready; every state resumes by reading")
}

/// Returns the store's device keys for this walk, their public facts.
///
/// §2.2 `recover`: the store's, never `--key` — the walk enrolls one by its
/// public key and signs with none.
///
/// # Errors
///
/// The keyless face where the store holds none, the store's directory
/// beside its words, and the store's refusals.
fn device_key_for(store: &FileStore) -> Result<Vec<KeyFacts>, Halt> {
    let devices = store.device_keys()?;
    if devices.is_empty() {
        return Err(Halt::face_at(
            store.root(),
            "the key store holds no device key for this walk",
            "`skep recover` enrolls the store's device key from the anchor's session, and generates none (the door is two commands, as `claim`'s is)",
            "run `skep keygen` here over this same store (this run's `--dir`), then `skep recover` again",
        ));
    }
    Ok(devices)
}

/// Returns the one key enrolled at the set (a resume), else the one fresh key.
///
/// # Errors
///
/// A store whose every key stands retired is I4's halt; more than one fresh
/// key halts.
///
/// # Panics
///
/// Panics where `devices` is empty; `device_key_for` answers no such list.
fn pick_device(devices: Vec<KeyFacts>, set: &KeySet) -> Result<(KeyFacts, bool), Halt> {
    if let Some(enrolled) = devices.iter().position(|d| set.enrolled(&d.fingerprint).is_some()) {
        let mut devices = devices;
        return Ok((devices.swap_remove(enrolled), true));
    }
    let fresh: Vec<usize> = devices.iter().enumerate().filter(|(_, d)| set.retired(&d.fingerprint).is_none()).map(|(i, _)| i).collect();
    match fresh.as_slice() {
        [one] => {
            let mut devices = devices;
            Ok((devices.swap_remove(*one), false))
        }
        [] => {
            let d = &devices[0];
            Err(Halt::face(
                format!("the store's device key {} is RETIRED at this account — it is never accepted again", d.fingerprint),
                // AUTH-2.98.
                "a retired fingerprint never re-enters the set",
                "the one act is a fresh keypair under a new byline: `skep keygen`, then `skep recover` again",
            ))
        }
        many => Err(Halt::face(
            "more than one fresh device key stands in this store",
            format!("the walk enrolls ONE: {}", many.iter().map(|i| devices[*i].fingerprint.to_string()).collect::<Vec<_>>().join(", ")),
            "keep one fresh device key in the store for this walk (or run it from a fresh store with `--dir`)",
        )),
    }
}

/// Returns a fingerprint's row for a face: its hex, labelled.
fn row_text(fp: &Fingerprint, records: &Records) -> String {
    format!("{} ({})", fp, records.label_of(fp).map(|l| render_inert(&l)).unwrap_or_else(|| "no label recorded".into()))
}

/// Re-reads the current set at `account`.
///
/// # Errors
///
/// `not_an_account` halts, as do the read's own errors.
fn reread(board: &Board, account: &str) -> Result<KeySet, Halt> {
    match board.key_set(account)? {
        KeySetAnswer::Set(s) => Ok(s),
        KeySetAnswer::NotAnAccount => Err(Halt::face(format!("{account} is not an account"), "`key_set` answered `not_an_account`", "re-run")),
    }
}

/// Returns R4's targets.
///
/// `--lost` prefixes are resolved against every entry of `enrolled`;
/// with none named, the default — the one enrolled non-anchor fingerprint
/// this store does not hold — or a list the person picks from by
/// fingerprint, with labels.
///
/// # Errors
///
/// An anchor match is refused ahead of any frame, as are a `--lost` prefix
/// matching no enrolled key or more than one; an abandoned pick; and a
/// picked prefix naming no single key of the list, told by its place in the
/// answer and never shown: a sheet spells its seed in the groups its
/// fingerprint is spelled in, so the one can be typed for the other (SP-15).
fn targets(person: &mut dyn Person, set: &KeySet, records: &Records, held: &[Fingerprint], lost: &[String]) -> Result<Vec<Fingerprint>, Halt> {
    let mut out = Vec::new();
    if !lost.is_empty() {
        for prefix in lost {
            let prefix = prefix.trim().to_ascii_lowercase();
            let matches: Vec<_> = set.enrolled.iter().filter(|e| e.fingerprint.to_hex().starts_with(&prefix)).collect();
            match matches.as_slice() {
                [] => return Err(Halt::face(format!("no enrolled key starts with `{prefix}`"), "`--lost` names an enrolled NON-ANCHOR fingerprint", "name an enrolled fingerprint's prefix")),
                [one] if one.anchor => {
                    return Err(Halt::face(
                        format!("{} is an ANCHOR — refused at the prefix, ahead of any frame", one.fingerprint),
                        "the device arm retires device keys; an anchor's retirement needs an anchor session and is a walk of its own",
                        "a lost paper is retired by `skep recover --anchor-lost`; a held one by the anchor REPLACEMENT rotation, LATER",
                    ))
                }
                [one] => out.push(one.fingerprint),
                many => {
                    return Err(Halt::face(
                        format!("`{prefix}` matches more than one enrolled key"),
                        many.iter().map(|e| row_text(&e.fingerprint, records)).collect::<Vec<_>>().join("\n  "),
                        "give a longer prefix; never a pick",
                    ))
                }
            }
        }
        return Ok(out);
    }
    let unheld: Vec<Fingerprint> = set.enrolled.iter().filter(|e| !e.anchor && !held.contains(&e.fingerprint)).map(|e| e.fingerprint).collect();
    match unheld.as_slice() {
        [] => {
            say(person, "AUTH-5.47", "no enrolled non-anchor fingerprint stands that this store does not hold: nothing is retired at this step");
            Ok(Vec::new())
        }
        [one] => {
            say(person, "AUTH-5.47", format!("the DEFAULT: the one enrolled non-anchor fingerprint this store does not hold — {}", row_text(one, records)));
            Ok(vec![*one])
        }
        many => {
            let list: Vec<String> = many.iter().map(|f| format!("{}\n      {}", row_text(f, records), group_hex(&f.to_hex()).replace('\n', "\n      "))).collect();
            let answer = person
                .ask(Public(Question {
                    text: format!(
                        "more than one enrolled non-anchor key is not held here — which were LOST or STOLEN? answer by fingerprint prefix (space-separated; empty for none):\n  {}\n> ",
                        list.join("\n  ")
                    ),
                }))
                .map_err(|_| abandoned())?;
            for (n, token) in answer.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).enumerate() {
                let prefix = token.to_ascii_lowercase();
                let matches: Vec<&Fingerprint> = many.iter().filter(|f| f.to_hex().starts_with(&prefix)).collect();
                match matches.as_slice() {
                    [one] => out.push(**one),
                    // R42.
                    _ => return Err(Halt::face(format!("word {} of the answer names no single key of the list", n + 1), "pick by a prefix of at least one group of the fingerprint", "re-run with `--lost <fp-prefix>`")),
                }
            }
            Ok(out)
        }
    }
}

/// Makes one retirement under the anchor session.
///
/// It runs `preview(removed)`, the typed answer, `DepositKind::Retire` under
/// the anchor's hand. A key R0's set did not hold was enrolled since the
/// walk began, and its row says so — read off the walk's own reads, never
/// passed in.
///
/// # Errors
///
/// The enumeration's halts; the preview declined, unwritable or abandoned;
/// the session closed, faced by its trigger; and the deposit's other
/// halts.
///
/// # Panics
///
/// Panics if a fingerprint's hex runs under 8 digits; it runs to 64, so the
/// slice never fails.
#[allow(clippy::too_many_arguments)]
fn retire_one(board: &Board, person: &mut dyn Person, session: &Session<'_>, hand: &HybridSigner, reads: &Reads, set: &KeySet, records: &Records, fp: &Fingerprint, held: &[Fingerprint], site: PreviewSite) -> Result<(), Halt> {
    let closure = head_closure(board, person, &reads.walk.set_account, fp)?;
    let since = reads.walk.set.enrolled(fp).is_none();
    let rows = [Row::of(fp, set, Some(records), held, None, since)];
    match preview(person, &Preview { account: &reads.walk.set_account, set, rows: &rows, closure: &closure, held, site, own_board: reads.cell.own_board() })? {
        Previewed::Confirmed => {}
        Previewed::Declined => return Err(declined("retirement")),
        Previewed::Unwritable => return Err(Halt::face("the retirement would empty the set", "`would_empty` armed: unreachable under an anchor session, the anchor standing enrolled", "this is this client's frame")),
    }
    let id = format!("recover.retire.{}", &fp.to_hex()[..8]);
    match deposit(board, session.token(), &Deposit { home: &reads.home, subject: &reads.walk.set_account, kind: DepositKind::Retire(vec![*fp]), hand: Some(hand), id: &id }) {
        Ok(DepositOutcome::Deposited { .. }) => Ok(()),
        Ok(DepositOutcome::Committed { reason }) => {
            say(person, "AUTH-5.17", format!("reconciled: {reason}"));
            Ok(())
        }
        Err(DepositHalt::SessionClosed(_)) => Err(closed_arm(board, reads, &session.fingerprint())),
        Err(other) => Err(other.into()),
    }
}

/// Returns the `closed` path's one arm per E2 trigger (AUTH-5.27).
///
/// It is taken where a deposit under the anchor session met the death
/// signal ([`DepositHalt::SessionClosed`]). A retirement ends a session only
/// where it names the key that opened it (AUTH-4.63), so the one key this
/// face reads is `session_key`: retired, it was another hand's act, the
/// hand named from the records (AUTH-5.77) — another anchor standing
/// retired says nothing of this session, and the loss arm retires the lost
/// paper itself. Otherwise the daemon's restart (AUTH-5.31; its re-open
/// meeting a block is the block's arm) — derived from `key_set` and the
/// records, never a silent re-import. The seeded trigger arises only by
/// reference, and is no arm here: both of this walk's arms run R0 as walks
/// that enroll, which halts a by-reference account, so the session acts as
/// the account whose set it is.
fn closed_arm(board: &Board, reads: &Reads, session_key: &Fingerprint) -> Halt {
    if let Ok(KeySetAnswer::Set(now)) = board.key_set(&reads.walk.set_account) {
        if now.retired(session_key).is_some() {
            let hand = credential_records(board, &reads.walk.set_account, &[]).ok().and_then(|records| {
                let rec = records.retirement_of(session_key)?;
                match (&rec.hand, rec.position) {
                    (Hand::Key(h), Some(at)) => Some(format!("retired at position {at} by {h} ({})", records.label_of(h).map(|l| render_inert(&l)).unwrap_or_default())),
                    _ => None,
                }
            });
            return Halt::face(
                format!("the anchor session died under the walk: the anchor {session_key} was retired by ANOTHER hand"),
                hand.unwrap_or_else(|| "the hand and the position were not readable at this board — no hand is asserted".into()),
                "no act on this key opens anything; import another anchor of this account where one stands enrolled",
            );
        }
    }
    Halt::face(
        "the anchor session died under the walk",
        // RES-65.
        "the daemon restarted, or the account was listed under the walk — a re-open meeting `403 prefix_blocked` is the BLOCK's arm",
        "re-run `skep recover`: the walk resumes at the first undone state by reading `key_set`; a standing anchor-grade token on a hosted board dies only at the daemon's restart — the operator's reach, not yours",
    )
}

/// Runs the stolen arm's recovery read (AUTH-5.89; `client.md` §4a.2 R6).
///
/// It walks the closure for the stolen fingerprint, the agent space, the
/// cone — every returned genesis shown, the witness question, the seized
/// class, the report per A4 cell.
///
/// # Errors
///
/// The reads' errors, and an abandoned witness question.
fn recovery_read(board: &Board, person: &mut dyn Person, reads: &Reads, stolen: &[Fingerprint], own: &[(Fingerprint, PublicKey)]) -> Result<Vec<String>, Halt> {
    let a = reads.walk.set_account.clone();
    say(person, "AUTH-5.89 (cost)", "THE RECOVERY READ over every space the stolen key could open: one `next_account_prefix`, one `key_set` and one `effective_owner` per account, with the admitted record read beneath each — seconds at a notebook with a few topics, minutes at hundreds of subdivisions; the accounts walked are counted as it runs; an interruption re-runs the read");
    let mut walked: Vec<String> = vec![a.clone(), first_child(&a)];
    for fp in stolen {
        let closure = head_closure(board, person, &a, fp)?;
        for admitted in closure.accounts {
            if !walked.contains(&admitted.account) {
                walked.push(admitted.account);
            }
        }
    }
    let cone = by_reference_cone(board, person, &walked)?;
    for node in &cone.nodes {
        if !node.seeded && !walked.contains(&node.account) {
            walked.push(node.account.clone());
        }
    }
    say(person, "AUTH-5.89 (cost)", format!("{} account(s) walked, {} reads", walked.len(), cone.reads));
    // Every returned genesis: an enrollment homed in a walked doc 1 whose
    // subject is another account.
    let mut returned: Vec<(String, String, String)> = Vec::new(); // (subject, home, rendering)
    for w in &walked {
        for (link, subject) in enroll_links_homed(board, &doc_1_of(w))? {
            if subject == *w || returned.iter().any(|(s, _, _)| *s == subject) {
                continue;
            }
            let rec = credential_records(board, &subject, own).ok();
            let genesis = rec.as_ref().and_then(|r| r.genesis().cloned());
            let line = match genesis {
                Some(g) => match (&g.hand, g.position) {
                    (Hand::Key(hand), Some(at)) => {
                        let label = rec.as_ref().and_then(|r| r.label_of(hand)).or_else(|| reads.records.label_of(hand)).map(|l| render_inert(&l)).unwrap_or_else(|| "no label".into());
                        let marker = if stolen.contains(hand) { " — THE STOLEN KEY's" } else { "" };
                        format!("{subject}: genesis written by {hand} ({label}) at position {at}, homed in {}{marker}", g.home)
                    }
                    (Hand::Bare, Some(at)) => format!("{subject}: genesis written by a bare session at position {at}, homed in {}", g.home),
                    // AUTH-5.91.
                    _ => format!("{subject}: genesis homed in {} — UNATTRIBUTABLE: the writing key and the position are not readable at this board's retention", g.home),
                },
                None => format!("{subject}: an enrollment link at {link} whose record could not be read — UNATTRIBUTABLE"),
            };
            returned.push((subject, w.clone(), line));
        }
    }
    let mut lines = Vec::new();
    if returned.is_empty() {
        say(person, "AUTH-5.89", "the read returned NO genesis beneath the spaces the stolen key could open: nothing was delegated and seeded there");
    } else {
        say(person, "AUTH-5.89", format!("GENESES RETURNED:\n  {}", returned.iter().map(|(_, _, l)| l.clone()).collect::<Vec<_>>().join("\n  ")));
    }
    // The boundary line (AUTH-5.89, pinned) and R4's residual.
    // I5.
    let boundary = "THE BOUNDARY LINE: accounts the thief DELEGATED remain live under the thief's keys — neither retirable nor removable — surfaced as permanent residue beside what this walk closed, never promised away; accounts of your own the thief SEIZED remain live under the thief's keys with everything you filed there, neither retirable nor re-seedable, surfaced as SEIZED and never as a delegation of the thief's; and a hand enrolling at machine rate can survive the retirement's rounds — TERMINATION IS NOT GUARANTEED".to_string();
    say(person, "AUTH-5.89", boundary.clone());
    lines.push(boundary);
    let mut marked: Vec<String> = Vec::new();
    if !returned.is_empty() {
        let answer = person
            .ask(Public(Question {
                // AUTH RES-184.
                text: "WHICH OF THESE ARE ACTS OF YOUR OWN — a handoff (`skep handoff`), or beneath your agent space a hire? The key is the tell and you are the witness: your custody pile names your ANCHORED hires by address and label; an ANCHORLESS hire leaves no paper; a plant under a label you also use is told apart by the ADDRESS alone — and a plant you mark as your own is the class this read cannot close. Answer the addresses, space-separated, or `none`:\n> ".into(),
            }))
            .map_err(|_| abandoned())?;
        for (n, token) in answer.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).enumerate().filter(|(_, t)| *t != "none") {
            if returned.iter().any(|(s, _, _)| s == token) {
                marked.push(token.to_string());
            } else {
                say(person, "AUTH-5.89", format!("word {} of the answer is none of the addresses returned; ignored", n + 1));
            }
        }
    }
    let unmarked: Vec<&(String, String, String)> = returned.iter().filter(|(s, _, _)| !marked.contains(s)).collect();
    for (subject, home, _) in &unmarked {
        let line = format!(
            "{subject} (genesis in {home}) is not yours: where you delegated it, THIS WAS YOUR SPACE and what was filed in it is theirs now — SEIZED, never a delegation of the thief's; where the thief delegated it, it remains live under the thief's keys; the report is the one instrument over it"
        );
        say(person, "AUTH-5.89 (seized)", line.clone());
        lines.push(line);
    }
    // The report per A4 cell (AUTH-5.60 step 4; AUTH RES-174).
    let prefixes: Vec<String> = unmarked.iter().map(|(s, _, _)| s.clone()).collect();
    let cell_line = match &reads.cell {
        A4Cell::Served => format!(
            // AUTH-4.70.
            "THE REPORT, to THIS BOARD'S OPERATOR, over the prefixes you did not mark ({}): one blocked-prefix entry per prefix the thief seeded, each covering that account and everything beneath it — the only mechanism on a served board that ends a live account's future writes; an entry over a handoff of your own would refuse its recipient and one over a hire of your own would end your own agent, which is why only the unmarked are reported; nothing is erased and no key is touched. The DISAVOWAL is a content act of your own, which this library does not perform",
            if prefixes.is_empty() { "none".to_string() } else { prefixes.join(", ") }
        ),
        A4Cell::LoopbackNotebook => format!(
            // AUTH-4.63.
            "NO REPORT at a loopback-bound notebook: local forever, host and owner one party — the retirement alone ends the thief's writes under the retired key{}; the DISAVOWAL stands as your own content act",
            if prefixes.is_empty() { String::new() } else { format!(", SAVE at a SEIZED account ({}), whose set no retirement names: there the act is your own as this board's operator — the blocked-prefix entry, arriving with the takedown record and not before", prefixes.join(", ")) }
        ),
        A4Cell::BindOverrideNotebook => format!(
            "YOUR OWN ACTS at a bind-override notebook: WITHDRAWING THE OVERRIDE — the board bound and configured on loopback again and restarted — ends every remote party's reach and every session, your own remote devices' included (a total denial, not a targeted one); and your own blocked-prefix list, one entry per prefix the thief seeded ({}), arriving with the takedown record and not before",
            if prefixes.is_empty() { "none".to_string() } else { prefixes.join(", ") }
        ),
        A4Cell::HandoffRecipient { giver } => format!(
            "THE REPORT, to {giver} as this board's operator: over the prefixes the read returned at your own account less your own acts ({}); the giver's act is the blocked-prefix entry of their own list, arriving with the record and not before, or the withdrawal of their override named with its cost — and what stands until that hand acts is stated, never reported closed",
            if prefixes.is_empty() { "none".to_string() } else { prefixes.join(", ") }
        ),
    };
    say(person, "AUTH-5.60 step 4", cell_line.clone());
    lines.push(cell_line);
    Ok(lines)
}

/// Runs the walk.
///
/// At an agent's account it is the containment act: the device keys enrolled
/// as the act begins and after each retirement are retired one at a time, up
/// to the most an account may hold, and the set is looked at once more. Where
/// that look finds none the walk says contained; where it finds one, a hand
/// is enrolling as the walk retires, so the walk names each key that stands,
/// says that the account is not contained, and carries the same in
/// [`Recovered::warnings`]: it ends well, since what it retired is retired.
///
/// # Errors
///
/// On `--anchor-lost`, the loss arm's halts. Otherwise, in the walk's
/// order: the keyless face; an abandoned question; R0's halts; no anchor
/// enrolled; the device key's pick; the import's halts and the no-artifact
/// face; the handshake; the first-session reads; at an agent's account the
/// containment declined, or its mint's and retirements' halts; R4's
/// targets'; on the stolen arm the first session and R4's rounds; the
/// enrollment declined or abandoned; on the lost arm the first session; the
/// deposits' halts, a closed session faced by its trigger; and R4's rounds
/// after R3, the lost arm's and the stolen arm's completion read. Where one of
/// them comes once a key is retired, on the stolen arm and at an agent's
/// account, the shares that stand are shown first. What the recovery read halts
/// by ends nothing: it is [`Recovered::stopped`].
///
/// # Panics
///
/// Panics if `Enrollment::new` refuses a stored label or a fingerprint's hex
/// runs under 8 digits; the store admits only labels it takes and the hex
/// runs to 64, so neither fires.
pub fn recover(board: &Board, store: &FileStore, person: &mut dyn Person, opts: &RecoverOptions) -> Result<Recovered, Halt> {
    if opts.anchor_lost {
        return loss_arm(board, store, person, opts);
    }
    // The store holds a device key for this walk — ahead of every read.
    let devices = device_key_for(store)?;
    let own: Vec<(Fingerprint, PublicKey)> = devices.iter().map(|d| (d.fingerprint, d.public.clone())).collect();
    let held: Vec<Fingerprint> = own.iter().map(|(f, _)| *f).collect();
    // Lost or stolen, at the walk's head ahead of every read (§4a.1; §4a.2
    // R6: the stolen arm's recovery read is priced at the choice).
    let stolen = match opts.stolen {
        Some(s) => s,
        None => person.yes_no(Public(Question { text: "was the device STOLEN (yes), or LOST (no)? Only the stolen arm walks what the thief holds, and it costs the recovery read".into() })).map_err(|_| abandoned())?,
    };
    if stolen {
        say(person, "AUTH-5.60 step 1", "STOLEN: what the thief holds — the machine, the loopback board and the key store, so the enrolled device key and sessions as you on the thief's own copy, and every draft ever written at a venue whose only confidentiality is locality; a retirement written here reaches the thief's copy not at all; the retirement runs AHEAD of the enrollment and repeats against a re-read `key_set`");
    }
    // R0.
    let reads = r0(board, person, opts.principal, Act::Enrollment, &own)?;
    let account = reads.account.clone();
    // No anchor flagged ⇒ AUTH-5.16's second arm.
    if !reads.walk.set.has_anchor() {
        return Err(Halt::face(
            format!("no anchor is enrolled at {}: the act is impossible on this account permanently", reads.walk.set_account),
            "a paper import needs an enrolled anchor, and none stands",
            // AUTH-5.32; R46.
            "the acts that exist: the enroll hop from a device still signed in (`skep keygen --payload` here, `skep enroll` there, `skep bind` here); where none is, nothing on this account — the succession, a fresh board (its residue per mode: draft-only forever in CLAIMED-PERMISSIVE, read-only forever in ENFORCING; everything shared stays shared)",
        ));
    }
    // Where no one key of the store can be picked to enroll, an agent's account is
    // contained all the same, which enrolls none; any other is not recovered.
    let (device, not_picked) = match pick_device(devices, &reads.walk.set) {
        Ok(picked) => (Some(picked), None),
        Err(halt) if hirer_of(board, &account).is_ok_and(|hirer| hirer.is_some()) => (None, Some(halt)),
        Err(halt) => return Err(halt),
    };
    if let Some((device, true)) = &device {
        say(person, "AUTH-5.56", format!("resumed: the device key {} is already enrolled at {} — the enrollment stands done, read off `key_set`; the walk continues at the retirement", device.fingerprint, reads.walk.set_account));
    }
    // R1: whose account, then the import.
    let whose = whose_account(person, &account, opts.principal)?;
    if let Some(halt) = not_picked.filter(|_| whose != Whose::Agent) {
        return Err(halt);
    }
    let cx = ImportContext { board, store, account: &account, principal: opts.principal, set_account: &reads.walk.set_account, set: &reads.walk.set, records: &reads.records, own: &own, anchor_path: opts.anchor.as_deref(), whose, cell: &reads.cell };
    let anchor: ImportedAnchor = match import_anchor(person, &cx)? {
        ImportOutcome::Anchor(a) => *a,
        ImportOutcome::Neither => return Err(no_artifact_face(person, &cx)),
    };
    // R2: the anchor session (full), the seed held for the records.
    let session = handshake(board, Scope::Full, &anchor.signer, opts.principal, Site::Recover)?;
    say(person, "§4a.3", "the anchor session is open; the seed is held for the records this walk signs with it and dropped at the last of them; a crash before the close leaves this anchor-grade token standing until the daemon restarts (your act at a notebook; the operator's reach at a hosted board)");
    let mut retired: Vec<Fingerprint> = Vec::new();
    let mut enrolled: Vec<Fingerprint> = Vec::new();
    let mut enrolling = false;
    let mut warnings = Vec::new();
    let after = After { board, store, account: &reads.walk.set_account, principal: opts.principal, before: &reads.walk.set, retired: &[], enrolling: false, paper: None, agents: whose == Whose::Agent };
    let result = (|| -> Result<Recovered, Halt> {
        let fs_reads = FirstSessionReads::take(board, &account, &anchor.fingerprint, Some(store))?;
        // R3's class answer first: an agent's ⇒ the containment act.
        if whose == Whose::Agent {
            say(
                person,
                "AUTH-5.64",
                format!(
                    // I4; AUTH-4.63.
                    "THE ENROLLMENT IS REFUSED: this is an AGENT's account and enrolling this store's device key{} into its set would be a half burn with the wrong key — permanent, with the agent's working key retired and no fresh working pubkey fetched (no fetch channel ships). The ANCHORED ARM's act for this hour, offered from the session this walk holds: RETIRE THE NON-ANCHOR SET AND ENROLL NOTHING — the commit kills that party's sessions and leaves nothing it can open, the account inert-but-alive under papers the compromise never touched; then remediate or provision, then RETURN AND ENROLL over a host you have remediated. This is not the burn: no working pubkey is fetched, the host is not remediated by it, nothing already written is undone.",
                    device.as_ref().map_or_else(String::new, |(device, _)| format!(" ({})", device.fingerprint))
                ),
            );
            let take = person.yes_no(Public(Question { text: "retire every enrolled non-anchor fingerprint of this account now, enrolling nothing?".into() })).map_err(|_| abandoned())?;
            if !take {
                return Err(Halt::face("the containment act was declined: nothing was written", "the account stands anchored, the act untaken — never the anchorless arm's", "re-run when ready"));
            }
            // `first_session`'s first state alone, attested under the anchor.
            if mint_home(board, &fs_reads, &session, &anchor.signer)? {
                say(person, "AUTH-5.90 (iii)", format!("the home {} was minted (the first state alone; the setup state never runs at an agent's account)", fs_reads.home));
            }
            // The set as it stands past the walk's questions, then after each
            // retirement: what is read last is the look the act ends by.
            let mut set = reread(board, &reads.walk.set_account)?;
            let mut records = reads.records.clone();
            let mut placed = Placed::of(&records);
            for _ in 0..MAX_ENROLLED_KEYS {
                let Some(fp) = set.enrolled.iter().find(|e| !e.anchor && !retired.contains(&e.fingerprint)).map(|e| e.fingerprint) else { break };
                retire_one(board, person, &session, &anchor.signer, &reads, &set, &records, &fp, &held, PreviewSite::RecoverDevice)?;
                retired.push(fp);
                set = reread(board, &reads.walk.set_account)?;
                records = credential_records_from(board, &reads.walk.set_account, &own, &mut placed)?;
            }
            let standing: Vec<String> = set.enrolled.iter().filter(|e| !e.anchor).map(|e| row_text(&e.fingerprint, &records)).collect();
            if standing.is_empty() {
                say(person, "AUTH-5.64", format!("contained: {} non-anchor key(s) retired, nothing enrolled; `inc(A, 1)` was not delegated", retired.len()));
            } else {
                let residual = format!(
                    "NOT CONTAINED: {} non-anchor key(s) retired, the most an account holds, and a hand still enrolling — {} still enrolled at {}: {}; run `skep recover` again, which goes on from the set as it stands",
                    retired.len(),
                    standing.len(),
                    reads.walk.set_account,
                    standing.join(", ")
                );
                say(person, "AUTH-5.64 (residual)", residual.clone());
                warnings.push(residual);
            }
            // The shares, while the paper key is still held: no other is left to
            // end one with (CLIENT-2001).
            let after = After { retired: &retired, enrolling: !standing.is_empty(), paper: Some(anchor.fingerprint), ..after };
            let shown = show(person, &after);
            let stopped = offer(person, &after, &shown, &session, &anchor.signer);
            warnings.extend(shown.warning);
            return Ok(Recovered { facts: Facts { account: account.clone(), principal: opts.principal, origin: board.dialed().clone() }, enrolled: Vec::new(), retired: retired.clone(), binding_line: None, containment: true, recovery_read: Vec::new(), warnings: warnings.clone(), stopped });
        }
        let Some((device, resumed)) = device.as_ref().map(|(device, resumed)| (device, *resumed)) else { unreachable!("a walk with no device picked ended above") };
        // The R4 rounds (a closure over the shared state).
        let mut set = reads.walk.set.clone();
        let mut records = reads.records.clone();
        let mut placed = Placed::of(&records);
        let picked = targets(person, &set, &records, &held, &opts.lost)?;
        let kept: Vec<Fingerprint> = set.enrolled.iter().filter(|e| !e.anchor && !picked.contains(&e.fingerprint)).map(|e| e.fingerprint).collect();
        let mut accounted: Vec<Fingerprint> = kept;
        accounted.push(device.fingerprint);
        // It answers what still stands where the rounds end with a hand still
        // enrolling: the keys the last look found that no act of the walk
        // accounts for, said and handed back.
        let mut r4 = |person: &mut dyn Person, set: &mut KeySet, records: &mut Records, mut round_targets: Vec<Fingerprint>, retired: &mut Vec<Fingerprint>| -> Result<Option<String>, Halt> {
            let mut rounds = 0usize;
            loop {
                for fp in &round_targets {
                    // One preview and one typed answer per retirement
                    // (§4a.2 R4): a key this walk already retired — the
                    // person-class inversion's R4 ahead of R3 — is not
                    // retired again.
                    if retired.contains(fp) {
                        continue;
                    }
                    retire_one(board, person, &session, &anchor.signer, &reads, set, records, fp, &held, if stolen { PreviewSite::RecoverStolen } else { PreviewSite::RecoverDevice })?;
                    retired.push(*fp);
                    *set = reread(board, &reads.walk.set_account)?;
                }
                if !stolen {
                    return Ok(None);
                }
                // The re-read after each round: a fingerprint appearing
                // between rounds is shown as what it is.
                *set = reread(board, &reads.walk.set_account)?;
                let unaccounted: Vec<Fingerprint> = set.enrolled.iter().filter(|e| !e.anchor && !accounted.contains(&e.fingerprint) && !retired.contains(&e.fingerprint)).map(|e| e.fingerprint).collect();
                if unaccounted.is_empty() {
                    return Ok(None);
                }
                rounds += 1;
                *records = credential_records_from(board, &reads.walk.set_account, &own, &mut placed)?;
                if rounds > 8 {
                    let residual = format!(
                        "eight rounds and a hand still enrolling: TERMINATION IS NOT GUARANTEED — the walk stops here with that stated, never reported closed; {} still enrolled at {}: {}; run `skep recover` again, which goes on from the set as it stands",
                        unaccounted.len(),
                        reads.walk.set_account,
                        unaccounted.iter().map(|f| row_text(f, records)).collect::<Vec<_>>().join(", ")
                    );
                    say(person, "AUTH-5.64 (residual)", residual.clone());
                    return Ok(Some(residual));
                }
                say(person, "AUTH-5.64", format!("round {rounds}: {} fingerprint(s) ENROLLED SINCE THIS WALK BEGAN — {}", unaccounted.len(), unaccounted.iter().map(|f| row_text(f, records)).collect::<Vec<_>>().join(", ")));
                round_targets = unaccounted;
            }
        };
        if stolen {
            // `first_session` ahead of the walk's first credential write, which
            // on this arm is R4's first retirement, homed in A's doc 1 (§4a.2
            // R4) — a doc 1 that may not stand at a handoff's recipient who
            // never ran `skep bind` (AUTH-5.90 (iii)).
            let done = first_session(board, &fs_reads, &session, &anchor.signer, Some(store))?;
            warnings.extend(done.warnings.clone());
            r4(person, &mut set, &mut records, picked.clone(), &mut retired)?;
        }
        // R3: the enrollment preview and its typed confirmation, then — on the
        // lost arm, whose first credential write it is — `first_session`, then
        // the enrollment under the anchor's hand.
        if !resumed {
            say(
                person,
                "AUTH-5.46 (enrollment)",
                format!(
                    // AUTH-5.42.
                    "ENROLLMENT PREVIEW — this is the walk's one PERMANENT, uncorrectable credential write:\n  account {} (principal {})\n  under the anchor `{}` ({})\n  enrolling the device key {}\n    {}\n    label: {} (public, permanent, the byline on every write this key makes)",
                    account,
                    opts.principal,
                    anchor.label.as_deref().map(render_inert).unwrap_or_else(|| "no label".into()),
                    anchor.fingerprint,
                    device.fingerprint,
                    group_hex(&device.fingerprint.to_hex()).replace('\n', "\n    "),
                    device.label.as_deref().map(render_inert).unwrap_or_else(|| "(none)".into())
                ),
            );
            let expected = device.fingerprint.to_hex()[..8].to_string();
            let typed = person.confirm_typed(Consent(Confirmation { text: "CONFIRM THE ENROLLMENT — type the first 8 hex of the device key's fingerprint, or `no`".into(), expected: expected.clone() })).map_err(|_| abandoned())?;
            if typed.trim().to_ascii_lowercase() != expected {
                return Err(Halt::face("the enrollment was declined at the preview: nothing was enrolled", "the typed answer was not the row", "re-run when ready; the walk resumes by reading"));
            }
            if !stolen {
                let done = first_session(board, &fs_reads, &session, &anchor.signer, Some(store))?;
                warnings.extend(done.warnings.clone());
            }
            let id = format!("recover.enroll.{}", &device.fingerprint.to_hex()[..8]);
            let entry = Enrollment::new(device.public.clone(), false, device.label.clone()).expect("a stored label");
            let outcome = deposit(board, session.token(), &Deposit { home: &fs_reads.home, subject: &account, kind: DepositKind::Enroll(vec![entry]), hand: Some(&anchor.signer), id: &id });
            match outcome {
                Ok(DepositOutcome::Deposited { .. }) => say(person, "AUTH-5.59 step 1", format!("the device key {} is enrolled from the anchor's session", device.fingerprint)),
                Ok(DepositOutcome::Committed { reason }) => say(person, "AUTH-5.17", format!("the enrollment stands: {reason}")),
                Err(DepositHalt::SetFull(_)) => {
                    // The person-class inversion: R4 first, then R3.
                    say(person, "AUTH-5.13", "the set is full: retire a key you no longer hold first, then this device is enrolled — the retirement runs ahead of the enrollment under this same session");
                    r4(person, &mut set, &mut records, picked.clone(), &mut retired)?;
                    let outcome = deposit(board, session.token(), &Deposit { home: &fs_reads.home, subject: &account, kind: DepositKind::Enroll(vec![Enrollment::new(device.public.clone(), false, device.label.clone()).expect("a stored label")]), hand: Some(&anchor.signer), id: &id })?;
                    if let DepositOutcome::Committed { reason } = outcome {
                        say(person, "AUTH-5.17", format!("the enrollment stands: {reason}"));
                    }
                }
                Err(DepositHalt::SessionClosed(_)) => return Err(closed_arm(board, &reads, &session.fingerprint())),
                Err(other) => return Err(other.into()),
            }
            enrolled.push(device.fingerprint);
        }
        // The lost arm keeps R3 → R4; on the stolen arm, completion is the
        // read made after R3's enroll commits. This pass is the last, so what
        // it leaves standing is what the walk leaves: an earlier pass's keys
        // are its first round's.
        let last_targets = if stolen { Vec::new() } else { picked.clone() };
        let residual = r4(person, &mut set, &mut records, last_targets, &mut retired)?;
        enrolling = residual.is_some();
        warnings.extend(residual);
        Ok(Recovered { facts: Facts { account: account.clone(), principal: opts.principal, origin: board.dialed().clone() }, enrolled: vec![device.fingerprint], retired: retired.clone(), binding_line: None, containment: false, recovery_read: Vec::new(), warnings: warnings.clone(), stopped: None })
    })();
    // R5: the mirror's close — the session, and the placed copy destroyed.
    let _ = session.close();
    anchor.dispose(person);
    say(person, "AUTH-5.54 step 3", "the anchor session is closed and the imported seed dropped (the Ed25519 half wiped; the ML-DSA half's wipe is open work)");
    let mut done = match result {
        Ok(done) => done,
        Err(halt) => {
            if stolen || whose == Whose::Agent {
                show_as_it_stops(person, After { retired: &retired, ..after }, &enrolled, stolen);
            }
            return Err(halt);
        }
    };
    if done.containment {
        return Ok(done);
    }
    let Some((device, _)) = device else { unreachable!("a walk with no device picked ended above") };
    // R6: the binding, the three facts, the stolen arm's recovery read.
    let line = Binding::Enrollment { origin: board.dialed().clone(), principal: opts.principal, account: account.clone(), fingerprint: device.fingerprint };
    if let Err(w) = store.bind(&line) {
        done.warnings.push(w.to_string());
    }
    done.binding_line = Some(line.to_string());
    if stolen {
        match recovery_read(board, person, &reads, &done.retired, &own) {
            Ok(read) => done.recovery_read = read,
            Err(halt) => {
                say(person, "AUTH-5.89", format!("THE RECOVERY READ STOPPED: {}. Every key that this run retired stays retired, and the new device's key stays enrolled; the read alone is left, and `skep recover --stolen` makes it again", halt.in_a_line()));
                done.stopped = Some(halt);
            }
        }
        // Once the walk above is over (CLIENT-3112), and also where it was not.
        let shown = show(person, &After { retired: &done.retired, enrolling, ..after });
        done.warnings.extend(shown.warning);
    }
    say(person, "AUTH-5.28", "THE EXPECTED END: sign in with the new key — `skep session` — never an anchor import");
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::EnrolledKey;
    use crate::sheet::{KeyFile, Label, Seed};

    fn set(fps: &[(u8, bool)]) -> KeySet {
        let mut s = KeySet::default();
        for (b, anchor) in fps {
            let signer = crate::sign::signer_from_seed(&[*b; 32]);
            let key = HybridSigner::public_key(&signer).clone();
            s.enrolled.push(EnrolledKey { fingerprint: Fingerprint::of(&key), key, anchor: *anchor });
        }
        s
    }

    /// The most keys an account holds is the daemon's own figure.
    ///
    /// It is read back at test time from the constant its credential check
    /// refuses an enrollment by, so an edit there is a red test here until the
    /// copy follows it.
    #[test]
    fn the_most_keys_an_account_holds_is_the_daemons_own_bound() {
        let policy = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../skep-core/src/auth/policy/credential.rs")).expect("the daemon's credential policy");
        assert!(policy.contains(&format!("const MAX_ENROLLED_KEYS: usize = {MAX_ENROLLED_KEYS};")), "the daemon's bound is another than {MAX_ENROLLED_KEYS}");
    }

    /// A seed typed for a lost key's fingerprint is never shown (SP-15).
    ///
    /// Two keys this store does not hold are asked for by prefix: a word that
    /// names neither, or both, halts by its place in the answer, and one that
    /// names each is taken.
    #[test]
    fn a_picked_prefix_that_names_no_single_key_is_told_by_its_place() {
        let set = set(&[(9, true), (1, false), (2, false)]);
        let records = Records { account: "1.0.1".into(), records: Vec::new(), head: 9, floor: None, claim_entry: None, claimed: true };
        let pick = |answer: &str| {
            let mut person = crate::person::scripted::Scripted::new(vec![crate::person::scripted::Script::Answer(answer.into())]);
            targets(&mut person, &set, &records, &[], &[])
        };
        let of = |n: usize| set.enrolled[n].fingerprint;
        let (one, two) = (of(1).to_hex()[..8].to_string(), of(2).to_hex()[..8].to_string());
        assert_eq!(pick(&format!("{one}, {two}")), Ok(vec![of(1), of(2)]));
        let halt = pick(&format!("{one} zz-a1b2c3d4e5f6")).expect_err("no key").to_string();
        assert!(halt.contains("word 2 of the answer names no single key of the list") && !halt.contains("a1b2"), "{halt}");
    }

    /// Returns a device key's public facts as the store's lookup answers them.
    fn facts(seed: u8) -> KeyFacts {
        let file = KeyFile::new(Seed::new([seed; 32]), false, Label::new(&format!("device {seed}")).ok(), None);
        KeyFacts { path: format!("{seed}.key").into(), fingerprint: file.fingerprint, public: file.public.clone(), label: file.label.clone(), anchor: false }
    }

    /// The store's device key for the walk, picked off its public facts.
    ///
    /// The enrolled one resumes; one fresh key is the key; a retired-only
    /// store is I4's halt.
    #[test]
    fn the_device_key_is_picked_by_its_diagnosis() {
        let fresh = facts(1);
        let (picked, resumed) = pick_device(vec![fresh.clone()], &set(&[(9, true)])).unwrap();
        assert_eq!((picked.fingerprint, resumed), (fresh.fingerprint, false));
        let (picked, resumed) = pick_device(vec![fresh.clone(), facts(2)], &set(&[(9, true), (2, false)])).unwrap();
        assert_eq!((picked.fingerprint, resumed), (facts(2).fingerprint, true), "the enrolled key resumes");
        let mut retired = set(&[(9, true)]);
        retired.retired.push(crate::board::RetiredKey { fingerprint: fresh.fingerprint, anchor: false });
        let err = pick_device(vec![fresh], &retired).unwrap_err();
        assert!(err.to_string().contains("a retired fingerprint never re-enters the set"), "{err}");
    }
}
