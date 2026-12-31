//! `rotate` (`client.md` §4a.8 T0–T5): AUTH-5.59's device arm as one gesture.
//!
//! The old key is held and signing, the new key made here or carried in as
//! `--payload` and compared as `enroll` compares it: a record of exactly one
//! key, asked about unless that very key stands enrolled here as a device key
//! — an earlier run's enrollment, said by its fingerprint and the label it
//! stands under — and refused where it is the old key itself or a paper of
//! this account, since no new device key would come in for the one that goes.
//! T0 R0's reads, the admitted read (the old key's enroll link address for T3
//! and every label) and the head invariant's enumeration (AUTH-5.59's head). T1
//! the device-name box prefilled from the retiring key's label (AUTH-5.59 step
//! 6; AUTH-5.42; on the payload arm the label rides inside the record, shown
//! uncorrectable beside the comparison), then `preview(removed)` over T0's
//! enumeration — no enrollment preview beside it, the asymmetry with R3 the
//! walks' own (R3 writes into an account an imported artifact chose). T2
//! `first_session(X, the old key's full session, the old key)` (AUTH-5.87;
//! AUTH-5.90 (iii)) then `DepositKind::Enroll` (or `EnrollVerbatim`) under the
//! old key's hand at the record grade (AUTH-5.59 step 1). T3 the trail —
//! `assert_sup` from the old enroll link to the new, homed in `X`'s own doc 1,
//! `old` the address T0's admitted read returned (at a first rotation the
//! genesis link's, wherever the genesis registry homes it), `new` T2's ack,
//! signed by the old key, resumed by reading the trail's presence so a re-run
//! never writes a second trail (AUTH-5.59 step 2; §4a.5). T4
//! `DepositKind::Retire` of the old key — the last write its session can make,
//! no close sent (AUTH-4.63; AUTH-5.59 step 4), `would_empty` armed. T5 the
//! `closed` as rotation's expected end (AUTH-5.28), the binding appended for
//! the new key where it is this store's, none on the payload arm (the three
//! facts printed for `skep bind` on the new device, AUTH-5.32's return leg),
//! the retired key's file left in place (§9 item 36). `too_many_enrolled` at T2
//! faced as the person-class inversion (AUTH-5.13); a `closed` before T4 faced
//! per AUTH-5.77 with the hand named, the walk halting at the first undone
//! state.

use skep_identity::{Enrollment, Fingerprint, PublicKey};

use super::say;
use crate::board::{Board, Scope};
use crate::ceremony::deposit::{deposit, Deposit, DepositHalt, DepositKind, DepositOutcome};
use crate::ceremony::enumerate::head_closure;
use crate::ceremony::first_session::{first_session, FirstSessionReads};
use crate::ceremony::handshake::{handshake, Site};
use crate::ceremony::payload::{compare_payload, parse_payload, payload_text, the_one_device_key};
use crate::ceremony::preview::{declined, preview, Preview, PreviewSite, Previewed, Row};
use crate::ceremony::reads::{r0, Act, Reads};
use crate::ceremony::trail::Trail;
use crate::derive::records::{credential_records, Hand};
use crate::derive::Mode;
use crate::halt::Halt;
use crate::person::{LabelBox, Person, Public};
use crate::sheet::{group_hex, render_inert, Facts, Label};
use crate::store::{arm4_face, Binding, FileStore, KeyFacts, KeySelector, KeyStore, Purpose, StoreError};

/// The command's inputs.
#[derive(Debug, Clone)]
pub struct RotateOptions {
    /// The principal whose store key is the old key.
    ///
    /// The key is §3.5's lookup for (board, principal): its binding, else
    /// the store's lone device key.
    pub principal: u64,
    /// `--label <l>`: the new device's name, else the box, prefilled.
    pub label: Option<String>,
    /// `--payload <file|->`: the new key, carried in.
    ///
    /// It comes from the device that holds it.
    pub payload: Option<Vec<u8>>,
}

/// What the rotation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotated {
    /// The three facts the rotation acted at.
    pub facts: Facts,
    /// The old key's fingerprint, retired.
    pub old: Fingerprint,
    /// The new key's fingerprint, enrolled.
    pub new: Fingerprint,
    /// The supersession claim's address.
    pub trail: String,
    /// The new key's binding line, where the key is this store's.
    ///
    /// The line is appended to the store; a store that cannot append it
    /// answers a warning carrying the line.
    pub binding_line: Option<String>,
    /// The warnings the walk raised.
    pub warnings: Vec<String>,
}

/// The new key T2 enrolls, as T1 settles it — exactly one of three.
///
/// It is carried in as `--payload`, its record kept verbatim as the
/// sig-less body (AUTH-4.58); an unbound key of this store already
/// enrolled, T2 standing done (the resume, read off `key_set`); or a fresh
/// key generated at T2 under the label the box fixed.
enum NewKey {
    Payload { text: String, fp: Fingerprint },
    Resumed(KeyFacts),
    Fresh(Label),
}

/// Returns AUTH-5.77's face for a `closed` met before T4.
///
/// The old key was retired by another hand under the walk, the hand named
/// from the records; where the records cannot be read or name no
/// retirement of it, the face is `h` as it stands.
fn closed_before_t4(board: &Board, reads: &Reads, old: &Fingerprint, own: &[(Fingerprint, PublicKey)], h: Halt) -> Halt {
    let Ok(records) = credential_records(board, &reads.walk.set_account, own) else { return h };
    let Some(rec) = records.retirement_of(old) else { return h };
    let hand = match (&rec.hand, rec.position) {
        (Hand::Key(hand), Some(at)) => format!("retired at position {at} by {hand} ({}) — ANOTHER hand", records.label_of(hand).map(|l| render_inert(&l)).unwrap_or_default()),
        _ => "retired; the hand and the position were not readable at this board — no hand is asserted".into(),
    };
    Halt::face(
        format!("the old key {old} was retired under this walk, before its own retire-old"),
        // AUTH-4.63.
        format!("{hand}; the session died at that commit"),
        "the walk halts at the first undone state and resumes by reading (the new key's enrollment by `key_set`, the trail by its presence); sign in with a key you still hold",
    )
}

/// Runs the walk.
///
/// # Errors
///
/// In the walk's order: arm 4's fork where the store selects no key, and the
/// store's other refusals; the paste's halts on the payload arm, a record of
/// more than one key and the old key's own among them; R0's halts; the old key
/// already retired, or its enroll link not found; the enumeration; the store's
/// bindings read; the payload's key standing here as a paper; the comparison
/// abandoned or declined; a label refused at the box, or an abandoned box; the
/// preview declined or unwritable; the handshake; the first-session reads; the
/// first session's halts, or a `closed` before T4, faced with the hand named;
/// the new key's generation; the set full at T2, the person-class inversion; a
/// reconciled enrollment whose link is not found; the trail; and the deposits'
/// other halts.
///
/// # Panics
///
/// Panics where the payload names no entry, `Enrollment::new` refuses a
/// stored or a boxed label, or a fingerprint's hex runs under 8 digits;
/// `parse_payload`'s entries are never none, the store and the box admit
/// only labels `Enrollment::new` takes, and the hex runs to 64, so none
/// fires.
pub fn rotate(board: &Board, store: &FileStore, person: &mut dyn Person, opts: &RotateOptions) -> Result<Rotated, Halt> {
    // The old key: the store's key for (board, n), by §3.5's lookup.
    let old_key: KeyFacts = match store.select(&KeySelector::Board { origin: board.dialed(), principal: Some(opts.principal) }, Purpose::Sign) {
        Ok(key) => key,
        Err(StoreError::NoSelection { keys }) => {
            return Err(arm4_face(store, &keys, Mode::of(&board.health()?)));
        }
        Err(e) => return Err(e.into()),
    };
    let old = store.signer(&KeySelector::Path(&old_key.path))?;
    let old_fp = old_key.fingerprint;
    let devices = store.device_keys()?;
    let own: Vec<(Fingerprint, PublicKey)> = devices.iter().map(|k| (k.fingerprint, k.public.clone())).collect();
    // The payload arm's parse, at the door.
    let payload = match &opts.payload {
        Some(bytes) => {
            let text = payload_text(bytes)?;
            let entries = parse_payload(&text)?;
            let entry = the_one_device_key(&entries, "skep rotate --payload")?.clone();
            if Fingerprint::of(&entry.key) == old_fp {
                return Err(Halt::face(
                    format!("the payload's key is the key this rotation retires, {old_fp}: nothing was written"),
                    "a rotation puts a NEW key in and takes this machine's out; with this record no new key would come in",
                    "take the record from the new device (`skep keygen --payload` there) and run this again. Where the new device printed another key than this one, \
                     the record was changed on its way: bring it another way",
                ));
            }
            Some((text, entry))
        }
        None => None,
    };
    // T0: R0's reads (this walk enrolls), the old enroll link, the closure.
    let reads = r0(board, person, opts.principal, Act::Enrollment, &own)?;
    let account = reads.account.clone();
    if reads.walk.set.retired(&old_fp).is_some() {
        // I4; AUTH-2.98.
        return Err(Halt::face(format!("the old key {old_fp} is already retired at {account}"), "a retired fingerprint never re-enters the set; this rotation already ended, or another hand ended it", "sign in with a key you still hold (`skep session`)"));
    }
    // The old key's enroll link — at a first rotation the genesis link's,
    // homed in the genesis registry (AUTH-2.127): this account's own doc 1
    // at the notebook's claimant, the delegating account's at a handoff's
    // recipient or a hired agent.
    let Some(old_link) = reads.records.enrollment_of(&old_fp).map(|r| r.link.clone()) else {
        return Err(Halt::face(
            format!("the enroll link of {old_fp} was not found at {account}"),
            "the trail's `old` is the address the admitted read returns; the read found no enrollment naming this key",
            "this is a board fault, or the account is not the one the key was enrolled at",
        ));
    };
    let closure = head_closure(board, person, &account, &old_fp)?;
    // The new key's resume read (T2 by `key_set`): on the payload arm its
    // key's own fingerprint enrolled, read below; on the generate arm an
    // unbound device key of this store enrolled beside the old one.
    let bound: Vec<Fingerprint> = store.all_bindings()?.into_iter().filter_map(|b| match b {
        Binding::Enrollment { origin, fingerprint, .. } if origin == *board.dialed() => Some(fingerprint),
        _ => None,
    }).collect();
    let resumed_new: Option<KeyFacts> = match &payload {
        Some(_) => None,
        None => devices
            .iter()
            .find(|k| k.fingerprint != old_fp && !bound.contains(&k.fingerprint) && reads.walk.set.enrolled(&k.fingerprint).is_some())
            .cloned(),
    };
    // T1: the box, prefilled from the retiring key's label — or the payload's
    // label shown uncorrectable beside the comparison.
    let old_label = reads.records.label_of(&old_fp).or_else(|| old_key.label.clone());
    let new_key = match (payload, resumed_new) {
        (Some((text, entry)), _) => {
            let fp = Fingerprint::of(&entry.key);
            match reads.walk.set.enrolled(&fp) {
                Some(standing) if standing.anchor => {
                    return Err(Halt::face(
                        format!("the payload's key {fp} stands at {account} as a PAPER key, and a rotation puts a device key in: nothing was written"),
                        "this record gives a paper's key as a device's; with it no new device key would come in for this machine's, which goes for good",
                        "take the record from the new device (`skep keygen --payload` there) and run this again. Where the new device printed another key than this \
                         one, the record was changed on its way: bring it another way",
                    ));
                }
                // The one skip of the comparison: this very key stands here.
                Some(_) => say(
                    person,
                    "AUTH-5.59 step 1",
                    format!(
                        "the payload's key already stands at {account} as a device key, so it is not asked about again and nothing is enrolled:\n  {fp}\n  {}\n  label: \
                         {}\nIt is the key that takes this machine's place. Where it is not the new device's own, answer `no` at the retirement below.",
                        group_hex(&fp.to_hex()).replace('\n', "\n  "),
                        reads.records.label_of(&fp).as_deref().map(render_inert).unwrap_or_else(|| "(none this board serves)".into())
                    ),
                ),
                None => {
                    say(person, "AUTH-5.42", format!("on the payload arm the label rides inside the record — `{}` — uncorrectable once enrolled", entry.label().map(render_inert).unwrap_or_else(|| "(none)".into())));
                    if !compare_payload(person, &entry, "skep rotate --payload")? {
                        return Err(Halt::face("the comparison was declined: nothing was written", "the typed answer was `no`", "re-take the payload from the new device and compare again"));
                    }
                }
            }
            NewKey::Payload { text, fp }
        }
        (None, Some(resumed)) => {
            say(person, "AUTH-5.59 step 1", format!("resumed: the new key {} ({}) is already enrolled — its enrollment stands done, read off `key_set`", resumed.fingerprint, resumed.label.as_deref().map(render_inert).unwrap_or_default()));
            NewKey::Resumed(resumed)
        }
        (None, None) => {
            let label = match &opts.label {
                Some(text) => Label::new(text).map_err(|f| Halt::face(format!("the label is refused at the box: {f}"), "a label's domain: non-empty, no line break, at most 128 bytes of UTF-8", "pass a label inside the domain"))?,
                None => loop {
                    let text = person
                        .label(Public(LabelBox {
                            title: "name the NEW device".into(),
                            statements: vec![
                                "This name is permanent and cannot be edited: fixing a typo costs a keypair.".into(),
                                // AUTH-5.69.
                                "It is a byline: this name appears beside every write you make with the NEW key, forever — the byline moves from the retiring key's label to this one.".into(),
                                "It holds the DEVICE's name — never your own and never your organisation's.".into(),
                                format!("prefilled from the retiring key's label{}", old_label.as_deref().map(|l| format!(" (`{}`)", render_inert(l))).unwrap_or_default()),
                            ],
                            default: old_label.clone(),
                        }))
                        .map_err(|_| Halt::face("no device name was given", "the box was abandoned", "re-run `skep rotate`; nothing was written"))?;
                    match Label::new(&text) {
                        Ok(l) => break l,
                        Err(fault) => say(person, "AUTH-1.24", format!("that name is refused at the box: {fault}; name the device again")),
                    }
                },
            };
            NewKey::Fresh(label)
        }
    };
    // The preview over T0's enumeration (no enrollment preview beside it).
    let held: Vec<Fingerprint> = own.iter().map(|(f, _)| *f).collect();
    let rows = [Row::of(&old_fp, &reads.walk.set, Some(&reads.records), &held, Some(&old_fp), false)];
    match preview(person, &Preview { account: &account, set: &reads.walk.set, rows: &rows, closure: &closure, held: &held, site: PreviewSite::Rotate, own_board: reads.cell.own_board() })? {
        Previewed::Confirmed => {}
        Previewed::Declined => return Err(declined("rotation")),
        Previewed::Unwritable => return Err(Halt::face("the rotation's retire-old would empty the set", "`would_empty` armed", "this is this client's frame")),
    }
    // T2: the old key's full session — closed on every halt below by its own
    // drop, ended at T4 by T4's commit; `first_session` first; the enrollment.
    let session = handshake(board, Scope::Full, &*old, opts.principal, Site::Session)?;
    let fs_reads = FirstSessionReads::take(board, &account, &old_fp, Some(store))?;
    if let Err(h) = first_session(board, &fs_reads, &session, &*old, Some(store)) {
        return Err(closed_before_t4(board, &reads, &old_fp, &own, h));
    }
    let home = fs_reads.home.clone();
    let mut warnings = Vec::new();
    // `new_stored`: the new key where it is this store's — the one T5 binds.
    let (new_fp, new_stored, new_link): (Fingerprint, Option<KeyFacts>, String) = {
        let (kind, key, fp) = match new_key {
            NewKey::Payload { text, fp } => (DepositKind::EnrollVerbatim(text), None, fp),
            NewKey::Resumed(key) => {
                let entry = Enrollment::new(key.public.clone(), false, key.label.clone()).expect("a stored label is in the domain");
                let fp = key.fingerprint;
                (DepositKind::Enroll(vec![entry]), Some(key), fp)
            }
            NewKey::Fresh(label) => {
                let key_id = store.generate(Some(label.clone()))?;
                let key = store.select(&KeySelector::Path(&store.key_path(&key_id.0)), Purpose::Read)?;
                say(person, "§3a", format!("key file written: {} — the seed rests in this file and the filesystem's modes are its whole protection", key.path.display()));
                let entry = Enrollment::new(key.public.clone(), false, Some(label.as_str().to_string())).expect("a label the box admitted");
                (DepositKind::Enroll(vec![entry]), Some(key), key_id.0)
            }
        };
        let id = format!("rotate.enroll.{}", &fp.to_hex()[..8]);
        let outcome = deposit(board, session.token(), &Deposit { home: &home, subject: &account, kind, hand: Some(&*old), id: &id });
        let link = match outcome {
            Ok(DepositOutcome::Deposited { link, .. }) => link,
            Ok(DepositOutcome::Committed { reason }) => {
                say(person, "AUTH-5.17", format!("the new key's enrollment stands: {reason}"));
                let records = credential_records(board, &account, &own)?;
                records.enrollment_of(&fp).map(|r| r.link.clone()).ok_or_else(|| Halt::face("the new key's enroll link was not found", "the record read after a reconciled enrollment names no link for it", "re-run; the walk resumes by reading"))?
            }
            Err(DepositHalt::SetFull(_)) => {
                return Err(Halt::face(
                    format!("the set at {account} is full (`too_many_enrolled`), and this rotation enrolls before it retires"),
                    // AUTH-5.13.
                    "the face names the act, never the count — and retire-first of THIS key is not the act here, since the retirement of the old key follows in this same session",
                    "retire a key you no longer hold first (`skep retire --fingerprint <prefix>`), then re-run `skep rotate`",
                ));
            }
            Err(DepositHalt::SessionClosed(h)) => return Err(closed_before_t4(board, &reads, &old_fp, &own, h)),
            Err(other) => return Err(other.into()),
        };
        (fp, key, link)
    };
    // T3: the trail, resumed by reading its presence.
    let supersession = Trail { home: &home, old: &old_link, new: &new_link };
    let trail = match supersession.present(board)? {
        Some(claim) => {
            say(person, "AUTH-5.59 step 3", format!("the trail already stands at {claim} (from {old_link} to {new_link}): resumed by reading, no second trail is written"));
            claim
        }
        None => match supersession.write(board, &session, &*old, "rotate.trail") {
            Ok(claim) => {
                say(person, "AUTH-5.59 step 2", format!("the supersession trail is written at {claim}: `assert_sup` from the old enroll link {old_link} to the new {new_link}, homed in {home}, attested by the old key"));
                claim
            }
            Err(h) => return Err(closed_before_t4(board, &reads, &old_fp, &own, h)),
        },
    };
    // T4: the retire-old — the last write; no close sent.
    let id = format!("rotate.retire.{}", &old_fp.to_hex()[..8]);
    match deposit(board, session.token(), &Deposit { home: &home, subject: &account, kind: DepositKind::Retire(vec![old_fp]), hand: Some(&*old), id: &id }) {
        Ok(DepositOutcome::Deposited { .. }) => {}
        Ok(DepositOutcome::Committed { reason }) => say(person, "AUTH-5.17", format!("the old key's retirement stands: {reason}")),
        Err(DepositHalt::SessionClosed(h)) => return Err(closed_before_t4(board, &reads, &old_fp, &own, h)),
        Err(other) => return Err(other.into()),
    }
    // AUTH-4.63: T4's commit ended the old key's session.
    session.ended_by_commit();
    say(person, "AUTH-5.28", "ROTATION'S EXPECTED END: the commit ended the old key's session and no close is sent; the `closed` any later request would meet is this end and never a death face — the last step is a sign-in with the new key");
    // T5: the binding for the new key where it is this store's.
    let binding_line = match &new_stored {
        Some(key) => {
            let line = Binding::Enrollment { origin: board.dialed().clone(), principal: opts.principal, account: account.clone(), fingerprint: key.fingerprint };
            if let Err(w) = store.bind(&line) {
                warnings.push(w.to_string());
            }
            Some(line.to_string())
        }
        None => {
            // I4.
            say(person, "AUTH-5.32", "the `--payload` arm appends no binding: the three facts below are for `skep bind` on the new device; this device's own line meets `verify`'s retired-key face at its next pre-check");
            None
        }
    };
    say(person, "§9 item 36", format!("the retired key's file {} is left in place; its deletion is your act", store.key_path(&old_fp).display()));
    Ok(Rotated { facts: Facts { account, principal: opts.principal, origin: board.dialed().clone() }, old: old_fp, new: new_fp, trail, binding_line, warnings })
}
