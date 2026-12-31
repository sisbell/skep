//! The paste door (`client.md` §2.2 `enroll`; AUTH-5.32).
//!
//! It takes an enrollment record carried in from the device that generated
//! it — its bytes read as UTF-8 text, `parse_enroll` and nothing else
//! (AUTH-2.130; a mangled paste caught at the door, AUTH-5.57 step 3's
//! echo-back), an anchor-flagged entry refused where the door enrolls
//! device keys alone (AUTH-3.20/3.22; AUTH-1.26), and the comparison beat,
//! a consent moment (AUTH-4.59; R48). `enroll`, `rotate --payload` and
//! `handoff`'s second invocation take a paste through it, and so does
//! `hire`, whose paste is an agent's working key (AUTH-5.58 steps 1 and 4).
//!
//! **Every key of a record is asked about.** Each door writes the record as
//! it came, every key of it at once, so a key that no question names would
//! go in with the ones that were compared. The device doors therefore take a
//! record of exactly one key (`the_one_device_key`); the handoff takes one
//! device key, or one and two paper keys (`handoff_keys`), says which it has
//! before it, and asks for the first group of each (`compare_handoff`), in
//! the record's order. `accept` lists the same keys by the same names in that
//! order (`keys_said`), so the recipient has each answer to read out.
//!
//! **The hire's own tests.** At the hire the paste is not committed: its one
//! entry is re-emitted into a record the owner composes (AUTH RES-211). So
//! the door tests what the comparison alone does not — an anchor-flagged
//! entry refused for the hire's own reason (an agent's anchors are the
//! owner's pair, never fetched: `refuse_anchor_flagged_at_hire`), exactly
//! one device-flagged entry (`the_one_device_entry`: the consent types one
//! fingerprint's group, and a second would latch at the genesis unseen), and a label that
//! is not empty (`labelled`: the byline a flag on another machine chose is
//! committed permanently by the owner's hand) — and its comparison beat
//! says the hire's own consequence (`compare_hire_payload`), where the
//! device hop's "co-holder … `skep retire`" would be false.

use skep_identity::{parse_enroll, Enrollment, Fingerprint};

use super::say;
use crate::halt::Halt;
use crate::person::{Confirmation, Consent, Person};
use crate::sheet::{group_hex, render_inert};

/// Returns the pasted bytes as the record's text.
///
/// The text is UTF-8, every trailing CR and LF stripped (the canonical
/// encoding has no `\n`, RES-98).
///
/// # Errors
///
/// Bytes that are not UTF-8 halt.
pub fn payload_text(payload: &[u8]) -> Result<String, Halt> {
    let text = std::str::from_utf8(payload).map_err(|_| Halt::face("the payload is not UTF-8", "a canonical record is UTF-8 text (AUTH-2.130)", "re-take the payload from the device that generated it; never edit it here"))?;
    Ok(text.trim_end_matches(['\n', '\r']).to_string())
}

/// Runs `parse_enroll` on the paste.
///
/// # Errors
///
/// A paste `parse_enroll` refuses halts, the malformed face naming where.
pub fn parse_payload(text: &str) -> Result<Vec<Enrollment>, Halt> {
    parse_enroll(text.as_bytes()).map_err(|e| {
        Halt::face(
            "the payload is not a canonical enrollment record",
            format!("`parse_enroll` refused it: {e} — malformed_payload (AUTH-2.130 admits the canonical encoding and nothing else)"),
            "re-take the payload from the device that generated it (`skep keygen --payload`); never edit it here (AUTH-5.57 step 3's echo-back)",
        )
    })
}

/// Returns the one device key of a record brought to a device door.
///
/// The device doors are `enroll` and `rotate --payload`. Each writes the
/// record as it came and asks about one key, so a record of more is refused
/// whole and never trimmed to the first: its bytes are what the other device
/// made, or they are not.
///
/// # Errors
///
/// A record of more than one key halts, saying how many it holds, which they
/// are and what to do; then an anchor-flagged entry
/// ([`refuse_anchor_flagged`]).
///
/// # Panics
///
/// Panics where `entries` is empty; [`parse_payload`]'s entries never are.
pub fn the_one_device_key<'e>(entries: &'e [Enrollment], door: &str) -> Result<&'e Enrollment, Halt> {
    if entries.len() > 1 {
        return Err(Halt::face(
            format!("the payload holds {} keys, and `{door}` takes a record of ONE: nothing was written", entries.len()),
            format!("every key of a record goes into the account with it, and one key is compared here; this record holds:\n  {}", listed(entries)),
            "look at the new device: `skep keygen --payload` prints a record of one key there, and `skep fingerprint --select <fp> --payload` prints it again. \
             Take that record and run this again. Where the new device printed one key and more arrived here, the record was changed on its way: bring it \
             another way. Several devices are added one at a time, each with its own record",
        ));
    }
    refuse_anchor_flagged(entries, door)?;
    Ok(&entries[0])
}

/// Returns `entries` as the rows a refusal lists, one a line.
fn listed(entries: &[Enrollment]) -> String {
    let kind = |e: &Enrollment| if e.anchor { "paper key" } else { "device key" };
    let rows: Vec<String> = entries.iter().map(|e| format!("{} — {}, label {}", Fingerprint::of(&e.key), kind(e), labelled_or_none(e))).collect();
    rows.join("\n  ")
}

/// Returns the entry's label rendered inert, or `(none)`.
fn labelled_or_none(entry: &Enrollment) -> String {
    entry.label().map(render_inert).unwrap_or_else(|| "(none)".into())
}

/// Holds a record to the two shapes a handoff takes.
///
/// It is one device key, or one device key and two paper keys, in any order:
/// what `skep accept` makes without a pair and with one.
///
/// # Errors
///
/// Any other record halts, saying how many keys it holds, which they are and
/// what to do.
pub fn handoff_keys(entries: &[Enrollment]) -> Result<(), Halt> {
    let papers = entries.iter().filter(|e| e.anchor).count();
    let devices = entries.len() - papers;
    if devices == 1 && (papers == 0 || papers == 2) {
        return Ok(());
    }
    Err(Halt::face(
        format!("the payload holds {} key(s), {devices} device and {papers} paper, and a handoff takes one device key, or one device key and two paper keys: nothing was written", entries.len()),
        format!("every key of the record opens the account from its first day, and nothing of yours takes one out again; this record holds:\n  {}", listed(entries)),
        "ask the recipient what their screen says: `skep accept` tells them how many keys the record it printed holds, and `skep accept --reprint` prints the record \
         again. Where theirs holds other keys than this one, it was changed on its way: have it brought another way",
    ))
}

/// Returns what a handoff's record holds, in a person's words.
///
/// **Precondition.** The record has passed [`handoff_keys`].
fn holds(entries: &[Enrollment]) -> &'static str {
    if entries.iter().any(|e| e.anchor) {
        "3 keys: one device key and two paper keys"
    } else {
        "1 key: one device key, and NO paper key"
    }
}

/// Returns the name of each key of a handoff's record, in its order.
///
/// Both sides of a handoff name the keys by it.
fn names(entries: &[Enrollment]) -> Vec<String> {
    let mut papers = 0;
    let mut name = |e: &Enrollment| {
        if !e.anchor {
            return "device key".to_string();
        }
        papers += 1;
        format!("paper key {papers}")
    };
    entries.iter().map(&mut name).collect()
}

/// Returns what the recipient reads out to the giver: every key of the record.
///
/// Each stands under the name the giver's questions call it by, in their
/// order, beside its label and its grouped fingerprint.
///
/// **Precondition.** The record has passed [`handoff_keys`].
pub fn keys_said(entries: &[Enrollment]) -> String {
    let rows: Vec<String> = entries
        .iter()
        .zip(names(entries))
        .map(|(e, name)| format!("{name} — label {}\n    {}", labelled_or_none(e), group_hex(&Fingerprint::of(&e.key).to_hex()).replace('\n', "\n    ")))
        .collect();
    format!(
        "this record holds {}. The giver's `skep handoff` says how many keys arrived and asks for the first 8 hex of each, in this order. Tell them the number, \
         and read each out from here:\n  {}",
        holds(entries),
        rows.join("\n  ")
    )
}

/// Refuses an anchor-flagged entry at a paste that enrolls device keys.
///
/// It is the device doors' test — `enroll` and `rotate --payload`, each of
/// which writes a post-genesis enrollment — and its face names their walks.
/// The hire's test is [`refuse_anchor_flagged_at_hire`].
///
/// # Errors
///
/// An anchor-flagged entry halts, naming the walks that exist — never
/// stripped and re-flagged (AUTH-1.26 fixes the flag for the fingerprint's
/// life).
pub fn refuse_anchor_flagged(entries: &[Enrollment], door: &str) -> Result<(), Halt> {
    if let Some(e) = entries.iter().find(|e| e.anchor) {
        return Err(Halt::face(
            format!("the payload carries an ANCHOR-flagged entry ({}) and `{door}` enrolls device keys alone", Fingerprint::of(&e.key)),
            "a post-genesis anchor enrollment needs a session an anchor established (AUTH-3.20/3.22) and is a walk of its own; the flag is fixed for the fingerprint's life (AUTH-1.26), so it is never stripped here",
            "the walks that exist: `skep recover --anchor-lost` where a paper was lost (the loss arm), and the anchor REPLACEMENT rotation, LATER with the attendant campaign; a device is added with `skep keygen --payload`'s one device-flagged key",
        ));
    }
    Ok(())
}

/// Refuses an anchor-flagged entry at the hire (AUTH-5.58 step 4).
///
/// The flag is tested and not merely carried: a genesis is exempt from the
/// anchor gate (AUTH-3.21), so an anchor-flagged entry in the agent side's
/// bytes would ride into the genesis and latch there (AUTH-2.100), the
/// agent's own host then holding an anchor of its own account — the
/// placement AUTH-5.62 forbids — which no act from below retires.
///
/// # Errors
///
/// An anchor-flagged entry halts, never stripped and re-flagged
/// (AUTH-1.26).
pub fn refuse_anchor_flagged_at_hire(entries: &[Enrollment]) -> Result<(), Halt> {
    if let Some(e) = entries.iter().find(|e| e.anchor) {
        return Err(Halt::face(
            format!("the payload carries an ANCHOR-flagged entry ({}) and a hire takes the agent's one working key alone", Fingerprint::of(&e.key)),
            "an agent account's anchors are the OWNER'S OWN custody pair, made by this command and never fetched (AUTH-5.58 step 4; \
             AUTH-5.62: never on the agent's host) — committed, an anchor-flagged entry from the agent's side would latch in the \
             genesis (AUTH-2.100), which no anchor gate judges (AUTH-3.21), and the agent's host would hold an anchor of its own \
             account for good; the flag is fixed for the fingerprint's life (AUTH-1.26), so it is never stripped here",
            "re-take the record from the agent's host: `skep keygen --payload` there prints its one device-flagged working key",
        ));
    }
    Ok(())
}

/// Returns the payload's one device-flagged entry (AUTH RES-211's count).
///
/// AUTH-5.58 step 4: the payload carries exactly one device-flagged entry,
/// refused otherwise — with [`refuse_anchor_flagged_at_hire`] ahead of it,
/// one entry and no other. No other test of the step counts: `keys` is an
/// array of one entry or more (AUTH-2.128), so a second device-flagged
/// entry passes the flag, the label and the fingerprints alike and would
/// latch at the genesis (AUTH-2.100), a second working key in the agent's
/// set from birth, while the consent types one fingerprint's group. The
/// count binds the payload and the genesis and never the set's later life:
/// a second working key the agent enrolls for itself afterwards is its own
/// act.
///
/// # Errors
///
/// A payload whose device-flagged entries are not exactly one halts, ahead
/// of the consent.
pub fn the_one_device_entry(entries: &[Enrollment]) -> Result<&Enrollment, Halt> {
    let mut device = entries.iter().filter(|e| !e.anchor);
    match (device.next(), device.next()) {
        (Some(one), None) => Ok(one),
        _ => {
            let count = entries.iter().filter(|e| !e.anchor).count();
            let listed: Vec<String> = entries.iter().map(|e| format!("{} anchor={}", Fingerprint::of(&e.key), e.anchor)).collect();
            Err(Halt::face(
                format!("the payload carries {count} device-flagged entries, and a hire takes EXACTLY ONE: the agent's one working key"),
                format!(
                    "AUTH-5.58 step 4 (AUTH RES-211): every entry of the record committed latches in the genesis (AUTH-2.100), so a \
                     second would be a second working key in this agent's set from its birth, which the comparison never showed you \
                     — the one group you type is one fingerprint's; the entries:\n  {}",
                    listed.join("\n  ")
                ),
                "re-take the record from the agent's host that generated it (`skep keygen --payload` prints one entry); never edit \
                 it here — a second working key, where the agent needs one, is the agent's own act after the hire",
            ))
        }
    }
}

/// Returns the entry's label, refusing an entry that carries none.
///
/// AUTH-5.58 step 4; AUTH-5.42: an empty label is faced and never
/// committed. `skep keygen --label ""` is no label (AUTH-5.67), the genesis
/// would latch the empty byline permanently (AUTH-2.100), and every later
/// rotation carries the label forward verbatim, so this is the one moment
/// it can be put right.
///
/// # Errors
///
/// An entry with no label halts.
pub fn labelled(entry: &Enrollment) -> Result<&str, Halt> {
    entry.label().ok_or_else(|| {
        Halt::face(
            format!("the payload's key {} carries NO label, and a hire never commits an empty byline", Fingerprint::of(&entry.key)),
            "AUTH-5.58 step 4; AUTH-5.42: the label is the public, permanent, uncorrectable byline on every write this agent's key \
             makes, and the genesis fixes it (AUTH-2.100) — an empty one would stand beside every other agent's forever, and every \
             later rotation carries it forward",
            "have the record recomposed under the name you intend: `skep keygen --label <name> --payload` on the agent's host, a \
             fresh key under that label, then run `skep hire` again with it",
        )
    })
}

/// The device hop's consequence of a substituted payload (AUTH-5.32).
///
/// It is true where the paste is enrolled into a set its holder keeps
/// acting from — `enroll`, `rotate --payload` — and false at the handoff,
/// whose giver retires nothing there ([`HANDOFF_CONSEQUENCE`]), and at the
/// hire, whose own is [`compare_hire_payload`]'s.
const HOP_CONSEQUENCE: &str = "a substituted payload enrolled here is a permanent co-holder of this account, evictable only by `skep retire`.";

/// The handoff's consequence of a substituted key.
const HANDOFF_CONSEQUENCE: &str = "a substituted key written here opens the account you are giving away from its first day: another party's device key acts there \
     as the recipient does, and another party's paper key stands above every device key — and nothing of yours takes it out again.";

/// Runs the comparison beat at a device door (AUTH-5.32; AUTH-4.59; R48).
///
/// The fingerprint is re-derived from the bytes read and shown R42-grouped
/// beside its label rendered inert with AUTH-5.42's permanence line, one
/// line says what the parse proves, then the consent: the person compares
/// against the generating device's display and types the first group.
/// `false` on `no`, `n` or an empty answer, and after three answers that
/// are not the group.
///
/// # Errors
///
/// An abandoned comparison halts.
pub fn compare_payload(person: &mut dyn Person, entry: &Enrollment, door: &str) -> Result<bool, Halt> {
    let question = format!("`{door}`: does the fingerprint match the generating device's display? type its first 8 hex to confirm, or `no`");
    compare(person, &[Asked { entry, which: String::new(), question }], HOP_CONSEQUENCE)
}

/// Runs the comparison beat at the handoff, over every key of the record.
///
/// The person is told first how many keys the record holds and of which
/// kind, and that the recipient's screen says it too: a record that lost its
/// paper keys on the way is whole in itself, and the number alone tells.
/// Each key is then shown, and each asked for by its name. `false` at the
/// first key declined or answered wrongly three times.
///
/// **Precondition.** The record has passed [`handoff_keys`].
///
/// # Errors
///
/// An abandoned comparison halts.
pub fn compare_handoff(person: &mut dyn Person, entries: &[Enrollment]) -> Result<bool, Halt> {
    say(
        person,
        "AUTH-5.39",
        format!(
            "the record before you holds {}. Ask the recipient what theirs holds: `skep accept` told them. Where theirs holds more or fewer, answer `no` — the \
             record was changed on its way. You are asked for the first 8 hex of each key",
            holds(entries)
        ),
    );
    let asked: Vec<Asked<'_>> = entries
        .iter()
        .zip(names(entries))
        .map(|(entry, name)| Asked {
            entry,
            question: format!(
                "`skep handoff`: {name}, label {} — does its fingerprint match the one the recipient's screen shows under that name? type its first 8 hex to \
                 confirm, or `no`",
                labelled_or_none(entry)
            ),
            which: format!(" ({name})"),
        })
        .collect();
    compare(person, &asked, HANDOFF_CONSEQUENCE)
}

/// Runs the comparison beat at the hire (AUTH-5.58 step 4; AUTH RES-211).
///
/// It is the owner's own act, standing where the payload's self-signature
/// is not owed: the fingerprint re-derived from the bytes read, shown flat
/// and grouped beside the label with AUTH-5.42's permanence line, compared
/// against the one the generating host displays, its first group typed as
/// the consent. What a substituted payload costs is said in the hire's own
/// terms, by arm: on the anchored arm one roster act, on the anchorless arm
/// an account dead at birth or live under another party's keys
/// (AUTH-5.65). The wrong-label act is said beside it: refusing the payload
/// here is the only moment a label that is not the one intended can be put
/// right. `false` on `no`, `n` or an empty answer, and after three answers
/// that are not the group.
///
/// # Errors
///
/// An abandoned comparison halts.
pub fn compare_hire_payload(person: &mut dyn Person, entry: &Enrollment, anchorless: bool) -> Result<bool, Halt> {
    let consequence = if anchorless {
        "a substituted payload committed here is another party's key at the head of this agent's account from its birth, with no \
         custody pair behind it: the account is dead at birth where nobody holds that key, and where somebody does it is a LIVE \
         principal under their keys inside your own prefix, which no act of yours reaches (AUTH-5.62 (iii); AUTH-5.65) — what is \
         left is the disavowal and the report, beside a fresh hire."
    } else {
        "a substituted payload committed here is another party's key at the head of this agent's account from its birth: the agent's \
         own first handshake then fails its pre-check (AUTH-5.65), and what is left is one act under the custody pair — the stop, \
         `skep recover` with a sheet — and a fresh hire."
    };
    say(
        person,
        "AUTH-5.58 step 4",
        "this is the one moment in this agent's life with a person present: the label below was chosen by a flag on the agent's host \
         and is about to be committed by YOUR hand, permanently. Where it is not the name you intend, answer `no`, have the record \
         recomposed under the intended label on that host, and run this again — nothing is committed yet, and no later act corrects \
         it: every rotation carries the label forward, and a changed label at a later re-key reads as a sign of compromise.",
    );
    let question = "`skep hire`: does the fingerprint match the one the agent's host displays (`skep keygen --payload` prints it there)? type its first 8 hex to confirm, or `no`";
    compare(person, &[Asked { entry, which: String::new(), question: question.to_string() }], consequence)
}

/// One key of a record, with the question that asks for it.
struct Asked<'e> {
    entry: &'e Enrollment,
    /// The key's name where the record holds several, else empty.
    which: String,
    /// The consent's text.
    question: String,
}

/// Runs the comparison beat over every key in `asked` for one door.
///
/// All are shown, then each is asked for: a yes to one is never a yes to
/// another. `consequence` is what a substituted key costs at that door.
///
/// # Errors
///
/// An abandoned comparison halts.
fn compare(person: &mut dyn Person, asked: &[Asked<'_>], consequence: &str) -> Result<bool, Halt> {
    for Asked { entry: e, which, .. } in asked {
        let fp = Fingerprint::of(&e.key);
        say(
            person,
            "AUTH-5.32",
            format!(
                "key to enroll — fingerprint re-derived from the bytes read{which}:\n  {}\n  {}\n  label: {} — {}\n  anchor: {}",
                fp,
                group_hex(&fp.to_hex()).replace('\n', "\n  "),
                labelled_or_none(e),
                "this label is PUBLIC, PERMANENT and UNCORRECTABLE, the byline on every write this key makes; it was typed on the generating device and the hand that commits it here never typed it (AUTH-5.42)",
                e.anchor
            ),
        );
    }
    say(
        person,
        "R48",
        format!(
            "what the parse PROVES: that these bytes parsed as a canonical record — and nothing about who composed them. Compare each fingerprint above against the one the generating device displays, over the channel the payload came by, BEFORE anything depends on it (AUTH-5.39's discipline over a pubkey): {consequence}"
        ),
    );
    for Asked { entry, question, .. } in asked {
        if !first_group_typed(person, entry, question)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Asks for the first group of one key's fingerprint, three times at most.
///
/// A wrong answer is asked again and never shown back, since what was typed
/// may be a seed (SP-15).
///
/// # Errors
///
/// An abandoned comparison halts.
fn first_group_typed(person: &mut dyn Person, entry: &Enrollment, question: &str) -> Result<bool, Halt> {
    let expected = Fingerprint::of(&entry.key).to_hex()[..8].to_string();
    for _ in 0..3 {
        let typed = person
            .confirm_typed(Consent(Confirmation {
                text: question.to_string(),
                expected: expected.clone(),
            }))
            .map_err(|_| Halt::face("the comparison was abandoned", "nothing was written", "re-run when ready"))?;
        let typed = typed.trim().to_ascii_lowercase();
        if typed == expected {
            return Ok(true);
        }
        if typed.is_empty() || typed == "no" || typed == "n" {
            return Ok(false);
        }
        say(person, "AUTH-5.39", format!("the answer is not the first group of the fingerprint shown ({expected}…); compare again and type that group, or `no`"));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::person::scripted::{Script, Scripted};

    /// The comparison beat's consent (AUTH-5.32; AUTH-4.59; R48).
    ///
    /// The fingerprint's first R42 group, in either case and whatever
    /// whitespace rides it, consents at once; `no` or nothing declines at
    /// once; and a row near the group — a hex short, a hex long — never
    /// consents: it is asked again, three times, then declined.
    #[test]
    fn the_comparison_consents_to_the_first_group_and_nothing_near_it() {
        let key = crate::sign::signer_from_seed(&[14; 32]).public_key().clone();
        let group = Fingerprint::of(&key).to_hex()[..8].to_string();
        let entry = Enrollment::new(key, false, Some("phone".into())).unwrap();
        let compare = |answers: Vec<Script>| {
            let mut person = Scripted::new(answers);
            let consented = compare_payload(&mut person, &entry, "skep enroll").expect("answered");
            let asked = person.transcript.iter().filter(|l| l.starts_with("CONSENT confirm")).count();
            let reasked = person.transcript.iter().filter(|l| l.contains("is not the first group of the fingerprint shown")).count();
            (consented, asked, reasked)
        };
        assert_eq!(compare(vec![Script::Typed(format!("  {} \n", group.to_ascii_uppercase()))]), (true, 1, 0));
        assert_eq!(compare(vec![Script::Typed(String::new())]), (false, 1, 0));
        assert_eq!(compare(vec![Script::Confirm(false)]), (false, 1, 0));
        for near in [group[..7].to_string(), format!("{group}0")] {
            assert_eq!(compare(vec![Script::Typed(near.clone()); 3]), (false, 3, 3), "`{near}` consented");
        }
        // A seed typed for the group is asked again and never shown back.
        const SEED: &str = "a1b2 c3d4 e5f6 0718 293a 4b5c 6d7e 8f90 1a2b 3c4d 5e6f 7081 92a3 b4c5 d6e7 f809";
        let mut person = Scripted::new(vec![Script::Typed(SEED.into()); 3]);
        assert_eq!(compare_payload(&mut person, &entry, "skep enroll"), Ok(false));
        let said: Vec<&String> = person.transcript.iter().filter(|line| line.contains("is not the first group of the fingerprint shown")).collect();
        assert_eq!(said.len(), 3, "asked again each time: {said:?}");
        assert!(said.iter().all(|line| line.contains(&group) && !SEED.split(' ').any(|part| line.contains(part))), "{said:?}");
    }

    fn entry(seed: u8, anchor: bool, label: Option<&str>) -> Enrollment {
        let key = crate::sign::signer_from_seed(&[seed; 32]).public_key().clone();
        Enrollment::new(key, anchor, label.map(str::to_string)).unwrap()
    }

    /// A device door takes a record of one key, and says of any other what it
    /// holds and what to do; a lone paper is refused for its flag.
    #[test]
    fn a_device_door_takes_one_key_and_counts_the_rest() {
        let (device, second, paper) = (entry(41, false, Some("phone")), entry(42, false, None), entry(43, true, Some("sheet")));
        let refused = |entries: &[Enrollment]| the_one_device_key(entries, "skep enroll").expect_err("refused").to_string();
        assert_eq!(the_one_device_key(std::slice::from_ref(&device), "skep enroll"), Ok(&device));
        let two = refused(&[device.clone(), second.clone()]);
        assert!(two.contains("holds 2 keys") && two.contains("device key, label phone") && two.contains("device key, label (none)"), "{two}");
        let three = refused(&[paper.clone(), device, second]);
        assert!(three.contains("holds 3 keys") && three.contains("paper key, label sheet"), "{three}");
        assert!(refused(&[paper]).contains("carries an ANCHOR-flagged entry"));
    }

    /// Both sides of a handoff call each key by one name, in the record's
    /// order, wherever the device key stands in it.
    #[test]
    fn a_handoffs_keys_have_one_name_on_both_sides() {
        let entries = [entry(44, true, Some("a")), entry(45, false, Some("phone")), entry(46, true, Some("b"))];
        assert_eq!(handoff_keys(&entries), Ok(()));
        let said = keys_said(&entries);
        let mut giver = Scripted::new(vec![Script::Confirm(true); 3]);
        assert_eq!(compare_handoff(&mut giver, &entries), Ok(true));
        let asked: Vec<&String> = giver.transcript.iter().filter(|l| l.starts_with("CONSENT")).collect();
        let mut from = 0;
        for (i, name) in ["paper key 1", "device key", "paper key 2"].iter().enumerate() {
            let at = said[from..].find(&format!("\n  {name} — label ")).unwrap_or_else(|| panic!("{name} after byte {from}: {said}"));
            from += at + 1;
            assert!(asked[i].contains(&format!("`skep handoff`: {name}, label ")), "{asked:?}");
        }
    }

    /// The hire's three tests over the paste (AUTH-5.58 step 4; RES-211).
    ///
    /// Each is its own: the flag test refuses an anchor-flagged entry beside
    /// one device-flagged one, which the count passes; the count refuses a
    /// second device-flagged entry, and none, which the flag test passes;
    /// and the label test refuses an entry with no label, which both pass.
    #[test]
    fn the_hires_flag_count_and_label_tests_are_each_their_own() {
        let (device, second, anchor) = (entry(31, false, Some("scribe")), entry(32, false, Some("scribe two")), entry(33, true, Some("sheet")));
        let state = |r: Result<(), Halt>| match r {
            Err(Halt::Halt(face)) => face.state,
            other => panic!("a halt's face: {other:?}"),
        };
        // One device entry and one anchor-flagged: the flag test alone refuses.
        let mixed = [device.clone(), anchor.clone()];
        assert!(state(refuse_anchor_flagged_at_hire(&mixed)).contains("carries an ANCHOR-flagged entry"));
        assert_eq!(the_one_device_entry(&mixed).map(|e| Fingerprint::of(&e.key)), Ok(Fingerprint::of(&device.key)), "the count alone passes it");
        // Two device entries: the count alone refuses.
        let two = [device.clone(), second];
        assert_eq!(refuse_anchor_flagged_at_hire(&two), Ok(()));
        assert!(state(the_one_device_entry(&two).map(|_| ())).contains("carries 2 device-flagged entries"));
        assert!(state(the_one_device_entry(std::slice::from_ref(&anchor)).map(|_| ())).contains("carries 0 device-flagged entries"));
        // One device entry, unlabelled: the label test alone refuses.
        let bare = [entry(34, false, None)];
        assert_eq!(refuse_anchor_flagged_at_hire(&bare), Ok(()));
        let one = the_one_device_entry(&bare).expect("one device entry");
        assert!(state(labelled(one).map(|_| ())).contains("carries NO label"));
        assert_eq!(labelled(&device), Ok("scribe"));
    }

    /// The hire's comparison says the hire's own consequence, by arm.
    ///
    /// The device hop's "co-holder … `skep retire`" is false of an agent's
    /// first key record and is never said there; the consent is the first
    /// group, as at every paste.
    #[test]
    fn the_hires_comparison_says_its_own_consequence_and_never_the_hops() {
        let device = entry(35, false, Some("scribe"));
        let group = Fingerprint::of(&device.key).to_hex()[..8].to_string();
        for (anchorless, own) in [(false, "one act under the custody pair"), (true, "with no custody pair behind it")] {
            let mut person = Scripted::new(vec![Script::Confirm(true)]);
            assert_eq!(compare_hire_payload(&mut person, &device, anchorless), Ok(true));
            assert!(person.said(own) && person.said("label: scribe") && person.said("AUTH-5.42"), "{}", person.transcript.join("\n"));
            assert!(!person.said("co-holder") && !person.said("skep retire"), "{}", person.transcript.join("\n"));
        }
        let mut person = Scripted::new(vec![Script::Typed(group[..7].to_string()); 3]);
        assert_eq!(compare_hire_payload(&mut person, &device, false), Ok(false), "a group near the fingerprint's never consents");
        let mut hop = Scripted::new(vec![Script::Confirm(true)]);
        assert_eq!(compare_payload(&mut hop, &device, "skep enroll"), Ok(true));
        assert!(hop.said("a permanent co-holder of this account, evictable only by `skep retire`"), "the hop's own consequence stands at its door");
    }
}
