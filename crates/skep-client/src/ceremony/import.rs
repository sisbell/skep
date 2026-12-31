//! The anchor import step (`client.md` §4a.2 R1; §4a.3) — never a command.
//!
//! It takes one anchor, from a file (`--anchor <path>` — a path that names no
//! file never said back, since a seed can be typed for one (SP-15); a path
//! inside the store refused ahead of the kept-or-placed question, §3.4;
//! kept-or-placed asked when the ceremony opens, the destroy-at-end stated,
//! AUTH-5.54 step 3's file arm), from paper (the 64 hex typed, then a
//! fingerprint prefix of at least one R42 group, §9 item 35; AUTH-5.41), or
//! neither — "I hold neither" an answer, the no-artifact face (AUTH-5.16's
//! first arm with its destroyed / findable fork and the three acts that
//! exist elsewhere, forked by cell; its agent form naming the fresh hire,
//! which `hire` performs). Fingerprint first (AUTH-5.39):
//! re-derived from the seed and compared against the artifact's — the typed
//! arm's fingerprint prefix off the print, the file arm's `KeyFile::parse`,
//! which refuses a file whose members do not re-derive from its seed — then
//! against the set R0's walk reached (the retired-sheet face from the
//! admitted read — the position and the retiring hand's label, AUTH-5.22,
//! AUTH-5.77, neither asserted below the retention floor; a device key's
//! material; the wrong sheet, AUTH-5.25 (iii)), then the client-local
//! sign/verify against the `key` `key_set` publishes (AUTH-5.54 step 5's
//! pattern). AUTH-5.22's facts — the file's `account`, `principal` and
//! `origin` — are compared before any `/challenge`, a disagreement a halt
//! naming both. R1's two questions: whose account this is (asked once per
//! walk at R1's head, on every arm; the address is not the key) and, where
//! the set holds a second enrolled anchor, whether the other paper is still
//! held (AUTH-5.47's urgency, `skep recover --anchor-lost` named). The
//! seed's lifetime is §4a.3's: the caller holds the anchor to the last
//! record signed with it, and the anchor's end — its close or its drop —
//! takes the seed with it.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use skep_identity::{Fingerprint, PublicKey};
use skep_signature::HybridSigner;
use skep_util::file;

use super::say;
use crate::board::{Board, KeySet};
use crate::ceremony::backup::local_verify;
use crate::ceremony::reads::A4Cell;
use crate::derive::records::{Hand, Records};
use crate::derive::KeyDiagnosis;
use crate::halt::Halt;
use crate::person::{HandedPath, Import, Imported, KeptOrPlaced, Person, Public, Question, Secret};
use crate::sheet::{read_key_file, render_inert, typed_prefix_matches, KeyFile, KeyFileError, Seed};
use crate::sign::Signer;
use crate::store::FileStore;

/// R1's head question: whose account this is.
///
/// It is the person's own, or an agent's whose custody sheet the owner
/// holds (AUTH-5.62). A thing the person at the keyboard knows and no read
/// answers (RES-45's discipline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    Own,
    Agent,
}

/// The imported anchor, the owner of its own end.
///
/// It holds the signer (the seed, held to §4a.3's bound), its fingerprint
/// and label, and the kept-or-placed answer for its file. The anchor is
/// dropped when the ceremony it was imported *for* ends (AUTH-5.54 step 3),
/// and every exit ends that ceremony: [`ImportedAnchor::dispose`] is the
/// close that tells the person — a placed copy's removal read and said, a
/// removal the volume refuses said standing by its path, never "destroyed"
/// (AUTH-5.40: a seed on media is a findable paper until it is gone) — and
/// an anchor dropped without it — a halt a walk takes after the import
/// without disposing first — still destroys a placed copy on the drop,
/// best effort, so the person who answered "placed" never leaves with a
/// findable paper on the ladder's worst rung; the drop has no person, so
/// a removal that fails there is said by no one, which is why a walk
/// disposes before every halt it can. The seed goes with the anchor.
pub struct ImportedAnchor {
    pub signer: HybridSigner,
    pub fingerprint: Fingerprint,
    pub label: Option<String>,
    /// The file, where the artifact was one.
    pub file: Option<PathBuf>,
    /// Kept (retained) or placed (destroyed at the close); `Kept` on paper.
    pub kept_or_placed: KeptOrPlaced,
    /// The close ran: the drop destroys nothing.
    ended: bool,
}

impl ImportedAnchor {
    /// Disposes of the anchor at the close — AUTH-5.54 step 3's mirror.
    ///
    /// The placed copy is destroyed, the kept artifact retained — each
    /// said. The removal's answer is read: a file that went, or none that
    /// stood, is destroyed; one the volume refuses to remove STILL STANDS,
    /// said so by its path at that moment (AUTH-5.40).
    pub fn dispose(mut self, person: &mut dyn Person) {
        self.ended = true;
        match (&self.file, self.kept_or_placed) {
            (Some(path), KeptOrPlaced::Placed) => match file::remove(path) {
                Ok(_) => say(person, "AUTH-5.54 step 3", format!("the placed copy {} is destroyed", path.display())),
                Err(e) => say(
                    person,
                    "AUTH-5.40",
                    format!("the placed copy {} could not be destroyed ({e}) and STILL STANDS — a findable paper until you remove it yourself", path.display()),
                ),
            },
            (Some(path), KeptOrPlaced::Kept) => say(person, "AUTH-5.54 step 3", format!("the kept artifact {} is retained", path.display())),
            (None, _) => say(person, "AUTH-5.54 step 3", "the paper stays the kept artifact; nothing of the seed remains in this client"),
        }
    }
}

/// The last resort for a placed copy: a drop without the close.
///
/// It is reached where a walk halts after the import without disposing
/// first. The removal is made, best effort, and its failure is said by no
/// one — a drop has no person — so a walk disposes ahead of every halt it
/// can (the loss arm does); what reaches here is an unwinding panic's, or
/// a walk's halt path this crate has not yet given its person.
impl Drop for ImportedAnchor {
    fn drop(&mut self) {
        if let (false, Some(path), KeptOrPlaced::Placed) = (self.ended, &self.file, self.kept_or_placed) {
            let _ = file::remove(path);
        }
    }
}

/// Returns whether `bytes` are the front of a JSON object cut short.
///
/// A key file is one JSON object and a newline (§3.2), and no prefix of
/// a JSON object is a JSON object, so an export killed inside its write
/// leaves bytes a standard parser refuses for ending too soon — and
/// nothing else: a file that is no JSON at all is refused for another
/// cause. An empty file is cut short too, a kill before the first byte.
fn cut_short(bytes: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Err(e) => e.is_eof(),
        Ok(_) => false,
    }
}

impl std::fmt::Debug for ImportedAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ImportedAnchor({}, {:?})", self.fingerprint, self.kept_or_placed)
    }
}

/// The import's answer.
pub enum ImportOutcome {
    Anchor(Box<ImportedAnchor>),
    /// "I hold neither" — an answer and never an error.
    ///
    /// AUTH-5.16's no-artifact arm; `client.md` §4a.2 R1: the caller faces it
    /// — [`no_artifact_face`] at the recovery's arms, its own face at the
    /// handoff.
    Neither,
}

/// What the artifact handed in yields.
///
/// Its fingerprint is already checked against the artifact's own; it holds
/// the signer (the seed, held to §4a.3's bound), its label, its file where
/// it was one, and the kept-or-placed answer for that file (`Kept` on
/// paper).
struct Handed {
    signer: HybridSigner,
    label: Option<String>,
    file: Option<PathBuf>,
    kept_or_placed: KeptOrPlaced,
}

/// What the import is checked against.
pub struct ImportContext<'a> {
    pub board: &'a Board,
    pub store: &'a FileStore,
    /// The account named — `principal_prefix(n)`.
    ///
    /// Its principal is `principal`.
    pub account: &'a str,
    pub principal: u64,
    /// The account of the set the walk reached.
    ///
    /// The set itself is `set`.
    pub set_account: &'a str,
    pub set: &'a KeySet,
    pub records: &'a Records,
    /// This store's own keys (for the hand's chrome).
    pub own: &'a [(Fingerprint, PublicKey)],
    /// `--anchor <path>`.
    pub anchor_path: Option<&'a Path>,
    pub whose: Whose,
    pub cell: &'a A4Cell,
}

fn abandoned() -> Halt {
    Halt::face("the import was abandoned", "the person left at the import", "re-run when ready; nothing was written")
}

/// Asks whose account this is, once at R1's head (§4a.2 R1; §2.2's head).
///
/// # Errors
///
/// An abandoned question halts.
pub fn whose_account(person: &mut dyn Person, account: &str, principal: u64) -> Result<Whose, Halt> {
    say(
        person,
        "AUTH-5.64",
        format!(
            "WHOSE ACCOUNT IS {account} (principal {principal})? This walk is a person's OWN-account recovery and never an agent's burn: an owner holding an AGENT's custody sheet can point it at the agent's account, where it would enroll THIS store's device key into the agent's set permanently and retire the agent's working key. The address is not the key — the question is yours to answer."
        ),
    );
    let own = person
        .yes_no(Public(Question { text: "is this account your OWN (yes), or an AGENT's whose custody sheet you hold (no)?".into() }))
        .map_err(|_| abandoned())?;
    Ok(if own { Whose::Own } else { Whose::Agent })
}

/// Compares the file's three facts (AUTH-5.38) with the board and principal.
///
/// They are held against `--board`, n and `principal_prefix(n)`
/// (AUTH-5.22).
///
/// # Errors
///
/// A disagreement is a halt naming both, never silently preferred or
/// ignored.
fn compare_facts(file: &KeyFile, cx: &ImportContext<'_>) -> Result<(), Halt> {
    let mut faults = Vec::new();
    if let Some(a) = &file.account {
        if a != cx.account {
            faults.push(format!("the artifact names account {a}; `principal_prefix({})` answers {}", cx.principal, cx.account));
        }
    }
    if let Some(p) = file.principal {
        if p != cx.principal {
            faults.push(format!("the artifact names principal {p}; this walk was given {}", cx.principal));
        }
    }
    if let Some(o) = &file.origin {
        if o != cx.board.dialed() {
            faults.push(format!("the artifact names origin {o}; this walk dials {}", cx.board.dialed()));
        }
    }
    if faults.is_empty() {
        return Ok(());
    }
    Err(Halt::face(
        "the artifact's facts disagree with the board and principal named",
        format!("the address/principal read is made off the artifact before any `/challenge`, and it disagrees:\n  {}", faults.join("\n  ")),
        "name the board and principal the artifact carries, or hand in the artifact of this account — no nonce was spent",
    ))
}

/// Returns the retired-sheet face.
///
/// AUTH-5.22 as RES-114 narrows it; AUTH-5.77's reads: the position and the
/// retiring hand's label where the records read the hand as a key, the
/// position alone at a bare session's, and neither asserted otherwise —
/// below the floor among the cases; the act off the set's other anchors and
/// this store's own keys.
fn retired_sheet(cx: &ImportContext<'_>, fp: &Fingerprint) -> Halt {
    let label = cx.records.label_of(fp).map(|l| render_inert(&l)).unwrap_or_else(|| "(no label recorded)".into());
    let cause = match cx.records.retirement_of(fp) {
        Some(rec) => match (&rec.hand, rec.position) {
            (Hand::Key(hand), Some(at)) => {
                let hand_label = cx.records.label_of(hand).map(|l| render_inert(&l)).unwrap_or_default();
                // AUTH-5.28.
                let whose = if cx.own.iter().any(|(f, _)| f == hand) { "this store's own key" } else { "ANOTHER hand" };
                format!("retired at position {at} by {hand} {hand_label} — {whose}")
            }
            (Hand::Bare, Some(at)) => format!("retired at position {at} by a bare session"),
            _ => "this paper's key stands RETIRED; who wrote the retirement, and when, was not readable at this board (below its retention floor, or the record unfetchable) — no hand is asserted".into(),
        },
        None => "this paper's key stands RETIRED; the retirement record was not found at this board — no hand and no position is asserted".into(),
    };
    let other_anchor = cx.set.enrolled.iter().any(|e| e.anchor && e.fingerprint != *fp);
    let every_other = !cx.set.enrolled.iter().any(|e| cx.own.iter().any(|(f, _)| *f == e.fingerprint));
    let act = if other_anchor {
        // AUTH-5.16.
        "import your other paper anchor and try again".to_string()
    } else if every_other {
        "every key the set still lists is another's: the LIMIT — no key you hold opens this account".to_string()
    } else {
        "no anchor of this account stands enrolled beside it: no anchor act on this account is possible from a paper".to_string()
    };
    Halt::face(
        // AUTH-2.98.
        format!("a sheet whose key stands RETIRED opens nothing, ever: {fp} ({label})"),
        cause,
        act,
    )
}

/// Returns the no-artifact face (`client.md` §4a.2 R1).
///
/// It is AUTH-5.16's first arm at its neither-paper branch: the state, then
/// the destroyed / findable fork and the three acts that exist elsewhere,
/// forked by cell; the agent form on "an agent's"; the import's own
/// abandonment where the person leaves at the fork.
pub fn no_artifact_face(person: &mut dyn Person, cx: &ImportContext<'_>) -> Halt {
    let anchors: Vec<String> = cx.set.enrolled.iter().filter(|e| e.anchor).map(|e| format!("{} ({})", e.fingerprint, cx.records.label_of(&e.fingerprint).map(|l| render_inert(&l)).unwrap_or_default())).collect();
    if cx.whose == Whose::Agent {
        return Halt::face(
            format!("both custody sheets of the agent at {} are unheld", cx.set_account),
            format!(
                // AUTH-5.62; R39.
                "the AGENT form: the two papers are the OWNER's custody pair and there is no person working on under them — the AGENT keeps working under its working key and the OWNER has lost the one roster act; the anchors still enrolled: {}",
                anchors.join(", ")
            ),
            format!(
                // AUTH-5.64.
                "the acts that exist are the anchorless arm's, none on this account: a fresh hire on a clean host — `skep hire --replaces {}`, run by the owner, the new agent named apart from this one — the old account named as permanent LIVE residue, then the disavowal and the report; the roster act that re-keys an agent in place, and its fetch channel, land with the attendant campaign — this client performs the hire, and neither of those",
                cx.set_account
            ),
        );
    }
    say(
        person,
        "AUTH-5.16",
        format!(
            // AUTH-5.47; AUTH-3.20; AUTH-3.22.
            "NO ARTIFACT: both papers are gone. Loss is not retirement, so both anchors stand ENROLLED ({}) — what the set holds is senior credentials nobody holds, and nothing clears it from below: retiring one anchor and enrolling a replacement each need an anchor session, and the only hand that could open one is a finder's.",
            anchors.join(", ")
        ),
    );
    let Ok(destroyed) = person.yes_no(Public(Question { text: "were the papers DESTROYED (yes), or might they be FINDABLE — lost where someone could find them (no)?".into() })) else {
        return abandoned();
    };
    if !destroyed {
        return Halt::face(
            // AUTH-5.47.
            "the papers may be FINDABLE: until they are destroyed whoever finds one outranks every device session permanently",
            "the FINDABLE branch",
            // AUTH-5.72.
            "abandon this account and succeed to a fresh one — no act on this account clears a findable paper",
        );
    }
    let succession = match cx.cell {
        A4Cell::HandoffRecipient { giver } => format!(
            // AUTH-5.72.
            "succeed on this board while this account can still sign the handoff — at a handed-off subdivision the same-board succession is TWO ACTS OF THE GIVER's ({giver}: a `delegate` of a fresh sibling and its genesis) and no act of yours; your act is to ask for them while this account can still sign — no command performs them"
        ),
        // AUTH-5.90; AUTH-5.10; AUTH-5.73.
        _ => "succeed on this board while this account can still sign the handoff — at the bootstrap tier there is no handoff door, so what is named is the OPS and not a command: a `delegate` from 0 and the claimant's genesis into the claimant's own doc 1, no ceremony walking them — this client does not perform them".to_string(),
    };
    Halt::face(
        "the papers were DESTROYED: you work on normally under senior credentials nobody will ever hold — said at the last moment any of the three acts below is cheap, this device key still signing and every act dying with it",
        // AUTH-5.72.
        "the DESTROYED branch; the boundary line: the successor is a FRESH SIBLING and never a delegate, so the subtree clause reaches nothing the predecessor held — its PUBLISHED documents fork, every DRAFT it holds freezes permanently, every GRANT it issued stands forever (a revocation needs a session nobody will open), and the one exception running the other way is a surviving ANCHORED agent's custody pile, a full read of the predecessor's drafts and a republish path",
        format!(
            // AUTH-5.44; AUTH-5.60.
            "(1) ENROLL A SECOND DEVICE NOW — `skep keygen --payload` there, `skep enroll` here, `skep bind` there; (2) on a notebook COPY THE VOLUME off this machine; (3) {succession}"
        ),
    )
}

/// Runs the import.
///
/// # Errors
///
/// An abandoned prompt or question; the file arm's halts; a typed paper
/// whose facts the person disowns; the retired-sheet face, a device key's
/// material and the wrong sheet; and a key that does not sign as the key
/// the board publishes.
///
/// # Panics
///
/// Panics if the set loses the fingerprint between the diagnosis and the
/// key's read; the diagnosis found it enrolled, so the `expect` never
/// fires.
pub fn import_anchor(person: &mut dyn Person, cx: &ImportContext<'_>) -> Result<ImportOutcome, Halt> {
    // The file arm by flag, else the prompt's three answers.
    let handed = match cx.anchor_path {
        Some(path) => import_file(person, cx, path)?,
        None => loop {
            let answer = person
                .import(Secret(Import {
                    prompt: format!(
                        "IMPORT ONE ANCHOR of account {} (principal {}) at {}: the kept FILE, or the 64 hex typed from the PRINT and then its fingerprint's first group (at least 8 hex), or `neither` where both papers are gone",
                        cx.account, cx.principal, cx.board.dialed()
                    ),
                }))
                .map_err(|_| abandoned())?;
            match answer {
                Imported::Neither => return Ok(ImportOutcome::Neither),
                Imported::File(path) => break import_file(person, cx, &path)?,
                Imported::Typed { seed_hex, fingerprint_prefix } => {
                    let Some(seed) = Seed::from_hex(seed_hex.trim()) else {
                        say(person, "AUTH-5.41", "that is not 64 hex — type the seed from the print again");
                        continue;
                    };
                    let signer = crate::sign::signer_from_seed(seed.bytes());
                    let fp = Signer::fingerprint(&signer);
                    if !typed_prefix_matches(&fingerprint_prefix, &fp) {
                        // AUTH-5.39: "this is not the key on this paper —
                        // re-scan".
                        say(person, "AUTH-5.39", "this is not the key on this paper — re-scan: the fingerprint on the print does not match the key the typed seed derives");
                        continue;
                    }
                    // The typed path carries no facts: the three it will use
                    // are shown and confirmed against the paper (AUTH-5.22).
                    let ok = person
                        .yes_no(Public(Question {
                            text: format!("the paper should name account {}, principal {} and origin {} — does it?", cx.account, cx.principal, cx.board.dialed()),
                        }))
                        .map_err(|_| abandoned())?;
                    if !ok {
                        return Err(Halt::face(
                            "the paper's facts disagree with the board and principal named",
                            "a mistyped principal is faced at import, before any signature — no nonce was spent",
                            "name the board and principal the paper carries",
                        ));
                    }
                    break Handed { label: cx.records.label_of(&fp), signer, file: None, kept_or_placed: KeptOrPlaced::Kept };
                }
            }
        },
    };
    let Handed { signer, label, file, kept_or_placed } = handed;
    let fp = Signer::fingerprint(&signer);
    // Then against the set R0's walk reached.
    match KeyDiagnosis::of(cx.set, &fp) {
        KeyDiagnosis::Retired { .. } => return Err(retired_sheet(cx, &fp)),
        KeyDiagnosis::Enrolled { anchor: false } => {
            return Err(Halt::face(
                format!("{fp} is a DEVICE key's material, not an anchor's"),
                // AUTH-3.20.
                "`key_set` lists this fingerprint enrolled with `anchor: false`; the walk needs a paper",
                "hand in an anchor of this account",
            ))
        }
        KeyDiagnosis::Neither => {
            return Err(Halt::face(
                format!("THE WRONG SHEET: this account's records do not list this key ({fp})"),
                format!(
                    // AUTH-5.25.
                    "`key_set` at {} holds it in neither list — another account's or another board's paper; this walk is at {} (principal {}) on {}",
                    cx.set_account, cx.account, cx.principal, cx.board.dialed()
                ),
                "hand in the paper of THIS account, or name the board and principal that paper carries",
            ))
        }
        KeyDiagnosis::Enrolled { anchor: true } => {}
    }
    // The key `key_set` publishes is this one, and it signs: the client-local
    // sign/verify, which stops where the signature is wrong.
    let published = &cx.set.enrolled(&fp).expect("the diagnosis above found it enrolled").key;
    if published != Signer::public_key(&signer) {
        return Err(Halt::face(
            "this paper's key does not sign as the key the board publishes",
            // AUTH-5.54.
            "the client-local sign-and-verify failed against `key_set`'s `key` for this fingerprint",
            "this is not the key this paper names — re-scan",
        ));
    }
    local_verify(&signer);
    say(person, "AUTH-5.39", format!("anchor {} ({}) imported: fingerprint first, then the set, then the local verify — all pass", fp, label.as_deref().map(render_inert).unwrap_or_else(|| "(no label)".into())));
    // The other paper, where the set holds a second enrolled anchor.
    let others: Vec<String> = cx.set.enrolled.iter().filter(|e| e.anchor && e.fingerprint != fp).map(|e| format!("{} ({})", e.fingerprint, cx.records.label_of(&e.fingerprint).map(|l| render_inert(&l)).unwrap_or_default())).collect();
    if !others.is_empty() {
        let held = person
            .yes_no(Public(Question { text: format!("the set holds another enrolled anchor — {} — is that paper still held?", others.join(", ")) }))
            .map_err(|_| abandoned())?;
        if !held {
            say(
                person,
                "AUTH-5.47",
                "LOSS IS NOT RETIREMENT: until it is retired the lost paper OUTRANKS EVERY DEVICE SESSION PERMANENTLY, and one paper now stands between this account and the both-lost state. The act is `skep recover --anchor-lost` — the only recovery from a single anchor's loss this design has — run it next. The device recovery goes on either way.",
            );
        }
    }
    Ok(ImportOutcome::Anchor(Box::new(ImportedAnchor { fingerprint: fp, label, file, kept_or_placed, signer, ended: false })))
}

/// Runs the file arm.
///
/// The file is looked for before anything is said of its path: a sheet spells
/// its seed in groups a person may type for a path, so one that names nothing
/// is not repeated (SP-15), wherever it would lie. Then a path inside the
/// store is refused ahead of the question; the destroy-at-end stated;
/// kept-or-placed asked (a secret moment); the file parsed, its `anchor`
/// member true; AUTH-5.22's facts compared.
///
/// # Errors
///
/// A path that names no file, that names a folder, or that could not be looked
/// up, each without the path, with nothing said or asked before it; a path
/// inside the store, ahead of the question; an abandoned question; a file that
/// cannot be read; a file cut short — the front of a key file an export killed
/// inside its write left at its final name (§4.2), faced as that state and
/// never as a device key's; a file the parse refuses; a device key's file; and
/// the facts' disagreement. Each face about a file that stands names its path
/// beside its words, never in them (§4b.3: the file's pick is native, its path
/// with it).
fn import_file(person: &mut dyn Person, cx: &ImportContext<'_>, path: &Path) -> Result<Handed, Halt> {
    // AUTH-5.67.
    let not_shown = "what was typed is not shown, since a sheet's seed can be typed for a path (HALT AND SURFACE, never a fallback)";
    let act = "check the path and hand it in again; a seed is typed at the PRINT's answer, never here";
    match std::fs::metadata(path) {
        Ok(found) if found.is_dir() => return Err(Halt::face("the path typed names a folder, not a file", not_shown, act)),
        Ok(_) => {}
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Err(Halt::face("the path typed names no file", not_shown, act)),
        Err(e) => return Err(Halt::face(format!("the path typed could not be looked up: {e}"), not_shown, act)),
    }
    if cx.store.contains_path(path) {
        return Err(Halt::face_at(
            path,
            "the anchor file handed in lies inside the key store",
            // §3.4.
            "no path under the store ever holds an anchor's seed: the store is the device key's place",
            "move the anchor file out of the store, then re-run",
        ));
    }
    say(
        person,
        "AUTH-5.54 step 3",
        format!(
            "the file at {} is imported for this ceremony alone: an imported anchor is dropped when the ceremony it was imported FOR ends — a PLACED copy is DESTROYED at the close, a KEPT artifact retained; kept-or-placed is not a filesystem-readable property of a path, so it is yours to answer",
            path.display()
        ),
    );
    let kept_or_placed = person
        .kept_or_placed(Secret(HandedPath { path: path.to_path_buf(), text: "is this the KEPT artifact (retained), or a PLACED copy (destroyed when this ceremony ends)?".into() }))
        .map_err(|_| abandoned())?;
    let bytes = read_key_file(path).map_err(|e| {
        // AUTH-5.67.
        Halt::face_at(path, format!("the anchor file is missing, unreadable or mis-pathed: {e}"), "HALT AND SURFACE naming the path, never a fallback", "check the path")
    })?;
    let file = KeyFile::parse(&bytes).map_err(|e| {
        if matches!(e, KeyFileError::NotKeyFile) && cut_short(&bytes) {
            return Halt::face_at(
                path,
                "the anchor file is cut short: the export that wrote it did not finish",
                // client.md §4.2.
                "a run killed inside an anchor's write leaves the front of a key file at its final name; the \
                 export and its read-back come before any enroll, so the key this file would have held was enrolled nowhere and \
                 no account was ever bound to it",
                "use the other artifact — the pair's other file, or the print — and destroy this one; where the pair's export \
                 never completed, the ceremony that exports a pair is re-run from the start",
            );
        }
        // §3.2.
        Halt::face_at(path, format!("the anchor file is refused: {e}"), "the file's own contents decide this", "hand in the anchor file the backup moment wrote")
    })?;
    if !file.anchor {
        return Err(Halt::face_at(
            path,
            "the file handed in is a device key's file, not an anchor's",
            "its `anchor` member is false; the walk needs a paper",
            "hand in an anchor file (`anchor-<label>-<fp>.skep-key`)",
        ));
    }
    compare_facts(&file, cx)?;
    say(person, "AUTH-5.38", format!("the artifact: anchor {} label {}", file.fingerprint, file.label.as_deref().map(render_inert).unwrap_or_else(|| "(none)".into())));
    Ok(Handed { signer: file.signer(), label: file.label.clone(), file: Some(path.to_path_buf()), kept_or_placed })
}
