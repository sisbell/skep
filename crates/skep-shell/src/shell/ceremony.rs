//! The ceremonial rows of `client.md` §4b.1.
//!
//! They are the key store's two — `keygen`, `fingerprint` — beside the eight
//! walks over `skep_client::ceremony` — `claim`, `enroll`, `bind`,
//! `recover`, `rotate`, `retire`, `handoff`, `accept` — each reached from
//! [`Shell::call`] alone. A ceremonial row runs the library's walk over the
//! person of `person` — its public moments the page's, its secret and
//! consent ones the dev arm's, or refused where the run holds none — and
//! answers when the walk ends, a halt the walk met carried as the row's
//! refusal under the armed name the row spells. A row leaves each anchor's
//! destination to the walk, which asks it of the person one per anchor, the
//! dev arm answering in the place of the shell's own save dialog (§4b.3);
//! and a walk's options carry the date it runs on (`today`), the anchor
//! boxes' default derived per run.
//!
//! **The door.** Every walk that writes to the board — `claim`, `enroll`,
//! `bind`, `recover`, `rotate`, `retire`, `handoff`, `accept` — meets the
//! shell's one write door before any dial of its walk (`Shell::write_door`),
//! as its board, since a ceremony runs under no session of this shell's
//! (`Writer::Board`): the door's one question of it is whether another
//! shell holds the board's held store, refusing the ceremony
//! `another_window` naming the call, nothing of the walk dialed (§3c.3;
//! skep #829, with the held store's shape (vi): a second window runs no
//! recovery, no rotation and no claim while the first stands — the first
//! shell's held lines were made under the board's standing, which a
//! ceremony from the second would change under them). No session's open
//! has touched the board's store for a ceremony, so the door touches it
//! first where it is not yet whole (`Holds::touch_store`; skep #880): the
//! board's head read once, the pending lock tried, then the board's own
//! where a term reads, every lock taken kept for the shell's life — a
//! shell that has opened no session at the board is refused as one that
//! has. The bare session's refusal is not asked, a walk's session rules
//! being its own; the standing hold and the held-lines gate judge none of
//! them. `keygen` and `fingerprint`, which dial nothing, meet no door.
//!
//! **The claim's end at the own node** (L1 part 1). A `claim` at the own
//! node's board that the person's cancel or close ends, answered
//! `abandoned`, ends an unclaimed notebook with it: the shell reads the
//! board's `/health` and, the board unclaimed, takes it out of `boards()`
//! and stops its node (`Shell::end_unbegun_notebook`).

use std::sync::Arc;

use serde_json::{json, Map, Value};
use skep_client::address::is_address_text;
use skep_client::board::Scope;
use skep_client::ceremony::claim::{self, ClaimOutcome, NotebookOptions};
use skep_client::ceremony::first_session::{first_session, FirstSessionReads};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::ceremony::{accept, enroll, handoff, recover, retire, rotate};
use skep_client::derive::{origin_arm, principal_of, walk_to_set, Mode};
use skep_client::halt::Halt;
use skep_client::person::{LabelBox, Person, Public};
use skep_client::sheet::{render_inert, Label};
use skep_client::store::{Binding, KeyFacts, KeySelector, KeyStore, Purpose, StoreError, Unappended};
use skep_identity::{encode_enroll, Enrollment};

use super::{optional, principal_arg, today, Shell, Write, Writer};
use crate::person::BridgePerson;
use crate::refusal::{Name, Refusal};
use crate::sessions;

/// Returns AUTH-5.42's statements at the device-name box, the notebook's venue.
fn device_box_statements() -> Vec<String> {
    vec![
        "This name is permanent and cannot be edited: fixing a typo costs a keypair.".to_string(),
        "It is a byline: this name appears beside every write you make with this key, forever.".to_string(),
        "It holds the DEVICE's name — never your own and never your organisation's; a display name is a separate, changeable label.".to_string(),
        "at this notebook it is readable by anything on the machine".to_string(),
    ]
}

/// The outstanding act of a key enrolled nowhere (AUTH-5.32).
///
/// It is the line `keygen` answers.
const OUTSTANDING_ACT: &str = "Where it ADDS a device: take this payload to a device already signed in, run `enroll` there, and bring its three facts back to `bind` here. Where it REPLACES a machine: `rotate` with the payload there instead, then `bind` here.";

/// Returns the three facts as the bridge spells them.
fn facts_json(f: &skep_client::sheet::Facts) -> Value {
    json!({"principal": f.principal, "account": f.account, "origin": f.origin.as_str()})
}

/// Returns `bind`'s warning where the key store refused the binding line.
///
/// It is §3.7's: the line for the page to show and the device's cause —
/// never the bindings file's path, the store's location being native
/// (§4b.3), said on `Talk` alone.
fn bind_warning(w: &Unappended) -> String {
    format!("the binding could not be recorded in the key store ({}); record this line yourself: {}", w.error, w.line)
}

/// Returns the armed name of an `accept` halt, picked from its text.
///
/// It is the one place the shell names a refusal off prose, because
/// `skep-client`'s `accept` reports its three armed cases — the address
/// already seeded, not yet delegated, the label refused at the box — only in
/// the halt's words, so this match stands on that walk's phrasing and the
/// suite runs it against the real walk's message.
fn accept_arm(h: &Halt) -> Option<Name> {
    let text = h.to_string();
    if text.contains("already holds a key set") {
        Some(Name::ALREADY_SEEDED)
    } else if text.contains("not yet delegated") {
        Some(Name::NOT_DELEGATED)
    } else if text.contains("refused at the box") {
        Some(Name::EMPTY_LABEL)
    } else {
        None
    }
}

impl Shell {
    /// Returns a person for `walk` at the board `board_reference` names.
    ///
    /// The reference is the one its moments carry; none for a walk that
    /// touches no board.
    fn person(&self, walk: &'static str, board_reference: Option<&str>) -> BridgePerson {
        BridgePerson::new(Arc::clone(&self.bus), Arc::clone(&self.pending), Arc::clone(&self.arm), walk, board_reference.map(str::to_string))
    }

    /// Returns the principal a ceremonial row runs as.
    ///
    /// It is the row's own where it names one, else the session mode's.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `principal` where it is present in
    /// another form.
    fn principal_for(&self, args: &Value) -> Result<u64, Refusal> {
        Ok(optional(args, "principal", principal_arg)?.unwrap_or(self.session_mode.principal()))
    }

    /// Answers `keygen({label?})` with `{fingerprint, payload, outstanding}`.
    ///
    /// One device key goes into the store, its byline fixed at the box — a
    /// public moment where no label is passed.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `label` where it is present in another
    /// form; `empty_label` where the label is refused at the box — empty,
    /// holding a line break, or past its byte bound (AUTH-1.24) — naming its
    /// `cause`; `abandoned` where the box is left; `store_unwritable` and
    /// `store_unreadable` where the key store refuses the key or its
    /// read-back.
    pub(super) fn keygen(&self, args: &Value) -> Result<Value, Refusal> {
        let empty_label = |f: skep_client::sheet::LabelFault| Refusal::shell(Name::EMPTY_LABEL, json!({"cause": f.to_string()}));
        let label = match optional(args, "label", Value::as_str)? {
            Some(text) => Label::new(text).map_err(empty_label)?,
            None => {
                let mut person = self.person("keygen", None);
                let text = person
                    .label(Public(LabelBox { title: "name this device".into(), statements: device_box_statements(), default: None }))
                    .map_err(|_| Refusal::shell(Name::ABANDONED, json!({"moment": "the device-name box"})))?;
                Label::new(&text).map_err(empty_label)?
            }
        };
        let generated = self.store.generate_and_sweep(Some(label.clone())).map_err(|e| Refusal::of_named(Name::STORE_UNWRITABLE, e.into()))?;
        // The sweep's names, said on TALK: a temp a killed generation left
        // held a seed nobody's key was made of (client.md §3.7).
        for swept in &generated.swept {
            self.say(format!("keygen: removed an unfinished key file {}, left by a generation that did not complete", swept.display()));
        }
        for (left, e) in &generated.unswept {
            self.say(format!("keygen: an unfinished key file could not be removed ({e}) and stands: {}", left.display()));
        }
        let id = generated.id;
        let path = self.store.key_path(&id.0);
        let key = self.store.select(&KeySelector::Path(&path), Purpose::Read).map_err(|e| Refusal::of_named(Name::STORE_UNREADABLE, e.into()))?;
        let enrollment = Enrollment::new(key.public.clone(), false, Some(label.as_str().to_string())).map_err(|e| Refusal::shell(Name::EMPTY_LABEL, json!({"cause": e.to_string()})))?;
        self.say(format!("keygen: the key {} is written to the store under the byline `{}`", key.fingerprint, render_inert(label.as_str())));
        Ok(json!({"fingerprint": key.fingerprint.to_hex(), "payload": encode_enroll(&[enrollment]), "outstanding": OUTSTANDING_ACT}))
    }

    /// Answers `fingerprint({select?, payload?})` with the store's keys.
    ///
    /// It answers `[{fingerprint, label, bindings, unbound, payload}]`: the
    /// store's keys, or the one `select` names.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `select` or `payload` where one is
    /// present in another form; `ambiguous` where `select` matches more than
    /// one key, naming each match; `not_found` where it matches none;
    /// `store_unreadable` where the store cannot be read; and `empty_label`
    /// where `payload` asks for the record of a key whose stored label the
    /// enrollment refuses.
    pub(super) fn fingerprint(&self, args: &Value) -> Result<Value, Refusal> {
        let unreadable = |e: StoreError| Refusal::of_named(Name::STORE_UNREADABLE, e.into());
        let select = optional(args, "select", Value::as_str)?;
        let with_payload = optional(args, "payload", Value::as_bool)?.unwrap_or(false);
        let keys: Vec<KeyFacts> = match select {
            Some(select) => match self.store.select(&KeySelector::select(select), Purpose::Read) {
                Ok(k) => vec![k],
                Err(StoreError::Ambiguous { keys }) => {
                    let matches: Vec<Value> = keys.iter().map(|k| json!({"fingerprint": k.fingerprint.to_hex(), "label": k.label.as_deref().map(render_inert)})).collect();
                    return Err(Refusal::shell(Name::AMBIGUOUS, json!({"select": select, "matches": matches})));
                }
                Err(StoreError::NotFound { select }) => return Err(Refusal::shell(Name::NOT_FOUND, json!({"select": select}))),
                Err(e) => return Err(unreadable(e)),
            },
            None => self.store.list().map_err(unreadable)?,
        };
        let bindings = self.store.all_bindings().map_err(unreadable)?;
        let mut rows = Vec::new();
        for key in &keys {
            let bound: Vec<String> = bindings
                .iter()
                .filter_map(|binding| match binding {
                    Binding::Enrollment { origin, principal, account, fingerprint } if *fingerprint == key.fingerprint => Some(format!("{origin} principal {principal} account {account}")),
                    _ => None,
                })
                .collect();
            let payload = if with_payload {
                let enrollment = Enrollment::new(key.public.clone(), key.anchor, key.label.clone()).map_err(|e| Refusal::shell(Name::EMPTY_LABEL, json!({"cause": e.to_string()})))?;
                Value::from(encode_enroll(&[enrollment]))
            } else {
                Value::Null
            };
            rows.push(json!({
                "fingerprint": key.fingerprint.to_hex(),
                "label": key.label.as_deref().map(render_inert),
                "bindings": bound,
                "unbound": bound.is_empty(),
                "payload": payload,
            }));
        }
        Ok(Value::Array(rows))
    }

    /// Answers `claim(board, {principal?, name?, paper?})`: the notebook walk.
    ///
    /// The shell runs it against the board, each anchor's destination asked
    /// of the dev arm — or refused where the run holds none — one per anchor
    /// (§4b.3). At the own node's board, a walk ended by the person's cancel
    /// or close ends the notebook with it: where the board then reads
    /// unclaimed, its board leaves `boards()` and its node is stopped
    /// (`Shell::end_unbegun_notebook`; L1 part 1).
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `principal`, `name` or `paper` where one is
    /// present in another form; `another_window` naming the call where
    /// another shell holds the board's held store, nothing of the walk
    /// dialed (`Shell::write_door`); `no_key` where the store holds no key
    /// at all — the notebook door is two calls, `keygen` then `claim` — or
    /// the `/health` read's refusal where the read its face needs fails;
    /// `already_claimed` where another store's claim stands; and the walk's
    /// halt as the row's refusal, `abandoned` at the person's cancel or
    /// close.
    pub(super) fn claim(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let principal = optional(args, "principal", principal_arg)?;
        let display_name = optional(args, "name", Value::as_str)?.map(str::to_string);
        let paper = optional(args, "paper", Value::as_bool)?.unwrap_or(false);
        self.write_door(Writer::Board(&entry), &Write::unjudged("claim"))?;
        if self.store.list().is_ok_and(|keys| keys.is_empty()) {
            let mode = Mode::of(&entry.board.health()?);
            return Err(Refusal::of_named(Name::NO_KEY, skep_client::store::arm4_face(&self.store, &[], mode)));
        }
        let opts = NotebookOptions {
            principal,
            display_name,
            anchor_out: Vec::new(),
            paper,
            host_name: self.host_name.clone(),
            date: today(),
        };
        let mut person = self.person("claim", Some(&entry.reference));
        match claim::notebook(&entry.board, &self.store, &mut person, &opts) {
            Ok(ClaimOutcome::Ours(c)) => Ok(json!({
                "account": c.account,
                "principal": c.principal,
                "fingerprint": c.fingerprint.to_hex(),
                "agent_space": c.agent_space,
                "display_name": c.display_name,
                "warnings": c.warnings,
            })),
            Ok(ClaimOutcome::Stranger { claimant }) => Err(Refusal::shell(Name::ALREADY_CLAIMED, json!({"claimant": claimant}))),
            Err(h) => {
                let refusal = person.walk_refusal(h, None);
                // The person's cancel or close ends an unclaimed notebook's
                // ceremony, and its node with it (L1 part 1).
                if refusal.name() == Name::ABANDONED.as_str() {
                    self.end_unbegun_notebook(&entry);
                }
                Err(refusal)
            }
        }
    }

    /// Answers `enroll(board, payload)`: the hop's signed-in half.
    ///
    /// The shell runs it in its own full session as the row's principal,
    /// else the mode's, and answers `{facts, fingerprints, reconciled,
    /// warnings}`, `facts` the three facts.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `payload` where it is absent or no string, then
    /// `principal` where it is present in another form; `another_window`
    /// naming the call where another shell holds the board's held store,
    /// nothing of the walk dialed (`Shell::write_door`); and the walk's halt
    /// as the row's refusal.
    pub(super) fn enroll(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let payload = args["payload"].as_str().ok_or_else(|| Refusal::malformed("payload"))?;
        let opts = enroll::EnrollOptions { principal: self.principal_for(args)?, payload: format!("{payload}\n").into_bytes() };
        self.write_door(Writer::Board(&entry), &Write::unjudged("enroll"))?;
        let mut person = self.person("enroll", Some(&entry.reference));
        match enroll::enroll(&entry.board, &self.store, &mut person, &opts) {
            Ok(e) => Ok(json!({
                "facts": facts_json(&e.facts),
                "fingerprints": e.fingerprints.iter().map(|f| f.to_hex()).collect::<Vec<_>>(),
                "reconciled": e.reconciled,
                "warnings": e.warnings,
            })),
            Err(h) => Err(person.walk_refusal(h, None)),
        }
    }

    /// Answers `bind(board, {principal, account, origin})` with `{}`.
    ///
    /// The three facts are confirmed against the board, the key-set compare
    /// made, the binding line appended, and the first signed session run
    /// where one is owed, its warnings answered as `warnings`. A line the key
    /// store could not append is answered as `warning`, the line for the page
    /// to record ([`bind_warning`]), the store's own words — its path among
    /// them — said on `Talk`. The whole-set compare against a genesis another
    /// hand wrote (the handoff landing's anchor files) is not reached here:
    /// the shell has no window for the files' pick, and the landing is taken
    /// as the hop's.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `principal`, `account` or `origin` where one is
    /// absent or of another form, the account in another spelling among them;
    /// `another_window` naming the call where another shell holds the
    /// board's held store, nothing of the walk dialed (`Shell::write_door`);
    /// `origin_disagrees` where the pasted origin is not the board's;
    /// `origin_state`; `account_disagrees` where the board seats no such pair;
    /// `no_key`, `store_unreadable`, `retired` or `not_enrolled` for the
    /// store's key; and the board's refusal, `unreachable` or a halt where a
    /// read, the handshake or the first session is refused or halts.
    pub(super) fn bind(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let principal = principal_arg(&args["principal"]).ok_or_else(|| Refusal::malformed("principal"))?;
        let account = args["account"].as_str().ok_or_else(|| Refusal::malformed("account"))?.trim().to_string();
        let origin = args["origin"].as_str().ok_or_else(|| Refusal::malformed("origin"))?;
        if !is_address_text(&account) {
            return Err(Refusal::malformed("account"));
        }
        self.write_door(Writer::Board(&entry), &Write::unjudged("bind"))?;
        let board = &entry.board;
        if origin != board.dialed().as_str() {
            return Err(Refusal::shell(Name::ORIGIN_DISAGREES, json!({"pasted": origin, "dialed": board.dialed().as_str()})));
        }
        let health = board.health()?;
        origin_arm(board.signed(), &health).map_err(|h| Refusal::of_named(Name::ORIGIN_STATE, h))?;
        match principal_of(board, &account)? {
            Some(p) if p == principal => {}
            other => return Err(Refusal::shell(Name::ACCOUNT_DISAGREES, json!({"pasted_principal": principal, "seated": other, "account": account}))),
        }
        match board.principal_prefix(principal)? {
            Some(a) if a == account => {}
            other => return Err(Refusal::shell(Name::ACCOUNT_DISAGREES, json!({"pasted_account": account, "principal_prefix": other}))),
        }
        let key = sessions::signing_key(&self.store, board.dialed(), principal, || Mode::of(&health))?;
        let walk = walk_to_set(board, &account)?;
        sessions::diagnose_key(board, &walk, &key, Site::Tail)?;
        let reads = FirstSessionReads::take(board, &account, &key.fingerprint, Some(&self.store))?;
        let mut warnings: Vec<String> = Vec::new();
        // Kept ahead of the first session's acts, which keep the agent space's line.
        let line = Binding::Enrollment { origin: board.dialed().clone(), principal, account: account.clone(), fingerprint: key.fingerprint };
        let kept = self.store.bind(&line);
        if reads.anything_owed() {
            let signer = sessions::signer(&self.store, &key.path)?;
            let session = handshake(board, Scope::Content, &*signer, principal, Site::Tail)?;
            let done = first_session(board, &reads, &session, &*signer, Some(&self.store));
            let _ = session.close();
            warnings.extend(done?.warnings);
        }
        let mut out = Map::new();
        if let Err(w) = kept {
            self.say(format!("bind: {w}"));
            out.insert("warning".into(), Value::from(bind_warning(&w)));
        }
        if !warnings.is_empty() {
            out.insert("warnings".into(), json!(warnings));
        }
        Ok(Value::Object(out))
    }

    /// Answers `recover(board, {principal, lost: [fp], stolen, anchorLost})`.
    ///
    /// It runs the device arm, or the loss arm, and answers `{facts,
    /// enrolled, retired, containment, recovery_read, warnings}`, `facts` the
    /// three facts; the import, and a new pair's destinations, are secret, the
    /// dev arm's — or refused where the run holds none.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `lost`, `stolen`, `anchorLost` or `principal`
    /// where one is present in another form; `another_window` naming the
    /// call where another shell holds the board's held store, nothing of the
    /// walk dialed (`Shell::write_door`); and the walk's halt as the row's
    /// refusal.
    pub(super) fn recover(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let lost = optional(args, "lost", |v| v.as_array()?.iter().map(|f| f.as_str().map(str::to_string)).collect::<Option<Vec<String>>>())?.unwrap_or_default();
        let stolen = optional(args, "stolen", Value::as_bool)?;
        let anchor_lost = optional(args, "anchorLost", Value::as_bool)?.unwrap_or(false);
        let opts = recover::RecoverOptions {
            principal: self.principal_for(args)?,
            anchor: None,
            lost,
            stolen,
            anchor_lost,
            anchor_out: Vec::new(),
            paper: false,
            host_name: self.host_name.clone(),
            date: today(),
        };
        self.write_door(Writer::Board(&entry), &Write::unjudged("recover"))?;
        let mut person = self.person("recover", Some(&entry.reference));
        match recover::recover(&entry.board, &self.store, &mut person, &opts) {
            Ok(r) => Ok(json!({
                "facts": facts_json(&r.facts),
                "enrolled": r.enrolled.iter().map(|f| f.to_hex()).collect::<Vec<_>>(),
                "retired": r.retired.iter().map(|f| f.to_hex()).collect::<Vec<_>>(),
                "containment": r.containment,
                "recovery_read": r.recovery_read,
                // What failed behind the last retirement: the walk is done all the same.
                "warnings": r.warnings.into_iter().chain(r.stopped.map(|halt| halt.in_a_line())).collect::<Vec<_>>(),
            })),
            Err(h) => Err(person.walk_refusal(h, None)),
        }
    }

    /// Answers `rotate(board, {principal, label?, payload?})`.
    ///
    /// It answers `{facts, old, new, trail, warnings}`, `facts` the three
    /// facts.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `principal`, `label` or `payload` where one is
    /// present in another form; `another_window` naming the call where
    /// another shell holds the board's held store, nothing of the walk
    /// dialed (`Shell::write_door`); and the walk's halt as the row's
    /// refusal.
    pub(super) fn rotate(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let opts = rotate::RotateOptions {
            principal: self.principal_for(args)?,
            label: optional(args, "label", Value::as_str)?.map(str::to_string),
            payload: optional(args, "payload", Value::as_str)?.map(|p| format!("{p}\n").into_bytes()),
        };
        self.write_door(Writer::Board(&entry), &Write::unjudged("rotate"))?;
        let mut person = self.person("rotate", Some(&entry.reference));
        match rotate::rotate(&entry.board, &self.store, &mut person, &opts) {
            Ok(r) => Ok(json!({
                "facts": facts_json(&r.facts),
                "old": r.old.to_hex(),
                "new": r.new.to_hex(),
                "trail": r.trail,
                "warnings": r.warnings,
            })),
            Err(h) => Err(person.walk_refusal(h, None)),
        }
    }

    /// Answers `retire(board, principal, fingerprint)` with `{}`.
    ///
    /// The preview and its typed confirmation are the dev arm's — or refused
    /// where the run holds none. Each share that still stands goes to the page as
    /// the walk says it, a statement each; a line that names the store is said in
    /// the shell's own window.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `fingerprint` where it is absent or no string,
    /// then `principal` where it is present in another form;
    /// `another_window` naming the call where another shell holds the
    /// board's held store, nothing of the walk dialed (`Shell::write_door`);
    /// and the walk's halt as the row's refusal.
    pub(super) fn retire(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let fingerprint = args["fingerprint"].as_str().ok_or_else(|| Refusal::malformed("fingerprint"))?;
        let opts = retire::RetireOptions { principal: self.principal_for(args)?, fingerprint_prefix: fingerprint.to_string() };
        self.write_door(Writer::Board(&entry), &Write::unjudged("retire"))?;
        let mut person = self.person("retire", Some(&entry.reference));
        match retire::retire(&entry.board, &self.store, &mut person, &opts) {
            Ok(_) => Ok(json!({})),
            Err(h) => Err(person.walk_refusal(h, None)),
        }
    }

    /// Answers `handoff(board, {account, payload?})`.
    ///
    /// Without a payload it runs beat (a) alone, answering `{address,
    /// principal, already}`; with one, the genesis, answering `{}`.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `account` where it is absent or no string, then
    /// `principal` or `payload` where one is present in another form;
    /// `another_window` naming the call where another shell holds the
    /// board's held store, nothing of the walk dialed (`Shell::write_door`);
    /// and the walk's halt as the row's refusal.
    pub(super) fn handoff(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let account = args["account"].as_str().ok_or_else(|| Refusal::malformed("account"))?;
        let opts = handoff::HandoffOptions {
            principal: self.principal_for(args)?,
            account: account.to_string(),
            payload: optional(args, "payload", Value::as_str)?.map(|p| format!("{p}\n").into_bytes()),
            anchor: None,
        };
        self.write_door(Writer::Board(&entry), &Write::unjudged("handoff"))?;
        let mut person = self.person("handoff", Some(&entry.reference));
        match handoff::handoff(&entry.board, &self.store, &mut person, &opts) {
            Ok(handoff::HandoffOutcome::Delegated { account, principal, already }) => Ok(json!({"address": account, "principal": principal, "already": already})),
            Ok(handoff::HandoffOutcome::Seeded { .. }) => Ok(json!({})),
            Err(h) => Err(person.walk_refusal(h, None)),
        }
    }

    /// Answers `accept(board, {address, label?, paper?, noAnchors?})`.
    ///
    /// It runs the recipient's beat and answers `{payload}`, each anchor's
    /// destination asked of the dev arm — or refused where the run holds
    /// none.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `board`, then `unknown_board`;
    /// `malformed_args` naming `address` where it is present in another form,
    /// and `no_address` where none, or a blank one, is given; `malformed_args`
    /// naming `label`, `paper` or `noAnchors` where one is present in another
    /// form; `another_window` naming the call where another shell holds the
    /// board's held store, nothing of the walk dialed (`Shell::write_door`);
    /// and the walk's halt as the row's refusal, `already_seeded`,
    /// `not_delegated` and `empty_label` named off its text ([`accept_arm`]).
    pub(super) fn accept(&self, args: &Value) -> Result<Value, Refusal> {
        let entry = self.board_entry(&args["board"])?;
        let Some(address) = optional(args, "address", Value::as_str)?.filter(|a| !a.trim().is_empty()) else {
            return Err(Refusal::shell(Name::NO_ADDRESS, json!({})));
        };
        let label = optional(args, "label", Value::as_str)?.map(str::to_string);
        let paper = optional(args, "paper", Value::as_bool)?.unwrap_or(false);
        let no_anchors = optional(args, "noAnchors", Value::as_bool)?.unwrap_or(false);
        let opts = accept::AcceptOptions {
            account: address.to_string(),
            label,
            anchor_out: Vec::new(),
            paper,
            no_anchors,
            hosted: None,
            host_name: self.host_name.clone(),
            date: today(),
        };
        self.write_door(Writer::Board(&entry), &Write::unjudged("accept"))?;
        let mut person = self.person("accept", Some(&entry.reference));
        match accept::accept(&entry.board, &self.store, &mut person, &opts) {
            Ok(a) => Ok(json!({"payload": a.record})),
            Err(h) => {
                let armed = accept_arm(&h);
                Err(person.walk_refusal(h, armed))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Checks that `bind`'s warning names the line and never the store.
    ///
    /// It names the binding line the page records and the device's cause,
    /// never the key store's path (§4b.3: the store's location is native):
    /// the `Unappended` the store answers carries its bindings file, and the
    /// warning built from it carries the line alone (the mutant that answers
    /// the store's own text hands the page the store's location).
    #[test]
    fn a_binds_warning_names_the_line_and_never_the_store() {
        let refused = Unappended {
            path: PathBuf::from("/tmp/a-store/bindings"),
            line: "a binding line".into(),
            error: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        let warning = bind_warning(&refused);
        assert!(warning.contains("a binding line"), "the line for the page to record: {warning}");
        assert!(!warning.contains("/tmp/a-store"), "the store's location crossed: {warning}");
    }
}
