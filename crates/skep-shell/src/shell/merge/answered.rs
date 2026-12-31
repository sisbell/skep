//! An answer at a gap laid in the draft, what a landing puts aside, and what a merge
//! that is public already says of its gaps (CLIENT-2974, CLIENT-2528, CLIENT-2588).
//!
//! **`merge.compose` with `resolutions`** goes on from the landing that the draft
//! carries. Each answer is laid at its gap and nowhere else: what the words had settled
//! at the others, and every other edit of the draft, stay. At moved lines the merge is
//! composed again by the answer and laid over those lines. The landing writes a record
//! of its own, in place of the one before, so an answer stands for the next session and
//! for the command too.
//!
//! **What was put aside** is told wherever a landing goes over words that stood in the
//! draft, `put_aside`: each stretch with its words, and how they come back. `until` says
//! first that `merge.undo` puts the draft back only until something else is written in
//! it; `then` is the call that brings back how it stood afterwards.
//!
//! **A merge that is public** is never asked its gaps again. Where the answer to its
//! landing was lost, or the program ended behind it, the version is found by the board's
//! rows and its record is written from what the version holds: a gap that its words
//! settle, or that an answer on record settled, says so, and one of which nobody can
//! know any more who chose says that (`ResolvedBy::Unknown`).

use std::collections::BTreeMap;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::board::MergeMarker;
use skep_client::merge::gate::{self, Came, Carried, Unsure};
use skep_client::merge::settle::{Answer, State};
use skep_client::merge::{self as lib, told, Placement, ResolvedBy};
use skep_client::publication::{Ack, AckVia};

use super::super::gaps::{Doing, Gate, Given, Settled};
use super::super::publication::{via_name, Signed};
use super::super::Shell;
use super::{is_trunk_member, merge_kind, reopening, replaced_json, report_json, Composition, Form, MarkRead};
use crate::refusal::{Name, Refusal};
use crate::sessions::SessionEntry;

/// The characters of one stretch that was put aside.
const ASIDE: u64 = 400;

impl Shell {
    /// Returns the mark of the landing that `merge.compose` would go on from in `draft`.
    ///
    /// # Errors
    ///
    /// The draft's reads'.
    pub(in crate::shell) fn mark_of(&self, session: &SessionEntry, draft: &Address) -> Result<Option<MergeMarker>, Refusal> {
        let facts = self.draft_facts(session, draft)?;
        self.standing_mark(session, draft, facts, MarkRead::Land)
    }

    /// Answers `merge.compose` with answers at gaps of the merge that `into` carries.
    ///
    /// `over` is the mark of the landing standing in `into`.
    ///
    /// # Errors
    ///
    /// `no_merge` naming the draft where it does not carry this merge; `gaps_unknown`;
    /// `malformed_args` naming `resolutions` where an answer names no gap of the report,
    /// one the rules settled, or a choice it has none of; `over_cap`; the reads' and the
    /// landing's, as `merge.compose`'s own.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn merge_answered(&self, session: &SessionEntry, signed: &Signed, key: (String, u64), form: Form, doc: &Address, into: &Address, over: Option<&MergeMarker>, given: &Given, kind: &Address) -> Result<Value, Refusal> {
        let none = || Refusal::shell(Name::NO_MERGE, json!({"draft": into.to_string()}));
        let mark = reopening(doc, form.side(), into, over).ok_or_else(none)?;
        let unsure = |unsure: Unsure| self.gaps_unsure(session, into, unsure);
        let faced = |r: lib::Refusal| self.merge_refusal(session, r);
        let stood = gate::stood(&session.board, Some(&session.token), &signed.account, kind, into, &mark).map_err(unsure)?;
        let reading = stood.came.reading().map_err(faced)?;
        let doing = Doing { keep: "merge.land", statement: None, draft: into, as_of: stood.as_of, marked: Some(&mark) };
        let answers: BTreeMap<usize, Answer> = match self.answers_at(session, &key, doing, &stood.came, &reading, given)? {
            Ok(answers) => answers,
            Err(not_taken) => {
                let mut members = self.unsettled(session, signed, &key, doing, std::slice::from_ref(&stood.came))?.unwrap_or_else(|| json!({"as_of": stood.as_of, "gaps": [], "how": {}}));
                let other_merge = not_taken.as_array().is_some_and(|all| all.iter().all(|one| one["why"] == "other_merge"));
                members["not_taken"] = not_taken;
                return Ok(Gate::refused(if other_merge { "unsettled_gaps" } else { "other_report" }, members));
            }
        };
        let mut placed: BTreeMap<usize, (Placement, ResolvedBy)> = BTreeMap::new();
        let states = told::states(&session.board, Some(&session.token), &stood.came, &reading, Some(into)).map_err(faced)?;
        for (ix, state) in states.into_iter().enumerate() {
            if let State::Settled { placed: at, by } = state {
                placed.insert(ix, (at, by.unwrap_or_else(|| self.settler())));
            }
        }
        let settled: BTreeMap<usize, Placement> = placed.iter().map(|(ix, (at, _))| (*ix, at.clone())).collect();
        let relaid = reading.relaid(&settled, &answers).map_err(faced)?.map_err(|_| Refusal::malformed("resolutions"))?;
        placed.extend(relaid.placed.iter().map(|(ix, at)| (*ix, (at.clone(), self.settler()))));
        let merged = stood.over_the_draft(relaid.text.clone(), &placed);
        if merged.composed.counts.m > merged.cap {
            return Err(Refusal::shell(Name::OVER_CAP, json!({"n": merged.composed.counts.m, "cap": merged.cap})));
        }
        let replaced = self.replaced(session, into, &merged)?;
        let aside = self.put_aside(session, signed, &stood.came, into, &replaced, stood.as_of)?;
        let merger = signed.merger(&session.token);
        let out = self.holds.write_out(session);
        let landed = out.noted(lib::land(&session.board, &merged, lib::Landing::Draft { merger, into: Some(into.clone()), journal: None }), |landed| {
            if let lib::Landed::Draft { into, position, .. } = landed {
                self.holds.note_arranged(session, &into.to_string(), *position);
            }
        });
        let lib::Landed::Draft { position, record, head_moved, .. } = landed.map_err(faced)? else { return Err(none()) };
        let came = stood.came.landed_again(position, relaid.text, &placed).as_chosen().map_err(faced)?;
        let mut extra = json!({"into": into.to_string(), "position": position, "fresh": false, "head_moved": head_moved.map(|h| h.to_string()), "record_link": record.to_string()});
        put_aside(&mut extra, &replaced, aside);
        self.tell_unsettled(session, signed, &key, doing, came.clone(), &mut extra)?;
        let answer = report_json(&merged, &form, "landed", extra);
        let composition = Composition { session: session.reference.clone(), form, merged: came.merged, into: into.clone(), at: Some(position), given: Given::default(), sent: false };
        self.merges.asked.told(&key, &composition, &answer);
        self.merges.stand_over(key, composition, over);
        Ok(answer)
    }

    /// Returns what the merger had settled in the landing that `mark` marks in `draft`,
    /// carried into `merged`, the merge composed anew since the fork moved on.
    ///
    /// # Errors
    ///
    /// `gaps_unknown`; the reads' and the composition's.
    pub(super) fn settled_before(&self, session: &SessionEntry, signed: &Signed, kind: &Address, draft: &Address, mark: &MergeMarker, merged: &lib::Merged) -> Result<Carried, Refusal> {
        let token = Some(&session.token);
        let stood = gate::stood(&session.board, token, &signed.account, kind, draft, mark).map_err(|unsure| self.gaps_unsure(session, draft, unsure))?;
        stood.carried_into(&session.board, token, merged, &self.settler()).map_err(|r| self.merge_refusal(session, r))
    }

    /// Returns what is told of the stretches of `into` that a landing takes out: their
    /// words, and how they come back; `None` where it takes out none.
    ///
    /// `as_of` is the position that the draft stands at before the landing.
    ///
    /// # Errors
    ///
    /// The words' reads'.
    pub(super) fn put_aside(&self, session: &SessionEntry, signed: &Signed, came: &Came, into: &Address, replaced: &[lib::Replaced], as_of: u64) -> Result<Option<Value>, Refusal> {
        if replaced.is_empty() {
            return Ok(None);
        }
        let texts = told::stretches(&session.board, Some(&session.token), &signed.own, came, into, replaced, ASIDE).map_err(|r| self.merge_refusal(session, r))?;
        let stretches: Vec<Value> = replaced
            .iter()
            .zip(texts)
            .map(|(stretch, text)| {
                let mut v = replaced_json(stretch);
                v["reads"] = text.to_value();
                v
            })
            .collect();
        Ok(Some(json!({
            "stretches": stretches,
            "until": {"call": "merge.undo", "with": {}, "holds": "until_the_next_write"},
            "then": {"call": "restore_text", "with": {"draft": into.to_string(), "at": as_of, "as_of": "$position"}},
        })))
    }

    /// Answers `merge.land` where the draft was published already by a call whose answer
    /// nobody has: the version, and the merge's record, written now where it was not.
    /// `None` where the board shows no version of the draft since its landing.
    ///
    /// # Errors
    ///
    /// `gaps_unknown` where the board's rows do not say; the version's reads'.
    pub(super) fn landed_already(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), composition: &Composition, given: &Given) -> Result<Option<Value>, Refusal> {
        let into = &composition.into;
        let unsure = |unsure: Unsure| self.gaps_unsure(session, into, unsure);
        let Some(at) = composition.at else { return Ok(None) };
        let Some((member, made)) = gate::version_of(&session.board, Some(&session.token), into, at).map_err(unsure)? else { return Ok(None) };
        let doc = &composition.merged.inputs.doc;
        if super::version_components(doc, &member).is_none() {
            return Ok(None);
        }
        let kind = merge_kind(&signed.account).ok_or_else(|| Refusal::shell(Name::NO_ACCOUNT, json!({})))?;
        let side = composition.form.side();
        let came = match gate::taken_in(&session.board, Some(&session.token), &signed.account, &kind, &member, side).map_err(unsure)? {
            Some((came, _)) => came,
            None => gate::read_in(&session.board, Some(&session.token), &signed.account, &kind, &Came::landed(composition.merged.clone(), into.clone(), at), &member).map_err(unsure)?,
        };
        // The words are this merger's where it was this shell that sent them.
        let by_the_words = if composition.sent { self.settler() } else { ResolvedBy::Unknown };
        let (merged, not_taken) = self.as_published(session, key, &came, given, &by_the_words)?;
        // What was typed into the draft since is in no version yet.
        let lacks = gate::lacking(&session.board, Some(&session.token), into, &member).map_err(|r| self.merge_refusal(session, r))?;
        self.merges.take_from(key, into);
        let recorded = lib::record_published(&session.board, &merged, signed.merger(&session.token), &member, made, None, &[]);
        let mut v = json!({
            "outcome": "landed",
            "member": member.to_string(),
            "at": made,
            "via": via_name(AckVia::Records),
            "claim": false,
            "supersede": Vec::<Value>::new(),
            "daughter": !is_trunk_member(doc, &member),
            "record": Value::Null,
            "claims": Vec::<Value>::new(),
            "retries": merged.inputs.options.retries,
            "answers": Vec::<Value>::new(),
            "left_private": Vec::<Value>::new(),
            "defaults": Vec::<Value>::new(),
            "deduped": super::deduped_json(&merged.record),
        });
        if !not_taken.is_empty() {
            v["not_taken"] = Value::Array(not_taken);
        }
        if !lacks.is_empty() {
            v["lacks"] = lacks.iter().map(|(from, width, origin)| json!({"ordinal": from, "width": width, "origin": origin.to_string()})).collect();
        }
        match recorded {
            Ok(lib::Landed::Member { record, claims, retries, .. }) => {
                v["record"] = json!(record.to_string());
                v["claims"] = claims.iter().map(ToString::to_string).collect();
                v["supersede"] = came.merged.inputs.sides.iter().filter(|side| matches!(side, lib::Side::Member(_)) && !claims.is_empty()).map(|side| side.address().to_string()).collect();
                v["retries"] = json!(retries);
            }
            Ok(_) => {}
            Err(r) => v["unrecorded"] = self.merge_refusal(session, r).to_value(),
        }
        self.acknowledged(session, key, into, &Ack { member: member.clone(), at: made, via: AckVia::Records, edition: None, claim: false, supersede: Vec::new() });
        Ok(Some(v))
    }

    /// Returns `came`, whose text is a version's, with its gaps as the version holds
    /// them, and each answer of `given` that the version does not hold.
    ///
    /// No gap is left open: the words are public. One is settled by whom an answer on
    /// record names while the version holds it, by the merger who gave the answer to
    /// this shell, by `by_the_words` where its words show a choice, and where they show
    /// none by nobody that can be known any more.
    ///
    /// # Errors
    ///
    /// The composition's.
    pub(super) fn as_published(&self, session: &SessionEntry, key: &(String, u64), came: &Came, given: &Given, by_the_words: &ResolvedBy) -> Result<(lib::Merged, Vec<Value>), Refusal> {
        let meant = self.answers_meant(key, came, given);
        let answers = meant.iter().map(|(_, gap, answer)| (*gap, answer.clone())).collect();
        let (merged, not_held) = came.as_published(&session.board, Some(&session.token), &answers, &self.settler(), by_the_words).map_err(|r| self.merge_refusal(session, r))?;
        let not_taken = meant.iter().filter(|(_, gap, _)| not_held.contains(gap)).map(|(name, _, _)| json!({"gap": name, "why": "public"}));
        Ok((merged, not_taken.collect()))
    }

    /// Writes the record of each merge that a publication put out with the draft that
    /// carries it (CLIENT-2521), and says in `answer` what became of that.
    ///
    /// It is the merge that stands in `draft` itself, published whole, as the next
    /// version of the merged document or as a page of its own. Of a part no record is
    /// written: it would say of the version what that does not hold.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell) fn record_merges(&self, session: &SessionEntry, draft: &Address, member: &Address, at: u64, part: bool, merges: &[Settled], answer: &mut Value) {
        let of_the_draft = |merge: &&Settled| merge.marked && merge.came.into == *draft;
        let Some(merge) = merges.iter().find(of_the_draft).filter(|_| !part) else { return };
        let signed = match self.signed_within_call(session, "publication.confirm") {
            Ok(signed) => signed,
            Err(refusal) => {
                answer["unrecorded"] = refusal.to_value();
                return;
            }
        };
        match lib::record_published(&session.board, &merge.on_record(), signed.merger(&session.token), member, at, None, &[]) {
            Ok(lib::Landed::Member { record, .. }) => answer["record"] = json!(record.to_string()),
            Ok(_) => {}
            Err(r) => answer["unrecorded"] = self.merge_refusal(session, r).to_value(),
        }
    }
}

/// Puts what a landing took out of its draft into `extra`, a report's own members.
pub(super) fn put_aside(extra: &mut Value, replaced: &[lib::Replaced], aside: Option<Value>) {
    if let Some(mut aside) = aside {
        extra["replaced"] = replaced.iter().map(replaced_json).collect();
        aside["then"]["with"]["as_of"] = extra["position"].clone();
        extra["put_aside"] = aside;
    }
}
