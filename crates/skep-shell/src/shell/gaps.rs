//! THE GATE: no merge goes public with a gap that nobody settled, and whoever is
//! stopped is told each open gap with what they need to settle it
//! (CHANGE-SETS-1070, CLIENT-2470, CLIENT-2471; the `gate`, `settle` and `told`
//! modules of `skep_client::merge`).
//!
//! **Asked by every act that publishes.** `publication.confirm` and `merge.land` ask
//! it once the draft's words are read and before the request is built
//! ([`Shell::gate`]), so a merge that came into the draft meanwhile is met, whoever
//! made it. `publication.open` and `merge.compose` ask it to tell.
//!
//! **What is told** is one object, `unsettled`, wherever a gap is open: `as_of`, the
//! position that an answer names; `gaps`, each open gap as
//! `skep_client::merge::told` tells it, no other gap among them; and `how`, the calls
//! that settle one. `how.take` lays an answer in the draft, `how.keep` publishes with
//! an answer that the words hold already, and `how.write` puts words of the merger's own
//! there. `$gap` stands for a gap's name and `$answer` for one of its `choices`. Where a
//! newer version was published since the merge was landed, `how.again` makes it again on
//! that one, in a draft of its own. A publication that is stopped is `refused` with the
//! arm `unsettled_gaps` and the same members, and with `not_taken`, each answer of the
//! call that was not taken and why. A private side can bring gaps of another merge, or the
//! draft quote them: they are told beside the merge's own, with the choices alone that the
//! words hold already, since no answer is laid there.
//!
//! **An answer goes by the report that it was read from** (CHANGE-SETS-1136,
//! CLIENT-2463): `resolutions` names gaps by the names that a report gave them, and
//! `as_of` names the report. The shell keeps what it told, for the session's life
//! ([`Reports`]). An answer to a position at which it told nothing of the draft, to a
//! landing that stands no more, or to a merge whose head or side changed since, is
//! taken for no gap: the arm is `other_report`, and what stands is told anew.
//!
//! **Where it cannot be told** whether a merge came in, or whether a gap of it is
//! open, nothing goes out and the refusal `gaps_unknown` says why and what gets on
//! from there (SP-14).

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{json, Map, Value};
use skep_address::Address;
use skep_client::board::MergeMarker;
use skep_client::halt::{Face, Halt};
use skep_client::merge::gate::{self, Came, Open, Unsure};
use skep_client::merge::settle::{Answer, Reading, State};
use skep_client::merge::told::{self, Told};
use skep_client::merge::{self as lib, Gap, GapId, Placement, ResolvedBy, Side, SideIx};

use super::merge::merge_kind;
use super::publication::{address_arg, refused_json, Signed};
use super::{optional, Shell};
use crate::refusal::{Name, Refusal};
use crate::sessions::SessionEntry;

/// The reports kept, the oldest dropped first.
const REPORTS: usize = 1024;

/// One answer of a call, as it is spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Spelled {
    Answer(Answer),
    /// `{after: anchor}` or `{before: anchor}`: the gap's own anchor, so the place as
    /// the composition laid it.
    Beside { after: bool, anchor: Address },
}

/// What a call answers at gaps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Given {
    /// Each answer by the name of its gap, with the position of the report that it was
    /// read from.
    choices: BTreeMap<String, (Spelled, u64)>,
}

impl Given {
    /// Reads `resolutions` and `as_of` off a call's arguments.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming `resolutions` where it is no object, or one of its
    /// answers is spelled as none; naming `as_of` where that is no position, or where
    /// an answer is given and it is absent.
    pub(super) fn of(args: &Value) -> Result<Given, Refusal> {
        let malformed = || Refusal::malformed("resolutions");
        let resolutions = optional(args, "resolutions", |v| v.as_object().cloned())?.unwrap_or_default();
        let as_of = optional(args, "as_of", Value::as_u64)?;
        let mut choices = BTreeMap::new();
        for (gap, choice) in &resolutions {
            // `1` and `01` name one gap.
            let name = named(gap).ok_or_else(malformed)?;
            let answer = spelled(choice).ok_or_else(malformed)?;
            let as_of = as_of.ok_or_else(|| Refusal::malformed("as_of"))?;
            if choices.insert(name, (answer, as_of)).is_some() {
                return Err(malformed());
            }
        }
        Ok(Given { choices })
    }

    /// Takes up the answers of a later call, each in the place of an earlier one at its
    /// gap.
    pub(super) fn then(&mut self, later: &Given) {
        self.choices.extend(later.choices.clone());
    }

    /// Returns the choice of the composition's that each answer is at `gaps`, `None`
    /// where the gap has none so.
    #[cfg(test)]
    pub(super) fn choices(&self, gaps: &[Gap]) -> BTreeMap<usize, Option<lib::Choice>> {
        let at = |name: &str| gaps.iter().position(|gap| gap.id.0.to_string() == name);
        self.choices.iter().filter_map(|(name, (spelled, _))| at(name).map(|ix| (ix, spelled.at(&gaps[ix]).and_then(|answer| answer.choice(&gaps[ix]))))).collect()
    }

    /// Returns the number of each gap that is answered, where it goes by its number
    /// alone.
    pub(super) fn numbers(&self) -> Vec<GapId> {
        self.choices.keys().filter_map(|name| name.parse().ok().map(GapId)).collect()
    }

    /// Returns the positions of the reports that the answers were read from.
    pub(super) fn reports(&self) -> Vec<u64> {
        self.choices.values().map(|(_, as_of)| *as_of).collect()
    }

    /// Drops each answer that `not_taken`, a refusal's, names: it is asked again.
    pub(super) fn drop_named(&mut self, not_taken: &Value) {
        for name in not_taken.as_array().into_iter().flatten().filter_map(|one| one["gap"].as_str()) {
            self.choices.remove(name);
        }
    }

    /// Returns whether the call answers nothing.
    pub(super) fn is_empty(&self) -> bool {
        self.choices.is_empty()
    }
}

/// Returns a gap's name as the reports spell it: its number, or behind the number of
/// its merge where a report told several.
fn named(text: &str) -> Option<String> {
    let numbers: Option<Vec<String>> = text.split('/').map(|n| n.parse::<u32>().ok().map(|n| n.to_string())).collect();
    numbers.filter(|numbers| numbers.len() <= 2).map(|numbers| numbers.join("/"))
}

/// Reads one answer as `resolutions` spells it.
fn spelled(choice: &Value) -> Option<Spelled> {
    let side = |v: &Value| v.as_u64().and_then(|n| u8::try_from(n).ok()).map(SideIx);
    let answer = match choice {
        Value::String(s) => match s.as_str() {
            "keep_both" => Answer::Both,
            "omit" => Answer::Omit,
            "as_it_reads" => Answer::AsItReads,
            _ => return None,
        },
        Value::Object(o) if o.len() == 1 => {
            if let Some(order) = o.get("order") {
                let order: Vec<SideIx> = order.as_array()?.iter().map(side).collect::<Option<_>>()?;
                if order.is_empty() || order.iter().enumerate().any(|(k, s)| order[..k].contains(s)) {
                    return None;
                }
                Answer::Order(order)
            } else if let Some(kept) = o.get("keep_only") {
                Answer::Keep(side(kept)?)
            } else if let Some(anchor) = o.get("after") {
                return Some(Spelled::Beside { after: true, anchor: address_arg(anchor)? });
            } else {
                return Some(Spelled::Beside { after: false, anchor: address_arg(o.get("before")?)? });
            }
        }
        _ => return None,
    };
    Some(Spelled::Answer(answer))
}

/// Returns `answer` as `resolutions` spells it at `gap`.
fn answer_value(gap: &Gap, answer: &Answer) -> Value {
    match answer {
        Answer::Keep(side) if gap.kind == lib::GapKind::Moves => json!({"order": [side.0]}),
        Answer::Keep(side) => json!({"keep_only": side.0}),
        Answer::Order(sides) => json!({"order": sides.iter().map(|s| s.0).collect::<Vec<u8>>()}),
        Answer::Both => json!("keep_both"),
        Answer::Omit => json!("omit"),
        Answer::AsItReads => json!("as_it_reads"),
    }
}

impl Spelled {
    /// Returns the answer it gives at `gap`, `None` where the gap has none so.
    fn at(&self, gap: &Gap) -> Option<Answer> {
        match self {
            Spelled::Answer(answer) => Some(answer.clone()),
            Spelled::Beside { after, anchor } => {
                let own = if *after { &gap.after } else { &gap.before };
                (own.as_ref() == Some(anchor)).then_some(Answer::Both)
            }
        }
    }
}

/// One report of gaps that a call told.
#[derive(Debug, Clone)]
struct Report {
    key: (String, u64),
    session: String,
    draft: Address,
    as_of: u64,
    /// What each name meant: the draft that the merge was landed in, the position of
    /// that landing and the gap's number.
    names: BTreeMap<String, (Address, u64, GapId)>,
}

/// The reports that the shell told, for as long as their sessions stand.
#[derive(Debug, Default)]
pub(super) struct Reports(Mutex<Vec<Report>>);

impl Reports {
    fn told(&self, report: Report) {
        let mut reports = self.0.lock().expect("the reports' lock");
        reports.retain(|r| !(r.key == report.key && r.draft == report.draft && r.as_of == report.as_of && r.names == report.names));
        if reports.len() >= REPORTS {
            reports.remove(0);
        }
        reports.push(report);
    }

    /// Returns what `name` meant in the reports of `draft` at `as_of`, `None` where none
    /// told it or two told it differently.
    fn meant(&self, key: &(String, u64), draft: &Address, as_of: u64, name: &str) -> Option<(Address, u64, GapId)> {
        let reports = self.0.lock().expect("the reports' lock");
        let mut meant = reports.iter().filter(|r| r.key == *key && r.draft == *draft && r.as_of == as_of).filter_map(|r| r.names.get(name));
        let first = meant.next()?.clone();
        meant.all(|other| *other == first).then_some(first)
    }

    /// Has the report of `draft` at `as_of` go by the position `also` too: a report of a
    /// merge has the position it was composed at beside the one its draft was read at.
    pub(super) fn known_by(&self, key: &(String, u64), draft: &Address, as_of: u64, also: u64) {
        let report = {
            let reports = self.0.lock().expect("the reports' lock");
            reports.iter().rev().find(|r| r.key == *key && r.draft == *draft && r.as_of == as_of).cloned()
        };
        if let Some(report) = report.filter(|_| also != as_of) {
            self.told(Report { as_of: also, ..report });
        }
    }

    /// Returns whether a report of `draft` was told at `as_of`.
    fn has(&self, key: &(String, u64), draft: &Address, as_of: u64) -> bool {
        self.0.lock().expect("the reports' lock").iter().any(|r| r.key == *key && r.draft == *draft && r.as_of == as_of)
    }

    /// Returns each other draft than `draft` that a report at `as_of` told of.
    pub(super) fn others(&self, key: &(String, u64), draft: &Address, as_of: u64) -> Vec<Address> {
        let reports = self.0.lock().expect("the reports' lock");
        let mut drafts: Vec<Address> = reports.iter().filter(|r| r.key == *key && r.as_of == as_of && r.draft != *draft).map(|r| r.draft.clone()).collect();
        drafts.dedup();
        drafts
    }

    /// Drops the reports of every session that `gone` names.
    pub(super) fn drop_under(&self, gone: &impl Fn(&str) -> bool) {
        self.0.lock().expect("the reports' lock").retain(|r| !gone(&r.session));
    }
}

/// What each draft was made from, as its metadata said when it was last read: that never
/// changes, so a publication that asks need not read it again.
#[derive(Debug, Default)]
pub(super) struct Sources(Mutex<BTreeMap<(String, String), Address>>);

impl Sources {
    /// Notes what `metadata`, that of `draft` at `board`, says it was made from.
    pub(super) fn note(&self, board: &str, draft: &Address, metadata: &Value) {
        let Some(source) = metadata["source"].as_str().and_then(skep_client::address::parse_address) else { return };
        let mut sources = self.0.lock().expect("the sources' lock");
        if sources.len() >= REPORTS {
            sources.clear();
        }
        sources.insert((board.to_string(), draft.to_string()), source);
    }

    fn of(&self, board: &str, draft: &Address) -> Option<Address> {
        self.0.lock().expect("the sources' lock").get(&(board.to_string(), draft.to_string())).cloned()
    }
}

/// A merge that came into what goes out, with every gap of it settled or none of the
/// publication's.
#[derive(Debug, Clone)]
pub(super) struct Settled {
    /// The merge.
    pub(super) came: Came,
    /// Whether the draft carries the merge as one that it is to publish: a withdrawal, an
    /// undo and a publication end that.
    pub(super) marked: bool,
    /// Each gap that a merger settled: its place, what was chosen and by whom.
    pub(super) placed: BTreeMap<usize, (Placement, ResolvedBy)>,
}

impl Settled {
    /// Returns the merge with its gaps as its record says them.
    pub(super) fn on_record(&self) -> lib::Merged {
        let mut merged = self.came.merged.clone();
        for (ix, (placed, by)) in &self.placed {
            merged.settle(*ix, placed, by);
        }
        merged
    }
}

/// What the gate says of one publication.
pub(super) enum Gate {
    /// Every gap is settled: the merges that came in.
    Settled(Vec<Settled>),
    /// Something is open, or an answer was not taken: the arm and its members.
    Stopped(&'static str, Value),
}

/// The act that asks the gate.
#[derive(Debug, Clone, Copy)]
pub(super) struct Doing<'a> {
    /// The call by which the draft would be published with an answer that its words
    /// hold.
    pub(super) keep: &'a str,
    /// The statement that such a call names, where it names one.
    pub(super) statement: Option<&'a str>,
    /// The draft whose words go out.
    pub(super) draft: &'a Address,
    /// The position its words were read at.
    pub(super) as_of: u64,
    /// The draft's merge marker, where the call read it.
    pub(super) marked: Option<&'a MergeMarker>,
}

/// One merge as the gate reads it.
struct Asked<'c> {
    came: &'c Came,
    reading: Reading<'c>,
    states: Vec<State>,
    open: Vec<Open<'c>>,
}

/// Returns the arguments by which `merge.compose` makes the merge of `side` again.
fn composing(inputs: &lib::Inputs, side: &Side) -> Value {
    let form = match side {
        Side::Member(_) => "alternative",
        Side::Draft { .. } => "draft",
        Side::Fork(_) => "fork",
    };
    let mut with = json!({"doc": inputs.doc.to_string()});
    with[form] = json!(side.address().to_string());
    with
}

/// Returns what a report calls `gap`, one of the `k`-th merge of `asked`: its number
/// alone where no other merge has a gap that the rules left, and else the merge's before
/// it.
fn name_of(asked: &[Asked<'_>], k: usize, gap: &Gap) -> String {
    let left = |one: &&Asked<'_>| one.states.iter().any(|state| *state != State::Rule);
    if asked.iter().filter(left).count() > 1 { format!("{}/{}", k + 1, gap.id.0) } else { gap.id.0.to_string() }
}

impl Shell {
    /// Reads the gaps of each merge that came in.
    fn asked<'c>(&self, session: &SessionEntry, came: &'c [Came], draft: &Address) -> Result<Vec<Asked<'c>>, Unsure> {
        let mut out = Vec::new();
        for came in came {
            let reading = came.reading()?;
            let states = told::states(&session.board, Some(&session.token), came, &reading, Some(draft))?;
            let sorts = |text: &[lib::Ispan]| told::sorts(&session.board, Some(&session.token), came, Some(draft), text);
            let open = came.open(&reading, &sorts)?;
            out.push(Asked { came, reading, states, open });
        }
        Ok(out)
    }

    /// Asks whether every gap that goes out is settled, by the rules, by what stands on
    /// record, by the words or by what the call answers in `given`.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming `resolutions` where an answer names no gap of the report,
    /// one that the rules settled, or a choice that the gap has none of; the reads'
    /// refusals; `gaps_unknown` where a gap cannot be told open or settled.
    pub(super) fn gate(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), doing: Doing<'_>, came: Vec<Came>, given: &Given) -> Result<Gate, Refusal> {
        let asked = self.asked(session, &came, doing.draft).map_err(|unsure| self.gaps_unsure(session, doing.draft, unsure))?;
        let mut placed: Vec<BTreeMap<usize, (Placement, ResolvedBy)>> = Vec::new();
        for one in &asked {
            let settled = one.states.iter().enumerate().filter_map(|(ix, state)| match state {
                State::Settled { placed, by } => Some((ix, (placed.clone(), by.clone().unwrap_or_else(|| self.settler())))),
                State::Rule | State::Open => None,
            });
            placed.push(settled.collect());
        }
        let mut not_taken: Vec<Value> = Vec::new();
        let mut other_report = false;
        for (name, (spelled, as_of)) in &given.choices {
            let meant = self.merges.reports.meant(key, doing.draft, *as_of, name);
            let found = meant.clone().and_then(|(into, at, gap)| {
                let k = asked.iter().position(|one| one.came.into == into && one.came.at == at)?;
                let ix = asked[k].reading.gaps().iter().position(|g| g.id == gap)?;
                Some((k, ix))
            });
            let Some((k, ix)) = found else {
                // A name that no report of the draft gave is no gap's; a report that is
                // not known, or a merge that stands otherwise by now, is another one.
                if meant.is_none() && self.merges.reports.has(key, doing.draft, *as_of) {
                    return Err(Refusal::malformed("resolutions"));
                }
                other_report = true;
                not_taken.push(json!({"gap": name, "why": "other_report"}));
                continue;
            };
            let one = &asked[k];
            let gap = &one.reading.gaps()[ix];
            let answer = spelled.at(gap).filter(|_| one.states[ix] != State::Rule).ok_or_else(|| Refusal::malformed("resolutions"))?;
            if self.changed_since(session, one.came, *as_of)? {
                other_report = true;
                not_taken.push(json!({"gap": name, "why": "changed_since"}));
                continue;
            }
            let faced = |r: lib::Refusal| self.merge_refusal(session, r);
            // Of a chosen part, what goes out is what an answer is held to.
            let part = one.came.reading_of_the_part().map_err(faced)?;
            match part.as_ref().unwrap_or(&one.reading).held(ix, &answer).map_err(faced)? {
                Some(holds) => {
                    placed[k].insert(ix, (holds, self.settler()));
                }
                None if one.reading.offers(ix, &answer).map_err(faced)? => not_taken.push(json!({"gap": name, "why": "not_held"})),
                None => return Err(Refusal::malformed("resolutions")),
            }
        }
        let open: Vec<Vec<Open<'_>>> = asked.iter().zip(&placed).map(|(one, placed)| one.open.iter().filter(|gap| !placed.contains_key(&gap.ix)).cloned().collect()).collect();
        if open.iter().all(Vec::is_empty) && not_taken.is_empty() {
            let carried = |came: &Came| came.stands && came.into == *doing.draft;
            let mark = if came.iter().any(carried) { self.mark_of(session, doing.draft)? } else { None };
            let marked = |came: &Came| carried(came) && mark.as_ref().is_some_and(|mark| mark.at == Some(came.at));
            let settled = came.iter().zip(placed).map(|(came, placed)| Settled { came: came.clone(), marked: marked(came), placed });
            return Ok(Gate::Settled(settled.collect()));
        }
        let mut members = self.told(session, signed, key, doing, &asked, &open).map_err(|r| self.merge_refusal(session, r))?;
        members["not_taken"] = Value::Array(not_taken);
        let arm = if other_report { "other_report" } else { "unsettled_gaps" };
        Ok(Gate::Stopped(arm, members))
    }

    /// Returns what each answer of `given` answers at the gaps of `came`, by the gap's
    /// place, or, where one goes by another report than `doing`'s draft has now, each such
    /// answer and why it was not taken.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming `resolutions` where an answer names no gap of its report,
    /// one that the rules settled, or a choice that the gap has none of; the reads'.
    pub(super) fn answers_at(&self, session: &SessionEntry, key: &(String, u64), doing: Doing<'_>, came: &Came, reading: &Reading<'_>, given: &Given) -> Result<Result<BTreeMap<usize, Answer>, Value>, Refusal> {
        let mut answers = BTreeMap::new();
        let mut not_taken = Vec::new();
        for (name, (spelled, as_of)) in &given.choices {
            let meant = self.merges.reports.meant(key, doing.draft, *as_of, name);
            if meant.is_none() && self.merges.reports.has(key, doing.draft, *as_of) {
                return Err(Refusal::malformed("resolutions"));
            }
            // A gap of another merge, which came with a side or was quoted, is not laid here.
            if meant.as_ref().is_some_and(|(into, _, _)| *into != came.into) {
                not_taken.push(json!({"gap": name, "why": "other_merge"}));
                continue;
            }
            let Some((_, _, gap)) = meant.filter(|(into, at, _)| *into == came.into && *at == came.at) else {
                not_taken.push(json!({"gap": name, "why": "other_report"}));
                continue;
            };
            if self.changed_since(session, came, *as_of)? {
                not_taken.push(json!({"gap": name, "why": "changed_since"}));
                continue;
            }
            let ix = reading.gaps().iter().position(|g| g.id == gap).ok_or_else(|| Refusal::malformed("resolutions"))?;
            let answer = spelled.at(&reading.gaps()[ix]).ok_or_else(|| Refusal::malformed("resolutions"))?;
            if !reading.offers(ix, &answer).map_err(|r| self.merge_refusal(session, r))? {
                return Err(Refusal::malformed("resolutions"));
            }
            answers.insert(ix, answer);
        }
        Ok(if not_taken.is_empty() { Ok(answers) } else { Err(Value::Array(not_taken)) })
    }

    /// Returns each answer of `given` that goes by a report of `came`'s landing: its
    /// name, the gap and the answer, `None` where that gap has no such answer.
    pub(super) fn answers_meant(&self, key: &(String, u64), came: &Came, given: &Given) -> Vec<(String, GapId, Option<Answer>)> {
        let mut out = Vec::new();
        for (name, (spelled, as_of)) in &given.choices {
            let Some((_, _, id)) = self.merges.reports.meant(key, &came.into, *as_of, name) else { continue };
            let answer = came.merged.composed.gaps.iter().find(|gap| gap.id == id).and_then(|gap| spelled.at(gap));
            out.push((name.clone(), id, answer));
        }
        out
    }

    /// Puts into `report` what is told of the open gaps of `came`, a merge that was landed in
    /// `doing`'s draft, and of those of the merges that its private side brings: `unsettled`,
    /// where one is open. Where it cannot be told what the side brings, that is said beside
    /// the merge's own, `gaps_unknown`: the landing stands all the same, and no act publishes
    /// it before it can be told.
    ///
    /// # Errors
    ///
    /// As [`Shell::gate`]'s.
    pub(super) fn tell_unsettled(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), doing: Doing<'_>, came: Came, report: &mut Value) -> Result<(), Refusal> {
        let own = [came.clone()];
        let found = gate::with_brought(&session.board, Some(&session.token), &signed.account, came);
        let told = match &found {
            Ok(came) => self.unsettled(session, signed, key, doing, came)?,
            Err(Unsure::Unread(lib::Refusal::SessionEnded(_))) => return Err(self.died(session)),
            Err(_) => self.unsettled(session, signed, key, doing, &own)?,
        };
        if let Some(unsettled) = told {
            report["unsettled"] = unsettled;
        }
        if let Err(unsure) = found {
            report["gaps_unknown"] = self.gaps_unsure(session, doing.draft, unsure).to_value();
        }
        Ok(())
    }

    /// Returns what is told of the open gaps of `came`, `None` where none is open.
    ///
    /// # Errors
    ///
    /// As [`Shell::gate`]'s.
    pub(super) fn unsettled(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), doing: Doing<'_>, came: &[Came]) -> Result<Option<Value>, Refusal> {
        let asked = self.asked(session, came, doing.draft).map_err(|unsure| self.gaps_unsure(session, doing.draft, unsure))?;
        let open: Vec<Vec<Open<'_>>> = asked.iter().map(|one| one.open.clone()).collect();
        if open.iter().all(Vec::is_empty) {
            // An answer at a gap that the words have settled goes by this report too.
            if !asked.is_empty() {
                self.keep_report(session, key, doing, &asked);
            }
            return Ok(None);
        }
        self.told(session, signed, key, doing, &asked, &open).map(Some).map_err(|r| self.merge_refusal(session, r))
    }

    /// Keeps what the names of the gaps of `asked` mean in a report at `doing`'s
    /// position.
    fn keep_report(&self, session: &SessionEntry, key: &(String, u64), doing: Doing<'_>, asked: &[Asked<'_>]) {
        let mut names = BTreeMap::new();
        for (k, one) in asked.iter().enumerate() {
            for gap in one.reading.gaps() {
                names.insert(name_of(asked, k, gap), (one.came.into.clone(), one.came.at, gap.id));
            }
        }
        self.merges.reports.told(Report { key: key.clone(), session: session.reference.clone(), draft: doing.draft.clone(), as_of: doing.as_of, names });
    }

    /// Tells the open gaps and keeps what their names mean.
    fn told(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), doing: Doing<'_>, asked: &[Asked<'_>], open: &[Vec<Open<'_>>]) -> Result<Value, lib::Refusal> {
        let share = told::share(open.iter().map(Vec::len).sum());
        self.keep_report(session, key, doing, asked);
        let mut gaps: Vec<Value> = Vec::new();
        let (mut take, mut again) = (None, None);
        // The landing that `merge.compose` would go on from in the draft.
        let laid = asked.iter().zip(open).any(|(one, open)| !open.is_empty() && one.came.stands && one.came.into == *doing.draft);
        let mark = if laid { self.mark_of(session, doing.draft).unwrap_or(None) } else { None };
        for (k, (one, open)) in asked.iter().zip(open).enumerate() {
            let name = |gap: &Gap| name_of(asked, k, gap);
            if open.is_empty() {
                continue;
            }
            // The merge is laid again only in the draft that carries it: elsewhere an answer
            // changes no words.
            let carried = one.came.into == *doing.draft && mark.as_ref().is_some_and(|mark| mark.at == Some(one.came.at));
            let told = told::tell(&session.board, Some(&session.token), &signed.own, &signed.account, one.came, &one.reading, open, Some(doing.draft), carried, share, &name)?;
            for told in &told {
                let mut gap = told.to_value(&|told: &Told, answer: &Answer| answer_value(&told.gap, answer));
                if !carried {
                    gap["landed_in"] = json!(one.came.into.to_string());
                }
                gaps.push(gap);
            }
            if carried {
                let inputs = &one.came.merged.inputs;
                take = inputs.sides.first().map(|side| {
                    let mut with = composing(inputs, side);
                    with["into"] = json!(doing.draft.to_string());
                    with["as_of"] = json!(doing.as_of);
                    with["resolutions"] = json!({"$gap": "$answer"});
                    json!({"call": "merge.compose", "with": with})
                });
                // On an older head the merge is not the next version: it is made again,
                // in a draft of its own.
                let newest = self.head_stands(session, &inputs.doc, &inputs.head).unwrap_or(true);
                again = inputs.sides.first().filter(|_| !newest).map(|side| json!({"call": "merge.compose", "with": composing(inputs, side)}));
            }
        }
        let mut keep = json!({"as_of": doing.as_of, "resolutions": {"$gap": "$answer"}});
        match doing.statement {
            Some(statement) => keep["statement"] = json!(statement),
            // A landing names the draft that its merge stands in (PUB-2908).
            None => keep["into"] = json!(doing.draft.to_string()),
        }
        let mut how = Map::new();
        if let Some(again) = again {
            how.insert("again".to_string(), again);
        }
        if let Some(take) = take {
            how.insert("take".to_string(), take);
        }
        how.insert("keep".to_string(), json!({"call": doing.keep, "with": keep}));
        how.insert("write".to_string(), json!({"call": "replace_text", "with": {"doc": doing.draft.to_string()}}));
        Ok(json!({"as_of": doing.as_of, "gaps": gaps, "how": how}))
    }

    /// Returns whether the head or a side of `came` has changed since `as_of`.
    ///
    /// # Errors
    ///
    /// The reads', as `merge.compose` faces them.
    pub(super) fn changed_since(&self, session: &SessionEntry, came: &Came, as_of: u64) -> Result<bool, Refusal> {
        let inputs = &came.merged.inputs;
        // The versions past the head the merge was made on: one made since is a head
        // that the report did not know.
        let mut head = inputs.head.clone();
        while !self.head_stands(session, &inputs.doc, &head)? {
            let Some(next) = super::merge::next_trunk_member(&head) else { break };
            if self.metadata_read(session, &next)?["at"].as_u64().is_some_and(|made| made > as_of) {
                return Ok(true);
            }
            head = next;
        }
        for side in inputs.sides.iter().filter(|side| !matches!(side, Side::Member(_)) && *side.address() != came.into) {
            let changed = self.metadata_read(session, side.address())?["arranged_at"].as_u64();
            if changed.is_some_and(|changed| changed > as_of) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns whom a gap is settled by that is settled through this shell.
    pub(super) fn settler(&self) -> ResolvedBy {
        self.surface().settler()
    }

    /// Faces what stands in the way of telling whether an open gap would go out.
    pub(super) fn gaps_unsure(&self, session: &SessionEntry, draft: &Address, unsure: Unsure) -> Refusal {
        let state = format!("nothing was published now: it cannot be told whether a merge with a gap that nobody settled came into the draft {draft}, and published it would stand so for good");
        let typed = "words that you type are your own: write the text into a new draft and open that one, with `doc` where any of its words stand on a page already (stage from that page, then replace_text), and with `mint` where none does (create_new_document, then insert)";
        let (cause, act) = match unsure {
            Unsure::Unread(lib::Refusal::SessionEnded(_)) => return self.died(session),
            Unsure::Unread(lib::Refusal::Unreadable(doc)) => (format!("the merge that came into it was made of {doc}, and you may not read that"), format!("ask whoever owns {doc} to let you read it, then open the draft again; or {typed}")),
            Unsure::Unread(refusal) => {
                let rebuilding = matches!(&refusal, lib::Refusal::Halt(Halt::Refused(refused)) if refused.code == "feed_rebuilding");
                let act = if rebuilding { "wait until the board has rebuilt its change feed, then call again: nothing of the draft is lost".to_string() } else { format!("call again in a moment: nothing of the draft is lost. Where it stays so, {typed}") };
                (format!("the board's record of what came into it did not read: {refusal}"), act)
            }
            Unsure::Lost(what) => (what, typed.to_string()),
        };
        Refusal::named(Name::GAPS_UNKNOWN, Face { state, cause, act, path: None })
    }

    /// Asks the gate of a publication, `doing` the act: its merges are found in what
    /// `inputs` puts out as `e` read it.
    ///
    /// # Errors
    ///
    /// [`Shell::gate`]'s, and `gaps_unknown` where a merge cannot be looked for.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn publication_gate(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), doing: Doing<'_>, inputs: &skep_client::publication::Inputs, e: &skep_client::publication::Enumeration, chosen: bool, given: &Given) -> Result<Gate, Refusal> {
        let came = self.going_out(session, signed, doing, inputs, e, chosen)?;
        self.gate(session, signed, key, doing, came, given)
    }

    /// Finds the merges that came into what a publication puts out.
    ///
    /// # Errors
    ///
    /// `no_account`; `gaps_unknown`.
    pub(super) fn going_out(&self, session: &SessionEntry, signed: &Signed, doing: Doing<'_>, inputs: &skep_client::publication::Inputs, e: &skep_client::publication::Enumeration, chosen: bool) -> Result<Vec<Came>, Refusal> {
        let kind = merge_kind(&signed.account).ok_or_else(|| Refusal::shell(Name::NO_ACCOUNT, json!({})))?;
        let held = self.merges.held_for(&self.family_key(session), doing.draft);
        let known = held.as_ref().map(|(at, merged)| (doing.draft, *at, merged));
        let source = self.merges.sources.of(&session.board_reference, doing.draft);
        lib::gate::going_out(&signed.publisher(session), &kind, inputs, e, chosen, doing.marked, source.as_ref(), known).map_err(|unsure| self.gaps_unsure(session, doing.draft, unsure))
    }
}

impl Gate {
    /// Returns the refusal that a publication answers where the gate stopped it.
    pub(super) fn refused(arm: &'static str, members: Value) -> Value {
        refused_json(arm, members)
    }
}
