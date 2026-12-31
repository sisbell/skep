//! What `skep merge` says of a gap that nobody has settled, and how it takes an answer
//! (CLIENT-2470, CLIENT-2471, CHANGE-SETS-1136; `skep_client::merge`'s `told`).
//!
//! **Nothing is published with a gap open.** A `--publish` that would is stopped with
//! nothing sent and ends 3 (SOURCE-CLIENT-1273), and every open gap is told: what stood
//! there, what each side has, whose side that is, how the place reads merged, and beside
//! each choice how it would read. So is a run that lands the merge in a draft, or that
//! only composes it.
//!
//! **An answer names the report it was read from.** `--resolve` goes by a gap's number,
//! and `--as-of` by the position of the report that gave it. A landing without the
//! position, or one whose head or side has changed since, takes no answer: nothing is
//! sent, and what stands is told anew. A run that lands nothing needs none.
//!
//! **Each line to be typed is whole**: the board, the key store, the principal, the
//! record's kind and the switches of this run stand in it, so it does the same in
//! another folder and in a new terminal.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::board::{Board, Token};
use skep_client::leak_gate::OwnSecrets;
use skep_client::merge::gate::{Came, Open};
use skep_client::merge::settle::{Answer, Reading};
use skep_client::merge::told::{self, kind_in_words, Shown, Told};
use skep_client::merge::{Replaced, Choice, Gap, GapId, GapKind, Merged, Refusal, Resolution, ResolvedBy, Role, Side, SideAt, SideIx, SideState};
use skep_client::sheet::{render_inert, shell_word};

use super::super::{talk, Stop};
use crate::args::CommandLine;

/// The characters of one stretch that was put aside.
const ASIDE: u64 = 400;

/// One `--resolve`, as the line gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Given {
    /// A choice of the composition's.
    Choice(Resolution),
    /// `as_it_reads`: what stands there now.
    AsItReads(GapId),
}

impl Given {
    pub(super) fn gap(&self) -> GapId {
        match self {
            Given::Choice(resolution) => resolution.gap,
            Given::AsItReads(gap) => *gap,
        }
    }

    /// Returns the answer it is at `gap`, `None` for a move to another place.
    pub(super) fn answer(&self, gap: &Gap) -> Option<Answer> {
        Some(match self {
            Given::AsItReads(_) => Answer::AsItReads,
            Given::Choice(resolution) => match &resolution.choice {
                Choice::Order(sides) => match sides.as_slice() {
                    [side] => Answer::Keep(*side),
                    _ => Answer::Order(sides.clone()),
                },
                Choice::KeepOnly(side) | Choice::Whole(side) => Answer::Keep(*side),
                Choice::KeepBoth => Answer::Both,
                Choice::Omit => Answer::Omit,
                Choice::After(anchor) if gap.after.as_ref() == Some(anchor) => Answer::Both,
                Choice::Before(anchor) if gap.before.as_ref() == Some(anchor) => Answer::Both,
                Choice::After(_) | Choice::Before(_) => return None,
            },
        })
    }

    /// Returns whether it moves the gap's words to another place.
    pub(super) fn moves(&self, gap: &Gap) -> bool {
        self.answer(gap).is_none()
    }

    /// Returns the choices that the composition is given for it at `gap`.
    pub(super) fn choice(&self, gap: &Gap, by: &ResolvedBy) -> Resolution {
        let choice = match (self.answer(gap), self) {
            // What a composition from the head reads is what it composed.
            (Some(Answer::AsItReads), _) => Answer::Both.choice(gap),
            (Some(answer), _) => answer.choice(gap),
            (None, Given::Choice(resolution)) => Some(resolution.choice.clone()),
            (None, Given::AsItReads(_)) => None,
        };
        Resolution { gap: gap.id, choice: choice.unwrap_or(Choice::KeepBoth), by: by.clone() }
    }
}

/// Returns the answers of `given` by the place of each gap among `gaps`, and the number
/// of each that names none of them, one that the rules settled, or a move.
pub(super) fn answers(gaps: &[Gap], given: &[Given]) -> (BTreeMap<usize, Answer>, Vec<GapId>) {
    let (mut answers, mut not_taken) = (BTreeMap::new(), Vec::new());
    for one in given {
        let at = gaps.iter().position(|gap| gap.id == one.gap() && !gap.settled);
        match at.and_then(|ix| Some((ix, one.answer(&gaps[ix])?))) {
            Some((ix, answer)) => {
                answers.insert(ix, answer);
            }
            None => not_taken.push(one.gap()),
        }
    }
    (answers, not_taken)
}

/// Returns whether an answer read from the report at `as_of` can be one to `merged`: its
/// head stood by then, and no side changed since.
pub(super) fn same_report(merged: &Merged, as_of: u64) -> bool {
    let unchanged = merged.record.sides.iter().all(|side| match side {
        SideAt::Draft { arranged: SideState::At(at), .. } | SideAt::Fork { arranged: SideState::At(at), .. } => *at <= as_of,
        SideAt::Draft { .. } | SideAt::Fork { .. } | SideAt::Member { .. } => true,
    });
    unchanged && merged.head_minted_by(as_of) && as_of <= merged.as_of
}

/// What the lines that this run prints to be typed carry of its own.
pub(super) struct Typed {
    /// The flags that a new terminal in another folder does not know: the board, the key
    /// store, the key and the principal.
    known: String,
    /// The record's kind and journal.
    record: String,
    /// The switches the merge is composed by.
    switches: String,
    /// The choices at gaps, as the line gives them.
    choices: String,
}

impl Typed {
    /// Reads them off this run's own line and what it settled on.
    pub(super) fn of(c: &CommandLine, known: String, kind: &Address) -> Typed {
        let journal = c.value("--journal").map(|journal| format!(" --journal {}", shell_word(journal))).unwrap_or_default();
        let switches: Vec<String> = ["--no-dedup", "--retype"].into_iter().filter(|switch| c.switch(switch)).map(|switch| format!(" {switch}")).collect();
        let choices = c.values("--resolve").iter().map(|choice| format!(" --resolve {}", shell_word(choice))).collect();
        Typed { known, record: format!("--kind {kind}{journal}"), switches: switches.concat(), choices }
    }

    /// Returns the choices that this run's own line gives, as another line gives them.
    pub(super) fn choices(&self) -> &str {
        &self.choices
    }

    /// Returns the line that takes the landing in `draft` back.
    fn undo(&self, draft: &Address) -> String {
        format!("skep merge {} {} --undo {draft}", self.known, self.record)
    }

    /// Returns the line that leads to `draft` as it stood at the position `at`: with no
    /// word of up to where the draft was seen it writes nothing, and says how to look and
    /// what to type then (CLIENT-2642).
    fn restore(&self, draft: &Address, at: u64) -> String {
        format!("skep restore {draft} --at {at} {}", self.known)
    }

    /// Returns the line that merges `side` into `doc`, with `rest` behind it.
    pub(super) fn line(&self, doc: &Address, side: &Side, head: Option<&Address>, rest: &str) -> String {
        let side = match side {
            Side::Member(at) => format!("--alternative {at}"),
            Side::Draft { at, .. } => format!("--draft {at}"),
            Side::Fork(at) => format!("--fork {at}"),
        };
        let head = head.map(|head| format!(" --head {head}")).unwrap_or_default();
        format!("skep merge {} {} --doc {doc} {side}{head}{}{rest}", self.known, self.record, self.switches)
    }
}

/// What tells the gaps of one run.
pub(super) struct Telling<'a> {
    pub(super) board: &'a Board,
    pub(super) token: &'a Token,
    pub(super) own: &'a OwnSecrets,
    pub(super) account: &'a str,
}

impl Telling<'_> {
    /// Tells the gaps `open` of `came`, read in `text`.
    ///
    /// # Errors
    ///
    /// The reads' of the words.
    pub(super) fn tell(&self, came: &Came, reading: &Reading<'_>, open: &[Open<'_>], draft: Option<&Address>, share: usize) -> Result<Vec<Told>, Refusal> {
        told::tell(self.board, Some(self.token), self.own, self.account, came, reading, open, draft, true, share, &|gap| gap.id.0.to_string())
    }
}

impl Telling<'_> {
    /// Reads the words of `stretches`, what a landing of `merged` takes out of `draft`.
    ///
    /// # Errors
    ///
    /// The reads' of the words.
    pub(super) fn stretches(&self, merged: &Merged, draft: &Address, stretches: &[Replaced]) -> Result<Vec<Shown>, Refusal> {
        let came = Came::landed(merged.clone(), draft.clone(), merged.as_of);
        told::stretches(self.board, Some(self.token), self.own, &came, draft, stretches, ASIDE)
    }
}

/// Says the words that a landing took out of `draft`: until when the undo puts them back,
/// and how they come back after that.
pub(super) fn say_aside(draft: &Address, as_of: u64, stretches: &[Replaced], aside: &[Shown], typed: &Typed) {
    if aside.is_empty() {
        return;
    }
    talk(format!("{} of {draft} was put aside. Until something else is written in it, this puts the draft back as it stood:\n  {}", if aside.len() == 1 { "a stretch".to_string() } else { format!("{} stretches", aside.len()) }, typed.undo(draft)));
    talk(format!("after that a restore does, which takes back what was written since as well. This writes nothing yet: it says how to see what that is, and gives the line that puts the draft back once you have:\n  {}", typed.restore(draft, as_of)));
    for (stretch, words) in stretches.iter().zip(aside) {
        talk(format!("  put aside, {} position{} from {}: {}", stretch.width, if stretch.width == 1 { "" } else { "s" }, stretch.ordinal, on_one_line(words)));
    }
}

/// Returns the words that a landing put aside as the report carries them.
pub(super) fn aside_value(stretches: &[Replaced], aside: &[Shown]) -> Value {
    stretches.iter().zip(aside).map(|(stretch, words)| json!({"ordinal": stretch.ordinal, "width": stretch.width, "reads": words.to_value()})).collect()
}

/// Says the lines that settle every gap of `told` one way ([`ways`]), and where words of
/// the merger's own go. `in_draft` says that the lines land in a draft, and `idle` that
/// the merge by side 0's everywhere is the page as it is.
pub(super) fn say_ways(told: &[Told], line: &dyn Fn(&str) -> String, as_of: u64, rest: &str, in_draft: bool, idle: bool) {
    if rest.starts_with(" --publish") {
        talk("a line that publishes says first what goes public, and waits for your yes to that");
    }
    talk(format!("to {}, type one of these, or give each gap its own choice in one line (--resolve once for each):", if in_draft { "settle them in the draft" } else { "publish the merge" }));
    if idle {
        talk("  side 0's everywhere: that is the page as it is, so there is nothing to publish and nothing to type".to_string());
    }
    for way in ways(told, line, as_of, rest).into_iter().skip(usize::from(idle)) {
        talk(way);
    }
    if in_draft {
        talk("words of your own go there with the tools of skep-mcp: write them in the draft (replace_text), then merge_compose with the draft as `into`".to_string());
    } else {
        talk(format!("words of your own go there with the tools of skep-mcp, in a draft that this makes of the merge:\n  {}", line(" --new")));
    }
}

/// Returns `answer` as `--resolve` takes it at `gap`.
fn spelled(gap: &Gap, answer: &Answer) -> String {
    let order = |sides: &[SideIx]| sides.iter().map(|side| side.0.to_string()).collect::<Vec<_>>().join(",");
    let choice = match answer {
        Answer::Keep(side) if gap.kind == GapKind::Moves => format!("order:{}", side.0),
        Answer::Keep(side) => format!("keep:{}", side.0),
        Answer::Order(sides) => format!("order:{}", order(sides)),
        Answer::Both => "both".to_string(),
        Answer::Omit => "omit".to_string(),
        Answer::AsItReads => "as_it_reads".to_string(),
    };
    format!("{}={choice}", gap.id.0)
}

/// Returns the open gaps as the report carries them.
pub(super) fn unsettled_value(as_of: u64, told: &[Told]) -> Value {
    json!({
        "as_of": as_of,
        "gaps": told.iter().map(|one| one.to_value(&|told: &Told, answer: &Answer| json!(spelled(&told.gap, answer)))).collect::<Vec<_>>(),
    })
}

/// Returns a text of a gap on one line, each line of it kept apart by `⏎`.
fn on_one_line(shown: &Shown) -> String {
    let text = shown.text.trim_end_matches('\n');
    if text.is_empty() {
        return if shown.text.is_empty() { "(nothing)".to_string() } else { "(an empty line)".to_string() };
    }
    let lines: Vec<String> = text.split('\n').map(render_inert).collect();
    let mut out = lines.join(" ⏎ ");
    if let Some((doc, from, width)) = &shown.whole {
        out.push_str(&format!("  [cut: {} characters are left out{}; the whole of it is {width} positions of {doc} from position {from}, which `retrieve_v` of the tools reads]", shown.left_out, if shown.goes_on { ", and its lines go on" } else { "" }));
    } else if shown.left_out > 0 {
        out.push_str(&format!("  [cut: {} characters are left out; the sides above have them]", shown.left_out));
    }
    out
}

/// Says the open gaps: each with its place, its two sides and what each choice makes of
/// it.
pub(super) fn say(told: &[Told], intro: &str) {
    talk(format!("{} place{} a choice: {intro}", told.len(), if told.len() == 1 { " needs" } else { "s need" }));
    for one in told {
        for line in lines(one) {
            talk(line);
        }
    }
}

/// Returns the lines that tell one gap.
fn lines(told: &Told) -> Vec<String> {
    let place = match (&told.ends, &told.doc) {
        (Some((first, last)), Some(doc)) => format!("{} positions of {doc} from position {}, {first} to {last}", told.lines.1, told.lines.0),
        (Some((first, last)), None) => format!("{} positions of the merged text from position {}, {first} to {last}", told.lines.1, told.lines.0),
        (None, _) => "at the end of the text".to_string(),
    };
    let mut out = vec![format!("gap {}: {}", told.name, kind_in_words(&told.gap)), format!("  where: {place}")];
    if !told.before.text.is_empty() {
        out.push(format!("  the line before it: {}", on_one_line(&told.before)));
    }
    if !told.after.text.is_empty() {
        out.push(format!("  the line behind it: {}", on_one_line(&told.after)));
    }
    out.push(format!("  before either side changed it: {}", on_one_line(&told.stood)));
    for side in &told.sides {
        let role = match side.role {
            Role::Head => "the version",
            Role::Alternative => "the alternative",
            Role::Draft => "the draft",
            Role::Fork => "the fork",
        };
        let whose = if side.yours { "your own".to_string() } else { format!("of {}", side.account) };
        let took = if side.took_out { ", which took words out there" } else { "" };
        out.push(format!("  side {}, {role} {}, {whose}{took}: {}", side.side, side.at, on_one_line(&side.reads)));
    }
    if told.alike {
        out.push("  both sides read the same there".to_string());
    }
    for (from, width) in &told.again_at {
        out.push(format!("  it is open once more, {width} positions from position {from}: a choice is laid at each place"));
    }
    out.push(format!("  it reads now, merged: {}", on_one_line(&told.now)));
    for (answer, reads) in &told.choices {
        out.push(format!("  --resolve {} makes it: {}", spelled(&told.gap, answer), on_one_line(reads)));
    }
    out
}

/// Returns the lines that settle every gap of `told` one way, to be typed as they stand:
/// `rest` is what stands behind the merge's own flags.
fn ways(told: &[Told], line: &dyn Fn(&str) -> String, as_of: u64, rest: &str) -> Vec<String> {
    let every = |answer: &dyn Fn(&Told) -> Option<Answer>| -> Option<String> {
        let answers: Option<Vec<String>> = told.iter().map(|one| Some(format!(" --resolve {}", spelled(&one.gap, &answer(one)?)))).collect();
        Some(line(&format!("{rest} --as-of {as_of}{}", answers?.concat())))
    };
    let kept = |side: u8| {
        move |one: &Told| {
            let own = Answer::Keep(SideIx(side));
            // A side that has nothing there is taken by leaving the place empty.
            let read = &one.sides.iter().find(|s| s.side == side)?.reads.text;
            one.choices.iter().find(|(answer, _)| *answer == own).or_else(|| one.choices.iter().find(|(_, reads)| reads.text == *read)).map(|(answer, _)| answer.clone())
        }
    };
    let both = |one: &Told| one.choices.iter().find(|(answer, _)| *answer == Answer::Both || one.gap.kind == GapKind::Moves).map(|(answer, _)| answer.clone());
    let mut out: Vec<String> = Vec::new();
    for (what, way) in [("side 0's everywhere", every(&kept(0))), ("side 1's everywhere", every(&kept(1))), ("everything as it reads now, merged", every(&both))] {
        if let Some(way) = way {
            out.push(format!("  {what}:\n    {way}"));
        }
    }
    out
}

/// Returns the stop of a run that published nothing, or landed nothing, for a gap or an
/// answer: exit 3, the client's own refusal.
pub(super) fn stopped(said: Vec<String>) -> Stop {
    Stop::Ended { said: said.join("\n"), code: 3 }
}
