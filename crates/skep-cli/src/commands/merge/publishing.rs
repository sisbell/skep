//! How `skep merge --publish` publishes: once a yes was given to a statement of just that
//! (CLIENT-2978, CLIENT-2970; `skep_client::merge`'s `foresee` and `land_as_agreed`).
//!
//! **First it is looked for.** A run whose answer was lost has published, and nobody knows.
//! So before a statement is said, and before a digest is compared, the merge is looked for
//! among what is public, with a yes on the line and without one: right behind the head that
//! the line names, and at the version that its side went into. Where it is found the run
//! says which version that is, writes its record where that is lacking, and ends 0
//! (SOURCE-CLIENT-1746).
//!
//! **Then all that would refuse it is asked**, the check for secrets among it (PUB-3025).
//! Where anything does, there is no statement and no digest, so nobody says yes to what is
//! then refused.
//!
//! **The statement** says what goes public, who can read it, on which board and under which
//! account, and that it is for good. It is said on stderr on every run that goes on to
//! publish, also where the line carries the yes.
//!
//! **The yes** is the word [`PUBLISH`], typed at a terminal, or `--yes=<digest>`. The digest
//! is of what goes out and of where: the library compares it with the very request that it
//! sends. Off a terminal with neither, the statement is the answer: nothing is published,
//! and the line ends 3. So it takes two runs there.
//!
//! **Where something has changed since** nothing is published. Behind a typed word the merge
//! is composed again, said again and asked again; a digest is that of another statement
//! then. Where another version has landed first, the board takes nothing: a merge stands
//! right behind the version that its statement named, or nowhere (CLIENT-2504). The line
//! that composes on the newer one is given, and leads to a statement of its own.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::board::Board;
use skep_client::halt::Halt;
use skep_client::leak_gate::checked_json;
use skep_client::merge::{compose, foresee, land_as_agreed, resume, Answers, Foreseen, GoesOut, Inputs, Landed, Landing, Merged, Merger, Refusal, ResolvedBy, Side, SupersedeCause, WindowPart};
use skep_client::publication::OriginAnswer;
use skep_client::sheet::render_inert;

use super::super::share::{confirm_by, PUT_FIRST};
use super::super::{data_verbatim, has_terminal, refused, sent, talk, Step, Stop};
use super::gaps::{self, Given, Telling, Typed};
use super::{found_public, head_holds, landed_value, next_version, of_a_change, owed_block, public_already, quoted, refused_landing, report_of, say_landed, side_named, stopped_at_a_side, stopped_at_gaps, version_before, Asked, Went};
use crate::terminal::Terminal;

/// The word that a person types to publish a merge.
const PUBLISH: &str = "publish";

/// How many passages of new words the statement shows, and how many characters of each.
const PASSAGES: usize = 12;
const SHOWN: usize = 400;

/// How many versions back a fork is looked for ([`of_a_fork`]).
const VERSIONS_BACK: usize = 8;

/// A merge that is to be published, with every place of it settled.
pub(super) struct Publication<'p> {
    pub(super) board: &'p Board,
    pub(super) merger: Merger<'p>,
    pub(super) principal: u64,
    pub(super) asked: &'p Asked,
    /// The answers at private passages.
    pub(super) answers: &'p Answers,
    /// The digest that the line gives as its yes.
    pub(super) yes: Option<&'p str>,
    /// What stands behind the merge's own flags in a line that publishes.
    pub(super) rest: String,
    /// The merge at its defaults, and with the choices of the line.
    pub(super) composed: &'p Merged,
    pub(super) merged: &'p Merged,
    pub(super) given: &'p [Given],
    pub(super) by: &'p ResolvedBy,
    pub(super) telling: &'p Telling<'p>,
    pub(super) typed: &'p Typed,
    /// Returns the line of this merge with what is given behind it.
    pub(super) line: &'p dyn Fn(&str) -> String,
    /// Whether something changed since a person's yes, and this is said anew.
    pub(super) again: bool,
}

impl Publication<'_> {
    /// Publishes the merge, or says what that would make public.
    ///
    /// # Errors
    ///
    /// What would refuse the publication ([`Publication::stop`]); a yes that is owed, or that
    /// was given to another statement, exit 3 with nothing published; the decline of the
    /// question; what the landing comes to; and the halt a write stdout refuses comes to.
    pub(super) fn goes(&self) -> Result<Went, Stop> {
        if self.is_public()? {
            return Ok(Went::Done);
        }
        let foreseen = match foresee(self.board, self.merged, self.merger, self.answers, self.asked.journal.as_ref()) {
            // Every word of the merge is public already: there is nothing to do.
            Err(Refusal::HeadHolds { head }) => {
                talk(head_holds(&head, !self.given.is_empty()));
                let mut report = report_of(self.merged);
                report["outcome"] = json!("unchanged");
                data_verbatim(report.to_string().as_bytes())?;
                return Ok(Went::Done);
            }
            foreseen => foreseen.map_err(|refusal| self.stop(refusal))?,
        };
        let statement = self.statement(&foreseen);
        if self.again {
            talk("Since this was said something of it has changed, so nothing was published. As it is now:");
        }
        statement.iter().for_each(talk);
        let digest = &foreseen.digest;
        // A digest on the line was given to one statement, and a person is asked for none
        // once the line gives one.
        let by_the_line = self.yes == Some(digest.as_str());
        if !by_the_line {
            if self.yes.is_some() || !has_terminal() {
                return Err(self.waits(&foreseen, &statement)?);
            }
            confirm_by(&mut Terminal, &mut |line| talk(line), &format!("Type `{PUBLISH}` to publish this merge, for good, or `no` to publish nothing."), PUBLISH, "publication")?;
        }
        let landing = Landing::Shot { merger: self.merger, draft: None, answers: self.answers.clone(), journal: self.asked.journal.clone() };
        let landed = match land_as_agreed(self.board, self.merged, landing, digest) {
            // It is said anew, and at a digest that ends the run: it is another's now.
            Err(Refusal::Restated) => return Ok(Went::Again),
            Err(refusal) if !by_the_line && has_changed(&refusal) => return Ok(Went::Again),
            landed => landed.map_err(|refusal| self.stop(refusal))?,
        };
        say_landed(self.merged, &landed, false, None);
        let mut report = report_of(self.merged);
        report["landed"] = landed_value(self.merged, &landed, None);
        report["board"] = json!(self.board.dialed().to_string());
        report["digest"] = json!(digest);
        report["outcome"] = json!("done");
        data_verbatim(report.to_string().as_bytes())?;
        Ok(Went::Done)
    }

    /// Looks for this merge among what is public, tells it where it stands, and has its
    /// record written; returns whether it does.
    fn is_public(&self) -> Result<bool, Stop> {
        let landing = Landing::Shot { merger: self.merger, draft: None, answers: self.answers.clone(), journal: self.asked.journal.clone() };
        if let Some(landed) = resume(self.board, self.merged, landing).map_err(|refusal| self.stop(refusal))? {
            tells_what_stands(self.merged, &landed)?;
            return Ok(true);
        }
        let Some(found) = found_public(self.board, self.merger.token, self.asked, self.merger.account, self.composed)? else { return Ok(false) };
        let report = public_already(self.board, self.merger, self.asked, found, self.composed, self.given, self.by)?;
        data_verbatim(report.to_string().as_bytes())?;
        Ok(true)
    }

    /// Returns the statement, a line each.
    fn statement(&self, foreseen: &Foreseen) -> Vec<String> {
        let Inputs { doc, head, sides, .. } = &self.merged.inputs;
        let Foreseen { digest, out, gone, supersedes, answers, said } = foreseen;
        let side = sides.first().map_or_else(|| "nothing".to_string(), |side| side_named(side, None));
        let mut lines = vec![format!(
            "This publishes version {} of {doc}, for good, right behind {head}, on the board {}, under the account {} (principal {}). It merges {side} into the page.",
            next_version(self.merged),
            self.board.dialed(),
            self.merger.account,
            self.principal,
        )];
        let count = |of: &dyn Fn(&GoesOut) -> bool| out.iter().filter(|piece| of(piece)).map(|piece| piece.ispan.width).sum::<u64>();
        let (all, new) = (count(&|_| true), count(&|piece| piece.new.is_some()));
        lines.push(format!(
            "  its text: {all} position{}, of which {new} {} private until now and become public; {gone} position{} of {head} {} not in it any more, and stay readable at {head}",
            s_of(all),
            if new == 1 { "was" } else { "were" },
            s_of(*gone),
            if *gone == 1 { "is" } else { "are" },
        ));
        lines.extend(self.new_words(foreseen));
        lines.push(format!("  to read the whole text before you say yes, have it in a private draft of yours: `{}`", (self.line)(&format!(" --new{}", self.chosen()))));
        lines.extend(answers.iter().map(foretold));
        lines.extend(supersedes.iter().map(|other| format!("  it marks {other} as superseded by this version, for good")));
        lines.push(super::for_good("what this run publishes"));
        lines.extend(said.told());
        lines.push(format!("the digest of this statement: {digest}. Where anything that would go public changes, or the place that it would stand at, so does the digest, and a yes to this one is refused. What is written elsewhere on the board does not change it"));
        lines
    }

    /// Returns the words that become public, as far as a statement shows them. Where a line
    /// of the owner's lets a value among them pass, none is: that value is a secret still,
    /// and what is said here reaches logs (SP-15).
    fn new_words(&self, Foreseen { out, said, .. }: &Foreseen) -> Vec<String> {
        let new: Vec<(&Address, &Vec<Vec<u8>>)> = out.iter().filter_map(|piece| Some((&piece.ispan.origin, piece.new.as_ref()?))).collect();
        if new.is_empty() {
            return Vec::new();
        }
        if !said.let_pass.is_empty() {
            return vec!["  the words that become public are not shown here, since a value among them looks like a secret and is let pass by a line of the owner's".to_string()];
        }
        let mut lines: Vec<String> = new.iter().take(PASSAGES).map(|(origin, words)| format!("  becomes public, from {origin}: {}", passage(words))).collect();
        if new.len() > PASSAGES {
            lines.push(format!("  and {} more passage{}", new.len() - PASSAGES, s_of((new.len() - PASSAGES) as u64)));
        }
        lines
    }

    /// Returns the choices of this line with the report that they were read from.
    fn chosen(&self) -> String {
        if self.given.is_empty() { String::new() } else { format!(" --as-of {}{}", self.merged.as_of, self.typed.choices()) }
    }

    /// Prints the statement as the answer of a run that has no yes to it, and returns how
    /// that ends.
    fn waits(&self, foreseen: &Foreseen, statement: &[String]) -> Result<Stop, Stop> {
        let restated = self.yes.is_some();
        let digest = &foreseen.digest;
        let mut report = report_of(self.merged);
        report["outcome"] = json!(if restated { "restated" } else { "refused" });
        report["board"] = json!(self.board.dialed().to_string());
        report["account"] = json!(self.merger.account);
        report["principal"] = json!(self.principal);
        report["supersedes"] = foreseen.supersedes.iter().map(ToString::to_string).collect();
        report["checked"] = checked_json(&foreseen.said);
        report["statement"] = json!(statement);
        report["digest"] = json!(digest);
        report["next"] = Value::Null;
        data_verbatim(report.to_string().as_bytes())?;
        let said = if restated {
            format!("nothing was published: the digest of `--yes` is that of another statement, so something of it has changed since, or it was given to something else. It is as is said above. The yes to exactly that is `--yes={digest}`, on the same line. {PUT_FIRST}")
        } else {
            format!("nothing was published: this makes the merge public for good, so it waits for a yes to what is said above. {PUT_FIRST} At a terminal, answer the question with the word `{PUBLISH}`; elsewhere, give `--yes={digest}`, on the same line.")
        };
        Ok(Stop::Ended { said, code: 3 })
    }

    /// Returns how a run ends that `refusal` stopped, in this command's own words.
    fn stop(&self, refusal: Refusal) -> Stop {
        let head = &self.merged.inputs.head;
        // The run that finds the version names the head that this merge was composed on:
        // the newest is the version itself by then.
        if matches!(refusal, Refusal::Halt(_) | Refusal::SessionEnded(_)) && !sent().is_nothing() {
            let doc = &self.merged.inputs.doc;
            let line = self.merged.inputs.sides.first().map(|side| self.typed.line(doc, side, Some(head), &format!("{}{}", self.rest, self.chosen())));
            talk(format!("where this merge was published before the stop, run this again with --head {head}: it finds the version and writes its record, publishing nothing twice{}", line.map(|line| format!("\n  {line}")).unwrap_or_default()));
        }
        match refusal {
            Refusal::HeadMoved { doc, head: newest } => self.behind(&doc, &newest),
            Refusal::SupersedeRefused { cause: SupersedeCause::HeadMoved { head: Some(newest) }, .. } => self.behind(&self.merged.inputs.doc, &newest),
            // The board was never asked, and the parts' words are this command's to
            // say (SP-10).
            Refusal::WindowPartsOwed { parts, misfits, given } => Stop::Ended { said: owed_block(self.merged, &parts, &misfits, &given), code: 3 },
            // A side of this merge brings a gap of its own.
            Refusal::UnsettledGaps { brought, .. } if !brought.is_empty() => stopped_at_a_side(self.telling, self.merged, &brought, self.typed).unwrap_or_else(|stop| stop),
            Refusal::UnsettledGaps { own, .. } => {
                let open: Vec<usize> = self.merged.record.gaps.iter().enumerate().filter(|(_, gap)| own.contains(&gap.id)).map(|(ix, _)| ix).collect();
                stopped_at_gaps(self.telling, self.composed, self.merged, None, false, &self.rest, &open, self.line).unwrap_or_else(|stop| stop)
            }
            Refusal::OfAChange(_) => of_a_change(refusal, self.answers),
            other => refused_landing(other, Step::Publish, !self.given.is_empty()),
        }
    }

    /// Returns the stop of a merge that another version came before: which one, and the line
    /// that composes on it. A choice goes by a gap's number in the report of one head, so
    /// that line gives none where this one did.
    fn behind(&self, doc: &Address, newest: &Address) -> Stop {
        let retries = self.merged.inputs.options.retries + 1;
        let side = self.merged.inputs.sides.first();
        let rest = if self.given.is_empty() { self.rest.as_str() } else { "" };
        let line = side.map(|side| self.typed.line(doc, side, Some(newest), &format!(" --retries {retries}{rest}"))).unwrap_or_default();
        let then = if self.given.is_empty() {
            "This composes the merge on that one, and says anew what it would publish"
        } else {
            "This composes the merge on that one and publishes nothing: read the gaps that it reports, since a gap's number names a gap of the report that it was read from, and give your choices by those"
        };
        let why = format!("nothing was published: {newest} was published first, and a merge is published right behind the version that it was composed on, {}, or not at all. {then}:\n  {line}", self.merged.inputs.head);
        // Where the board said it, it is the board's refusal.
        let code = if sent().board_said("head_moved") || sent().board_said("supersede_refused") { "head_moved" } else { return gaps::stopped(vec![why]) };
        match refused(Refusal::HeadMoved { doc: doc.clone(), head: newest.clone() }, Step::Publish) {
            Stop::Halt(Halt::Refused(verdict)) => Stop::Halt(Halt::Refused(skep_client::halt::Refused { code: code.to_string(), detail: Some(why), ..verdict })),
            stop => stop,
        }
    }
}

/// Tells a merge that was public before this run.
///
/// # Errors
///
/// The halt that a write stdout refuses comes to.
pub(super) fn tells_what_stands(merged: &Merged, landed: &Landed) -> Result<(), Halt> {
    say_landed(merged, landed, true, None);
    let mut report = report_of(merged);
    report["landed"] = landed_value(merged, landed, None);
    report["outcome"] = json!("unchanged");
    data_verbatim(report.to_string().as_bytes())
}

/// Finds the version that the merge of a fork, `composed` on a head, was published as before
/// that head, and has its record written: no row of the board says into which version a fork
/// went. So the merge is composed again on each version before, up to [`VERSIONS_BACK`] and
/// not past the one that the fork was made of, and looked for right behind that one. `None`
/// for any other side, and where none is found: a fork that was changed since is another
/// merge, and one with a choice made by hand is found by the line that names its head.
///
/// # Errors
///
/// The reads': one that got no answer is none that found nothing.
pub(super) fn of_a_fork(board: &Board, merger: Merger<'_>, journal: Option<&Address>, answers: &Answers, composed: &Merged) -> Result<Option<(Merged, Landed)>, Refusal> {
    let Some(Side::Fork(_)) = composed.inputs.sides.first() else { return Ok(None) };
    let unread = |refusal: &Refusal| matches!(refusal, Refusal::Halt(_) | Refusal::SessionEnded(_) | Refusal::HistoryBusy);
    let mut head = composed.inputs.head.clone();
    for _ in 0..VERSIONS_BACK {
        if head == composed.key.base {
            break;
        }
        let Some(before) = version_before(&head).and_then(|before| skep_client::address::parse_address(&before)) else { break };
        head = before;
        let inputs = Inputs { head: head.clone(), ..composed.inputs.clone() };
        let merged = match compose(board, Some(merger.token), &inputs) {
            Ok(merged) => merged,
            Err(refusal) if unread(&refusal) => return Err(refusal),
            Err(_) => continue,
        };
        let landing = Landing::Shot { merger, draft: None, answers: answers.clone(), journal: journal.cloned() };
        match resume(board, &merged, landing) {
            Ok(Some(landed)) => return Ok(Some((merged, landed))),
            Err(refusal) if unread(&refusal) => return Err(refusal),
            Ok(None) | Err(_) => {}
        }
    }
    Ok(None)
}

/// Returns whether `refusal` says that something of the merge is another than when it was
/// composed, so that it can be composed and said again.
fn has_changed(refusal: &Refusal) -> bool {
    match refusal {
        Refusal::HeadMoved { .. } | Refusal::SideMoved { .. } | Refusal::AlreadyPublished { .. } | Refusal::SupersedeRefused { cause: SupersedeCause::HeadMoved { .. }, .. } => true,
        Refusal::WindowPartsOwed { parts, .. } => parts.iter().any(|part| part.named_since),
        Refusal::Halt(Halt::Refused(refused)) => refused.code == "kept_place_moved",
        _ => false,
    }
}

/// Returns the plural's `s` where `n` is not one.
fn s_of(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Returns `words`, a value for each position, as one line that a terminal shows as it is.
///
/// A position of a text is one byte of it, so a letter that takes several is put together
/// here again; what is no text is counted, a picture say.
fn passage(words: &[Vec<u8>]) -> String {
    let (mut text, mut things) = (Vec::new(), 0);
    for word in words.iter().take(SHOWN) {
        match word.as_slice() {
            [byte] => text.push(*byte),
            _ => things += 1,
        }
    }
    // A letter that the cut went through is left to what is not shown.
    if words.len() > SHOWN {
        if let Err(end) = std::str::from_utf8(&text) {
            if end.error_len().is_none() {
                text.truncate(end.valid_up_to());
            }
        }
    }
    let left = words.len() - text.len() - things;
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<String> = text.trim_end_matches('\n').split('\n').map(render_inert).collect();
    let mut shown = format!("“{}”", lines.join(" ⏎ "));
    if left > 0 {
        shown.push_str(&format!(" and {left} more position{}", s_of(left as u64)));
    }
    if things > 0 {
        shown.push_str(&format!(" with {things} position{} that {} no text", s_of(things as u64), if things == 1 { "is" } else { "are" }));
    }
    shown
}

/// Returns what the answer at a private passage makes of it in the version.
fn foretold(part: &WindowPart) -> String {
    let words = quoted(part.words.as_deref(), "a passage you cannot read");
    match part.answer {
        Some(OriginAnswer::Counterpart) => format!("  shown from {}, where they are public already: {words}", part.version.as_ref().map(ToString::to_string).unwrap_or_default()),
        Some(OriginAnswer::Drop) => format!("  left out of it: {words}, whose words stay in {}", part.origin),
        Some(OriginAnswer::KeepPrivate) => format!("  kept private: {words}. Everybody sees a placeholder there, for good: that a passage of {} stands there, whose it is and how long", part.origin),
        Some(OriginAnswer::PublishFirst) | None => format!("  answered: {words}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passage is shown in its own letters, those that take several positions too, one
    /// that the cut goes through left out whole; what would move a terminal is spelled, and
    /// what is no text is counted.
    #[test]
    fn a_passage_is_shown_in_its_own_letters() {
        let bytes = |text: &str| text.bytes().map(|byte| vec![byte]).collect::<Vec<_>>();
        assert_eq!(passage(&bytes("é漢字 “so”\ntwo\n")), "“é漢字 “so” ⏎ two”");
        assert_eq!(passage(&bytes("\u{1b}[2J\u{202e}x")), "“<U+001B>[2J<U+202E>x”");
        let long = format!("{}漢字", "x".repeat(SHOWN - 1));
        assert_eq!(passage(&bytes(&long)), format!("“{}” and 6 more positions", "x".repeat(SHOWN - 1)));
        assert_eq!(passage(&[bytes("a"), vec![b"a picture".to_vec()], bytes("b")].concat()), "“ab” with 1 position that is no text");
    }
}
