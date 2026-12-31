//! Which merge a landing means (PUB-2908).
//!
//! Tasks that share one session share its compositions, and `merge.land` publishes
//! for good. So a landing by an agent says which merge it means: `into`, the draft that
//! the merge was landed in, and `as_of`, the report that its caller read. The one that
//! stands in that draft goes out, whatever was composed after it, and no other.
//!
//! **A landing that names none** goes on where one merge alone was ever asked for: it
//! can mean no other. Where two were, by whomever, the shell cannot tell which it
//! means, and nothing goes out. That one of them was published since, taken back or
//! refused changes nothing: a landing is sent again where its answer was lost, and
//! would then publish the other. What was asked for is so kept past the session.
//!
//! **A draft that two merges were landed in**, one over the other, does not say by
//! itself which is meant either, so `as_of` does. A report of a landing that another
//! took the place of is told apart from the one that stands.
//!
//! Where a person is present ([`Surface::Editor`](super::Surface)) one page shows one
//! merge, and none of this is asked.

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde_json::Value;
use skep_address::Address;
use skep_client::halt::Face;

use super::Composition;
use crate::refusal::{Name, Refusal};

/// How many merges are kept, the oldest dropped first.
const KEPT: usize = 1024;

/// One merge that was asked for, and what is known of its landing.
#[derive(Debug, Clone)]
struct One {
    key: (String, u64),
    side: Address,
    /// The draft and the position of its landing; nothing where none is known.
    landed: Option<(Address, Option<u64>)>,
    /// The positions of the reports that told of it.
    reports: BTreeSet<u64>,
}

/// The merges that were asked for, for as long as the program runs.
#[derive(Debug, Default)]
pub(super) struct Asked(Mutex<Vec<One>>);

impl Asked {
    fn with<T>(&self, act: impl FnOnce(&mut Vec<One>) -> T) -> T {
        act(&mut self.0.lock().expect("the asked merges' lock"))
    }

    /// Notes that a merge of `side` was asked for, whatever comes of it.
    pub(super) fn for_a_merge(&self, key: &(String, u64), side: &Address) {
        self.with(|all| {
            if !all.iter().any(|one| one.key == *key && one.side == *side) {
                keep(all, One { key: key.clone(), side: side.clone(), landed: None, reports: BTreeSet::new() });
            }
        });
    }

    /// Notes the report `answer` of `composition`, by each position that a call can
    /// name it by.
    pub(super) fn told(&self, key: &(String, u64), composition: &Composition, answer: &Value) {
        let reports = [&answer["as_of"], &answer["unsettled"]["as_of"]].into_iter().filter_map(Value::as_u64);
        let (side, landed) = (composition.form.side(), Some((composition.into.clone(), composition.at)));
        self.with(|all| match all.iter_mut().find(|one| one.key == *key && one.side == *side && one.landed == landed) {
            Some(one) => one.reports.extend(reports),
            None => keep(all, One { key: key.clone(), side: side.clone(), landed, reports: reports.collect() }),
        });
    }

    /// Returns the draft that the report at `as_of` was told of, where it was one
    /// draft's alone.
    pub(super) fn draft_of(&self, key: &(String, u64), as_of: Option<u64>) -> Option<Address> {
        let mut drafts = self.reported(key, as_of?).into_iter().map(|(draft, _)| draft).collect::<BTreeSet<Address>>().into_iter();
        drafts.next().filter(|_| drafts.next().is_none())
    }

    /// Returns each landing that a report at `as_of` told of.
    fn reported(&self, key: &(String, u64), as_of: u64) -> Vec<(Address, Option<u64>)> {
        self.with(|all| all.iter().filter(|one| one.key == *key && one.reports.contains(&as_of)).filter_map(|one| one.landed.clone()).collect())
    }

    /// Holds a landing's call against `composition`, the one it would publish.
    /// `named` says that it gave `into`, and `answers` that it answers gaps, which
    /// name their landing by themselves.
    ///
    /// # Errors
    ///
    /// `which_merge`, nothing sent: where the call could mean another merge, and where
    /// the report it names is of a landing that stands in the draft no more.
    pub(super) fn is_meant(&self, key: &(String, u64), composition: &Composition, named: bool, as_of: Option<u64>, answers: bool) -> Result<(), Refusal> {
        let into = &composition.into;
        let reported = as_of.map(|as_of| self.reported(key, as_of)).unwrap_or_default();
        let (here, elsewhere): (Vec<_>, Vec<_>) = reported.into_iter().partition(|(draft, _)| draft == into);
        if !named && !elsewhere.is_empty() {
            return Err(not_named(None));
        }
        if !here.is_empty() {
            let stands = here.iter().any(|(_, at)| *at == composition.at);
            return if stands { Ok(()) } else { Err(stands_no_more(into)) };
        }
        let (mut sides, mut drafts) = (BTreeSet::new(), BTreeSet::new());
        self.with(|all| {
            for one in all.iter().filter(|one| one.key == *key) {
                let draft = one.landed.as_ref().map(|(draft, _)| draft);
                if !named || draft == Some(into) {
                    sides.insert(one.side.clone());
                    drafts.extend(draft.cloned());
                }
            }
        });
        // An answer at a gap is taken for the landing it was read from alone.
        if (sides.len() > 1 && !(named && answers)) || drafts.len() > 1 {
            return Err(not_named(named.then_some(into)));
        }
        Ok(())
    }
}

fn keep(all: &mut Vec<One>, one: One) {
    if all.len() >= KEPT {
        all.remove(0);
    }
    all.push(one);
}

/// What gets on for whoever has the report no more.
const AGAIN: &str = "Where you do not have that answer any more, compose your merge again (merge.compose) with `into` its draft: it lands nothing twice, and says what stands there";

/// Returns the refusal of a landing that could mean another merge; `draft` is the one
/// it named.
pub(super) fn not_named(draft: Option<&Address>) -> Refusal {
    let (cause, act) = match draft {
        None => (
            "more than one merge was composed through this program, by you or by another task that shares it, and the call does not say which it means".to_string(),
            format!("call again with `into` and `as_of`, both as the answer to your own merge.compose gave them. Name no draft that you did not get from it: that merge is another task's. {AGAIN}"),
        ),
        Some(draft) => (
            format!("more than one merge was landed in the draft {draft}, by you or by another task that shares this program, and the call does not say which it means"),
            format!("call again with `as_of` too, as the answer to your own merge.compose gave it. {AGAIN}"),
        ),
    };
    Refusal::named(Name::WHICH_MERGE, Face { state: "nothing was published: it cannot be told which merge this landing means".to_string(), cause, act, path: None })
}

/// Returns the refusal of a landing whose report is of one that `draft` holds no more.
fn stands_no_more(draft: &Address) -> Refusal {
    Refusal::named(
        Name::WHICH_MERGE,
        Face {
            state: format!("nothing was published: the merge that this landing names stands in the draft {draft} no more"),
            cause: "another landing took its place there since that report, by you or by another task that shares this program".to_string(),
            act: "read the draft. Where what stands there is what you mean to publish, compose that merge again (merge.compose) with `into` the draft, and land it by the `as_of` of that answer; where it is not, compose your own with no `into`, which lands it in a draft of its own".to_string(),
            path: None,
        },
    )
}
