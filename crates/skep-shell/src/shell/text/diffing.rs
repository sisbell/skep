//! `text.diff`: what changed in a draft, told by identity (skep #1091).
//!
//! The call is `text.diff(session, {doc, since, stat?, hunk?})`, the `text`
//! family's fifth, or with `ispans` in the place of `doc`, an arrangement given
//! as its I-spans, a change the caller holds and no document arranges. This
//! module reads its members; the comparison is
//! [`skep_client::text::compare`]'s, which the `skep` command makes by too. It
//! writes nothing, so it asks no write door: a bare session and a second window
//! make it, and a published `doc` is read as any document is.

use serde_json::{json, Value};
use skep_client::address::is_address_text;
use skep_client::board::whole_image;
use skep_client::text::compare::{self as lib, NowSide};
use skep_client::text::rows::Bounds;

use super::super::optional;
use super::{Answer, Calls, Over};
use crate::refusal::Refusal;

/// The mapping a diff applies to its two images before it plans them.
pub(super) type Mapping<'m> = lib::Mapping<'m, Refusal>;

/// What the call is asked: the two sides, and how much of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Asked<'a>(lib::Asked<'a>);

impl<'a> Asked<'a> {
    /// Reads `text.diff`'s members off `args`, each in its form.
    ///
    /// The *now* side is `doc`, a draft, or `ispans`, an arrangement as its
    /// I-spans in order, each `{i_start, width}` as an `image` answers one
    /// — one of the two. `stat` absent is false and `hunk` absent the
    /// first, a `null` read as absent.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming the first member not of its form, in this
    /// order: `ispans` where it is present and no list of I-spans — each an
    /// `i_start`, an address in its one spelling, and a `width`, a decimal
    /// string of at least one, the positions together within the range an
    /// image holds — or is given beside `doc`; `doc or ispans` where
    /// neither is given, `doc` where it is no address in its one spelling;
    /// then `since` where it is no address in its one spelling; `stat`
    /// where it is present and no boolean; `hunk` where it is present and
    /// no whole number from 1.
    pub(super) fn read(args: &'a Value) -> Result<Asked<'a>, Refusal> {
        let address = |member: &str| args[member].as_str().filter(|address| is_address_text(address)).ok_or_else(|| Refusal::malformed(member));
        let ispans = optional(args, "ispans", |ispans| {
            let listed = ispans.as_array()?;
            let spelled = listed.iter().all(|ispan| ispan["i_start"].as_str().is_some_and(is_address_text));
            // The image drops an ispan of no width, so one stands for each
            // listed only where every width is at least one.
            whole_image(&json!({"resp": "ispans", "ispans": ispans})).filter(|image| spelled && image.ispans().len() == listed.len())
        })?;
        let now = match (ispans, args["doc"].is_null()) {
            (Some(_), false) => return Err(Refusal::malformed("ispans")),
            (Some(image), true) => NowSide::Ispans(image),
            (None, true) => return Err(Refusal::malformed("doc or ispans")),
            (None, false) => NowSide::Doc(address("doc")?),
        };
        let since = address("since")?;
        let stat = optional(args, "stat", Value::as_bool)?.unwrap_or(false);
        let hunk = optional(args, "hunk", |hunk| hunk.as_u64().filter(|hunk| *hunk >= 1))?.unwrap_or(1);
        Ok(Asked(lib::Asked { now, since, stat, hunk }))
    }
}

/// Makes the diff `asked` through `calls`, its two images mapped by `map` and
/// its rows held to a call's bounds.
///
/// # Errors
///
/// [`lib::diff`]'s.
pub(super) fn diff(calls: &impl Calls, asked: &Asked<'_>, map: &Mapping<'_>) -> Result<Answer, Refusal> {
    lib::diff(&Over(calls), &asked.0, map, Bounds::CALL)
}

#[cfg(test)]
mod tests;
