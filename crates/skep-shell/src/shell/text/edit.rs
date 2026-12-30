//! `text.edit`: several text edits of a draft in one call (skep #1079).
//!
//! The call is `text.edit(session, {doc, edits: [{old, new}, …]})`, the `text`
//! family's second. It lands all of its pairs or none, in one commit (skep
//! #1082). This module reads its members; the edit is
//! [`skep_client::text::edit`]'s, which the `skep` command makes by too: every
//! pair checked against one read of the draft, each made as its minimal
//! changes, and all of them one frame, whose landed answer carries the lines it
//! changed (skep #1080).

use serde_json::Value;
use skep_client::address::is_address_text;
use skep_client::text::edit::{self as lib, Pair, To};

use super::{Answer, Calls, Over};
use crate::attest::MAX_WIRE_LIST;
use crate::refusal::Refusal;

/// What the call is asked: the draft, and its pairs in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Asked<'a> {
    /// The draft, an address in its one spelling.
    doc: &'a str,
    /// The pairs, one or more and no more than one wire list holds.
    pairs: Vec<Pair<'a>>,
}

impl<'a> Asked<'a> {
    /// Reads `text.edit`'s members off `args`, each in its form.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming the first member not of its form, in this
    /// order: `doc` where it is no address in its one spelling; `edits`
    /// where it is no list, holds no pair, or holds more than one wire list
    /// carries ([`MAX_WIRE_LIST`]); then, for the first pair `k` not of its
    /// form, `edits[k]` where it is no object, `edits[k].old` where that is
    /// no string or is empty, `edits[k].new` where that is no string.
    pub(super) fn read(args: &'a Value) -> Result<Asked<'a>, Refusal> {
        let doc = args["doc"].as_str().filter(|doc| is_address_text(doc)).ok_or_else(|| Refusal::malformed("doc"))?;
        let edits = args["edits"].as_array().filter(|edits| !edits.is_empty() && edits.len() <= MAX_WIRE_LIST).ok_or_else(|| Refusal::malformed("edits"))?;
        let mut pairs = Vec::with_capacity(edits.len());
        for (k, pair) in edits.iter().enumerate() {
            if !pair.is_object() {
                return Err(Refusal::malformed(format!("edits[{k}]")));
            }
            let old = pair["old"].as_str().filter(|old| !old.is_empty()).ok_or_else(|| Refusal::malformed(format!("edits[{k}].old")))?;
            let new = pair["new"].as_str().ok_or_else(|| Refusal::malformed(format!("edits[{k}].new")))?;
            pairs.push(Pair { old, new });
        }
        Ok(Asked { doc, pairs })
    }

    /// Returns the draft the call edits.
    pub(super) fn doc(&self) -> &'a str {
        self.doc
    }
}

/// Makes the edits `asked` through `calls`, answered as a call is.
///
/// # Errors
///
/// [`lib::edit`]'s.
pub(super) fn edit(calls: &impl Calls, asked: &Asked<'_>) -> Result<Answer, Refusal> {
    lib::edit(&Over(calls), asked.doc, &asked.pairs, To::Call)
}

#[cfg(test)]
mod tests;
