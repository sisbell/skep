//! What is told of a write that never goes through, so that whoever sent it does not
//! wait for it (PUB-1908, PUB-1842).
//!
//! The words of a published document never change, and a document of another account
//! takes no write of yours. A burst at either is refused by the board for good, and held
//! as every refused burst is, with each later one of the account behind it. So the
//! answer says that it will not land, what does what was meant, and the call that takes
//! the line away. No other refusal is told so: one that may still land is never called
//! hopeless.

use serde_json::{json, Value};
use skep_client::publication::trunk_of;

/// The member of an answer that it is told in.
pub(crate) const NEVER_LANDS: &str = "never_lands";

/// What a document is refused as that is published, by a call which did not ask whose
/// it is.
pub(crate) const PUBLISHED: &str = "published";

/// Returns what is told of a write on `doc` that the board refuses as `token`, and
/// nothing where another try could land. `held` is the line that is held of it, where
/// one is.
pub(crate) fn never_lands(token: &str, doc: &str, held: Option<u64>) -> Option<Value> {
    let page = trunk_of(doc).unwrap_or_else(|| doc.to_string());
    let published = format!("{doc} is published, and published words never change: sent again, this is refused again");
    let own = format!(
        "to change what the page shows, publish its next version: stage a draft from {page} (stage), or take the draft of yours that it was published from, change the words there, and open that draft with `doc` {page} (publication.open). The words that are out stay readable, for good, at the version that has them"
    );
    let anothers = format!("stage a draft of your own from {page} where you may read it (stage), make the change there, and tell its owner, who can merge it; nothing that you do changes {page} itself");
    // Neither has a draft for its next version: both ways above end in a refusal there.
    let but = format!("That is not so where {page} is a file of a project, or the page on which a change of one was handed in: words go in there by a change of the project alone, which its maker edits by the command `skep edit-text` and hands in by `skep seal`. No tool does either");
    let (why, instead) = match token {
        // The board asks who owns a document first, so this one is the writer's own.
        "published_target" => (published, own),
        "not_owner" => (format!("{doc} is another account's, and only its owner writes in it: sent again, this is refused again"), anothers),
        PUBLISHED => (published, format!("where {page} is yours, {own}. Where it is another account's, {anothers}")),
        _ => return None,
    };
    let mut told = json!({"why": why, "instead": format!("{instead}. {but}")});
    if let Some(held) = held {
        told["first"] = json!({"call": "resolve", "with": {"held": held, "act": "drop"}});
    }
    Some(told)
}
