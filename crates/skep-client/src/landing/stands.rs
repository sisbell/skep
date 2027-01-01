//! Whether a landing that was sent stands (CHANGE-SETS-1358).
//!
//! The commit is whole or nothing, and one state at the most follows any other. So one look
//! settles it: which state follows the one that the landing was planned over, and whether that
//! state's landing was this seal's, by its signature. Where none follows, the landing does not
//! stand at this look, and a request that had no answer can still be on its way.
//!
//! It is looked for as somebody with no account looks, so that a session which has ended hides
//! nothing.

use super::composed::Landing;
use crate::board::Board;
use crate::change::standing::landed::{looked, Seal};
use crate::change::standing::{InProject, Since};
use crate::tree::read::{Reader, Refusal};

/// What a look for a landing came to.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Stood {
    /// It stands: its record is this very one.
    Ours(Box<Since>),
    /// The change is in by another landing of the same seal.
    Anothers(Box<Since>),
    /// Something else followed the state that it was planned over: the project's newest state.
    Elsewhere(String),
    /// Nothing did.
    Nothing,
    /// It is not known: why, as a clause.
    NotTold(String),
}

/// Looks whether `landing` stands, `digest` being that of the seal.
///
/// **Cost.** The project's states by two listings, and where one follows the look for the
/// landing of the seal.
///
/// # Errors
///
/// What fails of a read: it is then not known.
pub(super) fn stood(board: &Board, landing: &Landing, digest: &str) -> Result<Stood, Refusal> {
    let mut guest = Reader::new(board, None);
    let (_, states) = guest.honored(&landing.tree)?;
    let Some(at) = states.iter().position(|state| *state == landing.base) else {
        return Ok(Stood::NotTold(format!("the board shows no longer the state {} that the landing went over", landing.base)));
    };
    if at + 1 == states.len() {
        return Ok(Stood::Nothing);
    }
    let of = Seal { seal: &landing.seal, tree: &landing.tree, owner: &landing.owner, over: Some((&landing.base, digest)) };
    Ok(match looked(&mut guest, &of)?.is_in {
        InProject::Since(since) if since.statement.as_deref() == Some(&landing.statement[..]) => Stood::Ours(since),
        InProject::Since(since) => Stood::Anothers(since),
        InProject::NotKnown { why, .. } => Stood::NotTold(why),
        InProject::No => Stood::Elsewhere(states.last().cloned().unwrap_or_default()),
    })
}
