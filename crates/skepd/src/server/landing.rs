//! `land_preview`: the board says what a landing would make, and writes
//! nothing (CHANGE-SETS-1299).
//!
//! The daemon answers this read itself, as it does `key_set`, because the
//! landing's steps begin with its own: who asks, and whose each document is.
//! It takes neither the credential lock nor the write path's, and no place
//! among the writes, so no writer waits for it and it waits for none
//! (CHANGE-SETS-1342). It runs over one snapshot from its first question to
//! its answer.
//!
//! **One at a time.** The question does a landing's whole work, so a few at
//! once could hold every worker. It takes the one permit of a pool of its own,
//! [`MAX_CONCURRENT_LANDING_PREVIEWS`], and only once the caller is found to
//! own the tree and all that the landing writes into. So nobody else can keep
//! the owner out, and a second question meanwhile is refused at once,
//! `503 landing_busy`. The permit goes back before the answer goes down the
//! wire: a caller who hangs up, or never reads, holds nothing; and so does a
//! panic, which returns it as it unwinds.

use skep_engine::landing::Landing;
use skep_febe::{FaultSite, OpKind, RejectCode, Rejection};
use skep_media::door::media_door;
use skep_util::permits::{edge_clock_now, Permit, PoolEdgeLine};

use super::actor::Resolved;
use super::reply::{credential_refused, media_door_refused, op_answer, refuse_landing_busy, with_signal, Reply};
use super::request::HttpRequest;
use super::{Daemon, LANDING_POOL};
use skep_core::auth::policy::{
    landing_admission, landing_price, landing_steps, landing_stopped, LandingBar,
};
use skep_core::auth::session::Actor;
use skep_core::codec::land::{
    landing_over_budget_reply, landing_part_refused_reply, landing_reply, Measured,
};

/// The landing pool's width: one question at a time (CHANGE-SETS-1342).
///
/// Only a tree's owner may ask, and a busy answer clears by waiting, so one is
/// enough. It is a term of [`MIN_WORKERS`](super::MIN_WORKERS) as the other
/// pools' widths are.
pub(super) const MAX_CONCURRENT_LANDING_PREVIEWS: usize = 1;

const KIND: OpKind = OpKind::LandPreview;

impl Daemon {
    /// Answers `land_preview`.
    ///
    /// Its order is the write's to come: the session, and whose each document
    /// is ([`landing_admission`]); the permit; the price ([`landing_price`]);
    /// a board that takes no more writes; then the landing's own steps
    /// ([`landing_steps`]), run where nothing is committed
    /// ([`skep_kernel::Kernel::foretell`]).
    pub(super) fn land_preview(&self, req: &HttpRequest, landing: &Landing) -> Reply {
        let snap = self.engine.kernel().snapshot();
        // Resolved against the snapshot that all the rest stands on, as a
        // write's session is against the one that it commits over.
        let Resolved { actor, closed } = self.resolve_actor(req, snap.world());
        let Actor::Principal(binding) = actor else {
            let refusal = Rejection::classified(KIND, RejectCode::Unauthenticated, None);
            return with_signal(op_answer(landing_part_refused_reply(None, &refusal)), closed);
        };
        if let Err(bar) = landing_admission(snap.world(), landing, binding.principal, binding.signer.as_ref()) {
            return with_signal(barred(bar), closed);
        }
        let Some(_permit) = self.take_landing_permit() else {
            return with_signal(refuse_landing_busy(KIND), closed);
        };
        #[cfg(any(test, feature = "test-hooks"))]
        self.fail_in_a_landing();
        let figures = landing_price(snap.world(), landing, binding.principal, req.body.len());
        let over: Vec<Measured> = figures.into_iter().filter(|m| m.value > m.limit).collect();
        if !over.is_empty() {
            return with_signal(op_answer(landing_over_budget_reply(&over)), closed);
        }
        let word = self.engine.kernel().foretell(&snap, |stg| {
            landing_steps(stg, landing, binding.principal, |world, publication| {
                media_door(world, publication, binding.principal, &self.media)
            })
        });
        let reply = match word {
            Ok(word) => op_answer(landing_reply(snap.seq(), &word)),
            Err(refused) => match landing_stopped(refused) {
                Ok(answer) => op_answer(answer),
                Err(refusal) => media_door_refused(KIND, refusal),
            },
        };
        with_signal(reply, closed)
    }

    /// Takes the landing pool's one permit through its one door.
    ///
    /// The door judges the pool's edge pair as [`Daemon`]'s write pool's does,
    /// and says each edge once: the first refusal of an episode, and the first
    /// permit taken a hold-down past its last.
    #[must_use = "a permit dropped at once returns its slot at once: bind it for the whole answer"]
    fn take_landing_permit(&self) -> Option<Permit<'_>> {
        let permit = self.landing_permit.try_acquire();
        let now = edge_clock_now();
        let edge = match &permit {
            Some(_) => self.landing_edge.admitted(now),
            None => self.landing_edge.refused(now),
        };
        if let Some(edge) = edge {
            self.say(edge.class(), PoolEdgeLine::new(LANDING_POOL, edge));
        }
        permit
    }
}

/// Answers whoever may not ask.
fn barred(bar: LandingBar) -> Reply {
    match bar {
        LandingBar::Session(refusal) => credential_refused(KIND, &refusal),
        LandingBar::Document { code, part, doc } => {
            let site = FaultSite { addr: Some(doc), ..FaultSite::default() };
            op_answer(landing_part_refused_reply(part, &Rejection::classified(KIND, code, Some(site))))
        }
    }
}
