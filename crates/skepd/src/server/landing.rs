//! A whole landing: what it would make (`land_preview`), and the write that
//! makes it (`land`).
//!
//! The daemon answers both itself, as it does `key_set`, because a landing's
//! steps begin with its own: who asks, and whose each document is. Both take
//! the same steps in the same order, and the write asks for a signature on the
//! way (`skep_core::auth::policy`, *a landing's own steps in the daemon*).
//!
//! **The write** ([`Daemon::land`]) is one transaction, and one commit of the
//! write path: it is recorded, announced and given its row as any other
//! ([`Commits::commit_under`](skep_core::commits::Commits::commit_under)). What
//! can be refused beforehand is refused before it takes a place among the
//! writes: who may not land, and a landing past a limit. What has moved is
//! asked inside the transaction, so what came in while it waited for its turn
//! is seen (CHANGE-SETS-1348). A repeat under one session and `id` is answered
//! with the first answer, ahead of every look at the board (AUTH-1378).
//!
//! **The word** ([`Daemon::land_preview`]) writes nothing (CHANGE-SETS-1299).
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
use skep_febe::{FaultSite, OpKind, RejectCode, Rejection, ReqId, Response};
use skep_kernel::{Attestation, TxnError};
use skep_media::door::media_door;
use skep_util::permits::{edge_clock_now, Permit, PoolEdgeLine};

use super::actor::Resolved;
use super::reply::{
    credential_refused, media_door_refused, op_answer, refuse_landing_busy, refuse_write_busy, with_signal, Reply,
};
use super::request::HttpRequest;
use super::{Daemon, LANDING_POOL};
use skep_core::auth::policy::{
    landing_admission, landing_price, landing_question_bytes, landing_steps, landing_stopped, landing_uncommitted,
    signed_landing_steps, Lander, LandingBar, LandingDoor, LandingStop,
};
use skep_core::auth::session::{Actor, SessionBinding};
use skep_core::codec::land::{
    landing_over_budget_reply, landing_part_refused_reply, landing_reply, Measured,
};
use skep_core::commits::{landing_meta, Signed};
use skep_engine::World;

/// The landing pool's width: one question at a time (CHANGE-SETS-1342).
///
/// Only a tree's owner may ask, and a busy answer clears by waiting, so one is
/// enough. It is a term of [`MIN_WORKERS`](super::MIN_WORKERS) as the other
/// pools' widths are.
pub(super) const MAX_CONCURRENT_LANDING_PREVIEWS: usize = 1;

impl Daemon {
    /// Answers `land_preview`.
    ///
    /// Its order is the write's: the session, and whose each document
    /// is ([`landing_admission`]); the permit; the price ([`landing_price`]);
    /// a board that takes no more writes; then the landing's own steps
    /// ([`landing_steps`]), run where nothing is committed
    /// ([`skep_kernel::Kernel::foretell`]).
    pub(super) fn land_preview(&self, req: &HttpRequest, landing: &Landing) -> Reply {
        const KIND: OpKind = OpKind::LandPreview;
        let snap = self.engine.kernel().snapshot();
        // Resolved against the snapshot that all the rest stands on, as a
        // write's session is against the one that it commits over.
        let Resolved { actor, closed } = self.resolve_actor(req, snap.world());
        let Actor::Principal(binding) = actor else {
            return with_signal(nobody(KIND), closed);
        };
        if let Err(bar) = landing_admission(snap.world(), landing, binding.principal, binding.signer.as_ref()) {
            return with_signal(barred(KIND, bar), closed);
        }
        let Some(_permit) = self.take_landing_permit() else {
            return with_signal(refuse_landing_busy(KIND), closed);
        };
        #[cfg(any(test, feature = "test-hooks"))]
        self.fail_in_a_landing();
        if let Some(refusal) = past_a_limit(KIND, snap.world(), landing, &binding, req.body.len()) {
            return with_signal(refusal, closed);
        }
        let word = self.engine.kernel().foretell(&snap, |stg| {
            landing_steps(stg, landing, binding.principal, |world, publication| {
                media_door(world, publication, binding.principal, &self.media)
            })
        });
        let reply = match word {
            Ok(word) => op_answer(landing_reply(snap.seq(), &word)),
            Err(refused) => stopped(KIND, refused),
        };
        with_signal(reply, closed)
    }

    /// Answers `land`: writes the whole landing in one commit, or nothing.
    ///
    /// In this order: the session; the memo; whose each document is
    /// ([`landing_admission`]); the price ([`landing_price`]), all of these off
    /// a snapshot and with nothing held; a place among the writes, else `503
    /// write_busy`; then, under the write path's two locks, the session, the
    /// memo and the admission once more, for what changed while it waited; and
    /// the landing's steps with its signature ([`signed_landing_steps`]) inside
    /// the one transaction.
    ///
    /// The answer is an acknowledgment that names the snapshot and the commit's
    /// position (CHANGE-SETS-1357), given once the journal holds the commit.
    /// The feed's line and the signature's are written behind it, and where
    /// one of those fails the landing stands and is answered as done.
    pub(super) fn land(
        &self,
        req: &HttpRequest,
        landing: &Landing,
        id: Option<ReqId>,
        presented: Option<&Attestation>,
    ) -> Reply {
        const KIND: OpKind = OpKind::Land;
        {
            let snap = self.engine.kernel().snapshot();
            let Resolved { actor, closed } = self.resolve_actor(req, snap.world());
            let Actor::Principal(binding) = actor else { return with_signal(nobody(KIND), closed) };
            if let Some(ack) = self.landed_before(&binding, id.as_ref()) {
                return with_signal(ack, closed);
            }
            if let Err(bar) = landing_admission(snap.world(), landing, binding.principal, binding.signer.as_ref()) {
                return with_signal(barred(KIND, bar), closed);
            }
            let asked = landing_question_bytes(req.body.len(), presented);
            if let Some(refusal) = past_a_limit(KIND, snap.world(), landing, &binding, asked) {
                return with_signal(refusal, closed);
            }
        }
        let Some(_permit) = self.take_write_permit() else {
            return refuse_write_busy(KIND);
        };
        // The credential lock keeps the owner's key set as it is, and the
        // serialization lock everything else, until the commit is recorded.
        let _credential_lock = self.auth.credential_lock.read();
        let serial = self.commits.serial_lock();
        #[cfg(any(test, feature = "test-hooks"))]
        super::hooks::park_while_the_write_guard_is_held();
        let (snap, Resolved { actor, closed }) = self.locked_state(&serial, req);
        let Actor::Principal(binding) = actor else { return with_signal(nobody(KIND), closed) };
        if let Some(ack) = self.landed_before(&binding, id.as_ref()) {
            return with_signal(ack, closed);
        }
        if let Err(bar) = landing_admission(snap.world(), landing, binding.principal, binding.signer.as_ref()) {
            self.commits.take_turn_after_refusal(&serial);
            return with_signal(barred(KIND, bar), closed);
        }
        let lander = Lander { principal: binding.principal, signer: binding.signer.as_ref(), presented };
        let signed = presented.map(|attest| Signed::Marker(attest.clone()));
        let mut refusal = None;
        let meta = landing_meta(landing).attributed(binding.testimony(), signed);
        let answer = self.commits.commit_under(&serial, meta, || {
            let commit = self.engine.kernel().transact_attested(&[], presented, |stg| {
                signed_landing_steps(stg, landing, lander, |world, publication| {
                    media_door(world, publication, binding.principal, &self.media)
                })
            });
            match commit {
                Ok((made, at)) => {
                    let snapshot = made.snapshot().clone();
                    Response::AckAddr { addr: snapshot, at, committed: true, head_moved: None }
                }
                Err(stop) => Response::Rejected(match landing_uncommitted(KIND, stop) {
                    // The kernel's own, which the write path says to the
                    // operator as any write's.
                    Ok(kernel) => kernel,
                    Err(stop) => {
                        refusal = Some(stopped(KIND, TxnError::Rejected(stop)));
                        // Read by the write path for one thing, that nothing
                        // was committed. The caller gets `refusal`.
                        Rejection::classified(KIND, RejectCode::Malformed, None)
                    }
                }),
            }
        });
        if let Some(id) = id {
            self.febe.remember(binding.sid, id, KIND, &answer);
        }
        with_signal(refusal.unwrap_or_else(|| self.op_reply(&answer)), closed)
    }

    /// Returns the answer that this session's landing under `id` got, where
    /// one went in.
    fn landed_before(&self, binding: &SessionBinding, id: Option<&ReqId>) -> Option<Reply> {
        self.febe.recall(binding.sid, id?, OpKind::Land).map(|ack| self.op_reply(&ack))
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

/// Answers a caller without a session.
fn nobody(kind: OpKind) -> Reply {
    let refusal = Rejection::classified(kind, RejectCode::Unauthenticated, None);
    op_answer(landing_part_refused_reply(None, &refusal))
}

/// Answers a landing that passes a limit, each that it passes; `asked` is the
/// length of its question.
fn past_a_limit(
    kind: OpKind,
    world: &World,
    landing: &Landing,
    binding: &SessionBinding,
    asked: usize,
) -> Option<Reply> {
    let figures = landing_price(world, landing, binding.principal, asked);
    let over: Vec<Measured> = figures.into_iter().filter(|m| m.value > m.limit).collect();
    (!over.is_empty()).then(|| op_answer(landing_over_budget_reply(kind, &over)))
}

/// Answers why a landing's steps made nothing.
fn stopped(kind: OpKind, stop: TxnError<LandingStop>) -> Reply {
    match landing_stopped(kind, stop) {
        Ok(answer) => op_answer(answer),
        Err(LandingDoor::Media(refusal)) => media_door_refused(kind, refusal),
        Err(LandingDoor::Signature(refusal)) => credential_refused(kind, &refusal),
    }
}

/// Answers whoever may not ask.
fn barred(kind: OpKind, bar: LandingBar) -> Reply {
    match bar {
        LandingBar::Session(refusal) => credential_refused(kind, &refusal),
        LandingBar::Document { code, part, doc } => {
            let site = FaultSite { addr: Some(doc), ..FaultSite::default() };
            op_answer(landing_part_refused_reply(part, &Rejection::classified(kind, code, Some(site))))
        }
    }
}
