//! Tunnel mode's failover (speed audit conn2). The helper service's runtime has none of its own
//! (the server list lives here), so a crash with an outbound fault left Tunnel mode waiting out
//! the server's 130 s quiet time under the kill switch while Proxy mode moved to a sibling in a
//! second. When the service schedules a restart later than any backoff, this process starts the
//! next live sibling through the service (a start the service checks like any other) and tells
//! the lifecycle what the in-process runtime's own failover tells it: `FailedOver` just before
//! a confirmed finish, `PostTrialFailover` after it finished well. One try per outage; a sibling that
//! does not start leaves the service's own schedule for the first server.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use vpnte_tunnel::api::{FailoverCause, TunStatusKind, TunnelEvent};

/// A scheduled restart this much later is a quiet time, not a backoff (the backoffs are 0, 5
/// and 10 s: speed3 S3-01).
pub(super) const QUIET_WAIT: Duration = Duration::from_secs(15);

/// The current explicit command owns the right to re-arm failover after its
/// flush. A Stop supersedes even a Start whose reply is already in flight.
pub(super) struct Control {
    token: CancellationToken,
    was_armed: bool,
}

/// One outage, not one server id: the next attempt may choose the same id.
#[derive(Clone, Debug)]
pub(super) struct Attempt(Arc<CancellationToken>);

impl Attempt {
    pub fn cancel(&self) -> &CancellationToken {
        &self.0
    }

    pub async fn run<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.0.cancelled() => None,
            result = work => Some(result),
        }
    }
}

#[derive(Debug)]
struct Sibling {
    id: String,
    name: String,
    generation: Option<u64>,
    receipt: Option<oneshot::Receiver<u64>>,
}

/// The independent pipe reader can deliver the matching reply while the
/// forwarder waits. No lock is held and Stop releases it without a reply.
pub(super) struct Proof {
    attempt: Attempt,
    receipt: oneshot::Receiver<u64>,
}

pub(super) struct Confirmed {
    attempt: Attempt,
    generation: u64,
}

impl Proof {
    pub async fn confirmed(self) -> Option<Confirmed> {
        let generation = self.attempt.run(self.receipt).await?.ok()?;
        Some(Confirmed {
            attempt: self.attempt,
            generation,
        })
    }
}

#[derive(Debug, Default)]
pub(super) struct ServiceFailover {
    command: CancellationToken,
    suspended: bool,
    attempt: Option<Attempt>,
    pending: Option<Sibling>,
    tried: bool,
}

/// What the forwarder does around one of the service's events.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Step {
    pub before: Option<TunnelEvent>,
    pub then: Vec<TunnelEvent>,
    pub start: bool,
    pub commit: Option<String>,
}

impl ServiceFailover {
    /// Invalidate before awaiting any part of a foreground operation. In
    /// particular, a queued RestartScheduled must not undo an explicit Stop.
    pub fn intervene(&mut self) -> Control {
        self.command.cancel();
        self.command = CancellationToken::new();
        self.interrupt();
        let was_armed = !std::mem::replace(&mut self.suspended, true);
        Control {
            token: self.command.clone(),
            was_armed,
        }
    }

    /// False if another foreground operation owns the session now. A failed
    /// switch on a still-live session can resume its previous policy; a Stop
    /// leaves it disarmed even when preserving the last configuration.
    pub fn finish(&mut self, control: Control, started: bool, stopping: bool) -> bool {
        if control.token.is_cancelled() {
            return false;
        }
        self.suspended = stopping || !(started || control.was_armed);
        if started || stopping {
            self.tried = false;
        }
        true
    }

    pub fn interrupt(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            attempt.0.cancel();
        }
        self.pending = None;
    }

    pub fn attempt(&self) -> Option<Attempt> {
        self.attempt.clone()
    }

    pub fn current(&self, attempt: &Attempt) -> bool {
        !attempt.0.is_cancelled()
            && self
                .attempt
                .as_ref()
                .is_some_and(|a| Arc::ptr_eq(&a.0, &attempt.0))
    }

    pub fn begin(
        &mut self,
        attempt: &Attempt,
        id: String,
        name: String,
    ) -> Option<oneshot::Sender<u64>> {
        if !self.current(attempt) || self.pending.is_some() {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        self.pending = Some(Sibling {
            id,
            name,
            generation: None,
            receipt: Some(rx),
        });
        Some(tx)
    }

    /// Never abandon the next outage's attempt from an older task.
    pub fn abandon(&mut self, attempt: &Attempt) -> bool {
        if !self.current(attempt) {
            return false;
        }
        self.pending = None;
        true
    }

    pub fn proof(&mut self, event: &TunnelEvent) -> Option<Proof> {
        let TunnelEvent::StartFinished {
            generation,
            ok: true,
        } = event
        else {
            return None;
        };
        let pending = self.pending.as_mut()?;
        if pending.generation != Some(*generation) {
            return None;
        }
        Some(Proof {
            attempt: self.attempt.clone()?,
            receipt: pending.receipt.take()?,
        })
    }

    /// Events and the start receipt have both been mapped into the split's
    /// generation namespace. A successful event alone cannot name a sibling.
    pub fn on_event(
        &mut self,
        event: &TunnelEvent,
        direct: bool,
        confirmed: Option<Confirmed>,
    ) -> Step {
        let mut step = Step::default();
        if confirmed
            .as_ref()
            .is_some_and(|c| !self.current(&c.attempt))
        {
            return step;
        }
        match event {
            TunnelEvent::RestartScheduled { delay }
                if *delay > QUIET_WAIT && direct && !self.suspended && !self.tried =>
            {
                self.interrupt();
                self.tried = true;
                self.attempt = Some(Attempt(Arc::new(self.command.child_token())));
                step.start = true;
            }
            TunnelEvent::StartBegan { generation } => {
                if let Some(p) = &mut self.pending {
                    if p.generation.is_none() {
                        p.generation = Some(*generation);
                    } else if p.generation < Some(*generation) {
                        self.interrupt();
                    }
                } else {
                    // Recovery won while a sibling lookup was still outstanding.
                    self.interrupt();
                }
            }
            TunnelEvent::StartFinished { generation, ok } => {
                if let Some(p) = &self.pending {
                    if p.generation != Some(*generation) {
                        return step;
                    }
                    if *ok && confirmed.is_some_and(|c| c.generation == *generation) {
                        step.before = Some(TunnelEvent::FailedOver {
                            generation: *generation,
                            profile_id: p.id.clone(),
                            cause: FailoverCause::ServerFault,
                        });
                        step.then
                            .push(TunnelEvent::Status(TunStatusKind::PostTrialFailover {
                                name: p.name.clone(),
                            }));
                        step.commit = Some(p.id.clone());
                    }
                    self.pending = None;
                }
                if *ok {
                    self.interrupt();
                    self.tried = false;
                }
            }
            TunnelEvent::SwitchBegan { .. } | TunnelEvent::Status(TunStatusKind::Stopped) => {
                self.interrupt()
            }
            _ => {}
        }
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scheduled(secs: u64) -> TunnelEvent {
        TunnelEvent::RestartScheduled {
            delay: Duration::from_secs(secs),
        }
    }

    fn schedule(f: &mut ServiceFailover) -> Attempt {
        assert!(f.on_event(&scheduled(130), true, None).start);
        f.attempt().unwrap()
    }

    fn began(generation: u64) -> TunnelEvent {
        TunnelEvent::StartBegan { generation }
    }

    fn done(generation: u64) -> TunnelEvent {
        TunnelEvent::StartFinished {
            generation,
            ok: true,
        }
    }

    #[tokio::test]
    async fn a_quiet_time_fails_over_once_and_names_the_run() {
        let mut f = ServiceFailover::default();
        assert!(!f.on_event(&scheduled(5), true, None).start, "a backoff");
        assert!(
            !f.on_event(&scheduled(130), false, None).start,
            "a local proxy"
        );
        let ticket = schedule(&mut f);
        assert!(!f.on_event(&scheduled(130), true, None).start, "one try");
        let tx = f.begin(&ticket, "b".into(), "Fake B".into()).unwrap();
        assert_eq!(f.on_event(&began(7), true, None), Step::default());
        tx.send(7).unwrap();
        let proof = f.proof(&done(7)).unwrap().confirmed().await;
        let finished = f.on_event(&done(7), true, proof);
        assert_eq!(
            finished.before,
            Some(TunnelEvent::FailedOver {
                generation: 7,
                profile_id: "b".into(),
                cause: FailoverCause::ServerFault,
            })
        );
        assert_eq!(finished.commit.as_deref(), Some("b"));
        let announced = TunnelEvent::Status(TunStatusKind::PostTrialFailover {
            name: "Fake B".into(),
        });
        assert_eq!(finished.then, [announced]);
        assert!(
            f.on_event(&scheduled(130), true, None).start,
            "a new outage"
        );
    }

    #[test]
    fn a_failed_sibling_is_never_announced() {
        let mut f = ServiceFailover::default();
        let ticket = schedule(&mut f);
        let _tx = f.begin(&ticket, "b".into(), "Fake B".into()).unwrap();
        f.on_event(&began(3), true, None);
        let failed = TunnelEvent::StartFinished {
            generation: 3,
            ok: false,
        };
        assert_eq!(f.on_event(&failed, true, None), Step::default());
        assert!(!f.on_event(&scheduled(130), true, None).start);
    }

    #[tokio::test]
    async fn a_finish_needs_both_the_matching_begin_and_receipt() {
        let mut f = ServiceFailover::default();
        let ticket = schedule(&mut f);
        let tx = f.begin(&ticket, "b".into(), "Fake B".into()).unwrap();
        assert!(f.proof(&done(1)).is_none());
        assert_eq!(f.on_event(&done(1), true, None), Step::default());
        f.on_event(&began(7), true, None);
        assert!(f.proof(&done(6)).is_none());
        assert_eq!(f.on_event(&done(6), true, None), Step::default());
        tx.send(8).unwrap();
        let proof = f.proof(&done(7)).unwrap().confirmed().await;
        assert_eq!(f.on_event(&done(7), true, proof), Step::default());
    }

    #[tokio::test]
    async fn stop_cancels_pending_lookup_even_when_the_provider_ignores_it() {
        let mut f = ServiceFailover::default();
        let old = schedule(&mut f);
        let (ready, pending) = oneshot::channel();
        let job = tokio::spawn({
            let old = old.clone();
            async move {
                old.run(async {
                    let _ = ready.send(());
                    std::future::pending::<()>().await
                })
                .await
            }
        });
        pending.await.unwrap();
        let stop = f.intervene();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), job)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert!(f.finish(stop, false, true));
        f.on_event(&done(8), true, None);
        assert!(!f.on_event(&scheduled(130), true, None).start);
        assert!(old.run(std::future::ready(())).await.is_none());
        let fresh = f.intervene();
        assert!(f.finish(fresh, true, false));
        let new = schedule(&mut f);
        assert!(f.begin(&old, "b".into(), "A".into()).is_none());
        assert!(f.begin(&new, "b".into(), "B".into()).is_some());
        assert!(!f.abandon(&old), "old failure cannot trigger retry");
        assert!(f.current(&new));
    }

    #[test]
    fn a_late_command_completion_cannot_rearm_after_stop() {
        let mut f = ServiceFailover::default();
        let prior = f.intervene();
        let stop = f.intervene();
        assert!(f.finish(stop, false, true));
        assert!(!f.finish(prior, true, false));
        assert!(!f.on_event(&scheduled(130), true, None).start);
    }

    #[tokio::test]
    async fn stop_releases_an_unanswered_proof_and_old_finish_cannot_commit() {
        let mut f = ServiceFailover::default();
        let old = schedule(&mut f);
        let tx = f.begin(&old, "b".into(), "B".into()).unwrap();
        f.on_event(&began(3), true, None);
        let pending = f.proof(&done(3)).unwrap();
        let stop = f.intervene();
        let proof = tokio::time::timeout(Duration::from_secs(2), pending.confirmed())
            .await
            .unwrap();
        assert!(proof.is_none());
        assert!(tx.send(3).is_err());
        assert!(f.finish(stop, false, true));
        assert_eq!(f.on_event(&done(3), true, proof), Step::default());
    }

    #[tokio::test]
    async fn identical_generations_on_distinct_attempts_cannot_share_proof() {
        let mut f = ServiceFailover::default();
        let first = schedule(&mut f);
        let tx = f.begin(&first, "b".into(), "B".into()).unwrap();
        f.on_event(&began(7), true, None);
        tx.send(7).unwrap();
        let old = f.proof(&done(7)).unwrap().confirmed().await;
        let command = f.intervene();
        assert!(f.finish(command, true, false));
        let second = schedule(&mut f);
        let _tx = f.begin(&second, "b".into(), "B".into()).unwrap();
        f.on_event(&began(7), true, None);
        assert_eq!(f.on_event(&done(7), true, old), Step::default());
        assert!(f.current(&second));
        assert!(f.proof(&done(7)).is_some());
    }
}
