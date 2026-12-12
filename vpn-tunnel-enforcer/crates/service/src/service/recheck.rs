//! Re-checks of a held kill switch (RU audit item 11). On resume from sleep and on a network
//! change the watchdog's filter check runs at once instead of at its next 30 s tick (it repairs
//! what Windows dropped), and the leak self-test follows once routes have settled; while the kill
//! switch is on the self-test also runs every 30 s, and a leak triggers the filter check too.
//! Here and not in the app: with "Always" the session runs before any app does. One run lives
//! exactly while a session's filters are held, so an idle service keeps no timer and no network
//! watch.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::KillSwitchLevel;
use vpnte_probes::leak::{LeakEnv, LeakEvent, LeakWatch, SelfTestVerdict, SelfTester, WatchConfig};
use vpnte_tunnel::api::{NativeSession, TunStatus};
use vpnte_winnet::adapters::NetChange;

use crate::host::SessionTest;

/// Routes and adapter addresses settle after a wake or a network change before the probes run.
pub(super) const SETTLE: Duration = Duration::from_secs(3);

/// What one re-check run uses; shared by every run of the service.
pub(super) struct Recheck {
    /// The watchdog's filter check: blocking WFP work, run on the blocking pool.
    pub tick: Arc<dyn Fn() + Send + Sync>,
    /// The environment can be shared, but not an in-flight single-flight test.
    pub env: Arc<dyn LeakEnv>,
    pub config: WatchConfig,
    /// Native generation and committed upstream, read from the runtime itself.
    pub status: watch::Receiver<TunStatus>,
    /// The level a run is judged against.
    pub level: Arc<dyn Fn() -> KillSwitchLevel + Send + Sync>,
    /// The latest result of the held session (the pipe status carries it).
    pub results: watch::Sender<Option<SessionTest>>,
    pub settle: Duration,
}

impl Recheck {
    /// Runs until `cancel` (the filters were released): `resumes` counts wakes, `changes` is the
    /// debounced network-change stream.
    pub async fn run(
        self: Arc<Self>,
        mut resumes: watch::Receiver<u64>,
        mut changes: Option<mpsc::Receiver<NetChange>>,
        cancel: CancellationToken,
    ) {
        let mut status = self.status.clone();
        loop {
            let session = status.borrow_and_update().native_tun();
            // The same held filters can span multiple starts and in-place changes.
            // A fresh watcher must never join the previous run's single-flight probe.
            let active = cancel.child_token();
            let _on_exit = active.clone().drop_guard();
            let gate = self.clone();
            let level = self.level.clone();
            let leaks = LeakWatch::spawn(
                Arc::new(SelfTester::new(self.env.clone())),
                self.config,
                move || session.is_some_and(|id| gate.current(id)),
                move || level(),
                None,
            );
            let events = leaks.subscribe();
            let trigger = |why| leaks.trigger(why);
            let changed = tokio::select! {
                biased;
                () = active.cancelled() => false,
                next = status.wait_for(|s| s.native_tun() != session) => next.is_ok(),
                () = self.follow(events, trigger, &mut resumes, &mut changes, &active, session) => false,
            };
            active.cancel();
            drop(leaks);
            // A late release must not erase the next watcher's publication.
            self.results.send_if_modified(|slot| {
                if slot.as_ref().is_some_and(|s| s.active.is_cancelled()) {
                    *slot = None;
                    true
                } else {
                    false
                }
            });
            if !changed {
                return;
            }
        }
    }

    fn current(&self, session: NativeSession) -> bool {
        (self.level)() != KillSwitchLevel::Off && self.status.borrow().native_tun() == Some(session)
    }

    /// The loop of [`Recheck::run`]: until `cancel`, or until the self-tests' stream closed
    /// (nothing arrives any more, and a closed stream answers at once: the loop would spin).
    async fn follow(
        &self,
        mut events: broadcast::Receiver<LeakEvent>,
        trigger: impl Fn(&'static str),
        resumes: &mut watch::Receiver<u64>,
        changes: &mut Option<mpsc::Receiver<NetChange>>,
        cancel: &CancellationToken,
        session: Option<NativeSession>,
    ) {
        loop {
            let why = tokio::select! {
                () = cancel.cancelled() => return,
                Ok(()) = resumes.changed() => "resume",
                Some(_) = next_change(changes) => "network change",
                event = events.recv() => {
                    if matches!(event, Err(broadcast::error::RecvError::Closed)) {
                        tracing::warn!("leak self-tests ended: re-checks stop");
                        return;
                    }
                    if let (Some(session), Ok(event)) = (session, event) {
                        self.take(event, session, cancel).await;
                    }
                    continue;
                }
            };
            self.tick_now(why).await;
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(self.settle) => {}
            }
            trigger(why);
        }
    }

    /// A finished background run: published; a leak re-verifies the filters at once.
    async fn take(&self, event: LeakEvent, session: NativeSession, active: &CancellationToken) {
        if active.is_cancelled() || !self.current(session) {
            return;
        }
        match event.verdict {
            SelfTestVerdict::Leak => {
                tracing::error!(
                    reason = event.reason,
                    "leak self-test: traffic left outside the tunnel"
                );
                self.tick_now("leak").await;
            }
            SelfTestVerdict::PossibleLeak => {
                tracing::warn!(reason = event.reason, "leak self-test: possible leak");
            }
            verdict => tracing::debug!(reason = event.reason, ?verdict, "leak self-test"),
        }
        // A blocking filter check can outlive a session. The watch value pins
        // this last equality check to publication; no await or I/O holds it.
        if active.is_cancelled() || (self.level)() == KillSwitchLevel::Off {
            return;
        }
        let status = self.status.borrow();
        if status.native_tun() == Some(session) {
            self.results.send_replace(Some(SessionTest {
                session,
                active: active.clone(),
                result: event.result,
            }));
        }
    }

    /// The watchdog's filter check now, off the runtime.
    async fn tick_now(&self, why: &'static str) {
        tracing::info!(why, "kill-switch filters re-verified now");
        let tick = self.tick.clone();
        if tokio::task::spawn_blocking(move || tick()).await.is_err() {
            tracing::warn!("kill-switch filter check did not finish");
        }
    }
}

async fn next_change(changes: &mut Option<mpsc::Receiver<NetChange>>) -> Option<NetChange> {
    match changes {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
