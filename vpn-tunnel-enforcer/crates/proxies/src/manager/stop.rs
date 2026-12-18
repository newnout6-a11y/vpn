//! Stopping (spec 3.16, 3.20, 3.28 with B-9, B-18): no stop path releases a slot's
//! engine or port until it has observed the exit of every child.
use std::sync::Arc;

use futures_util::future::join_all;
use vpnte_base::types::now_ms;

use super::Inner;
use super::launch::STOP_TIMEOUT;
use crate::health::{FAILURE_BUDGET, Route};
use crate::model::{ProxyError, StopReason};
use crate::slot::Slot;

/// What to retain after a *confirmed* stop.
#[derive(Clone, Copy)]
pub(super) enum Stop {
    Explicit,
    Disabled,
    Failed,
    Replace { rotating: bool },
}

impl Inner {
    /// Caller holds the slot guard. Keep the handle in the registry across the wait: even
    /// if this future is cancelled a later stop still has the exact child to reap.
    pub(super) async fn stop_held(
        &self,
        slot: Slot,
        reason: &str,
        mode: Stop,
    ) -> Result<(), ProxyError> {
        let engine = {
            let mut reg = self.reg.lock();
            let Some(state) = reg.slots.get_mut(&slot) else {
                return Ok(());
            };
            match mode {
                Stop::Explicit => state.route = Route::stopped(now_ms()),
                Stop::Replace { rotating } => state.route.begin(rotating),
                Stop::Disabled | Stop::Failed => {}
            }
            let engine = state.live.as_ref().map(|live| {
                live.cancel.cancel();
                (live.engine.clone(), live.pid)
            });
            self.publish(&reg);
            engine
        };
        if let Some((engine, pid)) = engine
            && !engine.terminate(STOP_TIMEOUT).await
        {
            tracing::error!(slot = %slot, pid, reason, "external proxy engine did not exit");
            let mut reg = self.reg.lock();
            if let Some(state) = reg.slots.get_mut(&slot) {
                let now = now_ms();
                state
                    .route
                    .process_failed("engine did not exit".into(), now);
                state.updated_at = Some(now);
            }
            self.publish(&reg);
            return Err(ProxyError::Engine("engine did not exit".into()));
        }
        let mut reg = self.reg.lock();
        if let Some(state) = reg.slots.get_mut(&slot) {
            state.take_live();
            if matches!(mode, Stop::Explicit | Stop::Disabled) {
                state.configured = false;
                state.port = None;
            }
            if matches!(mode, Stop::Explicit) {
                state.profile = None;
                state.auto_disabled = false;
                state.country_query = None;
                state.forget_rotations();
            }
            state.updated_at = Some(now_ms());
        }
        self.publish(&reg);
        tracing::info!(slot = %slot, reason, "slot stopped");
        Ok(())
    }

    /// The listener failed or one child exited. Reap any sibling, but never a replacement.
    pub(super) async fn reap_failed(self: Arc<Self>, slot: Slot, generation: u64) {
        let _guard = self.lock_slot(slot).await;
        let failed = self.reg.lock().slots.get(&slot).is_some_and(|s| {
            s.generation == generation && s.live.as_ref().is_some_and(|l| l.cancel.is_cancelled())
        });
        if failed && let Err(err) = self.stop_held(slot, "failure", Stop::Failed).await {
            tracing::warn!(slot = %slot, error = %err, "failed slot still needs cleanup");
        }
    }

    /// `POST /stop`, the UI stop button.
    pub(super) async fn stop_op(&self, slot: Slot, reason: StopReason) -> Result<(), ProxyError> {
        let _guard = self.lock_slot(slot).await;
        self.stop_held(slot, reason.as_str(), Stop::Explicit).await
    }

    /// Bulk stops wait for in-flight starts and try every slot even if an exit times out.
    pub(super) async fn stop_all_op(&self, reason: &str) -> Result<(), ProxyError> {
        let _exclusive = self.starts.write().await;
        let slots: Vec<Slot> = {
            let reg = self.reg.lock();
            let listed = reg.slots.iter().filter(|(_, s)| s.is_listed());
            listed.map(|(slot, _)| *slot).collect()
        };
        let stopped = join_all(slots.into_iter().map(|slot| async move {
            let _guard = self.lock_slot(slot).await;
            self.stop_held(slot, reason, Stop::Explicit).await
        }))
        .await;
        if let Some(err) = stopped.into_iter().find_map(Result::err) {
            return Err(err);
        }
        tracing::info!(reason, "all external proxy instances stopped");
        Ok(())
    }

    /// The failure budget of `generation` is spent (3.16): the slot is stopped and marked
    /// auto-disabled, keeping its profile for the UI.
    pub(super) async fn auto_disable(self: Arc<Self>, slot: Slot, generation: u64) {
        let _guard = self.lock_slot(slot).await;
        let now = now_ms();
        {
            let mut guard = self.reg.lock();
            let reg = &mut *guard;
            let Some(state) = reg.slots.get_mut(&slot) else {
                return;
            };
            // A forced probe may have healed the route while this waited for the guard.
            let spent = state.route.consecutive_failures >= FAILURE_BUDGET;
            if !spent || state.live_of(generation).is_none() {
                return;
            }
            state.route.disabled(now);
            state.auto_disabled = true;
            let profile = state
                .profile
                .as_ref()
                .map(|p| p.id.as_str())
                .unwrap_or_default();
            tracing::error!(slot = %slot, profile, failures = state.route.consecutive_failures,
                error = state.route.last_error.as_deref().unwrap_or_default(),
                "disabled after repeated health-check transport failures");
            self.publish(reg);
        }
        let reason = "health failure budget exhausted";
        if let Err(err) = self.stop_held(slot, reason, Stop::Disabled).await {
            tracing::warn!(slot = %slot, error = %err, "auto-disabled slot not stopped");
        }
    }

    /// App exit: disallow further starts; a second shutdown retries unconfirmed children.
    pub(super) async fn shutdown(&self) {
        self.closing.cancel();
        if let Err(err) = self.stop_all_op("shutdown").await {
            tracing::error!(error = %err, "external proxy shutdown incomplete");
        }
    }
}
