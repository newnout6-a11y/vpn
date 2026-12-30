//! A diagnostic can only describe the network and the run on which it began.
//! Observe existing watches; this never holds the lifecycle lane while probing.
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::{AppError, AppResult};
use vpnte_core::settings::Settings;
use vpnte_tunnel::api::{CaptureKind, TunStatus};
use vpnte_tunnel::fsm::TunnelSnapshot;
use vpnte_tunnel::lifecycle::SessionView;

use super::refused;
use crate::services::{Backend, TunnelOps};
use crate::support::changed_opt;

/// Exclude presentation and notification preferences. Navigation can
/// persist an expanded group while diagnostics are still running.
pub(super) fn check_settings(mut s: Settings) -> Settings {
    s.ui = Default::default();
    s.locale = None;
    s.advanced_mode = false;
    s.active_theme_id.clear();
    s.notifications = Default::default();
    s.desktop_notifications = false;
    s.minimize_to_tray = false;
    s.autostart = false;
    s
}

/// Read by revision: changing a route and changing it back can also
/// invalidate a measurement. In-memory ping updates are not profile edits.
pub(super) struct Inputs<'a> {
    backend: &'a Backend,
    settings: watch::Receiver<u64>,
    generation: u64,
    config: Settings,
    profiles: Option<broadcast::Receiver<vpnte_servers::store::ServersEvent>>,
}

impl<'a> Inputs<'a> {
    pub fn begin(backend: &'a Backend) -> Self {
        let settings = backend.settings.subscribe();
        let generation = *settings.borrow();
        let config = check_settings(backend.settings.snapshot());
        let profiles = (config.connection_mode == vpnte_core::settings::ConnectionMode::DirectVpn)
            .then(|| backend.servers.subscribe());
        Self {
            backend,
            settings,
            generation,
            config,
            profiles,
        }
    }

    pub fn current(&mut self) -> AppResult<()> {
        use vpnte_servers::store::ServersEvent;
        let stale = || refused("app.maintenance.inputsChanged");
        if self.settings.has_changed().unwrap_or(true) {
            let next = *self.settings.borrow_and_update();
            // More than one write may have changed the route and changed
            // it back. A matching snapshot alone cannot rule that out.
            if next != self.generation.wrapping_add(1)
                || check_settings(self.backend.settings.snapshot()) != self.config
                || self.settings.has_changed().unwrap_or(true)
            {
                return Err(stale());
            }
            self.generation = next;
        }
        if let Some(events) = &mut self.profiles {
            loop {
                match events.try_recv() {
                    Err(broadcast::error::TryRecvError::Empty) => break,
                    Ok(
                        ServersEvent::Ping(_)
                        | ServersEvent::RefreshStarted(_)
                        | ServersEvent::RefreshFinished(_),
                    ) => {}
                    _ => return Err(stale()),
                }
            }
        }
        Ok(())
    }
}

/// The dashboard and tray share the same run observer as Maintenance. Their
/// adapter watch has its own debounce and supplies the matching cancellation token.
pub(crate) async fn observe_session<T>(
    tunnel: &dyn TunnelOps,
    network: CancellationToken,
    cancel: &CancellationToken,
    job: impl Future<Output = AppResult<T>>,
) -> AppResult<T> {
    let observed = Observation::begin(tunnel, network, cancel)?;
    observed.during(job).await?
}

pub(super) struct Observation<'a> {
    tunnel: &'a dyn TunnelOps,
    cancel: &'a CancellationToken,
    network: CancellationToken,
    snapshot: watch::Receiver<TunnelSnapshot>,
    session: watch::Receiver<Option<SessionView>>,
    losses: Option<watch::Receiver<u64>>,
    runtime: watch::Receiver<TunStatus>,
    key: Option<[u8; 16]>,
    pub status: TunStatus,
}

impl<'a> Observation<'a> {
    pub(super) fn begin(
        tunnel: &'a dyn TunnelOps,
        network: CancellationToken,
        cancel: &'a CancellationToken,
    ) -> AppResult<Self> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        // The lifecycle returns clones of long-lived receivers. Ignore history from
        // before admission but detect even A -> B -> A during this measurement.
        let mut snapshot = tunnel.snapshot();
        if snapshot.borrow_and_update().transition.is_some() {
            return Err(refused("app.maintenance.tunnelBusy"));
        }
        let mut session = tunnel.session();
        session.mark_unchanged();
        let mut losses = tunnel.service_losses();
        if let Some(rx) = &mut losses {
            rx.mark_unchanged();
        }
        let mut runtime = tunnel.runtime_status();
        let status = runtime.borrow_and_update().clone();
        // Only remote TUN sessions rely on this pipe for the observed runtime.
        if !status.running
            || status.capture != Some(CaptureKind::Tun)
            || status.native_session.is_some()
        {
            losses = None;
        }
        let observed = Self {
            tunnel,
            cancel,
            network,
            snapshot,
            session,
            losses,
            runtime,
            status,
            key: tunnel.session_key(),
        };
        observed.current()?;
        Ok(observed)
    }

    /// Also check after awaiting: a ready operation may itself have changed the watches.
    pub(super) fn current(&self) -> AppResult<()> {
        if self.network.is_cancelled() {
            return Err(refused("app.maintenance.network.changed"));
        }
        if self.cancel.is_cancelled()
            || self.snapshot.has_changed().unwrap_or(true)
            || self.session.has_changed().unwrap_or(true)
            || self
                .losses
                .as_ref()
                .is_some_and(|rx| rx.has_changed().unwrap_or(true))
            || self.runtime.has_changed().is_err()
            || !same_run(&self.status, &self.runtime.borrow())
            || self.key != self.tunnel.session_key()
        {
            return Err(AppError::cancelled());
        }
        Ok(())
    }

    /// The same drop-safe work the probes cancel on request. Do not wait for an old
    /// endpoint to time out or start later stages after a stop or a switch.
    pub(super) async fn during<T>(&self, work: impl Future<Output = T>) -> AppResult<T> {
        self.current()?;
        let mut snapshot = self.snapshot.clone();
        let mut session = self.session.clone();
        let mut losses = self.losses.clone();
        let mut runtime = self.runtime.clone();
        let result = tokio::select! {
            biased;
            () = self.network.cancelled() => return Err(refused("app.maintenance.network.changed")),
            () = self.cancel.cancelled() => return Err(AppError::cancelled()),
            _ = snapshot.changed() => return Err(AppError::cancelled()),
            _ = session.changed() => return Err(AppError::cancelled()),
            () = changed_opt(&mut losses) => return Err(AppError::cancelled()),
            _ = runtime.wait_for(|now| !same_run(&self.status, now)) => return Err(AppError::cancelled()),
            result = work => result,
        };
        self.current()?;
        Ok(result)
    }
}

// Runtime warnings or progress ticks are not a session change. Local native
// generation includes in-place switches. A remote run has no native generation:
// compare its actual endpoints and check the lifecycle and pipe watches above.
pub(super) fn same_run(before: &TunStatus, now: &TunStatus) -> bool {
    before.running == now.running
        && before.native_session == now.native_session
        && before.started_at == now.started_at
        && before.capture == now.capture
        && before.mode == now.mode
        && before.pid == now.pid
        && before.session == now.session
        && before.proxy_addr == now.proxy_addr
        && before.proxy_type == now.proxy_type
        && before.listed_only == now.listed_only
        && before.domain_rules == now.domain_rules
        && before.proven_exit == now.proven_exit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_settings::test_support::FakeTunnel;
    use vpnte_base::{ErrorKind, Msg};
    use vpnte_tunnel::api::NativeSession;
    use vpnte_tunnel::fsm::Transition;

    #[tokio::test]
    async fn a_late_reply_cannot_cover_a_switch_even_at_the_same_time() {
        let tunnel = FakeTunnel::new(true);
        let cancel = CancellationToken::new();
        tunnel.status.send_modify(|s| {
            s.running = true;
            s.started_at = Some(100);
            s.capture = Some(CaptureKind::Tun);
            s.native_session = NativeSession::started(1);
        });
        tunnel.open_session(1);
        let run = Observation::begin(tunnel.as_ref(), CancellationToken::new(), &cancel).unwrap();
        tunnel
            .status
            .send_modify(|s| s.warning = Some(Msg::new("test.warning")));
        assert_eq!(run.during(async { 7 }).await.unwrap(), 7);
        let stale = run
            .during(async {
                tunnel
                    .status
                    .send_modify(|s| s.native_session.as_mut().unwrap().switch += 1);
                8
            })
            .await;
        assert_eq!(stale.unwrap_err().kind, ErrorKind::Cancelled);
        let fresh = Observation::begin(tunnel.as_ref(), CancellationToken::new(), &cancel).unwrap();
        tunnel.open_session(2);
        tunnel.open_session(1);
        assert!(
            fresh.current().is_err(),
            "the last logical session looks the same"
        );
    }

    #[tokio::test]
    async fn a_pipe_loss_or_transition_stops_unfinished_work_without_a_timeout() {
        let tunnel = FakeTunnel::new(true);
        let cancel = CancellationToken::new();
        tunnel.status.send_modify(|s| {
            s.running = true;
            s.capture = Some(CaptureKind::Tun);
            s.started_at = Some(100);
        });
        let observe =
            || Observation::begin(tunnel.as_ref(), CancellationToken::new(), &cancel).unwrap();
        for pipe in [true, false] {
            let run = observe();
            let stale = run.during(async {
                if pipe {
                    tunnel.losses.send_modify(|n| *n += 1);
                } else {
                    tunnel
                        .snapshot
                        .send_modify(|s| s.transition = Some(Transition::Reconnecting));
                    tunnel.snapshot.send_modify(|s| s.transition = None);
                }
                std::future::pending::<()>().await
            });
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), stale)
                .await
                .unwrap();
            assert_eq!(result.unwrap_err().kind, ErrorKind::Cancelled);
        }
        let run = observe();
        tunnel
            .status
            .send_modify(|s| s.capture = Some(CaptureKind::Proxy));
        assert!(run.current().is_err());
    }
}
