//! The pushed snapshot: the projection task re-reads the tunnel phase, the capture status, the
//! last caught error and the old version's leftovers whenever the tunnel or an action of this
//! page changes them, and publishes only what differs. Protection, repair and export progress
//! belong to their respective actions. A change of context retires measurements, not receipts.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use vpnte_base::{AppError, AppResult};
use vpnte_core::settings::ConnectionMode;
use vpnte_servers::store::ServersEvent;
use vpnte_tunnel::fsm::{TunnelSnapshot, TunnelState};
use vpnte_ui::maintenance::{CaptureView, FaultView, TunnelPhase};

use super::{Shared, legacy, observation::check_settings, refused};
use crate::services::TunnelOps;
use crate::support::{changed, changed_opt};

/// Coalesces requests to re-read files after mutations.
const DEBOUNCE: Duration = Duration::from_millis(40);

/// The phase the page gates its actions on. A transition wins over every state; `Blocked` (the
/// kill switch holds traffic after a drop) and any open session count as "on": the user ends
/// them with Disconnect, never through a repair.
pub(crate) fn phase(snap: &TunnelSnapshot, session_open: bool) -> TunnelPhase {
    if snap.transition.is_some() {
        return TunnelPhase::Busy;
    }
    match snap.state {
        TunnelState::Connected | TunnelState::Blocked => TunnelPhase::On,
        _ if session_open => TunnelPhase::On,
        TunnelState::Disconnected | TunnelState::Error | TunnelState::Unknown => TunnelPhase::Off,
    }
}

/// The tunnel's phase right now (not the possibly older published one).
pub(crate) fn live_phase(shared: &Shared) -> TunnelPhase {
    match shared.backend.tunnel() {
        Ok(tunnel) => tunnel_phase(tunnel.as_ref()),
        // Without a tunnel nothing can be proven idle.
        Err(_) => TunnelPhase::Busy,
    }
}

fn tunnel_phase(tunnel: &dyn TunnelOps) -> TunnelPhase {
    let open = tunnel.session().borrow().is_some();
    phase(&tunnel.snapshot().borrow(), open)
}

/// Every mutation of this page waits for a settled tunnel: `Conflict` while it connects,
/// switches or disconnects.
pub(crate) fn settled(shared: &Shared) -> AppResult<()> {
    match live_phase(shared) {
        TunnelPhase::Busy => Err(refused("app.maintenance.tunnelBusy")),
        TunnelPhase::Off | TunnelPhase::On => Ok(()),
    }
}

/// Packet capture is not hosted by this build, elevated or not, and the helper service does not
/// carry it either: «not in this version», never «install the service» (p-noadmin-ui).
pub(crate) fn capture_refusal() -> AppError {
    refused("app.maintenance.capture.unavailable")
}

/// The capture panel: nothing captures in this build, and the first warning says why (no
/// session dir is ever read, so nothing is shown as "stopped cleanly" beyond that fact).
pub(crate) fn capture_view() -> CaptureView {
    let why = capture_refusal().user_msg();
    CaptureView {
        // The page disables «restart» up front instead of letting it fail.
        available: false,
        last_error: Some(why.clone()),
        warnings: vec![why],
        ..CaptureView::default()
    }
}

/// The last error a backend crate logged in this run (lifecycle faults, panics, failed
/// effects): English, already redacted by the log layer. UI action lines are left out.
pub(crate) fn last_fault(problems: &[vpnte_core::logging::Problem]) -> Option<FaultView> {
    problems
        .iter()
        .rev()
        .find(|p| p.level == tracing::Level::ERROR && p.target.starts_with("vpnte"))
        .map(|p| FaultView {
            at: p.at,
            code: p
                .target
                .strip_prefix("vpnte_")
                .unwrap_or(&p.target)
                .to_owned(),
            detail: p.msg.clone(),
        })
}

/// Publishes the first snapshot at once and starts the task that keeps it current until
/// `backend.shutdown`.
pub fn spawn(shared: &Arc<Shared>) {
    let tunnel = shared.backend.tunnel().ok().cloned();
    let phase = tunnel.as_deref().map_or(TunnelPhase::Busy, tunnel_phase);
    let capture = capture_view();
    shared.state.send_modify(|s| {
        s.tunnel = phase;
        s.capture = capture;
    });
    if let Some(tunnel) = &tunnel {
        watch_checks(shared.clone(), tunnel.as_ref());
    }
    tokio::spawn(run(shared.clone()));
}

/// Keep watches alive even when the advanced page is absent. Subscribe
/// before spawning: the first action can run before the task's first poll.
fn watch_checks(shared: Arc<Shared>, tunnel: &dyn TunnelOps) {
    let mut snapshot = tunnel.snapshot();
    let mut session = tunnel.session();
    snapshot.mark_unchanged();
    session.mark_unchanged();
    let mut runtime = tunnel.runtime_status();
    let mut last = runtime.borrow_and_update().clone();
    let mut losses = tunnel.service_losses();
    if let Some(rx) = &mut losses {
        rx.mark_unchanged();
    }
    let mut settings = shared.backend.settings.subscribe();
    let mut config = check_settings(shared.backend.settings.snapshot());
    let mut profiles = shared.backend.servers.subscribe();
    let mut lists = shared.backend.rule_sets.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shared.backend.shutdown.cancelled() => break,
                () = changed(&mut snapshot) => {}
                () = changed(&mut session) => {}
                () = changed_opt(&mut losses) => {}
                () = changed(&mut runtime) => {
                    let now = runtime.borrow_and_update().clone();
                    if super::observation::same_run(&last, &now) {
                        continue;
                    }
                    last = now;
                }
                () = changed(&mut settings) => {
                    let next = check_settings(shared.backend.settings.snapshot());
                    if next == config {
                        continue;
                    }
                    config = next;
                }
                event = profiles.recv() => match event {
                    Err(broadcast::error::RecvError::Closed) => break,
                    Ok(ServersEvent::Ping(_) | ServersEvent::RefreshStarted(_) | ServersEvent::RefreshFinished(_)) => continue,
                    _ if config.connection_mode != ConnectionMode::DirectVpn => continue,
                    _ => {}
                },
                () = changed(&mut lists) => {
                    // Repair itself can publish new lists. Its own independent
                    // postflight reads that generation before showing a result.
                    if !config.smart_ru_split || shared.state.borrow().repair.running {
                        continue;
                    }
                }
            }
            let phase = live_phase(&shared);
            let fault = last_fault(&vpnte_core::logging::recent_problems());
            shared.state.send_modify(|s| {
                s.tunnel = phase;
                s.fault = fault;
                s.invalidate_checks();
            });
        }
    });
}

/// A potentially slow directory walk must not hold up session invalidation.
async fn run(shared: Arc<Shared>) {
    loop {
        let legacy = legacy::view(&shared).await;
        let fault = last_fault(&vpnte_core::logging::recent_problems());
        shared.state.send_if_modified(|s| {
            let modified = s.fault != fault || s.legacy != legacy;
            s.fault = fault;
            s.legacy = legacy;
            modified
        });
        tokio::select! {
            () = shared.backend.shutdown.cancelled() => break,
            () = shared.dirty.notified() => {}
        };
        tokio::time::sleep(DEBOUNCE).await;
    }
}
