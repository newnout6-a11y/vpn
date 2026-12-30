//! [`TunnelOps`] over the lifecycle, the kill-switch guard and the session collaborators. Lane
//! operations act as the user (`Owner::Manual`).
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpnte_automation::scheduler::Wake;
use vpnte_base::types::{ClientDevice, KillSwitchLevel, Owner};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::ops::Source;
use vpnte_core::settings::{ConnectionMode, RoutingMode, Settings};
use vpnte_forensics::traffic::TrafficStats;
use vpnte_probes::ip_monitor::IpEvidence;
use vpnte_probes::key_health::ProbeCtx;
use vpnte_probes::leak::CheckReport;
use vpnte_probes::ping::PingSample;
use vpnte_servers::model::ProfileId;
use vpnte_servers::store::SelectBy;
use vpnte_tunnel::api::{CaptureKind, ModeKind, Runtime, TunError, TunStatus};
use vpnte_tunnel::fsm::TunnelSnapshot;
use vpnte_tunnel::lifecycle::{
    ConnError, DisconnectReq, Done, KillSwitchView, SessionView, ShutdownReport, StopCause,
    SwitchReq,
};
use vpnte_tunnel::runtime::{EngineExes, EngineStarts};
use vpnte_winnet::wfp::{ExceptionKind, FilterCleanup, KillSwitchException, RemoveReport, Toggles};

use super::guard::Guard;
use super::{TunnelService, decide, probe};
use crate::services::{Engines, KillSwitchStatus, TunnelOps};
use crate::svc_auto::UserAct;
use crate::svc_core::needs_admin;

/// The lifecycle cannot yet see an upstream lookup or the coordinator's
/// preparation. Hold one cancellable intention across both stages. Repeated
/// clicks must not erase the first ticket or attach its answer to another one.
#[derive(Default)]
pub(super) struct Pending(parking_lot::Mutex<Option<CancellationToken>>);

struct Claim<'a> {
    pending: &'a Pending,
    token: CancellationToken,
}

fn cancelled() -> ConnError {
    ConnError::Cancelled(Msg::new("tunnel.lifecycle.lane.startCancelled"))
}

impl Pending {
    fn begin(&self) -> Result<Claim<'_>, ConnError> {
        let mut held = self.0.lock();
        if held.is_some() {
            return Err(ConnError::Refused(Msg::new(
                "tunnel.lifecycle.lane.startInProgress",
            )));
        }
        let token = CancellationToken::new();
        *held = Some(token.clone());
        Ok(Claim {
            pending: self,
            token,
        })
    }

    /// Order the short user-action notification with the claim. No waiting
    /// for IPC, a detector or the lane while holding this mutex.
    fn stop(&self, notify: impl FnOnce(bool)) {
        let mut held = self.0.lock();
        let had_claim = held.is_some();
        if let Some(token) = held.take() {
            token.cancel();
        }
        notify(had_claim);
    }
}

impl Claim<'_> {
    fn admit(&self, notify: impl FnOnce()) -> Result<(), ConnError> {
        let held = self.pending.0.lock();
        if held.as_ref() != Some(&self.token) || self.token.is_cancelled() {
            return Err(cancelled());
        }
        notify();
        Ok(())
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.pending.0.lock().take_if(|t| *t == self.token);
    }
}

fn same_target(before: &Settings, now: &Settings) -> bool {
    before.connection_mode == now.connection_mode
        && before.routing_mode == now.routing_mode
        && (before.connection_mode != ConnectionMode::LocalProxy
            || (before.proxy_type == now.proxy_type && before.proxy_override == now.proxy_override))
}

fn failed(e: AppError) -> ConnError {
    ConnError::Failed(TunError::from(e))
}

impl TunnelService {
    /// Runs a blocking guard operation (WFP calls, store writes) off the async threads.
    async fn guarded<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Guard) -> AppResult<T> + Send + 'static,
    ) -> AppResult<T> {
        let guard = self.guard.clone();
        tokio::task::spawn_blocking(move || f(&guard))
            .await
            .map_err(AppError::internal)?
    }

    fn status(&self) -> TunStatus {
        self.runtime.status().borrow().clone()
    }

    /// The local proxy to chain to: the configured one, else a detected one (Happ & co.).
    /// "Cancel" ends the detection.
    async fn upstream(
        &self,
        s: &Settings,
        token: &CancellationToken,
    ) -> Result<Option<decide::Upstream>, ConnError> {
        if let Some(up) = decide::configured_upstream(s) {
            return Ok(Some(up));
        }
        let detector = crate::svc_tunnel::make_detector(&self.detector);
        let found = tokio::select! {
            biased;
            () = token.cancelled() => return Err(cancelled()),
            found = detector.detect() => found,
        };
        Ok(found.map(|p| decide::Upstream {
            addr: p.addr.to_string(),
            kind: p.kind,
        }))
    }
}

#[async_trait]
impl TunnelOps for TunnelService {
    async fn connect(&self, source: Source) -> Result<Done, ConnError> {
        let claim = self.pending.begin()?;
        let s = self.settings.snapshot();
        if s.routing_mode == RoutingMode::Hard && !self.tun_available() {
            // Never fall back to Soft silently (NOADMIN §2): the message offers it.
            return Err(ConnError::Failed(TunError::new(
                ErrorKind::Permission,
                Msg::new("tunnel.runtime.tunUnavailable"),
            )));
        }
        let upstream = match s.connection_mode {
            ConnectionMode::LocalProxy => self.upstream(&s, &claim.token).await?,
            ConnectionMode::DirectVpn => None,
        };
        let target = decide::connect_target(s.connection_mode, s.routing_mode, upstream)
            .ok_or_else(|| ConnError::NoServer(Msg::new("app.tunnel.noLocalProxy")))?;
        // Never let a delayed detector reconnect after Stop, or connect a
        // saved mode or local endpoint the user just replaced.
        if !self.settings.read(|now| same_target(&s, now)) {
            return Err(cancelled());
        }
        claim.admit(|| {
            if matches!(source, Source::Ui | Source::Tray) {
                self.coord.user_acted(UserAct::Connect);
            }
        })?;
        self.coord
            .start_claimed(target, Owner::Manual, source, Some(claim.token.clone()))
            .await
    }

    async fn disconnect(&self, source: Source) -> Result<Done, ConnError> {
        // Nothing automatic after it (a restore of a lost switch, the retries) until the user
        // connects again.
        self.pending.stop(|_| self.coord.user_acted(UserAct::Stop));
        self.lifecycle
            .disconnect(DisconnectReq::new(StopCause::User, Owner::Manual, source))
            .await
    }

    fn cancel(&self) {
        self.pending.stop(|preparing| {
            // A Stop while preparing has the same meaning as a Stop in
            // the lane. With no operation, only end automatic selection.
            let act = if preparing || self.lifecycle.busy() {
                UserAct::Stop
            } else {
                UserAct::Change
            };
            self.coord.user_acted(act);
            self.lifecycle.cancel_pending();
        });
    }

    fn end_autopick(&self) {
        // Not the lane's Cancel: a switch the choice has in flight runs to its end (cutting it
        // would end the whole session and lift the protection, psmall-b1); the episode stops
        // after it and the session it leaves stays as it is (psmall-b2).
        self.coord.user_acted(UserAct::EndAuto);
    }

    async fn switch_server(&self, id: ProfileId, source: Source) -> Result<Done, ConnError> {
        // A server picked by hand ends every automatic path (and a restore on its way).
        self.pending.stop(|_| self.coord.user_acted(UserAct::Pick));
        let servers = self.servers.clone();
        let pick = id.clone();
        tokio::task::spawn_blocking(move || servers.select(&pick, SelectBy::User))
            .await
            .map_err(|e| failed(AppError::internal(e)))?
            .map_err(failed)?;
        let status = self.status();
        if !(status.running && status.mode == Some(ModeKind::DirectVpn)) {
            // Idle, or a local-proxy session: the selection is all there is to do.
            return Ok(Done::default());
        }
        self.lifecycle
            .switch_upstream(SwitchReq::new(id.0, Owner::Manual, source))
            .await
    }

    async fn apply_settings_change(&self, old: Settings, new: Settings) -> Result<Done, ConnError> {
        // A changed setting is the user's action: automatic paths that began before give up.
        self.coord.user_acted(UserAct::Change);
        let mut change = decide::settings_change(&old, &new);
        let mode = self.lifecycle.session().borrow().as_ref().map(|s| s.mode);
        let in_flight =
            self.lifecycle.busy() || self.lifecycle.snapshot().borrow().transition.is_some();
        match bypass_restart(mode, in_flight, &old, &new) {
            Bypass::Now => change.restart.push("proxyBypass"),
            Bypass::AfterLane => bypass_after_lane(self.lifecycle.clone()),
            Bypass::Never => {}
        }
        if let Some(every) = change.check_interval {
            self.ip.ip.set_interval(every);
        }
        if change.rule_sets {
            self.rule_sets.notify_one();
        }
        let level = match change.kill_switch {
            Some(level) => self.guarded(move |g| g.set_level(level)).await,
            None => Ok(()),
        };
        let done = if change.restart.is_empty() {
            Ok(Done::default())
        } else {
            let reason = format!("settings changed: {}", change.restart.join(", "));
            // The adaptive bypass decides the mode of a settings restart (off → baseline).
            let running = self
                .lifecycle
                .session()
                .borrow()
                .as_ref()
                .map(|s| s.adaptive);
            let mode = running.map(|m| self.automation.adaptive.restart_mode(m));
            match (running, mode) {
                (Some(running), Some(mode)) if mode != running => {
                    self.lifecycle
                        .restart_adaptive(mode, None, Owner::Manual)
                        .await
                }
                _ => {
                    self.lifecycle
                        .restart_with_last(reason, Owner::Manual, Source::Ui)
                        .await
                }
            }
        };
        level.map_err(failed)?;
        done
    }

    fn snapshot(&self) -> watch::Receiver<TunnelSnapshot> {
        self.lifecycle.snapshot()
    }

    fn session(&self) -> watch::Receiver<Option<SessionView>> {
        self.lifecycle.session()
    }

    fn session_key(&self) -> Option<[u8; 16]> {
        self.lifecycle.session_key()
    }

    fn runtime_status(&self) -> watch::Receiver<TunStatus> {
        self.runtime.status()
    }

    async fn repair_idle(&self, job: crate::services::IdleRepair) -> AppResult<()> {
        self.lifecycle.commit_while_idle(job).await?
    }

    async fn kill_switch(&self) -> KillSwitchStatus {
        match self.guarded(|g| Ok(g.status())).await {
            Ok(status) => status,
            Err(e) => {
                tracing::warn!(error = %e, "kill-switch read-back failed");
                self.guard.saved_status()
            }
        }
    }

    async fn apply_config_transfer(
        &self,
        expected: vpnte_winnet::wfp::ProtectionSettings,
        next: vpnte_winnet::wfp::ProtectionSettings,
        publish: crate::services::PublishConfig,
    ) -> AppResult<()> {
        let guard = self.guard.clone();
        let status = self.runtime.status();
        let session = self.lifecycle.session();
        let snapshot = self.lifecycle.snapshot();
        let pause = self.lifecycle.kill_switch();
        let rotation = self.automation.rotation.clone();
        let changed = next != expected;
        let result = self
            .lifecycle
            .commit_while_idle(move || {
                if status.borrow().running
                    || session.borrow().is_some()
                    || pause.borrow().pause.is_some()
                    || !matches!(
                        snapshot.borrow().state,
                        vpnte_tunnel::fsm::TunnelState::Disconnected
                            | vpnte_tunnel::fsm::TunnelState::Blocked
                    )
                {
                    return Err(AppError::conflict(Msg::new(
                        "app.settings.transfer.disconnect",
                    )));
                }
                rotation.while_idle(|| guard.apply_transfer(&expected, &next, publish))
            })
            .await?;
        if result.is_ok() {
            self.coord.user_acted(UserAct::Change);
            if changed {
                self.lifecycle.kill_switch_changed();
            }
        }
        result
    }

    async fn set_kill_switch_level(&self, level: KillSwitchLevel) -> AppResult<()> {
        self.coord.user_acted(UserAct::Change);
        self.guarded(move |g| g.set_level(level)).await?;
        // The live session follows the new level at once: a later drop pauses, or not, as the
        // user just chose (fix-ks a1).
        self.lifecycle.kill_switch_changed();
        // A level change ends a pause (research 5.2): with the kill switch off nothing should
        // hold the internet any more, so the paused session ends like «Продолжить без VPN».
        let paused = self.lifecycle.kill_switch().borrow().pause.is_some();
        if level == KillSwitchLevel::Off && paused {
            self.lifecycle
                .disconnect(DisconnectReq::new(
                    StopCause::User,
                    Owner::Manual,
                    Source::Ui,
                ))
                .await?;
        }
        Ok(())
    }

    async fn set_protection_toggles(&self, toggles: Toggles) -> AppResult<()> {
        // A changed setting (and its restart) is the user's doing, not a fault to repair.
        self.coord.user_acted(UserAct::Change);
        let reshaped = self.guarded(move |g| g.set_toggles(toggles)).await?;
        // Leak protection selects the TUN form (dual stack, native DNS); a Soft session has none.
        if reshaped && self.status().capture == Some(CaptureKind::Tun) {
            self.lifecycle
                .restart_with_last("leak protection changed", Owner::Manual, Source::Ui)
                .await?;
        }
        Ok(())
    }

    async fn add_exception(
        &self,
        kind: ExceptionKind,
        value: String,
        label: String,
    ) -> AppResult<KillSwitchException> {
        self.guarded(move |g| g.add_exception(kind, &value, &label))
            .await
    }

    async fn remove_exception(&self, id: String) -> AppResult<()> {
        self.guarded(move |g| g.remove_exception(&id)).await
    }

    async fn cleanup_filters(&self, mode: FilterCleanup) -> AppResult<RemoveReport> {
        if !self.tun_available() {
            return Err(needs_admin());
        }
        let guard = self.guard.clone();
        if let FilterCleanup::RepairIdle { expected } = mode {
            let status = self.runtime.status();
            let session = self.lifecycle.session();
            let snapshot = self.lifecycle.snapshot();
            let pause = self.lifecycle.kill_switch();
            return self
                .lifecycle
                .commit_while_idle(move || {
                    let s = status.borrow().clone();
                    let fsm = snapshot.borrow().clone();
                    if s.running
                        || s.pid.is_some()
                        || s.session.is_some()
                        || session.borrow().is_some()
                        || pause.borrow().pause.is_some()
                        || fsm.transition.is_some()
                        || fsm.pid.is_some()
                        || fsm.state != vpnte_tunnel::fsm::TunnelState::Disconnected
                    {
                        return Err(vpnte_winnet::wfp::ProtectionError::SessionActive.into());
                    }
                    guard.repair_filters(expected)
                })
                .await?;
        }
        // The manual escape hatch alone works in blocked / unknown / error states.
        self.lifecycle
            .maintenance(move || async move {
                tokio::task::spawn_blocking(move || guard.release())
                    .await
                    .map_err(AppError::internal)?
            })
            .await?
    }

    fn ip_evidence(&self) -> watch::Receiver<IpEvidence> {
        self.ip.ip.subscribe()
    }

    async fn leak_check(&self, cancel: CancellationToken) -> AppResult<CheckReport> {
        let settings = self.settings.snapshot();
        let status = self.status();
        let evidence = self.ip.ip.evidence();
        let in_service = self.runtime.in_service();
        let self_test = self
            .ip
            .leaks
            .as_ref()
            .and_then(|l| l.samples.latest_for(in_service));
        let logs = probe::EngineLogs::of(&status, in_service);
        probe::leak_check(
            self.ip.reader(),
            &settings,
            &status,
            evidence,
            self_test,
            logs,
            &cancel,
        )
        .await
    }

    fn traffic(&self) -> watch::Receiver<TrafficStats> {
        self.forensics.traffic()
    }

    async fn ping(
        &self,
        ids: Vec<ProfileId>,
        cancel: CancellationToken,
    ) -> AppResult<Vec<(ProfileId, Option<PingSample>)>> {
        let net = probe::net_path(&self.runtime.status().borrow());
        probe::ping(&self.servers, ids, net, cancel).await
    }

    fn probe_ctx(&self, device: ClientDevice) -> ProbeCtx {
        let engine = self.settings.read(|s| s.proxy_engine);
        probe::probe_ctx(
            &Engines::from(&*self.exes.borrow()),
            engine,
            device,
            &self.runtime.status().borrow(),
        )
    }

    fn tun_available(&self) -> bool {
        self.guard.tun_available()
    }

    fn service_protocol(&self) -> Option<u32> {
        let remote = self.runtime.remote();
        remote.installed().then(|| remote.protocol()).flatten()
    }

    async fn service_legacy_inventory(&self) -> Option<bool> {
        self.runtime.remote().legacy_inventory().await
    }

    fn service_rule_sets(&self) -> Option<vpnte_service::proto::RuleSetsWire> {
        let remote = self.runtime.remote();
        let status = self.runtime.status();
        let status = status.borrow();
        // Only the service's own running session: its report says nothing of a proxy one.
        let tunnel = status.running && status.capture == Some(CaptureKind::Tun);
        (tunnel && remote.installed())
            .then(|| remote.rule_sets())
            .flatten()
    }

    fn service_present(&self) -> bool {
        self.runtime.remote().installed()
    }

    fn service_losses(&self) -> Option<watch::Receiver<u64>> {
        Some(self.runtime.remote().losses())
    }

    fn service_starting(&self) -> bool {
        self.runtime.remote().starting()
    }

    fn service_outdated(&self) -> bool {
        let remote = self.runtime.remote();
        remote.installed() && remote.outdated()
    }

    fn service_installed(&self) -> bool {
        let remote = self.runtime.remote();
        let installed = remote.recheck();
        if installed {
            remote.reinstalled();
            self.guard.service_installed();
        }
        installed
    }

    fn resumed(&self) {
        self.lifecycle.resumed();
        // The protection and the DNS capture are re-checked at once (RU audit item 11).
        self.ip.resumed();
        // A schedule boundary may have passed while the machine slept.
        self.automation.scheduler.wake(Wake::Resume);
    }

    fn proxies(&self) -> Option<crate::svc_proxies::ProxySlots> {
        Some(self.proxies.slots())
    }

    fn live_checks(&self) -> Option<std::sync::Arc<vpnte_probes::live::LiveCheckService>> {
        self.live.clone()
    }

    fn kill_switch_view(&self) -> watch::Receiver<KillSwitchView> {
        self.lifecycle.kill_switch()
    }

    async fn retry_now(&self) -> bool {
        self.coord.user_acted(UserAct::Change);
        self.lifecycle.retry_now().await
    }

    fn set_engines(&self, engines: Engines) -> bool {
        // An elevated process holding the WFP filters keeps the start's engines: its permits
        // name those paths, so a new file would be blocked.
        if self.guard.wfp.is_some() {
            return false;
        }
        self.exes.send_replace(EngineExes {
            singbox: engines.singbox,
            xray: engines.xray,
        });
        true
    }

    fn engine_starts(&self) -> Option<watch::Receiver<EngineStarts>> {
        Some(self.starts.clone())
    }

    fn engines(&self) -> Option<Engines> {
        Some(Engines::from(&*self.exes.borrow()))
    }

    async fn reconnect(&self, reason: String) -> Result<Done, ConnError> {
        self.coord.user_acted(UserAct::Change);
        self.lifecycle
            .restart_with_last(reason, Owner::Manual, Source::Ui)
            .await
    }

    fn always_available(&self) -> bool {
        self.guard.always_available()
    }

    fn proxy_taken(&self) -> watch::Receiver<bool> {
        super::soft::taken::subscribe()
    }

    async fn reclaim_proxy(&self) -> vpnte_base::AppResult<()> {
        self.soft.reclaim().await
    }

    async fn clear_traffic_history(&self) -> vpnte_base::AppResult<()> {
        self.domains.clear().await
    }

    async fn prepare_shutdown(&self, budget: Duration) -> ShutdownReport {
        let deadline = Instant::now() + budget;
        let left = || {
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(500))
        };
        // An upstream detection may not have reached the lifecycle yet.
        self.pending.stop(|_| {});
        let mut report = self.lifecycle.shutdown(budget).await;
        if tokio::time::timeout(left(), self.automation.privacy.session_down())
            .await
            .is_err()
        {
            tracing::warn!("location privacy rollback timed out");
        }
        // On exit the tweaks are always rolled back (NOADMIN §2), also when the lane ran out of
        // time; the journal is serialised, so a rollback still running in the lane is harmless.
        if self.soft.soft.is_applied() {
            report.soft_restored = matches!(
                tokio::time::timeout(left(), self.soft.restore()).await,
                Ok(Ok(()))
            );
        }
        report
    }

    async fn resume_after_refusal(&self) -> bool {
        // A completed stop needs its receipt as well as clean current evidence.
        // The actor checks the evidence again when it handles Reopen.
        let snapshot = self.lifecycle.snapshot().borrow().clone();
        snapshot.state == vpnte_tunnel::fsm::TunnelState::Disconnected
            && snapshot.transition.is_none()
            && tokio::time::timeout(Duration::from_millis(500), self.lifecycle.reopen())
                .await
                .unwrap_or(false)
    }

    async fn finish_shutdown(&self, budget: Duration) {
        let deadline = Instant::now() + budget;
        let left = || {
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(500))
        };
        if tokio::time::timeout(left(), self.forensics.flush())
            .await
            .is_err()
        {
            tracing::warn!("domain history flush timed out");
        }
        // Slots stop with the app (their engines would die with the kill-on-close job anyway;
        // this ends them cleanly and closes the control API).
        if tokio::time::timeout(left(), self.proxies.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("external proxies shutdown timed out");
        }
        if let Some(live) = &self.live
            && tokio::time::timeout(left(), live.shutdown()).await.is_err()
        {
            tracing::warn!("live check shutdown timed out");
        }
        let guard = self.guard.clone();
        let closing = tokio::task::spawn_blocking(move || guard.shutdown());
        if tokio::time::timeout(left(), closing).await.is_err() {
            tracing::warn!("protection shutdown timed out");
        }
    }
}

/// What an edit of «Не через прокси» asks of the running engine.
#[derive(Debug, PartialEq, Eq)]
enum Bypass {
    Never,
    Now,
    /// A connect, switch or recovery is in flight and may have read the list before the save.
    AfterLane,
}

/// Review live2-a2: a Proxy-capture engine carries «Не через прокси» as direct-out rules built at
/// its start, so an edited list restarts it; else a removed entry keeps leaving directly for the
/// rest of the session. The TUN never reads the list, and no engine reads the automatic
/// exceptions switch (speed2-b4: the system proxy follows it at once). An edit while a lane
/// operation or a recovery runs restarts once that ends (speed2-a3/b2).
fn bypass_restart(
    mode: Option<vpnte_tunnel::history::SessionMode>,
    in_flight: bool,
    old: &Settings,
    new: &Settings,
) -> Bypass {
    if old.proxy_bypass == new.proxy_bypass {
        Bypass::Never
    } else if in_flight {
        Bypass::AfterLane
    } else if mode == Some(vpnte_tunnel::history::SessionMode::Soft) {
        Bypass::Now
    } else {
        Bypass::Never
    }
}

/// Once the lane is free and no recovery runs, a Proxy-capture session restarts with the
/// current list (the run that came up may have been built from the list before the edit).
fn bypass_after_lane(lifecycle: vpnte_tunnel::lifecycle::Lifecycle) {
    tokio::spawn(async move {
        let mut snapshot = lifecycle.snapshot();
        loop {
            lifecycle.idle().await;
            if snapshot.wait_for(|s| s.transition.is_none()).await.is_err() {
                // The lifecycle is gone (shutdown): nothing to restart.
                return;
            }
            if !lifecycle.busy() {
                break;
            }
        }
        let soft = lifecycle.session().borrow().as_ref().map(|s| s.mode)
            == Some(vpnte_tunnel::history::SessionMode::Soft);
        if !soft {
            return;
        }
        let reason = "settings changed: proxyBypass".to_owned();
        if let Err(e) = lifecycle
            .restart_with_last(reason, Owner::Manual, Source::Ui)
            .await
        {
            tracing::warn!(error = %e, "bypass restart after the lane not run");
        }
    });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use vpnte_base::types::KillSwitchLevel;
    use vpnte_core::ops::Source;
    use vpnte_servers::model::ProfileId;

    use crate::api_settings::test_support::{FakeTunnel, TempDir, backend};

    #[test]
    fn a_late_lookup_cannot_connect_after_stop_or_steal_the_next_cancel() {
        let pending = super::Pending::default();
        let first = pending.begin().unwrap();
        assert!(matches!(pending.begin(), Err(super::ConnError::Refused(_))));
        pending.stop(|claimed| assert!(claimed));
        assert!(first.token.is_cancelled());
        let second = pending.begin().unwrap();
        assert!(matches!(
            first.admit(|| panic!("late connect")),
            Err(super::ConnError::Cancelled(_))
        ));
        drop(first);
        let mut notified = false;
        second.admit(|| notified = true).unwrap();
        assert!(notified && !second.token.is_cancelled());
        pending.stop(|claimed| assert!(claimed));
        assert!(second.token.is_cancelled());
        drop(second);
        drop(pending.begin().unwrap());
        pending.stop(|claimed| assert!(!claimed, "dropped request left no stale owner"));
    }

    #[test]
    fn an_old_connect_only_accepts_the_same_routing_target() {
        let old = super::Settings {
            connection_mode: super::ConnectionMode::LocalProxy,
            ..Default::default()
        };
        let mut now = old.clone();
        now.desktop_notifications = !now.desktop_notifications;
        assert!(super::same_target(&old, &now));
        now.connection_mode = super::ConnectionMode::DirectVpn;
        assert!(!super::same_target(&old, &now));
        now = old.clone();
        now.routing_mode = match old.routing_mode {
            super::RoutingMode::Hard => super::RoutingMode::Soft,
            super::RoutingMode::Soft => super::RoutingMode::Hard,
        };
        assert!(!super::same_target(&old, &now));
    }

    /// Review fix b1/a2/a4 (the user always wins): Cancel, Disconnect, a server picked by hand
    /// and a changed setting reach the automatic paths as the user's actions; a Cancel with
    /// nothing in flight ends them without counting as a stop. Unelevated, nothing starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_users_lane_actions_reach_automation() {
        let dir = TempDir::new("ops-user-acts");
        let b = backend(&dir, FakeTunnel::new(false));
        let built = super::super::build(&b).expect("tunnel service");
        let (t, acts) = (built.tunnel.clone(), built.automation.coord.user_acts());
        let now = || {
            let a = *acts.borrow();
            (a.seq, a.stopped)
        };
        t.cancel();
        assert_eq!(
            now(),
            (1, false),
            "nothing in flight: an action, not a stop"
        );
        let _ = t
            .switch_server(ProfileId::from("missing"), Source::Ui)
            .await;
        assert_eq!(now(), (2, false), "a server picked by hand");
        let _ = t.disconnect(Source::Ui).await;
        assert_eq!(
            now(),
            (3, true),
            "a stop: nothing automatic until a connect"
        );
        let settings = b.settings.snapshot();
        let _ = t.apply_settings_change(settings.clone(), settings).await;
        assert_eq!(now(), (4, true), "a changed setting");
        let _ = t.set_kill_switch_level(KillSwitchLevel::Off).await;
        assert_eq!(now(), (5, true), "the kill switch's level");
        let _ = t.shutdown(Duration::from_secs(5)).await;
        b.shutdown.cancel();
    }

    /// Review live2-a2: an edited «Не через прокси» list restarts a Proxy-capture session (its
    /// engine carries the entries as direct rules), never a TUN one or an unchanged list;
    /// speed2-b4: the automatic exceptions switch alone restarts nothing; speed2-a3/b2: an edit
    /// during a connect, switch or recovery restarts once that ends.
    #[test]
    fn a_bypass_edit_restarts_only_a_proxy_session() {
        use super::{Bypass, bypass_restart};
        use vpnte_tunnel::history::SessionMode;
        let old = vpnte_core::settings::Settings::default();
        let mut new = old.clone();
        new.proxy_bypass = vec!["example.org".into()];
        let soft = Some(SessionMode::Soft);
        assert_eq!(bypass_restart(soft, false, &old, &new), Bypass::Now);
        let hard = Some(SessionMode::Hard);
        assert_eq!(bypass_restart(hard, false, &old, &new), Bypass::Never);
        assert_eq!(bypass_restart(None, false, &old, &new), Bypass::Never);
        assert_eq!(bypass_restart(soft, false, &old, &old), Bypass::Never);
        let mut auto = old.clone();
        auto.proxy_bypass_auto = !old.proxy_bypass_auto;
        assert_eq!(bypass_restart(soft, false, &old, &auto), Bypass::Never);
        assert_eq!(bypass_restart(None, true, &old, &new), Bypass::AfterLane);
        assert_eq!(bypass_restart(soft, true, &old, &new), Bypass::AfterLane);
        assert_eq!(bypass_restart(soft, true, &old, &auto), Bypass::Never);
    }
}
