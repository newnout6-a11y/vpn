//! The hub's operations behind the API methods. A state-changing one runs on its own backend
//! task, so it completes when the page is left mid-call, and publishes what it changed before it
//! returns; measurements (pings) stop with their caller instead.
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use vpnte_base::types::{Level, Notice};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::ops::{FeatureKind, RunOpts, Source};
use vpnte_probes::leak::{CheckReport, CheckStatus};
use vpnte_probes::ping::PingSample;
use vpnte_servers::model::ProfileId;
use vpnte_tunnel::api::ModeKind;
use vpnte_tunnel::lifecycle::{ConnError, DEFAULT_TIMEOUT, Done};
use vpnte_ui::panels::Selected;
use vpnte_ui::tray::QuitMode;

use super::{Hub, LeakFact, project};
use crate::services::TunnelOps;
use crate::support::{blocking, detached};

/// The tunnel's share of the app-exit cleanup (the whole exit stays within ~15 s).
const QUIT_TUNNEL_BUDGET: Duration = Duration::from_secs(12);
/// Draining the feature operations at exit.
const QUIT_OPS_BUDGET: Duration = Duration::from_secs(3);

/// Who shows a lane call's warnings to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shows {
    /// Nobody else: they become notices (connect, server switch).
    Notices,
    /// The call's own answer carries them («off, but …» of a disconnect).
    Answer,
}

/// Counts a lane call in `Hub::inflight` for its whole life, a panic included.
struct InFlight(Arc<Hub>);

impl InFlight {
    fn new(hub: &Arc<Hub>) -> Self {
        hub.inflight.send_modify(|n| *n += 1);
        Self(hub.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.inflight.send_modify(|n| *n = n.saturating_sub(1));
    }
}

impl Hub {
    fn tunnel(&self) -> AppResult<Arc<dyn TunnelOps>> {
        Ok(self.backend.tunnel()?.clone())
    }

    /// A lane call (connect, disconnect) on a backend task, counted for a cancel; the views are
    /// republished when it starts and when it ends. `shows` = who shows the call's warnings.
    pub(super) async fn lane<F, Fut>(self: &Arc<Self>, shows: Shows, call: F) -> AppResult<Done>
    where
        F: FnOnce(Arc<dyn TunnelOps>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Done, ConnError>> + Send + 'static,
    {
        let tunnel = self.tunnel()?;
        let hub = self.clone();
        detached(async move {
            let counted = InFlight::new(&hub);
            hub.publish_all();
            // The previous rollback may have completed after the tray's deadline.
            // A manual disconnect can also finish it. Never re-open under a new quit.
            hub.resume_after_refusal(&*tunnel).await;
            let res = call(tunnel.clone()).await;
            if res.is_ok() {
                hub.resume_after_refusal(&*tunnel).await;
            }
            hub.lane_ended(&res, shows);
            drop(counted);
            hub.publish_all();
            res.map_err(AppError::from)
        })
        .await
    }

    /// A lane call's warnings (Xray's dropped settings, unresolved names, …) reach the user once
    /// (SERVICES: `Done::warnings` are extra messages to show): the call's answer carries the
    /// first one when it can (see [`unanswered`]), every other one becomes a notice; while a
    /// cancel is pending they go to its answer instead.
    fn lane_ended(&self, res: &Result<Done, ConnError>, shows: Shows) {
        let warnings = match res {
            Ok(done) => done.warnings.as_slice(),
            Err(err) => err.warnings(),
        };
        // Messages for the user (a notice or the answer), not faults of the app: info, so the
        // diagnostics' app-log check does not count them (owner logs O-2 / O-3).
        for w in warnings {
            tracing::info!(key = %w.key, "connection call finished with a note");
        }
        let rest = unanswered(warnings, shows, res.is_ok());
        let mut local = self.local.lock();
        if local.conn.cancelling {
            local.cancel_warnings.extend_from_slice(rest);
            return;
        }
        drop(local);
        self.warn_all(rest.iter().cloned());
    }

    /// Each message as a warning notice.
    fn warn_all(&self, warnings: impl IntoIterator<Item = Msg>) {
        for w in warnings {
            self.backend
                .notifier
                .notify(Notice::new(Level::Warn, w), None);
        }
    }

    /// «Отменить» on the automatic choice's strip: the choice stops, the session stays.
    pub(super) fn end_autopick(&self) -> AppResult<()> {
        self.tunnel()?.end_autopick();
        Ok(())
    }

    /// The «Отмена» button: publishes `cancelling` at once, stops the connect or switch in flight
    /// and answers when it is over (no lane call of ours left, no transition in the snapshot).
    pub(super) async fn cancel(self: &Arc<Self>) -> AppResult<Option<Msg>> {
        let tunnel = self.tunnel()?;
        let hub = self.clone();
        detached(async move {
            {
                let mut local = hub.local.lock();
                if local.conn.cancelling {
                    return Ok(None);
                }
                local.conn.cancelling = true;
                local.cancel_warnings.clear();
            }
            hub.publish_all();
            tunnel.cancel();
            let settled = timeout(DEFAULT_TIMEOUT, hub.idle()).await;
            let warnings = {
                let mut local = hub.local.lock();
                local.conn.cancelling = false;
                std::mem::take(&mut local.cancel_warnings)
            };
            hub.publish_all();
            let (answer, rest) = answer_and_rest(warnings, settled.is_ok());
            hub.warn_all(rest);
            settled.map(|()| answer).map_err(|_| AppError::timeout())
        })
        .await
    }

    /// Returns once no lane call of ours runs and the lifecycle shows no transition.
    async fn idle(&self) {
        let mut inflight = self.inflight.subscribe();
        let Some(mut snap) = self.watches.as_ref().map(|w| w.snapshot.clone()) else {
            return;
        };
        loop {
            let busy =
                *inflight.borrow_and_update() > 0 || snap.borrow_and_update().transition.is_some();
            if !busy {
                return;
            }
            tokio::select! {
                r = inflight.changed() => if r.is_err() { return },
                r = snap.changed() => if r.is_err() { return },
            }
        }
    }
}

impl Hub {
    /// Selects server `id`; a live server session switches over (the slab shows SWITCH with the
    /// target's name). The optimistic selection is published first.
    pub(super) async fn select(self: &Arc<Self>, id: String) -> AppResult<Selected> {
        let tunnel = self.tunnel()?;
        let hub = self.clone();
        detached(async move {
            let list = hub.backend.servers.view();
            if !list.fallback && list.active.as_ref().is_some_and(|a| a.as_str() == id) {
                return Ok(Selected::Done);
            }
            let name = list
                .servers
                .iter()
                .find(|s| s.id.as_str() == id)
                .map(|s| s.name.clone());
            let live = hub.watches.as_ref().is_some_and(|w| {
                let status = w.status.borrow();
                status.running && status.mode == Some(ModeKind::DirectVpn)
            });
            {
                let mut local = hub.local.lock();
                local.pending_active = Some(id.clone());
                local.conn.switching = name.filter(|_| live);
            }
            let counted = InFlight::new(&hub);
            hub.publish_all();
            let res = tunnel.switch_server(ProfileId::from(id), Source::Ui).await;
            hub.lane_ended(&res, Shows::Notices);
            {
                let mut local = hub.local.lock();
                local.pending_active = None;
                local.conn.switching = None;
            }
            drop(counted);
            hub.publish_all();
            match res {
                Ok(_) => Ok(Selected::Done),
                Err(ConnError::Cancelled(_)) => Ok(Selected::Cancelled),
                Err(err) => Err(err.into()),
            }
        })
        .await
    }

    /// Pings servers `ids`; the tunnel records each result in the server list as it lands. A
    /// measurement, not a change: it stops when the caller goes away (and at app exit).
    pub(super) async fn ping(
        &self,
        ids: Vec<ProfileId>,
    ) -> AppResult<Vec<(ProfileId, Option<PingSample>)>> {
        let tunnel = self.tunnel()?;
        let cancel = self.backend.shutdown.child_token();
        let _stop = cancel.clone().drop_guard();
        let res = tunnel.ping(ids, cancel).await;
        self.publish_servers();
        res
    }

    /// The leak check as a registry operation (one at a time, app-wide). Its verdict becomes the
    /// start page's fact unless a transition happened meanwhile; a failed run leaves no verdict.
    pub(super) async fn leak_check(self: &Arc<Self>, source: Source) -> AppResult<CheckReport> {
        let tunnel = self.tunnel()?;
        let hub = self.clone();
        detached(async move {
            let (epoch, network) = {
                let local = hub.local.lock();
                (local.epoch, local.route_network.clone())
            };
            let opts = RunOpts {
                source,
                ..RunOpts::default()
            };
            let res = hub
                .backend
                .ops
                .run(FeatureKind::LeakCheck, opts, move |lease| async move {
                    let token = lease.token().clone();
                    lease
                        .wait(async move {
                            crate::api_maintenance::observe_session(
                                tunnel.as_ref(),
                                network,
                                &token,
                                tunnel.leak_check(token.clone()),
                            )
                            .await
                        })
                        .await?
                })
                .await;
            {
                let mut local = hub.local.lock();
                if local.epoch != epoch {
                    // Do not announce a stale success or leak from the tray or the log.
                    return Err(AppError::cancelled());
                }
                local.leak = res.as_ref().map_or_else(|_| LeakFact::default(), LeakFact::of);
            }
            hub.publish_dashboard();
            if let Ok(report) = &res {
                // The page shows only the verdict; the log keeps which checks need attention,
                // tagged as a check's own finding: the health check's app-log item does not
                // count it again (owner logs O-3).
                for item in &report.items {
                    if matches!(item.status, CheckStatus::Warn | CheckStatus::Fail) {
                        tracing::warn!(item = item.id, status = ?item.status, event_code = "leak-check-finding", "leak check finding");
                    }
                }
            }
            res
        })
        .await
    }

    /// «Проверить маршрут» from the tray: the leak check, its verdict as a notice.
    pub(super) async fn check_route(self: &Arc<Self>) -> AppResult<()> {
        let report = self.leak_check(Source::Tray).await?;
        let (status, headline) = self.shown_check(&report);
        let notice = Notice {
            level: project::check_level(status),
            title: Msg::new("app.dashboard.routeCheck"),
            body: Some(headline),
        };
        // Asked for by the user: no category, so no notification switch hides the answer.
        self.backend.notifier.notify(notice, None);
        Ok(())
    }
}

impl Hub {
    /// A finished check as the start page's leak fact reads it (lab L12-4): the mascot and the
    /// tray's notice say what the page says.
    pub(super) fn shown_check(&self, report: &CheckReport) -> (CheckStatus, Msg) {
        let explained = {
            let view = self.dash.borrow();
            project::ipv4_explained(&view.conn, view.same_exit)
        };
        project::shown_check(report, explained)
    }

    /// Reads the kill switch back (shown as «Проверяем» meanwhile); of overlapping reads only
    /// the latest one lands.
    pub(super) async fn read_firewall(&self) {
        let Some(w) = &self.watches else {
            return;
        };
        let seq = {
            let mut local = self.local.lock();
            local.firewall_seq += 1;
            local.firewall.checking = true;
            local.firewall_seq
        };
        self.publish_dashboard();
        let status = w.tunnel.kill_switch().await;
        {
            let mut local = self.local.lock();
            if local.firewall_seq != seq {
                return;
            }
            local.firewall = project::firewall(&status);
            local.kill_switch = project::kill_switch_engaged(&status);
        }
        self.publish_dashboard();
        self.publish_tray();
    }

    /// [`Hub::read_firewall`] on its own task.
    pub(super) fn refresh_firewall(self: &Arc<Self>) {
        let hub = self.clone();
        tokio::spawn(async move { hub.read_firewall().await });
    }

    /// «Перепроверить»: a fresh kill-switch read-back, published through the page.
    pub(super) async fn recheck_firewall(self: &Arc<Self>) -> AppResult<()> {
        let hub = self.clone();
        detached(async move {
            hub.read_firewall().await;
            Ok(())
        })
        .await
    }

    /// Removes our filters after a session (`Permission` unelevated, `Conflict` in a session);
    /// the read-back that follows shows what is left either way.
    pub(super) async fn release_kill_switch(self: &Arc<Self>) -> AppResult<()> {
        let tunnel = self.tunnel()?;
        let hub = self.clone();
        detached(async move {
            let res = tunnel
                .cleanup_filters(vpnte_winnet::wfp::FilterCleanup::Manual)
                .await;
            hub.read_firewall().await;
            let report = res?;
            tracing::info!(
                filters = report.filters,
                "kill-switch filters removed by the user"
            );
            Ok(())
        })
        .await
    }

    /// «Подключить» in the paused state: the paused session retries at once; `false` when nothing
    /// is paused any more (it just came back, or the user ended it).
    pub(super) async fn retry_now(self: &Arc<Self>) -> AppResult<bool> {
        let tunnel = self.tunnel()?;
        detached(async move { Ok(tunnel.retry_now().await) }).await
    }

    /// «Вернуть»: our proxy-mode session takes the system proxy back from another program; the
    /// line follows the read-back the soft tweaks publish.
    pub(super) async fn reclaim_proxy(self: &Arc<Self>) -> AppResult<()> {
        let tunnel = self.tunnel()?;
        detached(async move { tunnel.reclaim_proxy().await }).await
    }

    /// Puts the exit address on the secret clipboard (cleared after a minute).
    pub(super) async fn copy_ip(&self, ip: IpAddr) -> AppResult<()> {
        let backend = self.backend.clone();
        detached(async move {
            // Started on a backend task: the clipboard's owner task needs the runtime.
            let _ = backend.clipboard();
            blocking(move || backend.clipboard().copy(&ip.to_string()))
                .await
                .map(|_| ())
        })
        .await
    }

    /// Saves Smart RU. It applies on the next connect, as the page and the mascot say: a running
    /// tunnel is not restarted for it.
    pub(super) async fn set_smart_ru(self: &Arc<Self>, on: bool) -> AppResult<()> {
        let hub = self.clone();
        detached(async move {
            let settings = hub.backend.settings.clone();
            blocking(move || settings.update(|s| s.smart_ru_split = on)).await?;
            hub.publish_dashboard();
            Ok(())
        })
        .await
    }

    pub(super) async fn resume_after_refusal(&self, tunnel: &dyn TunnelOps) {
        if let Ok(mut refused) = self.backend.exit_gate.try_lock()
            && *refused
            && !self.backend.shutdown.is_cancelled()
            && tunnel.resume_after_refusal().await
        {
            *refused = false;
        }
    }

    /// The bounded app-exit cleanup (SERVICES.md order). `Err` refuses the exit: under
    /// [`QuitMode::Restore`] when Soft's system proxy could not be rolled back.
    pub(super) async fn quit(self: &Arc<Self>, mode: QuitMode) -> AppResult<()> {
        let hub = self.clone();
        detached(async move {
            let backend = &hub.backend;
            let mut refused = backend.exit_gate.lock().await;
            if backend.shutdown.is_cancelled() {
                return Ok(());
            }
            let started = tokio::time::Instant::now();
            let tunnel = backend.tunnel().ok();
            if let Some(tunnel) = &tunnel {
                let report = tunnel.prepare_shutdown(QUIT_TUNNEL_BUDGET).await;
                tracing::info!(?report, ?mode, "app-exit cleanup of the tunnel");
                if mode == QuitMode::Restore && !report.soft_restored {
                    *refused = true;
                    return Err(AppError::msg(
                        ErrorKind::Internal,
                        Msg::new("app.dashboard.restoreFailed"),
                    ));
                }
            }
            // Refusal keeps observers and the guard alive, not tunnel admission. Its
            // previous proxy ownership was not proven safe, so do not reopen the lane.
            backend.shutdown.cancel();
            if let Some(tunnel) = &tunnel {
                tunnel
                    .finish_shutdown(QUIT_TUNNEL_BUDGET.saturating_sub(started.elapsed()))
                    .await;
            }
            if timeout(QUIT_OPS_BUDGET, backend.ops.close()).await.is_err() {
                tracing::warn!("feature operations still draining at exit");
            }
            if let Some(clipboard) = backend.clipboard.get() {
                clipboard.shutdown();
            }
            tracing::info!("exit cleanup done");
            // Last: drains the app log (the process exits without running destructors).
            drop(backend.log.lock().take());
            Ok(())
        })
        .await
    }
}

/// The warnings a lane call's answer does not carry. The UI's answer holds one message: a
/// successful `Shows::Answer` call (disconnect) carries the first warning, a failed one answers
/// with its error, so all of them are left.
fn unanswered(warnings: &[Msg], shows: Shows, ok: bool) -> &[Msg] {
    let carried = usize::from(shows == Shows::Answer && ok).min(warnings.len());
    &warnings[carried..]
}

/// A cancel's answer (its first warning, once it settled) and the warnings left for notices
/// (all of them after a timeout, which answers with its error).
fn answer_and_rest(warnings: Vec<Msg>, settled: bool) -> (Option<Msg>, Vec<Msg>) {
    let mut warnings = warnings.into_iter();
    let answer = if settled { warnings.next() } else { None };
    (answer, warnings.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(keys: &[&'static str]) -> Vec<Msg> {
        keys.iter().map(|k| Msg::new(*k)).collect()
    }

    /// PR review 4545588805: every warning of a disconnect reaches the user once — the first in
    /// its answer, the rest as notices; a failed call answers with its error, so all become
    /// notices; connect / switch answer nothing.
    #[test]
    fn every_lane_warning_is_shown_once() {
        let w = msgs(&["a", "b", "c"]);
        assert_eq!(unanswered(&w, Shows::Answer, true), &w[1..]);
        assert_eq!(unanswered(&w, Shows::Answer, false), &w[..]);
        assert_eq!(unanswered(&w, Shows::Notices, true), &w[..]);
        assert!(unanswered(&[], Shows::Answer, true).is_empty());
    }

    /// The same for a cancel's collected warnings.
    #[test]
    fn a_cancel_answers_with_the_first_warning_and_notifies_the_rest() {
        let (answer, rest) = answer_and_rest(msgs(&["a", "b", "c"]), true);
        assert_eq!((answer, rest), (Some(Msg::new("a")), msgs(&["b", "c"])));
        let (answer, rest) = answer_and_rest(msgs(&["a", "b"]), false);
        assert_eq!((answer, rest), (None, msgs(&["a", "b"])));
        assert_eq!(answer_and_rest(Vec::new(), true), (None, Vec::new()));
    }
}
