//! «Проверить защиту»: the leak self-test (curl bound to every physical address, IP services
//! cross-checked) and the routing self-test (VPN exit vs direct exit, Smart RU). Both only with
//! a session; no elevation needed. Soft sessions block nothing outside the system proxy
//! (NOADMIN §2): reach from a physical address is judged as with the kill switch off, and the
//! routing test measures the session's actual proxy, never the plain OS route.

use tokio_util::sync::CancellationToken;
use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppResult, Msg};
use vpnte_probes::diagnostics::{RoutingResult, RoutingVerdict};
use vpnte_probes::leak::{
    AddrProbe, Reach, SelfTestResult, SelfTestVerdict, SystemEnv, report, run_self_test,
};
use vpnte_tunnel::api::{CaptureKind, TunStatus};
use vpnte_tunnel::lifecycle::{ForeignVpn, SystemForeignVpn};
use vpnte_ui::maintenance::{
    AdapterProbe, LeakTestView, LeakVerdict, ProbeReach, RouteTestView, RouteVerdict, TunnelPhase,
};

use super::{Shared, observation::Observation, project, refused};
use crate::svc_tunnel::scope::{self, RunScope};

/// The leak self-test of the running session.
pub(crate) async fn leak(shared: &Shared, cancel: CancellationToken) -> AppResult<LeakTestView> {
    let tunnel = shared.backend.tunnel()?.as_ref();
    let observed = session_run(shared, &cancel)?;
    let status = &observed.status;
    let level = if is_tun(status) {
        observed.during(tunnel.kill_switch()).await?.settings.level
    } else {
        KillSwitchLevel::Off
    };
    let listed_only = listed_run(&shared.run_scope, status, || {
        scope::saved_listed(&shared.backend.settings)
    });
    let result = observed
        .during(run_self_test(&SystemEnv, level, &cancel))
        .await?
        .with_scope(listed_only);
    let view = leak_view(&result);
    let blocked = result
        .probes
        .iter()
        .filter(|p| matches!(p.reach, Reach::NotReached { .. }))
        .count();
    let unknown: Vec<_> = result
        .probes
        .iter()
        .filter_map(|p| match p.reach {
            Reach::Inconclusive { why, curl_exit } => Some((why, curl_exit)),
            _ => None,
        })
        .collect();
    tracing::info!(
        verdict = ?view.verdict, reason = %view.headline.key, level = ?level, listed_only,
        inspected = result.inspection_complete, default_seen = result.default_v4.is_some(),
        cross_checked = result.cross_checked, disagreement = result.services_disagree.is_some(),
        probes = result.probes.len(), reached = result.reached().count(), blocked,
        unknown = ?unknown, "maintenance: leak self-test finished"
    );
    Ok(view)
}

/// The routing self-test of the running session.
pub(crate) async fn route(shared: &Shared, cancel: CancellationToken) -> AppResult<RouteTestView> {
    let observed = session_run(shared, &cancel)?;
    let settings = shared.backend.settings.snapshot();
    let listed = listed_run(&shared.run_scope, &observed.status, || {
        scope::saved_listed(&shared.backend.settings)
    });
    let result = observed
        .during(crate::api_tools::measure_routing(
            &observed.status,
            &settings,
            listed,
            cancel.clone(),
        ))
        .await??;
    Ok(route_view(result))
}

/// Keep the endpoint observations for the full report. On the first screen
/// say what the comparison actually proves, including an unverified RU path.
pub(super) fn route_view(result: RoutingResult) -> RouteTestView {
    let ru = result.smart_ru;
    let key = match result.verdict {
        RoutingVerdict::Leak => Some("app.maintenance.route.same"),
        RoutingVerdict::Ok if ru.ru_goes_direct == Some(true) => {
            Some("app.maintenance.route.smartOk")
        }
        RoutingVerdict::Ok => Some("ui.maintenance.protectionTest.routeOk"),
        RoutingVerdict::Partial if ru.ru_goes_direct == Some(false) => {
            Some("app.maintenance.route.ruViaVpn")
        }
        RoutingVerdict::Partial if ru.enabled => Some("app.maintenance.route.ruUnknown"),
        _ => None,
    };
    let (message, detail) = match key {
        Some(key) => (Msg::new(key), Some(result.message)),
        None => (result.message, None),
    };
    RouteTestView {
        verdict: route_verdict(result.verdict),
        message,
        detail,
    }
}

/// Another VPN's tunnel carries the default route now, so the routing test's direct path leaves
/// through it (owner logs O-6). An adapter-table walk, off the runtime; unreadable = none.
pub(crate) async fn other_vpn() -> bool {
    tokio::task::spawn_blocking(|| SystemForeignVpn.full_tunnel().is_some())
        .await
        .unwrap_or(false)
}

/// The tunnel, when a session is up (the page asks only then; a session may end meanwhile).
fn session_run<'a>(
    shared: &'a Shared,
    cancel: &'a CancellationToken,
) -> AppResult<Observation<'a>> {
    let observed = Observation::begin(
        shared.backend.tunnel()?.as_ref(),
        shared.epoch.current(),
        cancel,
    )?;
    // A held block or a logical session in recovery is "on" for Repair, but
    // without a running capture it is not a Soft session to test.
    if project::live_phase(shared) != TunnelPhase::On
        || !observed.status.running
        || observed.status.capture.is_none()
    {
        return Err(refused("app.maintenance.selfTest.needsSession"));
    }
    observed.current()?;
    Ok(observed)
}

fn is_tun(status: &TunStatus) -> bool {
    status.running && status.capture == Some(CaptureKind::Tun)
}

/// Only the listed apps use the running Tunnel session's VPN, so curl's default-route read goes
/// around it (p-app-split). The run's own scope labels and judges it, never the saved one: a
/// flipped switch applies from the next connection (appsplit-b4, p-follow3). `saved` is read
/// only for a run nobody has seen yet.
pub(super) fn listed_run(run: &RunScope, status: &TunStatus, saved: impl FnOnce() -> bool) -> bool {
    run.observe(scope::run_start(status), saved);
    is_tun(status) && run.listed()
}

/// The panel's view of a run; every sentence comes from the evidence (probes' `report`).
pub(crate) fn leak_view(r: &SelfTestResult) -> LeakTestView {
    let summary = report(r);
    LeakTestView {
        at: r.at,
        verdict: match summary.verdict {
            SelfTestVerdict::Leak => LeakVerdict::Leak,
            SelfTestVerdict::PossibleLeak => LeakVerdict::PossibleLeak,
            SelfTestVerdict::Ok => LeakVerdict::Ok,
            SelfTestVerdict::Inconclusive => LeakVerdict::Inconclusive,
        },
        cancelled: r.cancelled,
        headline: summary.headline,
        tun_ip: r.default_v4.map(|ip| ip.to_string()),
        adapters: r.probes.iter().map(probe_view).collect(),
        disagreement: r.services_disagree.map(|d| {
            Msg::new("probes.leak.selfTest.disagreement")
                .arg("other", d.other_service_ip)
                .arg("default", d.default_ip)
        }),
    }
}

fn probe_view(p: &AddrProbe) -> AdapterProbe {
    AdapterProbe {
        alias: p.alias.clone(),
        local: Some(p.local.to_string()),
        reach: match p.reach {
            Reach::Reached { ip } => ProbeReach::Reached {
                public_ip: ip.to_string(),
            },
            Reach::NotReached { curl_exit } => ProbeReach::NotReached { curl_exit },
            Reach::Inconclusive { curl_exit, why } => ProbeReach::Unknown {
                curl_exit,
                why: why.label(),
            },
        },
        stderr_tail: p.stderr_tail.clone(),
    }
}

fn route_verdict(v: RoutingVerdict) -> RouteVerdict {
    match v {
        RoutingVerdict::Ok => RouteVerdict::Ok,
        RoutingVerdict::Partial => RouteVerdict::Partial,
        RoutingVerdict::Leak => RouteVerdict::Leak,
        RoutingVerdict::TunnelOff => RouteVerdict::TunnelOff,
        RoutingVerdict::Inconclusive => RouteVerdict::Inconclusive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// appsplit-b4 (p-follow3): the self-test of a Tunnel run that started with only the listed
    /// apps keeps that scope after the switch flipped; Proxy mode has no app scope; the next
    /// run reads the saved one.
    #[test]
    fn the_self_test_reads_the_running_scope() {
        let run = RunScope::default();
        let status = TunStatus {
            running: true,
            started_at: Some(1_000),
            capture: Some(CaptureKind::Tun),
            ..TunStatus::default()
        };
        // the tunnel's copy saw the run start with «Только выбранные приложения»
        run.observe(Some(1_000), || true);
        assert!(
            listed_run(&run, &status, || false),
            "the switch flipped mid-run"
        );
        let proxy = TunStatus {
            capture: Some(CaptureKind::Proxy),
            ..status.clone()
        };
        assert!(!listed_run(&run, &proxy, || true));
        let next = TunStatus {
            started_at: Some(2_000),
            ..status
        };
        assert!(!listed_run(&run, &next, || false), "the next run, all apps");
        assert!(
            !listed_run(&run, &TunStatus::default(), || true),
            "nothing runs"
        );
    }
}
