//! «Проверить»: the probes' system report (monitoring §3.7) with what only the app knows — the
//! tunnel, our engines' ports and pids, the engine log, the active profile, the local proxy a
//! local-proxy session would use and, while a session is up, the leak check's items in the
//! Routing group. Nothing here needs elevation; nothing changes system state.
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::Verdict;
use vpnte_base::{AppResult, Msg};
use vpnte_core::settings::{ConnectionMode, Settings};
use vpnte_probes::diagnostics::{
    self, Category, CheckItem, ProfileFacts, ReportInputs, RoutingVerdict, TunnelFacts,
};
use vpnte_probes::leak::Mode;
use vpnte_probes::leak::check::Capture;
use vpnte_probes::local_proxy::{self, ScanOptions};
use vpnte_servers::store::Servers;
use vpnte_tunnel::api::TunStatus;
use vpnte_ui::maintenance::{DiagCategory, DiagItem, SystemReport, TunnelPhase};

use super::{
    Shared,
    observation::{Inputs, Observation},
    project,
};
use crate::services::TunnelOps;

/// Runs the report; cancellation wins at any point.
pub(crate) async fn run(shared: &Shared, cancel: CancellationToken) -> AppResult<SystemReport> {
    let backend = &shared.backend;
    let mut inputs_guard = Inputs::begin(backend);
    let tunnel = backend.tunnel()?.clone();
    let settings = backend.settings.snapshot();
    let observed = Observation::begin(tunnel.as_ref(), shared.epoch.current(), &cancel)?;
    let status = &observed.status;
    let phase = project::live_phase(shared);
    let session_up = status.running && phase == TunnelPhase::On;
    let listed = session_up
        && super::selftest::listed_run(&shared.run_scope, status, || {
            crate::svc_tunnel::scope::saved_listed(&backend.settings)
        });
    let (proxy, mut routing, profile, lists, orphans, legacy, comparison) = observed
        .during(async {
            tokio::join!(
                local_proxy(&settings, status),
                routing_items(tunnel.as_ref(), session_up, cancel.clone()),
                read_profile(backend.servers.clone(), settings.connection_mode),
                super::smart_ru::check(backend, &settings),
                idle_engines(shared, status),
                legacy_inventory(shared),
                async {
                    if !session_up {
                        return None;
                    }
                    Some(
                        crate::api_tools::measure_routing(
                            status,
                            &settings,
                            listed,
                            cancel.clone(),
                        )
                        .await,
                    )
                }
            )
        })
        .await?;
    inputs_guard.current()?;
    if let Some(result) = comparison {
        let result = result?;
        let verdict = match result.verdict {
            RoutingVerdict::Ok => Verdict::Ok,
            RoutingVerdict::Partial => Verdict::Warn,
            RoutingVerdict::Leak => Verdict::Fail,
            RoutingVerdict::TunnelOff | RoutingVerdict::Inconclusive => Verdict::NotChecked,
        };
        let route = super::selftest::route_view(result);
        let mut row = CheckItem::new(
            "exits",
            Category::Routing,
            "app.maintenance.route.label",
            Some(verdict),
            route.message,
        );
        row.notes.extend(route.detail);
        routing.push(row);
    }
    let engines = backend.live_engines();
    // Check the proxy immediately before the HTTP probes, not before a
    // potentially long round of independent route and file checks.
    let capture = if session_up || (!status.running && phase == TunnelPhase::Off) {
        observed
            .during(crate::svc_tunnel::capture_path(status, listed))
            .await?
    } else {
        Capture::Unknown
    };
    let inputs = ReportInputs {
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        dirs: backend.dirs.clone(),
        engines: [engines.singbox, engines.xray],
        settings,
        tunnel: TunnelFacts {
            capture,
            upstream: upstream(status),
            luid: status
                .session
                .as_ref()
                .and_then(|s| s.tun_luid)
                .filter(|_| matches!(capture, Capture::Tun | Capture::ListedOnly)),
        },
        proxy,
        profile,
        routing,
        extra: std::iter::once(lists)
            .chain(orphans)
            .chain([legacy])
            .collect(),
        own_pids: status.pid.into_iter().collect(),
    };
    let report = observed
        .during(diagnostics::system_report(inputs, cancel.clone()))
        .await??;
    crate::svc_tunnel::recheck_capture(capture, status).await?;
    let value = serde_json::to_value(&report).ok();
    {
        let mut cached = shared.last_report.lock();
        observed.current()?;
        inputs_guard.current()?;
        *cached = value;
    }
    // A fresh run may have logged a new fault.
    shared.touch();
    Ok(to_view(report))
}

pub(super) const LEGACY_NETWORK: &str = "app-legacy-network";
pub(super) const LEGACY_UNCHECKED: &str = "app.maintenance.legacy.unchecked";

/// A missing or completed per-user migration marker says nothing about
/// machine-wide settings. Ask for a fresh read on both sides of the repair.
async fn legacy_inventory(shared: &Shared) -> CheckItem {
    let row = |verdict, value| {
        CheckItem::new(
            LEGACY_NETWORK,
            Category::App,
            "app.maintenance.legacy.label",
            Some(verdict),
            value,
        )
    };
    let elevated = shared.backend.elevated;
    let result = crate::support::blocking(move || {
        if crate::setup::system::machine_wide_installed() {
            return Err(super::refused("app.maintenance.repair.legacyInstalled"));
        }
        if vpnte_cleanup::legacy::old_app_running() {
            return Err(super::refused("app.maintenance.repair.legacyDeferred"));
        }
        elevated
            .then(vpnte_cleanup::legacy::has_leftovers)
            .transpose()
    })
    .await;
    let evidence = match result {
        Ok(Some(found)) => Some(found),
        Ok(None) => match shared.backend.tunnel() {
            Ok(tunnel) => tunnel.service_legacy_inventory().await,
            Err(_) => None,
        },
        Err(err) => return row(Verdict::NotChecked, err.user_msg()),
    };
    match evidence {
        Some(true) if !elevated => row(
            Verdict::Warn,
            Msg::new("ui.maintenance.steps.legacyNeedsAdmin"),
        ),
        Some(true) => row(Verdict::Warn, Msg::new("app.maintenance.legacy.left")),
        Some(false) => row(Verdict::Ok, Msg::new("app.maintenance.legacy.clean")),
        None => row(Verdict::NotChecked, Msg::new(LEGACY_UNCHECKED)),
    }
}

/// Take the inventory before the report itself starts the version probes.
/// No processes are stopped here. A running tunnel has legitimate engines.
async fn idle_engines(shared: &Shared, status: &TunStatus) -> Option<CheckItem> {
    use super::repair::{ENGINE_NAMES, engine_images, probes_running};
    if status.running
        || status.pid.is_some()
        || status.session.is_some()
        || project::live_phase(shared) != TunnelPhase::Off
    {
        return None;
    }
    let row = |verdict, value| {
        CheckItem::new(
            "app-idle-engines",
            Category::App,
            "app.maintenance.engines.label",
            Some(verdict),
            value,
        )
    };
    let images = engine_images(&shared.backend.engines, &shared.backend.live_engines());
    let scan = if probes_running(shared) {
        None
    } else {
        tokio::task::spawn_blocking(move || {
            vpnte_engine::singbox_process::while_local_engines_idle(|| {
                vpnte_winnet::process::find_images(&images, &ENGINE_NAMES)
            })
        })
        .await
        .ok()
        .flatten()
    };
    Some(match scan {
        None => row(
            Verdict::NotChecked,
            Msg::new("app.maintenance.engines.busy"),
        ),
        Some(Err(err)) => row(
            Verdict::NotChecked,
            vpnte_base::AppError::from(err).user_msg(),
        ),
        Some(Ok(scan)) if !scan.owned.is_empty() => row(
            Verdict::Warn,
            Msg::new("app.maintenance.engines.left").arg("count", scan.owned.len()),
        ),
        Some(Ok(scan)) if !scan.unknown.is_empty() => row(
            Verdict::NotChecked,
            Msg::new("winnet.process.sweep.unknown").arg("count", scan.unknown.len()),
        ),
        Some(Ok(_)) => row(Verdict::Ok, Msg::new("app.maintenance.engines.none")),
    })
}

/// What the tunnel forwards to: `127.0.0.1:10808 (socks5)`, else the profile's protocol.
fn upstream(status: &TunStatus) -> Option<String> {
    match (&status.proxy_addr, status.proxy_type) {
        (Some(addr), Some(kind)) => Some(format!("{addr} ({})", kind_label(kind))),
        (Some(addr), None) => Some(addr.clone()),
        _ => status.protocol.clone(),
    }
}

fn kind_label(kind: vpnte_base::types::ProxyKind) -> &'static str {
    match kind {
        vpnte_base::types::ProxyKind::Socks5 => "socks5",
        vpnte_base::types::ProxyKind::Http => "http",
    }
}

/// In local-proxy mode: the proxy a session would use, found the way the wizard finds it
/// (our own engine's ports and process are never taken for it).
async fn local_proxy(settings: &Settings, status: &TunStatus) -> Mode {
    let mode = crate::svc_tunnel::upstream_mode(settings, status);
    if !matches!(mode, Mode::LocalProxy { upstream: None }) {
        return mode;
    }
    let mut skip_ports = Vec::new();
    if let Some(s) = &status.session {
        skip_ports.extend([s.clash_port, s.direct.port]);
        skip_ports.extend(s.probe.as_ref().map(|p| p.port));
        skip_ports.extend(s.proxy_port);
    }
    let picked = local_proxy::detect(ScanOptions {
        skip_ports,
        skip_pids: status.pid.into_iter().collect(),
    })
    .await;
    Mode::LocalProxy {
        upstream: picked.and_then(|(candidate, kind)| {
            let addr = vpnte_core::net::HostPort::try_from(candidate.addr).ok()?;
            Some(vpnte_core::net::Route::proxy(kind, &addr, None))
        }),
    }
}

/// The leak check's items (Routing group) while a session is up; nothing otherwise.
async fn routing_items(
    tunnel: &dyn TunnelOps,
    session_up: bool,
    cancel: CancellationToken,
) -> Vec<CheckItem> {
    if !session_up {
        return Vec::new();
    }
    match tunnel.leak_check(cancel).await {
        Ok(report) if !report.items.is_empty() => {
            report.items.iter().map(CheckItem::from).collect()
        }
        _ => vec![CheckItem::new(
            "session",
            Category::Routing,
            "probes.diag.category.routing",
            Some(Verdict::NotChecked),
            Msg::new("probes.diag.readFailed"),
        )],
    }
}

/// Read profile facts without exposing keys or blocking the runtime.
async fn read_profile(
    servers: Arc<Servers>,
    mode: ConnectionMode,
) -> Result<Option<ProfileFacts>, Msg> {
    if mode != ConnectionMode::DirectVpn {
        return Ok(None);
    }
    crate::support::blocking(move || profile_facts(&servers))
        .await
        .map_err(|err| err.user_msg())
}

/// Apply the same user overrides as a real connection. A locked key is not
/// an empty selection.
fn profile_facts(servers: &Servers) -> AppResult<Option<ProfileFacts>> {
    let Some(active) = servers.active() else {
        return Ok(None);
    };
    let profile = active.row.run_profile()?;
    let caps = vpnte_profiles::caps::capabilities(&profile);
    Ok(Some(ProfileFacts {
        name: active.row.name.clone(),
        protocol: caps.protocol.to_owned(),
        stealth: format!("{:?}", caps.stealth).to_lowercase(),
        tls: caps.tls,
        ech: caps.ech,
        hy2: None,
        warnings: caps.notes,
    }))
}

/// The page's view of a finished report (same rows, same order).
pub(crate) fn to_view(report: diagnostics::SystemReport) -> SystemReport {
    SystemReport {
        ran_at: report.ran_at,
        items: report
            .items
            .into_iter()
            .map(|mut i| {
                // The compact row needs the conclusion, not a bare address.
                // Preserve the original measurement in the expanded report.
                if i.category == Category::Routing
                    && matches!(
                        i.value.key.as_ref(),
                        "probes.leak.check.value.ip"
                            | "probes.leak.check.value.text"
                            | "probes.leak.check.ipv6.none"
                    )
                    && let Some(reason) = i.notes.first_mut()
                {
                    std::mem::swap(&mut i.value, reason);
                }
                DiagItem {
                    id: i.id,
                    category: category(i.category),
                    label: i.label,
                    verdict: i.verdict,
                    value: i.value,
                    details: i.details,
                    notes: i.notes,
                }
            })
            .collect(),
    }
}

fn category(c: Category) -> DiagCategory {
    match c {
        Category::App => DiagCategory::App,
        Category::Tun => DiagCategory::Tun,
        Category::Proxy => DiagCategory::Proxy,
        Category::Network => DiagCategory::Network,
        Category::Internet => DiagCategory::Internet,
        Category::Windows => DiagCategory::Windows,
        Category::Logs => DiagCategory::Logs,
        Category::Routing => DiagCategory::Routing,
        Category::Profile => DiagCategory::Profile,
    }
}
