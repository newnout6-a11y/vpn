//! The full health-check report (old "Health check"): every group read in parallel, items in the
//! old order, warn / fail findings logged at info level (report data, not a new app fault), and
//! the summary rule of [`summarize`](super::summarize).
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::{Engine, now_ms};
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::paths::DataDirs;
use vpnte_core::settings::Settings;
use vpnte_winnet::adapters::{self, Adapter, Family, Route};

use super::checks::{self, ProxyState};
pub use super::checks::{Hy2Facts, ProfileFacts};
use super::listeners::{CLIENT_PROCESS, proxy_listeners};
use super::sysinfo::{self, OsInfo, ProcessRow, ServiceRow};
use super::{CheckItem, SystemReport, endpoints, summarize};
use crate::leak::check::{Capture, Mode, probe_upstream};
use crate::local_proxy::{ListenerRow, SystemProxy, listener_rows};

/// The tunnel as the runtime reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelFacts {
    pub capture: Capture,
    /// What the TUN forwards to (`127.0.0.1:10808 (socks5)` or the profile's protocol).
    pub upstream: Option<String>,
    /// LUID of our TUN while it runs.
    pub luid: Option<u64>,
}

/// What the report needs from the app besides the machine itself.
#[derive(Debug, Clone)]
pub struct ReportInputs {
    pub app_version: String,
    pub dirs: DataDirs,
    /// Files selected by the engine update channel (sing-box, Xray).
    pub engines: [PathBuf; 2],
    pub settings: Settings,
    pub tunnel: TunnelFacts,
    /// Active or selected next upstream. The report measures it itself.
    pub proxy: Mode,
    pub profile: Result<Option<ProfileFacts>, Msg>,
    /// Leak-check items, copied into the Routing group (a failure there is critical).
    pub routing: Vec<CheckItem>,
    /// Items owned by other crates (rule sets, traffic capture), appended as given.
    pub extra: Vec<CheckItem>,
    /// The app's own processes (engines): never listed as a client.
    pub own_pids: Vec<u32>,
}

/// Engine files that must ship next to the app.
pub const ENGINE_FILES: [&str; 4] = ["sing-box.exe", "xray.exe", "wintun.dll", "libcronet.dll"];
/// Name the DNS check resolves.
pub const DNS_PROBE_HOST: &str = "example.com";
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Machine state read on a blocking thread.
struct Machine {
    os: OsInfo,
    elevated: bool,
    adapters: Result<Vec<Adapter>, String>,
    routes: Result<Vec<Route>, String>,
    listeners: Option<Vec<ListenerRow>>,
    processes: Option<Vec<ProcessRow>>,
    core_services: Vec<ServiceRow>,
    other_services: Vec<ServiceRow>,
    system_proxy: SystemProxy,
    external_tunnel: Option<bool>,
    best_via_tun: Option<bool>,
}

fn read_machine(tun_luid: Option<u64>) -> Machine {
    let routes = adapters::routes(Family::V4)
        .map_err(|e| e.to_string())
        .and_then(|mut v4| {
            v4.extend(adapters::routes(Family::V6).map_err(|e| e.to_string())?);
            Ok(v4)
        });
    let aliases = adapters::alias::all_aliases();
    let own: Vec<&str> = aliases.iter().map(String::as_str).collect();
    let external_tunnel = adapters::foreign_tun::detect(tun_luid, &own)
        .ok()
        .map(|f| !f.is_empty());
    let adapters = adapters::inventory().map_err(|e| e.to_string());
    let best_via_tun = tun_luid.and_then(|luid| {
        let inventory = adapters.as_ref().ok()?;
        let Some(a) = inventory.iter().find(|a| a.luid == luid) else {
            return Some(false);
        };
        let dual_stack = a
            .addresses
            .iter()
            .any(|addr| addr.ip == adapters::TUN_V6.addr());
        // route_proof re-reads the adapter identity and asks Windows about
        // several unrelated destinations, including IPv6 on a dual-stack TUN.
        adapters::route_proof(&adapters::OwnedTun {
            alias: a.alias.clone(),
            luid,
            guid: a.guid,
            if_index: a.if_index,
            v4: adapters::TUN_V4,
            v6: dual_stack.then_some(adapters::TUN_V6),
        })
        .ok()
    });
    Machine {
        os: sysinfo::os_info(),
        elevated: vpnte_winnet::elevation::is_elevated(),
        adapters,
        routes,
        listeners: listener_rows().ok(),
        processes: sysinfo::processes().ok(),
        core_services: checks::CORE_SERVICES
            .iter()
            .map(|s| sysinfo::service(s))
            .collect(),
        other_services: checks::OTHER_SERVICES
            .iter()
            .map(|s| sysinfo::service(s))
            .collect(),
        system_proxy: SystemProxy::read(),
        external_tunnel,
        best_via_tun,
    }
}

async fn resolve_probe() -> Result<Vec<IpAddr>, String> {
    let lookup = tokio::net::lookup_host((DNS_PROBE_HOST, 443));
    let addrs = tokio::time::timeout(DNS_TIMEOUT, lookup)
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let mut ips: Vec<IpAddr> = Vec::new();
    for ip in addrs.map(|a| a.ip()) {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(ips)
}

/// `<engine> version` through the engine crate, so an elevated app checks the release pins first
/// like for every other engine run. A refusal or failure is shown as such, never as "not run".
async fn engine_version(engine: Engine, exe: &Path) -> Result<String, String> {
    let path = exe.to_owned();
    let _files = tokio::task::spawn_blocking(move || vpnte_engine::pin::inspect(engine, &path))
        .await
        .map_err(|_| "inspection unavailable".to_owned())??;
    let version = match engine {
        Engine::SingBox => vpnte_engine::singbox_process::engine_version(exe).await,
        Engine::Xray => vpnte_engine::xray_process::engine_version(exe).await,
        #[cfg(feature = "lab")]
        Engine::Mihomo => vpnte_engine::mihomo_process::engine_version(exe).await,
    };
    version
        .map(|(major, minor, patch)| format!("{major}.{minor}.{patch}"))
        .map_err(|_| "version unavailable".to_owned())
}

pub(super) async fn binaries([singbox, xray]: &[PathBuf; 2]) -> CheckItem {
    let resources = singbox.parent().unwrap_or(Path::new(""));
    let paths = [
        singbox.clone(),
        xray.clone(),
        resources.join("wintun.dll"),
        resources.join("libcronet.dll"),
    ];
    let files: Vec<(&str, Option<u64>)> = ENGINE_FILES
        .iter()
        .zip(paths)
        .map(|(name, path)| {
            (
                *name,
                std::fs::metadata(path)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len()),
            )
        })
        .collect();
    let mut versions = Vec::new();
    for (exe, engine, path) in [
        ("sing-box.exe", Engine::SingBox, singbox),
        ("xray.exe", Engine::Xray, xray),
    ] {
        let version = match path.is_file() {
            true => Some(engine_version(engine, path).await),
            false => None,
        };
        versions.push((exe, version));
    }
    checks::binaries_item(&files, &versions)
}

/// Settings keys shown in `runtime-settings` (never `logKey` or the proxy credentials).
const SETTINGS_ROWS: [&str; 12] = [
    "routingMode",
    "killSwitch",
    "proxyEngine",
    "autopilot",
    "smartRuSplit",
    "smartRuMapsDirect",
    "publicWifiCompatibility",
    "stealthMode",
    "adaptiveBypass",
    "disableGeoLookup",
    "deepInspection",
    "autoRestartOnCrash",
];

pub(super) fn settings_item(settings: &Settings) -> CheckItem {
    let json = serde_json::to_value(settings).unwrap_or_default();
    let field = |k: &str| match json.get(k) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => "-".to_owned(),
    };
    let mut rows: Vec<String> = SETTINGS_ROWS
        .iter()
        .map(|k| format!("{k}={}", field(k)))
        .collect();
    rows.push(format!(
        "proxyOverride={}",
        if settings.proxy_override.is_some() {
            "set"
        } else {
            "none"
        }
    ));
    let value = Msg::new("probes.diag.settings.value")
        .arg("mode", field("connectionMode"))
        .arg("proxyType", field("proxyType"))
        .arg("bootstrap", field("bootstrapRouteMode"))
        .arg("interval", settings.check_interval_ms);
    checks::settings_item(value, rows)
}

fn alias_lookup(adapters: &Result<Vec<Adapter>, String>) -> impl Fn(u64) -> String + '_ {
    move |luid| {
        adapters
            .as_ref()
            .ok()
            .and_then(|list| list.iter().find(|a| a.luid == luid))
            .map_or_else(|| format!("luid {luid:#x}"), |a| a.alias.clone())
    }
}

/// Runs the report. Cancellation wins at any point; nothing is logged as completed then.
pub async fn system_report(
    inputs: ReportInputs,
    cancel: CancellationToken,
) -> AppResult<SystemReport> {
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }
    tracing::info!("full system diagnostics started");
    let work = async {
        let luid = inputs.tunnel.luid;
        let machine = tokio::task::spawn_blocking(move || read_machine(luid));
        let (machine, dns, endpoint_items, binaries, proxy_verified) = tokio::join!(
            machine,
            resolve_probe(),
            endpoints::endpoint_items(inputs.tunnel.capture),
            binaries(&inputs.engines),
            probe_upstream(&inputs.proxy)
        );
        let m = machine.map_err(AppError::internal)?;
        Ok::<_, AppError>(build_items(
            &inputs,
            &m,
            dns,
            endpoint_items,
            binaries,
            proxy_verified,
        ))
    };
    let items = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::cancelled()),
        items = work => items?,
    };
    let summary = summarize(&items);
    for f in checks::findings(&items) {
        tracing::info!(check = %f.check, status = ?f.status, reason = %f.reason, code = f.code, "system diagnostic finding");
    }
    tracing::info!(summary = ?summary, items = items.len(), "full system diagnostics finished");
    Ok(SystemReport {
        ran_at: now_ms(),
        summary,
        items,
    })
}

fn build_items(
    inputs: &ReportInputs,
    m: &Machine,
    dns: Result<Vec<IpAddr>, String>,
    endpoint_items: Vec<CheckItem>,
    binaries: CheckItem,
    proxy_verified: Option<bool>,
) -> Vec<CheckItem> {
    let direct_vpn = matches!(inputs.proxy, Mode::DirectVpn);
    let tun = matches!(inputs.tunnel.capture, Capture::Tun | Capture::ListedOnly);
    let mut skip = inputs.own_pids.clone();
    skip.push(std::process::id());
    let listeners = m
        .listeners
        .as_ref()
        .map(|rows| proxy_listeners(rows, &skip));
    let clients = m.processes.as_ref().map(|rows| {
        rows.iter()
            .filter(|p| !skip.contains(&p.pid) && CLIENT_PROCESS.is_match(&p.name))
            .cloned()
            .collect::<Vec<_>>()
    });
    let proxy_state = match (&inputs.proxy, proxy_verified) {
        (Mode::DirectVpn, _) => ProxyState::DirectVpn(inputs.tunnel.capture != Capture::Idle),
        (Mode::LocalProxy { upstream: Some(p) }, Some(open)) => ProxyState::Probed {
            addr: p.label(),
            open,
        },
        (Mode::LocalProxy { upstream: None }, _) => match (m.external_tunnel, &listeners) {
            (Some(external_tunnel), Some(rows)) => ProxyState::Missing {
                external_tunnel,
                listeners: rows.len(),
            },
            _ => ProxyState::Unverified,
        },
        _ => ProxyState::Unverified,
    };
    let dirs = [
        ("dataDir", inputs.dirs.root.display().to_string()),
        ("logDir", inputs.dirs.logs.display().to_string()),
        ("resources", inputs.dirs.resources.display().to_string()),
    ];

    let mut items = vec![
        checks::app_item(&m.os, &inputs.app_version, m.elevated, &dirs),
        settings_item(&inputs.settings),
        checks::tun_item(tun, inputs.tunnel.upstream.as_deref()),
        binaries,
        checks::proxy_item(&proxy_state, checks::system_proxy_rows(&m.system_proxy)),
    ];
    items.extend(checks::adapter_items(&m.adapters));
    items.push(checks::routes_item(
        &m.routes,
        alias_lookup(&m.adapters),
        tun,
        m.best_via_tun,
    ));
    items.push(checks::dns_item(&dns));
    items.extend(checks::client_items(
        listeners.as_deref(),
        clients.as_deref(),
        direct_vpn,
    ));
    items.extend(endpoint_items);
    items.extend(checks::service_items(&m.core_services, &m.other_services));
    items.push(checks::app_log_item(
        &vpnte_core::logging::recent_problems(),
        now_ms(),
    ));
    items.extend(inputs.routing.iter().cloned().map(|mut i| {
        i.id = format!("routing-{}", i.id);
        i.category = super::Category::Routing;
        i
    }));
    items.push(checks::profile_item(
        inputs.profile.as_ref().map(Option::as_ref),
    ));
    items.extend(inputs.extra.iter().cloned());
    items
}
