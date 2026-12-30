//! Pure builders of the report items from plain data (the OS reads happen in `report.rs`).
mod network;
mod proxy;
mod runtime;

use vpnte_base::Msg;
use vpnte_base::types::Verdict;

use super::sysinfo::OsInfo;
use super::{Category, CheckItem};

pub use network::{
    ProxyState, adapter_items, client_items, dns_item, proxy_item, routes_item, system_proxy_rows,
};
#[cfg(test)]
pub use runtime::FRESH_PROBLEM_MS;
pub use runtime::{CORE_SERVICES, OTHER_SERVICES, app_log_item, service_items};

pub(super) use proxy::snapshot_proxies;
pub use proxy::strip_userinfo;

/// `runtime-app`: OS, architecture, app version, elevation and directories.
pub fn app_item(os: &OsInfo, version: &str, elevated: bool, dirs: &[(&str, String)]) -> CheckItem {
    let os_label = match (&os.product, &os.build) {
        (Some(p), Some(b)) => format!("{p} ({b})"),
        (Some(p), None) => p.clone(),
        (None, Some(b)) => format!("Windows ({b})"),
        (None, None) => "Windows".to_owned(),
    };
    let mut rows = vec![format!("elevated={elevated}")];
    rows.extend(dirs.iter().map(|(k, v)| format!("{k}={v}")));
    let value = Msg::new("probes.diag.app.value")
        .arg("os", os_label)
        .arg("arch", os.arch)
        .arg("version", version);
    CheckItem::new(
        "runtime-app",
        Category::App,
        "probes.diag.app.label",
        None,
        value,
    )
    .details(rows, 12)
}

/// `runtime-settings`: the settings that shape routing, as `key=value` rows.
pub fn settings_item(summary: Msg, rows: Vec<String>) -> CheckItem {
    CheckItem::new(
        "runtime-settings",
        Category::App,
        "probes.diag.settings.label",
        None,
        summary,
    )
    .details(rows, 24)
}

/// The runtime's state is context, not an independent measurement of traffic.
pub fn tun_item(running: bool, upstream: Option<&str>) -> CheckItem {
    let value = match running {
        true => Msg::new("probes.diag.tun.running").arg("upstream", upstream.unwrap_or("-")),
        false => Msg::new("probes.diag.tun.stopped"),
    };
    CheckItem::new(
        "runtime-tun-status",
        Category::Tun,
        "probes.diag.tun.label",
        None,
        value,
    )
}

type VersionCheck<'a> = (&'a str, Option<Result<String, String>>);

/// Verify engines and sidecars, not just presence (`None` = missing executable).
pub fn binaries_item(files: &[(&str, Option<u64>)], versions: &[VersionCheck<'_>]) -> CheckItem {
    let missing: Vec<&str> = files
        .iter()
        .filter(|(_, s)| matches!(s, None | Some(0)))
        .map(|(n, _)| *n)
        .collect();
    let mut rows: Vec<String> = files
        .iter()
        .map(|(name, size)| match size {
            Some(bytes) => format!("{name}: {} KB", bytes.div_ceil(1024)),
            None => format!("{name}: missing"),
        })
        .collect();
    rows.extend(versions.iter().map(|(name, v)| match v {
        Some(Ok(version)) => format!("{name} version: {version}"),
        Some(Err(reason)) => format!("{name} check failed: {reason}"),
        None => format!("{name} version: not run"),
    }));
    let (verdict, value) = match missing.is_empty() {
        true if versions.is_empty() || versions.iter().any(|(_, v)| !matches!(v, Some(Ok(_)))) => {
            (Verdict::Fail, Msg::new("probes.diag.binaries.invalid"))
        }
        true => (Verdict::Ok, Msg::new("probes.diag.binaries.present")),
        false => (
            Verdict::Fail,
            Msg::new("probes.diag.binaries.missing").arg("files", missing.join(", ")),
        ),
    };
    CheckItem::new(
        "binaries",
        Category::Tun,
        "probes.diag.binaries.label",
        Some(verdict),
        value,
    )
    .details(rows, 8)
}

/// Facts of the active profile, taken by the app from `vpnte_profiles::caps::capabilities`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFacts {
    pub name: String,
    /// Protocol label (`vless`, `hysteria2`, …).
    pub protocol: String,
    /// Stealth label (`reality`, `ech`, `naive`, …).
    pub stealth: String,
    pub tls: bool,
    pub ech: bool,
    /// Hysteria2 only.
    pub hy2: Option<Hy2Facts>,
    /// What the user should know before connecting, most important first.
    pub warnings: Vec<Msg>,
}

/// Hysteria2 transport facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hy2Facts {
    pub obfs: Option<String>,
    pub server_ports: Option<String>,
    pub hop_interval: Option<String>,
}

/// `active-profile-capabilities`: protocol, disguise and what to know (a warning if anything).
pub fn profile_item(profile: Result<Option<&ProfileFacts>, &Msg>) -> CheckItem {
    let id = "active-profile-capabilities";
    let label = "probes.diag.profile.label";
    let p = match profile {
        Ok(Some(p)) => p,
        Err(reason) => {
            return CheckItem::new(
                id,
                Category::Profile,
                label,
                Some(Verdict::NotChecked),
                reason.clone(),
            );
        }
        Ok(None) => {
            return CheckItem::new(
                id,
                Category::Profile,
                label,
                None,
                Msg::new("probes.diag.profile.none"),
            );
        }
    };
    let mut rows = vec![
        format!("name={}", vpnte_core::redact::text(&p.name)),
        format!("protocol={}", p.protocol),
        format!("stealthPreset={}", p.stealth),
        format!("tlsConfigured={}", p.tls),
        format!("echConfigured={}", p.ech),
    ];
    if let Some(h) = &p.hy2 {
        rows.push("hy2Transport=QUIC/UDP".to_owned());
        rows.extend(h.obfs.as_ref().map(|v| format!("hy2Obfs={v}")));
        rows.extend(
            h.server_ports
                .as_ref()
                .map(|v| format!("hy2ServerPorts={v}")),
        );
        rows.extend(
            h.hop_interval
                .as_ref()
                .map(|v| format!("hy2HopInterval={v}")),
        );
    }
    let value = Msg::new("probes.diag.profile.value")
        .arg("protocol", &p.protocol)
        .arg("stealth", &p.stealth)
        .arg("count", p.warnings.len());
    let verdict = (!p.warnings.is_empty()).then_some(Verdict::Warn);
    let mut item = CheckItem::new(id, Category::Profile, label, verdict, value).details(rows, 16);
    item.notes = p.warnings.clone();
    item
}

/// The log gets structured reasons, never user labels, URLs, IPs, arbitrary
/// response text or a copy of the log lines included in the report itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub check: String,
    pub status: Verdict,
    pub reason: String,
    pub code: Option<u16>,
}

/// The log rows of a report: one per problem or missing measurement.
pub fn findings(items: &[CheckItem]) -> Vec<Finding> {
    items
        .iter()
        .filter_map(|i| {
            let status = i.verdict.filter(|v| *v != Verdict::Ok)?;
            Some(Finding {
                check: i.id.clone(),
                status,
                reason: i.value.key.to_string(),
                code: i
                    .value
                    .args
                    .iter()
                    .find(|(k, _)| k == "code")
                    .and_then(|(_, v)| v.parse().ok()),
            })
        })
        .collect()
}
