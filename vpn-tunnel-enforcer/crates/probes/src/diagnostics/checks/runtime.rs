//! Runtime items: Windows services the tunnel needs, the app's own log. The session log is read once by the leak check.
use vpnte_base::Msg;
use vpnte_base::types::Verdict;

use crate::diagnostics::sysinfo::{ServiceRow, ServiceStart};
use crate::diagnostics::{Category, CheckItem};

/// Services the kill switch, sing-box `strict_route` and name resolution depend on.
pub const CORE_SERVICES: [&str; 2] = ["BFE", "Dnscache"];
/// Other network services worth a look.
pub const OTHER_SERVICES: [&str; 5] = [
    "Dhcp",
    "iphlpsvc",
    "MpsSvc",
    "WinHttpAutoProxySvc",
    "Winmgmt",
];

fn service_row(s: &ServiceRow) -> String {
    let state = match (s.present, s.running) {
        (false, _) => "missing",
        (true, Some(true)) => "running",
        (true, Some(false)) => "stopped",
        (true, None) => "unknown",
    };
    let start = serde_json::to_value(s.start)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    format!("{}: {state}, start={start}", s.name)
}

/// `services-core` (Network, critical: BFE or Dnscache not running fails the report) and
/// `services` (Windows: a disabled or missing helper service is a warning; a stopped
/// demand-start one is normal). Windows Update / BITS / DO are not network-critical (B-SD-3).
pub fn service_items(core: &[ServiceRow], other: &[ServiceRow]) -> [CheckItem; 2] {
    let down = core
        .iter()
        .filter(|s| !s.present || s.running == Some(false))
        .count();
    let unknown = core.iter().any(|s| s.present && s.running.is_none())
        || CORE_SERVICES.iter().any(|name| {
            core.iter()
                .filter(|s| s.name.eq_ignore_ascii_case(name))
                .count()
                != 1
        });
    let core_verdict = match (down, unknown) {
        (0, false) => Verdict::Ok,
        (0, true) => Verdict::NotChecked,
        _ => Verdict::Fail,
    };
    let running = core.iter().filter(|s| s.running == Some(true)).count();
    let bad = other
        .iter()
        .filter(|s| !s.present || s.start == ServiceStart::Disabled)
        .count();
    let other_verdict = if bad > 0 {
        Verdict::Warn
    } else if other.is_empty()
        || other
            .iter()
            .any(|s| s.start == ServiceStart::Unknown || s.running.is_none())
    {
        Verdict::NotChecked
    } else {
        Verdict::Ok
    };
    [
        CheckItem::new(
            "services-core",
            Category::Network,
            "probes.diag.servicesCore.label",
            Some(core_verdict),
            Msg::new("probes.diag.servicesCore.value")
                .arg("running", running)
                .arg("total", core.len()),
        )
        .details(core.iter().map(service_row).collect(), 4),
        CheckItem::new(
            "services",
            Category::Windows,
            "probes.diag.services.label",
            Some(other_verdict),
            Msg::new("probes.diag.services.value")
                .arg("bad", bad)
                .arg("total", other.len()),
        )
        .details(other.iter().map(service_row).collect(), 20),
    ]
}

/// Window in which an app warning counts as current.
pub const FRESH_PROBLEM_MS: i64 = 15 * 60_000;

/// `app-log`: warnings / errors of this run within the last 15 minutes. Findings of this report
/// are logged at info level, so they never feed back into the next run.
pub fn app_log_item(problems: &[vpnte_core::logging::Problem], now: i64) -> CheckItem {
    let window = now.saturating_sub(FRESH_PROBLEM_MS)..=now;
    let fresh: Vec<&vpnte_core::logging::Problem> =
        problems.iter().filter(|p| window.contains(&p.at)).collect();
    let rows: Vec<String> = fresh
        .iter()
        .map(|p| {
            let ts = jiff::Timestamp::from_millisecond(p.at)
                .map(|t| t.to_string())
                .unwrap_or_default();
            format!(
                "{ts} {} {}: {}",
                p.level,
                p.target,
                p.msg.chars().take(180).collect::<String>()
            )
        })
        .collect();
    let rows: Vec<String> = rows
        .iter()
        .skip(rows.len().saturating_sub(8))
        .map(|r| vpnte_core::redact::for_log(r).into_owned())
        .collect();
    let (verdict, value) = match fresh.len() {
        0 => (Verdict::Ok, Msg::new("probes.diag.appLog.clean")),
        n => (
            Verdict::Warn,
            Msg::new("probes.diag.appLog.problems").arg("count", n),
        ),
    };
    CheckItem::new(
        "app-log",
        Category::Logs,
        "probes.diag.appLog.label",
        Some(verdict),
        value,
    )
    .details(rows, 8)
}
