//! Measurements over the running session (pings, the server-probe context, the leak check) and
//! the Smart RU rule-set auto refresh.
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{ClientDevice, Creds, EnginePref, KillSwitchLevel, Loopback, ProxyKind};
use vpnte_base::{AppError, AppResult, ErrorKind};
use vpnte_core::net::{HostPort, Route};
use vpnte_core::settings::{ConnectionMode, Settings};
use vpnte_core::store::Store;
use vpnte_engine::clash_api::{ClashApi, ClashEndpoint, Connection};
use vpnte_engine::routing::process::THIRD_PARTY_CORES;
use vpnte_engine::routing::rulesets::{RefreshOutcome, RefreshSettings, RouteKind, RuleSetService};
use vpnte_probes::ip_monitor::IpEvidence;
use vpnte_probes::key_health::ProbeCtx;
use vpnte_probes::leak::check::Capture;
use vpnte_probes::leak::{
    CheckInput, CheckReport, ConnRecord, DirectAudit, Mode, SelfTestResult, audit_direct,
};
use vpnte_probes::ping::{NetPath, PingSample, PingTarget, ping_all};
use vpnte_probes::public_ip::IpReader;
use vpnte_servers::model::ProfileId;
use vpnte_servers::store::Servers;
use vpnte_service::proto::{EngineLog, Request};
use vpnte_tunnel::api::{CaptureKind, ModeKind, TunStatus};

use crate::api_logs::ServiceAnswer;
use crate::services::Engines;
use crate::svc_core::notify::Notifier;

/// How much of each engine log the leak check reads (its error summary needs recent lines only).
const LOG_TAIL_BYTES: u64 = 64 * 1024;
/// Rule-set auto refresh period (the service itself decides whether a download is due).
const RULE_SET_CHECK: Duration = Duration::from_secs(3600);

/// The path probes take while our TUN runs: its authenticated direct-out, so probe traffic
/// bypasses the tunnel. A Soft session needs none: the app's own sockets never use the system
/// proxy.
pub(super) fn net_path(status: &TunStatus) -> NetPath {
    let tun_direct = match (status.capture, status.session.as_ref()) {
        (Some(CaptureKind::Tun), Some(s)) if status.running => Some(Loopback {
            port: s.direct.port,
            creds: Some(Creds {
                user: s.direct.user.clone(),
                pass: s.direct.pass.clone(),
            }),
        }),
        _ => None,
    };
    NetPath { tun_direct }
}

/// What a server probe needs now. The runtime publishes no DNS bootstrap listener, so probes
/// resolve on their own (`dns_bootstrap_in: None`).
pub(super) fn probe_ctx(
    engines: &Engines,
    engine_pref: EnginePref,
    device: ClientDevice,
    status: &TunStatus,
) -> ProbeCtx {
    ProbeCtx {
        singbox_exe: engines.singbox.clone(),
        xray_exe: engines.xray.clone(),
        engine_pref,
        device,
        net: net_path(status),
        dns_bootstrap_in: None,
    }
}

/// Pings `ids` (a window of six at a time) and records each answer in the server list as it
/// lands. A missing or unreadable server gets no answer and no record.
pub(super) async fn ping(
    servers: &Servers,
    ids: Vec<ProfileId>,
    net: NetPath,
    cancel: CancellationToken,
) -> AppResult<Vec<(ProfileId, Option<PingSample>)>> {
    let mut results = Vec::with_capacity(ids.len());
    let mut targets = Vec::with_capacity(ids.len());
    for id in ids {
        match servers.get(&id).map(|row| row.profile()) {
            Some(Ok(profile)) => targets.push(((id, profile.identity()), PingTarget::of(&profile))),
            _ => results.push((id, None)),
        }
    }
    let mut answers = std::pin::pin!(ping_all(targets, net, cancel.clone()));
    while let Some(((id, identity), sample)) = answers.next().await {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let current = servers.record_ping_if_current(&id, identity, sample.as_ref().map(|s| s.ms));
        results.push((id, if current { sample } else { None }));
    }
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }
    Ok(results)
}

/// The leak check for the current state (at most 15 s). The upstream is the running session's,
/// else the configured one; `self_test` is this session's latest background self-test (TUN
/// sessions, run where their filters live: this elevated process or the helper service); the
/// direct-out audit reads the session's open engine connections.
pub(super) async fn leak_check(
    reader: &IpReader,
    settings: &Settings,
    status: &TunStatus,
    evidence: IpEvidence,
    self_test: Option<SelfTestResult>,
    logs: EngineLogs,
    cancel: &CancellationToken,
) -> AppResult<CheckReport> {
    let run = async {
        let input = check_input(settings, status, evidence, self_test, logs).await;
        let capture = input.capture;
        let report = vpnte_probes::leak::leak_check(reader, input, cancel).await;
        recheck_capture(capture, status).await?;
        Ok(report)
    };
    tokio::select! {
        report = run => report,
        () = cancel.cancelled() => Err(AppError::cancelled()),
    }
}

/// Use the actual session endpoint, or the explicit override while idle.
/// A changed preference must not send credentials to the previous upstream.
pub(crate) fn upstream_mode(settings: &Settings, status: &TunStatus) -> Mode {
    let configured = settings.proxy_override.as_ref();
    let (addr, kind) = if status.running {
        match status.mode {
            Some(ModeKind::DirectVpn) => return Mode::DirectVpn,
            Some(ModeKind::LocalProxy) => {
                let addr = status
                    .proxy_addr
                    .as_deref()
                    .and_then(|a| HostPort::parse(a).ok());
                let (Some(addr), Some(kind)) = (addr, status.proxy_type) else {
                    return Mode::Unavailable;
                };
                (addr, kind)
            }
            None => return Mode::Unavailable,
        }
    } else {
        if settings.connection_mode == ConnectionMode::DirectVpn {
            return Mode::DirectVpn;
        }
        let Some(proxy) = configured else {
            return Mode::LocalProxy { upstream: None };
        };
        (proxy.addr.clone(), settings.proxy_type)
    };
    let matched = configured.filter(|p| p.addr == addr && settings.proxy_type == kind);
    let creds = matched.and_then(|p| p.creds());
    if creds.is_none() && matched.is_some_and(|p| p.credentials.is_some()) {
        return Mode::Unavailable;
    }
    Mode::LocalProxy {
        upstream: Some(Route::proxy(kind, &addr, creds.as_ref())),
    }
}

/// Shared by diagnostics and the leak card. Only a genuinely idle runtime
/// may use the unprotected route as its ordinary Internet check.
pub(crate) async fn capture_path(status: &TunStatus, listed: bool) -> Capture {
    if !status.running {
        return if status.session.is_none() && status.pid.is_none() {
            Capture::Idle
        } else {
            Capture::Unknown
        };
    }
    match status.capture {
        Some(CaptureKind::Tun) if status.listed_only.unwrap_or(listed) => Capture::ListedOnly,
        Some(CaptureKind::Tun) => Capture::Tun,
        Some(CaptureKind::Proxy) => {
            let port = status.session.as_ref().and_then(|s| s.proxy_port);
            if super::check_proxy_binding(port, status.pid).await.is_ok() {
                Capture::Proxy(port)
            } else {
                Capture::Unknown
            }
        }
        None => Capture::Unknown,
    }
}

/// A port can change hands even when the tunnel snapshot has not changed.
pub(crate) async fn recheck_capture(capture: Capture, status: &TunStatus) -> AppResult<()> {
    if let Capture::Proxy(port) = capture {
        super::check_proxy_binding(port, status.pid)
            .await
            .map_err(|why| AppError::msg(ErrorKind::Conflict, why))?;
    }
    Ok(())
}

/// What the card cannot measure itself, for `status`'s session.
async fn check_input(
    settings: &Settings,
    status: &TunStatus,
    evidence: IpEvidence,
    self_test: Option<SelfTestResult>,
    logs: EngineLogs,
) -> CheckInput {
    let mode = upstream_mode(settings, status);
    let smart_ru = settings.smart_ru_split;
    let (engine_log, direct) = tokio::join!(logs.read(), direct_audit(status, smart_ru));
    let capture = capture_path(
        status,
        settings.app_scope == vpnte_core::settings::AppScope::OnlyListed,
    )
    .await;
    CheckInput {
        mode,
        capture,
        evidence,
        self_test: self_test.filter(|sample| current_sample(status, settings, sample)),
        self_test_applies: self_test_applies(status, settings),
        engine_log,
        direct,
    }
}

/// The session runs the background self-test: a TUN session with the kill switch on (the gate
/// of this process's runs and of the helper service's alike).
fn self_test_applies(status: &TunStatus, settings: &Settings) -> bool {
    status.running
        && status.capture == Some(CaptureKind::Tun)
        && settings.kill_switch != KillSwitchLevel::Off
}

// The previous run's success or alarm must not decide this run's card.
// Without an identified start there is no evidence of ownership.
fn current_sample(status: &TunStatus, settings: &Settings, sample: &SelfTestResult) -> bool {
    self_test_applies(status, settings)
        && !sample.cancelled
        && sample.kill_switch == settings.kill_switch
        && status.started_at.is_some_and(|at| sample.at >= at)
}

/// The direct-out audit over the running session's open engine connections (`None`: no session
/// or no answer, "not checked"). The endpoint comes with the status, from the helper service
/// through its pipe: the loopback API the traffic counters read too (lab live-13 L13-1).
async fn direct_audit(status: &TunStatus, smart_ru: bool) -> Option<DirectAudit> {
    let s = status.session.as_ref().filter(|_| status.running)?;
    let ep = ClashEndpoint {
        port: s.clash_port,
        secret: s.clash_secret.clone(),
    };
    let read = match ClashApi::new(&ep) {
        Ok(api) => api.connections().await,
        Err(e) => Err(e),
    };
    let conns = read
        .inspect_err(|e| tracing::info!(error = %e, "direct-out audit: no connections read"))
        .ok()?;
    let records: Vec<ConnRecord> = conns.connections.iter().map(conn_record).collect();
    Some(audit_direct(&records, smart_ru, &is_core_process))
}

/// One engine connection as the audit reads it (an empty field is unknown).
fn conn_record(c: &Connection) -> ConnRecord {
    let known = |s: &str| Some(s.to_owned()).filter(|s| !s.is_empty());
    ConnRecord {
        chains: c.chains.clone(),
        rule: c.rule.clone(),
        host: known(&c.metadata.host),
        destination_ip: c.metadata.destination_ip.parse().ok(),
        process_path: known(&c.metadata.process_path),
    }
}

/// Our engines and the VPN cores routing sends direct: one list for the config and the check.
fn is_core_process(path: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    THIRD_PARTY_CORES
        .iter()
        .any(|core| core.eq_ignore_ascii_case(name))
}

/// Where the leak check reads the running session's engine lines.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum EngineLogs {
    /// No session runs.
    None,
    /// This process's engines: their files.
    Files(Vec<PathBuf>),
    /// The helper service's: through its pipe (owner logs O-4: their folder is SYSTEM and
    /// Administrators only, and this user may read his own session's lines only).
    Service(Vec<EngineLog>),
}

impl EngineLogs {
    /// The logs of `status`'s running session; `in_service`: the helper service hosts it.
    pub(super) fn of(status: &TunStatus, in_service: bool) -> Self {
        match &status.session {
            Some(s) if status.running && in_service => {
                Self::Service(s.logs.iter().filter_map(|p| engine_log_of(p)).collect())
            }
            Some(s) if status.running => Self::Files(s.logs.clone()),
            _ => Self::None,
        }
    }

    /// The recent lines; `None` when none could be read.
    async fn read(self) -> Option<Vec<String>> {
        match self {
            Self::None => None,
            Self::Files(paths) => engine_log(paths).await,
            Self::Service(logs) => service_engine_log(logs).await,
        }
    }
}

/// The service's name of an engine log file (`sing-box.log` -> `SingBox`).
fn engine_log_of(path: &Path) -> Option<EngineLog> {
    match path.file_stem()?.to_str()? {
        "sing-box" => Some(EngineLog::SingBox),
        "xray-a" => Some(EngineLog::XrayA),
        "xray-b" => Some(EngineLog::XrayB),
        _ => None,
    }
}

/// Xray is an optional sidecar. Its quiet log cannot stand in for the capture
/// engine, but errors we did see must survive even a failed sing-box read.
#[derive(Default)]
struct SessionLines {
    primary: bool,
    lines: Vec<String>,
}

impl SessionLines {
    fn add(&mut self, log: EngineLog, mut lines: Vec<String>) {
        lines.retain(|s| !s.trim().is_empty());
        self.primary |= log == EngineLog::SingBox && !lines.is_empty();
        self.lines.extend(lines);
    }

    fn finish(self) -> Option<Vec<String>> {
        (self.primary
            || self
                .lines
                .iter()
                .any(|l| vpnte_probes::leak::check::is_real_error(l)))
        .then_some(self.lines)
    }
}

/// The service's answers for `logs`, each cut to the bytes a file read takes.
async fn service_engine_log(logs: Vec<EngineLog>) -> Option<Vec<String>> {
    let mut lines = SessionLines::default();
    for log in logs {
        match crate::api_logs::ask_for(Request::EngineLog(log)).await {
            Ok(ServiceAnswer::Lines(wire)) => {
                lines.add(
                    log,
                    recent(wire.lines.into_iter().map(|l| l.text).collect()),
                );
            }
            Ok(_) => tracing::debug!(?log, "the service gave no engine log"),
            Err(e) => tracing::debug!(error = %e, ?log, "engine log not read from the service"),
        }
    }
    lines.finish()
}

/// The last lines of `lines` within [`LOG_TAIL_BYTES`], as a file read would give them.
fn recent(mut lines: Vec<String>) -> Vec<String> {
    let mut bytes = 0u64;
    let keep = lines
        .iter()
        .rev()
        .take_while(|l| {
            bytes += l.len() as u64 + 1;
            bytes <= LOG_TAIL_BYTES
        })
        .count();
    lines.split_off(lines.len() - keep)
}

/// Apply the same evidence rule as the service, including for missing files.
async fn engine_log(paths: Vec<PathBuf>) -> Option<Vec<String>> {
    tokio::task::spawn_blocking(move || {
        let mut lines = SessionLines::default();
        for path in &paths {
            let Some(log) = engine_log_of(path) else {
                continue;
            };
            match tail_lines(path) {
                Ok(tail) => lines.add(log, tail),
                Err(e) => tracing::debug!(error = %e, "engine log not readable"),
            }
        }
        lines.finish()
    })
    .await
    .ok()
    .flatten()
}

fn tail_lines(path: &Path) -> std::io::Result<Vec<String>> {
    let mut file = vpnte_core::paths::open_plain_input(path)?;
    let end = file.metadata()?.len();
    let start = end.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    // A busy engine keeps appending. Stop at the sampled end, not a later EOF.
    file.take(end - start).read_to_end(&mut bytes)?;
    let mut lines: Vec<String> = String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::to_owned)
        .collect();
    if start > 0 && !lines.is_empty() {
        // The read began inside a line.
        lines.remove(0);
    }
    Ok(lines)
}

/// The running session's route for the app's own downloads (re-check item 12c): the proxy
/// capture's loopback mixed inbound (it takes no credentials: loopback only, NOADMIN §2). Under
/// the TUN capture a direct request already rides the tunnel; idle, there is none.
pub(crate) fn session_route(status: &TunStatus) -> Option<Route> {
    match (status.capture, status.session.as_ref()) {
        (Some(CaptureKind::Proxy), Some(session)) if status.running => {
            let addr = HostPort::new("127.0.0.1", session.proxy_port?).ok()?;
            Some(Route::proxy(ProxyKind::Socks5, &addr, None))
        }
        _ => None,
    }
}

/// Smart RU rule-set auto refresh (engine API): at start, hourly, when a rule-set setting
/// changed and when a session starts (its route may reach the lists when direct did not), only
/// while the settings allow it, through the running session first. A refresh that failed while a
/// session came up is tried again through it at once, before any toast (psmart-a1/b6). A failure
/// is one toast per streak: updates are on by default, and a network that cannot reach the
/// lists would otherwise show the same toast every hour. New lists are a journal event of the
/// data folder `root`.
pub(super) async fn refresh_rule_sets(
    service: Arc<RuleSetService>,
    settings: Arc<Store<Settings>>,
    mut status: watch::Receiver<TunStatus>,
    notifier: Arc<Notifier>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
    root: PathBuf,
) {
    let mut failing = false;
    loop {
        let s = settings.snapshot();
        let mut cfg = RefreshSettings::from_settings(&s);
        // Marked seen: a session that starts during the refresh is a change after this read.
        let before = status.borrow_and_update().clone();
        cfg.session = session_route(&before);
        if cfg.auto_refresh(s.smart_ru_split) {
            let tried = cfg.clone();
            // `RuleSetService::refresh` is not `Send` (an `AsyncFn` closure inside), so it cannot
            // be spawned: a blocking thread drives it with the runtime's handle.
            let handle = tokio::runtime::Handle::current();
            let (service, token) = (service.clone(), cancel.clone());
            let outcome = tokio::task::spawn_blocking(move || {
                handle.block_on(service.refresh(&cfg, false, &token))
            })
            .await;
            match outcome {
                Ok(RefreshOutcome::Cancelled) => {}
                Ok(outcome)
                    if retry_through_session(&tried, &outcome, &before, &status.borrow()) =>
                {
                    tracing::info!("rule-set refresh failed; trying again through the new session");
                    continue;
                }
                Ok(outcome) => {
                    crate::svc_journal::smart_ru_refreshed(&root, &outcome);
                    if let Some(notice) = outcome.notice().filter(|_| !failing) {
                        notifier.notify(notice, None);
                    }
                    failing = matches!(outcome, RefreshOutcome::Failed(_));
                }
                Err(e) => tracing::warn!(error = %e, "rule-set refresh task failed"),
            }
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = wake.notified() => {}
            () = tokio::time::sleep(RULE_SET_CHECK) => {}
            () = session_started(&mut status) => {}
        }
    }
}

/// A failed refresh is tried again at once when a session came up meanwhile (`before` -> `now`)
/// whose route the download routes would take (the mode and the user's choices decide, as in
/// `routes`), or a Tunnel session: the app's own downloads ride its TUN (fixlists-a4).
fn retry_through_session(
    tried: &RefreshSettings,
    outcome: &RefreshOutcome,
    before: &TunStatus,
    now: &TunStatus,
) -> bool {
    if !matches!(outcome, RefreshOutcome::Failed(_)) {
        return false;
    }
    let new_run = now.running && (!before.running || now.started_at != before.started_at);
    if new_run && now.capture == Some(CaptureKind::Tun) {
        return true;
    }
    let route = session_route(now);
    if route.is_none() || route == tried.session {
        return false;
    }
    let again = RefreshSettings {
        session: route,
        ..tried.clone()
    };
    again
        .routes()
        .iter()
        .any(|(kind, _)| *kind == RouteKind::Session)
}

/// Resolves when a session starts running; never when the status sender is gone.
async fn session_started(status: &mut watch::Receiver<TunStatus>) {
    let mut running = status.borrow_and_update().running;
    while status.changed().await.is_ok() {
        let now = status.borrow_and_update().running;
        if now && !running {
            return;
        }
        running = now;
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests;
