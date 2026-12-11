//! Speed test (monitoring §3.11, §4.8): latency on a warm connection, then download and upload
//! in adaptive rounds that report the steady rate of the line (the ramp-up of each stream left
//! out, see `steady.rs`), an egress check before and after the transfers, and a history of 50.
//! A run goes through the tunnel (bound to the TUN address), through the engine's loopback
//! inbound in Proxy mode, or straight over the line when no session runs; the result says which.
//! Through a session every new connection takes a slot of the VPN server's handshake budget
//! (`dials.rs`), and parallel streams share HTTP/2 connections where the server speaks it.
//! Rounds stop at their time box or byte cap, so a slow line spends a few megabytes; cancelling
//! drops every stream at once.
mod dials;
mod history;
mod latency;
mod maths;
mod plan;
mod rounds;
mod steady;
#[cfg(test)]
pub(crate) mod testh2;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) mod testsrv;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::ops::{FeatureKind, OperationRegistry, RunOpts};
use vpnte_core::store::Store;

pub use history::{MAX_HISTORY, SpeedTests};
pub use maths::{Egress, EgressRef, Latency, egress_verdict, latency, mbps, percent};
pub use plan::{DownloadTarget, Plan, Round};
pub use steady::Adapt;

use crate::discipline::Endpoint;

/// Phase of a running test, as the progress bar shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpeedPhase {
    #[default]
    Latency,
    Download,
    Upload,
    Complete,
    Error,
}

impl SpeedPhase {
    /// Label of the phase (`probes.speed.phase.*`).
    pub fn msg(self) -> Msg {
        Msg::new(match self {
            SpeedPhase::Latency => "probes.speed.phase.latency",
            SpeedPhase::Download => "probes.speed.phase.download",
            SpeedPhase::Upload => "probes.speed.phase.upload",
            SpeedPhase::Complete => "probes.speed.phase.complete",
            SpeedPhase::Error => "probes.speed.phase.error",
        })
    }
}

/// Which way a run's traffic went (stored with the result).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpeedPath {
    /// Bound to our TUN address: provably through the tunnel. Rows of the old app ran here.
    #[default]
    Tunnel,
    /// Through the engine's loopback inbound (Proxy mode): through the VPN server too.
    Proxy,
    /// The line itself: no session of ours ran.
    Direct,
    /// No session of ours, and another VPN carried the default route: the figures are that
    /// VPN's, not the line's.
    OtherVpn,
}

/// The route a run takes (from the session the app sees at its start).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// Every request binds to our TUN address.
    Tun(Ipv4Addr),
    /// Through the engine's loopback mixed inbound (`socks5h://127.0.0.1:<port>`).
    Proxy(Url),
    /// Plain OS routing.
    Direct,
    /// Plain OS routing while another VPN carries the default route.
    OtherVpn,
}

impl Via {
    /// The path a result through this route reports.
    pub fn path(&self) -> SpeedPath {
        match self {
            Via::Tun(_) => SpeedPath::Tunnel,
            Via::Proxy(_) => SpeedPath::Proxy,
            Via::Direct => SpeedPath::Direct,
            Via::OtherVpn => SpeedPath::OtherVpn,
        }
    }
}

/// Why no run starts now: the VPN is between states, or the kill switch keeps the internet
/// closed. A run then would go around the kill switch or measure a line nobody uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hold {
    Connecting,
    /// A session is open while its engine recovers (a restart, the kill switch's pause).
    Reconnecting,
    /// The kill switch blocks traffic outside the VPN and no session carries any.
    Blocked,
}

impl Hold {
    /// The calm line the page shows next to the disabled Start button.
    pub fn msg(self) -> Msg {
        Msg::new(match self {
            Hold::Connecting => "probes.speed.hold.connecting",
            Hold::Reconnecting => "probes.speed.hold.reconnecting",
            Hold::Blocked => "probes.speed.hold.blocked",
        })
    }

    /// A run asked for anyway (the state changed under the click): refused with the same line.
    pub fn error(self) -> AppError {
        AppError::conflict(self.msg())
    }
}

/// The running transfer, as the page shows it live (from half a second after the round's first
/// byte: a younger rate is one chunk over a few milliseconds, many times the line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Live {
    /// Rate over the last second (over at least the last half second), bit/s.
    pub bps: u64,
    /// Bytes the round moved so far, ramp-up included.
    pub bytes: u64,
    /// Streams open.
    pub streams: u8,
    /// Since the round's first byte.
    pub elapsed_ms: u32,
}

/// One progress frame (duplicates are not sent).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpeedProgress {
    pub percent: u8,
    pub phase: SpeedPhase,
    pub path: SpeedPath,
    /// The server answering the current phase: the latency host, the download or upload server.
    pub server: Option<String>,
    /// Latency so far (from the first timed request on).
    pub latency: Option<Latency>,
    /// The running round (`None` outside the transfers).
    pub live: Option<Live>,
    /// The download figure once its round ended, bit/s (kept while the upload runs).
    pub download_bps: Option<u64>,
    /// The next connection to the VPN server waits for its slot of the handshake budget until
    /// then (the page counts it down); `None` while nothing waits.
    pub slot_at: Option<UnixMs>,
}

/// Why the result deserves a warning about its transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportWarning {
    /// Every HTTPS download server failed; the figure comes from a plain-HTTP fallback (B-ST-4).
    PlainHttp,
}

impl TransportWarning {
    /// The warning shown with the result.
    pub fn msg(self) -> Msg {
        match self {
            TransportWarning::PlainHttp => Msg::new("probes.speed.warning.plainHttp"),
        }
    }
}

/// One finished test, as shown and stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedResult {
    pub id: String,
    pub timestamp: UnixMs,
    /// The steady rate of the download round.
    pub download_mbps: f64,
    /// `None` when the upload could not be measured (download and latency are kept).
    #[serde(default)]
    pub upload_mbps: Option<f64>,
    /// Median round trip on a warm connection.
    pub latency_ms: u32,
    /// `None` with fewer than two timed requests (nothing to compare), and for old rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<u32>,
    /// Timed requests behind the latency (`None` for old rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_samples: Option<u8>,
    /// Name of the download server that produced the figure ("Cloudflare", "OVH", "Tele2").
    pub server_name: String,
    /// Name of the upload server; `None` when the upload failed or for old rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_server: Option<String>,
    /// Display name of the connected profile; `None` = unknown (or no session: direct).
    #[serde(default)]
    pub profile_used: Option<String>,
    #[serde(default)]
    pub path: SpeedPath,
    /// Streams open at the end of each round (`None` for old rows or a failed upload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_streams: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_streams: Option<u8>,
    /// The byte cap ended the round before a steady window existed: the figure includes the
    /// ramp-up, a short estimate rather than the steady rate.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub download_estimate: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upload_estimate: bool,
    /// Everything the run moved: every round of every server, failed ones included, and the
    /// upload bodies handed to the connection (`None` for old rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_bytes: Option<u64>,
    /// New connections the run opened, all phases (`None` for old rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<u32>,
    #[serde(default)]
    pub egress: Egress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_warning: Option<TransportWarning>,
}

/// The session a run is bound to (from the tunnel runtime, or none: the direct line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub via: Via,
    /// Display name of the connected profile.
    pub profile: Option<String>,
    /// The VPN server every new connection of the run reaches through the session: its
    /// handshake budget gates them. `None` on a direct run, or for a loopback server.
    pub server: Option<Endpoint>,
}

/// Address family of an egress sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

/// Public-IP reads through the session (the app wires the IP monitor's wave).
pub trait EgressSource: Send + Sync {
    /// The adopted VPN exit and the real ISP address, when known.
    fn reference(&self) -> EgressRef;
    /// One family-pinned public-IP read through the session; `None` when no provider answered.
    /// Must not change the monitor's own state.
    fn sample(&self, family: IpFamily) -> BoxFuture<'_, Option<IpAddr>>;
}

/// Everything a run needs besides the progress channel.
#[derive(Clone)]
pub struct SpeedEnv {
    pub connection: Connection,
    /// `None`: the egress is reported as not checked (always so on the direct line).
    pub egress: Option<Arc<dyn EgressSource>>,
    pub plan: Plan,
}

fn server_changed() -> AppError {
    AppError::conflict(Msg::new("probes.speed.serverChanged"))
}

/// Bound of one egress sample (the IP monitor's wave has a 2 s budget of its own).
const EGRESS_LIMIT: Duration = Duration::from_secs(4);
/// Size of the shared random upload payload (B-ST-6); larger bodies wrap around it.
const PAYLOAD: u64 = 4 * 1024 * 1024;

/// Sends progress frames: only changed ones, the percent never back within a phase, none once
/// the run is cancelled (an aborted task may still be polled once after the caller saw the
/// abort).
struct Progress<'a> {
    tx: &'a watch::Sender<SpeedProgress>,
    cancel: &'a CancellationToken,
}

impl Progress<'_> {
    fn update(&self, change: impl FnOnce(&mut SpeedProgress)) {
        if self.cancel.is_cancelled() {
            return;
        }
        self.tx.send_if_modified(|now| {
            let before = now.clone();
            change(now);
            if now.phase == before.phase && now.percent < before.percent {
                now.percent = before.percent;
            }
            *now != before
        });
    }

    /// Enters `phase` at its first percent, answered by `server`.
    fn enter(&self, phase: SpeedPhase, server: Option<String>) {
        self.update(|p| {
            p.phase = phase;
            p.percent = percent(phase, 0.0);
            p.server = server;
            p.live = None;
        });
    }

    /// Reporter of a transfer round of `phase`.
    fn round(&self, phase: SpeedPhase) -> impl Fn(f64, Option<Live>) + Sync + '_ {
        move |ratio, live| {
            self.update(|p| {
                p.percent = percent(phase, ratio);
                p.live = live;
            })
        }
    }
}

/// Builds the run's HTTP client over `via`: HTTP/2 where the server offers it by ALPN (parallel
/// streams then share one connection, and through a session each new connection is a handshake
/// with the VPN server), keep-alive HTTP/1.1 otherwise; every new connection passes `dials`; no
/// content decoding (a compressed answer would inflate the count).
fn client_for(via: &Via, plan: &Plan, dials: &Arc<dials::Dials>) -> AppResult<reqwest::Client> {
    let route = match via {
        Via::Proxy(url) => vpnte_core::net::Route::Proxy { url: url.clone() },
        Via::Tun(_) | Via::Direct | Via::OtherVpn => vpnte_core::net::Route::Direct,
    };
    // The gate bounds the connect itself: a wait for a slot is neither a connect timeout nor
    // part of a request's own time.
    let limit = plan.run_budget.saturating_add(dials::SLOT_WAIT);
    let mut builder = vpnte_core::net::builder_for(&route, limit)?
        .connect_timeout(limit)
        .connector_layer(dials::DialLayer(dials.clone()))
        .http2_adaptive_window(true)
        .no_gzip()
        .no_brotli()
        .redirect(reqwest::redirect::Policy::limited(3));
    if plan.prior_knowledge {
        builder = builder.http2_prior_knowledge();
    }
    if let Via::Tun(v4) = via {
        builder = builder.local_address(IpAddr::V4(*v4));
    }
    builder
        .build()
        .map_err(|err| AppError::internal(err.without_url()))
}

/// One egress sample through the session: a new connection to the VPN server like any other,
/// so it takes its slot first; none when the budget defers it.
async fn sample(
    source: Option<&dyn EgressSource>,
    family: IpFamily,
    dials: &dials::Dials,
) -> Option<IpAddr> {
    let source = source?;
    dials.admit().await.ok()?;
    tokio::time::timeout(EGRESS_LIMIT, source.sample(family))
        .await
        .ok()
        .flatten()
}

/// Download: per server in order, one adaptive round; the first server with a figure wins. The
/// byte cap holds for the direction across the servers (a2), and the error names the servers
/// unreachable only when none of them answered.
async fn download<'p>(
    client: &reqwest::Client,
    plan: &'p Plan,
    progress: &Progress<'_>,
    dials: &dials::Dials,
    tally: &rounds::Tally,
) -> AppResult<(rounds::Measured, &'p DownloadTarget)> {
    let mut answered = false;
    let round = &plan.download_round;
    for target in &plan.download {
        if tally.down.load(std::sync::atomic::Ordering::Relaxed) >= round.byte_cap {
            break;
        }
        progress.enter(SpeedPhase::Download, Some(target.name.clone()));
        let report = progress.round(SpeedPhase::Download);
        let bounds = rounds::Bounds {
            round,
            plan,
            dials,
            moved: &tally.down,
            report: &report,
        };
        match rounds::download_round(client, target, &bounds).await {
            Ok(measured) => return Ok((measured, target)),
            Err(err) => {
                answered |= err.answered();
                tracing::warn!(server = %target.name, ?err, "download endpoint failed, trying next");
            }
        }
    }
    let key = if answered {
        "probes.speed.downloadNoFigure"
    } else {
        "probes.speed.downloadFailed"
    };
    Err(AppError::msg(ErrorKind::Network, Msg::new(key)))
}

/// Upload: one adaptive round; `None` when it failed.
async fn upload(
    client: &reqwest::Client,
    plan: &Plan,
    progress: &Progress<'_>,
    dials: &dials::Dials,
    tally: &Arc<rounds::Tally>,
) -> Option<rounds::Measured> {
    progress.enter(SpeedPhase::Upload, Some(plan.upload_name.clone()));
    let payload = rounds::payload(plan.upload_round.request_bytes.min(PAYLOAD));
    let report = progress.round(SpeedPhase::Upload);
    let bounds = rounds::Bounds {
        round: &plan.upload_round,
        plan,
        dials,
        moved: &tally.up,
        report: &report,
    };
    match rounds::upload_round(client, &plan.upload_url, &bounds, &payload, tally).await {
        Ok(measured) => Some(measured),
        Err(err) => {
            tracing::warn!(?err, "upload could not be measured");
            None
        }
    }
}

/// The run's server is held after a freeze verdict: dialling it now would extend the freeze.
fn resting(wait: Duration) -> AppError {
    AppError::conflict(Msg::new("probes.speed.serverResting").arg("seconds", wait.as_secs().max(1)))
}

/// What a run that measured both phases hands to [`finish`].
struct Finish<'a> {
    connection: &'a Connection,
    plan: &'a Plan,
    progress: &'a Progress<'a>,
    latency: Latency,
    target: &'a DownloadTarget,
    down: rounds::Measured,
    up: Option<rounds::Measured>,
    egress: Egress,
    data: u64,
    connections: u32,
}

/// The result of a run, after its `Complete` frame.
fn finish(f: Finish<'_>) -> SpeedResult {
    if matches!(f.egress, Egress::Changed { .. } | Egress::Direct { .. }) {
        tracing::warn!(
            direct = matches!(f.egress, Egress::Direct { .. }),
            "speed test egress differs from the VPN exit"
        );
    }
    let transport_warning = f.target.plain_http.then_some(TransportWarning::PlainHttp);
    if transport_warning.is_some() {
        tracing::warn!(server = %f.target.name, "speed test fell back to plain HTTP");
    }
    f.progress.update(|p| {
        p.phase = SpeedPhase::Complete;
        p.percent = 100;
        p.live = None;
        p.slot_at = None;
    });
    let streams = |m: &rounds::Measured| u8::try_from(m.streams).unwrap_or(u8::MAX);
    SpeedResult {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: now_ms(),
        download_mbps: f.down.mbps,
        upload_mbps: f.up.map(|m| m.mbps),
        latency_ms: f.latency.ms,
        jitter_ms: f.latency.jitter_ms,
        latency_samples: Some(f.latency.samples),
        server_name: f.target.name.clone(),
        upload_server: f.up.map(|_| f.plan.upload_name.clone()),
        profile_used: f.connection.profile.clone(),
        path: f.connection.via.path(),
        download_streams: Some(streams(&f.down)),
        upload_streams: f.up.as_ref().map(streams),
        download_estimate: f.down.estimate,
        upload_estimate: f.up.is_some_and(|m| m.estimate),
        data_bytes: Some(f.data),
        connections: Some(f.connections),
        egress: f.egress,
        transport_warning,
    }
}

/// Runs one test over `connection` and returns the result (nothing is stored). Progress: the
/// first frame names the path at once, then latency 0 (with its host and figures so far),
/// download 5..=50, upload 50..=100 (with the live rate, bytes, streams and elapsed time of the
/// round), then `Complete` 100; a wait for a slot of the VPN server's budget sets `slot_at`; no
/// frame after a cancellation. Errors: `Cancelled`, `Timeout` (past `plan.run_budget`, slot
/// waits left out), `Conflict` `probes.speed.serverResting` (the server is held after a
/// freeze), `Network` `probes.speed.{latencyFailed,downloadFailed,downloadNoFigure}`.
pub async fn measure(
    connection: &Connection,
    egress: Option<&dyn EgressSource>,
    plan: &Plan,
    progress: &watch::Sender<SpeedProgress>,
    cancel: &CancellationToken,
) -> AppResult<SpeedResult> {
    let dials = dials::Dials::new(
        connection.server.clone(),
        crate::discipline::budget(),
        cancel,
    );
    if let Some(wait) = dials.held() {
        return Err(resting(wait));
    }
    let outcome = gated(connection, egress, plan, progress, cancel, &dials).await;
    dials.close();
    outcome
}

/// [`measure`] behind its gate.
async fn gated(
    connection: &Connection,
    egress: Option<&dyn EgressSource>,
    plan: &Plan,
    progress: &watch::Sender<SpeedProgress>,
    cancel: &CancellationToken,
    dials: &Arc<dials::Dials>,
) -> AppResult<SpeedResult> {
    let client = client_for(&connection.via, plan, dials)?;
    let path = connection.via.path();
    if !cancel.is_cancelled() {
        // Sent even when equal to what the channel holds: the page learns the path at once.
        progress.send_replace(SpeedProgress {
            path,
            ..SpeedProgress::default()
        });
    }
    let progress = Progress {
        tx: progress,
        cancel,
    };
    let tally = Arc::new(rounds::Tally::default());
    let work = async {
        let report = |host: &str, figures: Option<Latency>| {
            progress.update(|p| {
                p.server = Some(host.to_owned());
                p.latency = figures;
            })
        };
        let (latency, _) = latency::latency(&client, plan, dials, &report)
            .await
            .ok_or_else(|| {
                AppError::msg(ErrorKind::Network, Msg::new("probes.speed.latencyFailed"))
            })?;
        let reference = egress.map(|e| e.reference()).unwrap_or_default();
        let family = match reference.baseline.or(reference.real_ip) {
            Some(IpAddr::V6(_)) => IpFamily::V6,
            _ => IpFamily::V4,
        };
        let before = sample(egress, family, dials).await;
        let (down, target) = download(&client, plan, &progress, dials, &tally).await?;
        let down_bps = (down.mbps * 1_000_000.0).round() as u64;
        progress.update(|p| p.download_bps = Some(down_bps));
        let up = upload(&client, plan, &progress, dials, &tally).await;
        let after = sample(egress, family, dials).await;
        Ok(finish(Finish {
            connection,
            plan,
            progress: &progress,
            latency,
            target,
            down,
            up,
            egress: egress_verdict(&[before, after], reference),
            data: tally.total(),
            connections: dials.opened(),
        }))
    };
    let mut waits = dials.slot_at();
    let named = async {
        while waits.changed().await.is_ok() {
            let at = *waits.borrow_and_update();
            progress.update(|p| p.slot_at = at);
        }
        std::future::pending::<AppResult<SpeedResult>>().await
    };
    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(AppError::cancelled()),
        done = dials.within(plan.run_budget, work) => done.unwrap_or_else(|| Err(AppError::timeout())),
        never = named => never,
    };
    // A dial the budget deferred explains a failed run better than the failure it caused.
    match (outcome, dials.deferred()) {
        (Err(err), Some(wait)) if err.kind == ErrorKind::Network => Err(resting(wait)),
        (outcome, _) => outcome,
    }
}

/// Runs a test as the `speed-test` feature operation (one at a time) and records it at the
/// front of the history. `switched` resolving (the session changed: another server, or a
/// session came or went, B-ST-5) aborts the run with `Conflict` `probes.speed.serverChanged`.
/// A failure that is not a cancellation sends an `Error` frame.
pub async fn run(
    ops: &OperationRegistry,
    history: Arc<Store<SpeedTests>>,
    env: SpeedEnv,
    switched: impl Future<Output = ()> + Send + 'static,
    progress: watch::Sender<SpeedProgress>,
    opts: RunOpts,
) -> AppResult<SpeedResult> {
    let connection = env.connection.clone();
    let frames = progress.clone();
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let admitted = started.clone();
    let outcome = ops
        .run(FeatureKind::SpeedTest, opts, move |lease| async move {
            admitted.store(true, std::sync::atomic::Ordering::Relaxed);
            let token = lease.token().clone();
            let work = async move {
                tokio::select! {
                    done = measure(&connection, env.egress.as_deref(), &env.plan, &progress, &token) => done,
                    () = switched => Err(server_changed()),
                }
            };
            let result = lease.wait(work).await??;
            lease.commit(|| {
                history.update(|doc| doc.push(result.clone()))?;
                Ok(result)
            })
        })
        .await;
    match &outcome {
        Ok(r) => tracing::info!(
            download_mbps = r.download_mbps,
            upload_mbps = ?r.upload_mbps,
            latency_ms = r.latency_ms,
            server = %r.server_name,
            "speed test completed"
        ),
        Err(err) if err.kind == ErrorKind::Cancelled => {}
        Err(err) if started.load(std::sync::atomic::Ordering::Relaxed) => {
            tracing::error!(error = %err, "speed test failed");
            frames.send_modify(|p| {
                p.percent = 0;
                p.phase = SpeedPhase::Error;
                p.live = None;
            });
        }
        Err(_) => {}
    }
    outcome
}
