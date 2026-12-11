//! [`Forensics`] of a session: traffic counters, the domain history and the system snapshots
//! around it (no packet capture).
//!
//! Counters come from the engine's Clash API totals for both captures: the forensics
//! `RateSampler` reads a TUN adapter by LUID, and a Soft (proxy capture) session has no adapter.
mod hits;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::sync::Arc;

use async_trait::async_trait;
use hits::RuleHits;
use parking_lot::Mutex;
use serde_json::{Map, Value};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_core::settings::Settings;
use vpnte_core::store::Store;
use vpnte_engine::clash_api::{ClashApi, ClashEndpoint as EngineEndpoint};
use vpnte_engine::routing::RulesDoc;
use vpnte_forensics::connections::ClashEndpoint;
use vpnte_forensics::domains::HistoryService;
use vpnte_forensics::traffic::{
    BURSTINESS_WINDOW, SAMPLE_INTERVAL, SMOOTHING_ALPHA, TrafficStats, burstiness, smooth,
};
use vpnte_probes::diagnostics::snapshot::AppState;
use vpnte_probes::diagnostics::{SnapshotReason, Snapshotter};
use vpnte_servers::store::Servers;
use vpnte_tunnel::api::{RuleSetProof, TunStatus};
use vpnte_tunnel::history::SessionMode;
use vpnte_tunnel::lifecycle::Forensics;

/// What a system snapshot records of the app: the runtime status (its session endpoints, which
/// hold secrets, are never serialized) and the protection settings in force.
pub(super) fn app_state(
    status: watch::Receiver<TunStatus>,
    settings: Arc<Store<Settings>>,
) -> AppState {
    Arc::new(move || {
        let mut state = Map::new();
        let tunnel = serde_json::to_value(&*status.borrow()).unwrap_or(Value::Null);
        state.insert("tunnel".into(), tunnel);
        let (routing, kill_switch) = settings.read(|s| {
            (
                serde_json::to_value(s.routing_mode).unwrap_or(Value::Null),
                serde_json::to_value(s.kill_switch).unwrap_or(Value::Null),
            )
        });
        state.insert("routingMode".into(), routing);
        state.insert("killSwitch".into(), kill_switch);
        state
    })
}

/// Counters and domain history of the running session.
pub(super) struct SessionForensics {
    tx: watch::Sender<TrafficStats>,
    status: watch::Receiver<TunStatus>,
    domains: Arc<HistoryService>,
    servers: Arc<Servers>,
    /// System snapshots around each session (support reads them in the diagnostics archive).
    snapshots: Arc<Snapshotter>,
    sampling: Arc<Mutex<Sampling>>,
    hits: Arc<RuleHits>,
    shutdown: CancellationToken,
}

impl SessionForensics {
    pub fn new(
        status: watch::Receiver<TunStatus>,
        domains: Arc<HistoryService>,
        rules: Arc<Store<RulesDoc>>,
        servers: Arc<Servers>,
        snapshots: Arc<Snapshotter>,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            tx: watch::Sender::new(TrafficStats::empty("", now_ms())),
            status,
            domains,
            servers,
            snapshots,
            sampling: Arc::default(),
            hits: RuleHits::new(rules),
            shutdown,
        }
    }

    /// Counters of the running session, about once a second (`running: false` while idle).
    pub fn traffic(&self) -> watch::Receiver<TrafficStats> {
        self.tx.subscribe()
    }

    /// Writes the domain history out (app exit).
    pub async fn flush(&self) {
        flush_domains(self.domains.clone(), self.hits.clone()).await;
    }

    fn detach(&self) {
        {
            let mut active = self.sampling.lock();
            if let Some(token) = active.cancel.take() {
                token.cancel();
            }
            active.pause(&self.domains);
            active.last = None;
            self.tx.send_replace(TrafficStats::empty("", now_ms()));
        }
        self.snapshot(SnapshotReason::TunPostStop);
    }

    /// A snapshot in the background: the session's start or stop never waits for it.
    fn snapshot(&self, reason: SnapshotReason) {
        let snapshots = self.snapshots.clone();
        tokio::spawn(async move { snapshots.capture(reason).await });
    }
}

#[async_trait]
impl Forensics for SessionForensics {
    fn start_session(&self, mode: SessionMode, _target: &str) {
        let token = self.shutdown.child_token();
        {
            let mut active = self.sampling.lock();
            active.begin(token.clone());
            self.tx.send_replace(TrafficStats::empty("", now_ms()));
        }
        // Server names are infrastructure, not visited sites.
        self.domains.set_server_hosts(self.servers.all_hosts());
        tracing::info!(mode = mode.as_str(), "traffic counters started");
        tokio::spawn(sample(
            self.tx.clone(),
            self.status.clone(),
            self.domains.clone(),
            self.hits.clone(),
            self.sampling.clone(),
            token,
        ));
        self.snapshot(SnapshotReason::TunPostStart);
    }

    fn interrupted(&self) {
        self.detach();
        tokio::spawn(flush_domains(self.domains.clone(), self.hits.clone()));
    }

    async fn stop_session(&self, _reason: &str) -> bool {
        self.detach();
        self.flush().await;
        // No packet capture in this build: nothing whose stop could be unconfirmed.
        true
    }

    fn session_bytes(&self) -> (u64, u64) {
        let stats = self.tx.borrow();
        (stats.session_down, stats.session_up)
    }
}

/// One sing-box controller and the rule set of the current run. An in-place
/// switch changes the logical session but keeps this identity and its counters.
#[derive(Clone, PartialEq, Eq)]
struct Run {
    ep: EngineEndpoint,
    started_at: Option<UnixMs>,
    proof: Option<RuleSetProof>,
}

impl Run {
    fn current(status: &TunStatus) -> Option<Self> {
        if !status.running {
            return None;
        }
        let session = status.session.as_ref()?;
        Some(Self {
            ep: EngineEndpoint {
                port: session.clash_port,
                secret: session.clash_secret.clone(),
            },
            started_at: status.started_at,
            proof: status.domain_rules,
        })
    }

    fn matches(&self, status: &TunStatus) -> bool {
        self.proof == status.domain_rules && self.controller_matches(status)
    }

    fn controller_matches(&self, status: &TunStatus) -> bool {
        status.running
            && status.started_at == self.started_at
            && status
                .session
                .as_ref()
                .is_some_and(|s| s.clash_port == self.ep.port && s.clash_secret == self.ep.secret)
    }
}

/// Serialises cancellation with poller replacement and publication, never with
/// a network read or a disk write. The last raw totals belong to one controller.
#[derive(Default)]
struct Sampling {
    cancel: Option<CancellationToken>,
    polling: Option<Run>,
    last: Option<(Run, (u64, u64))>,
}

impl Sampling {
    fn begin(&mut self, cancel: CancellationToken) {
        if let Some(old) = self.cancel.replace(cancel) {
            old.cancel();
        }
    }

    fn pause(&mut self, domains: &HistoryService) {
        if self.polling.take().is_some() {
            domains.pause_polling();
        }
    }

    fn bind(
        &mut self,
        run: &Run,
        domains: &HistoryService,
        hits: &Arc<RuleHits>,
        status: &watch::Receiver<TunStatus>,
    ) {
        if self.polling.as_ref() == Some(run) {
            return;
        }
        let ep = ClashEndpoint {
            port: run.ep.port,
            secret: run.ep.secret.clone(),
        };
        let started = match hits.hook(run.clone(), status.clone()) {
            Some(hook) => domains.start_polling_with_snapshot(&ep, hook),
            None => domains.start_polling(&ep),
        };
        match started {
            Ok(()) => self.polling = Some(run.clone()),
            Err(e) => {
                self.polling = None;
                tracing::warn!(error = %e, "domain history polling not started");
            }
        }
    }

    fn seed(&self, now: UnixMs, status: &TunStatus) -> Meter {
        let mut meter = Meter::new(now);
        // A server switched in-place. The previous logical session has
        // already accounted for these bytes from this same controller.
        if let Some((run, raw)) = &self.last
            && run.controller_matches(status)
        {
            meter.baseline = Some(*raw);
        }
        meter
    }
}

async fn flush_domains(domains: Arc<HistoryService>, hits: Arc<RuleHits>) {
    let (history, counters) = tokio::join!(domains.flush(), hits.flush());
    if let Err(e) = history {
        tracing::warn!(error = %e, "domain history not flushed");
    }
    if let Err(e) = counters {
        tracing::warn!(error = %e, "rule hit counters not flushed");
    }
}

/// Polls the Clash totals of whichever engine run serves the session; a new run (crash or
/// protected restart: new endpoint, totals from zero) re-points the domain history as well.
async fn sample(
    tx: watch::Sender<TrafficStats>,
    mut status: watch::Receiver<TunStatus>,
    domains: Arc<HistoryService>,
    hits: Arc<RuleHits>,
    sampling: Arc<Mutex<Sampling>>,
    cancel: CancellationToken,
) {
    let (mut meter, mut previous) = {
        let active = sampling.lock();
        if cancel.is_cancelled() {
            return;
        }
        let last = active.last.as_ref().map(|(run, _)| run.clone());
        (active.seed(now_ms(), &status.borrow()), last)
    };
    let mut run: Option<(Run, ClashApi)> = None;
    let mut ticker = tokio::time::interval(SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_flush = tokio::time::Instant::now();
    'sample: loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            _ = ticker.tick() => {}
            changed = status.changed() => {
                if changed.is_err() { return; }
                // A step, warning or reachability update must not trigger extra requests.
                if run.as_ref().is_some_and(|(known, _)| known.matches(&status.borrow())) {
                    continue;
                }
            }
        }
        if last_flush.elapsed() >= std::time::Duration::from_secs(30) {
            last_flush = tokio::time::Instant::now();
            if hits.pending() {
                let hits = hits.clone();
                tokio::spawn(async move {
                    if let Err(e) = hits.flush().await {
                        tracing::warn!(error = %e, "rule hit counters not flushed");
                    }
                });
            }
        }
        let current = Run::current(&status.borrow_and_update());
        let Some(current) = current else {
            let mut active = sampling.lock();
            if cancel.is_cancelled() {
                return;
            }
            active.pause(&domains);
            run = None;
            continue;
        };
        {
            let mut active = sampling.lock();
            if cancel.is_cancelled() {
                return;
            }
            active.bind(&current, &domains, &hits, &status);
        }
        if run.as_ref().is_none_or(|(known, _)| *known != current) {
            if previous
                .as_ref()
                .is_some_and(|old| old.ep != current.ep || old.started_at != current.started_at)
            {
                meter.new_run();
            }
            previous = Some(current.clone());
            run = match ClashApi::new(&current.ep) {
                Ok(api) => Some((current.clone(), api)),
                Err(e) => {
                    tracing::warn!(error = %e, "clash api unusable");
                    None
                }
            };
        }
        let totals = match &run {
            Some((_, api)) => {
                let read = api.connections();
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        changed = status.changed() => {
                            if changed.is_err() { return; }
                            if !current.matches(&status.borrow()) {
                                // Re-bind immediately without waiting for a stalled old API.
                                ticker.reset_immediately();
                                continue 'sample;
                            }
                        }
                        read = &mut read => break read.ok().map(|c| (c.download_total, c.upload_total)),
                    }
                }
            }
            None => None,
        };
        let mut active = sampling.lock();
        if cancel.is_cancelled() {
            return;
        }
        let live = status.borrow();
        if !current.matches(&live) {
            continue;
        }
        let adapter = live
            .session
            .as_ref()
            .and_then(|s| s.tun_alias.clone())
            .unwrap_or_default();
        if let Some(bytes) = totals {
            active.last = Some((current, bytes));
        }
        tx.send_replace(meter.tick(now_ms(), totals, adapter));
    }
}

/// Rates and session totals out of per-run engine totals (pure; unit-tested).
#[derive(Debug, Default)]
pub(super) struct Meter {
    started: UnixMs,
    /// Sum of positive byte deltas in this *logical* session only.
    accumulated: (u64, u64),
    /// Last run's absolute counters, used when switching in place.
    baseline: Option<(u64, u64)>,
    last: Option<(UnixMs, u64, u64)>,
    smooth: (f64, f64),
    peak: (f64, f64),
    window: VecDeque<(f64, f64)>,
}

impl Meter {
    pub fn new(started: UnixMs) -> Self {
        Self {
            started,
            ..Self::default()
        }
    }

    /// The engine run changed; don't subtract the old endpoint's counters.
    pub fn new_run(&mut self) {
        self.last = None;
        self.baseline = None;
    }

    /// A counter may reset independently; a drop does not replay the opposite
    /// direction's accumulated bytes. A missing interval gives no rate.
    fn delta(current: u64, previous: u64, secs: f64) -> (u64, f64) {
        match current.checked_sub(previous) {
            Some(delta) if secs > 0.0 => (delta, delta as f64 / secs),
            Some(delta) => (delta, 0.0),
            None => (current, 0.0),
        }
    }

    /// One sample: totals = (down, up) of the current run, None = not readable now.
    pub fn tick(
        &mut self,
        now: UnixMs,
        totals: Option<(u64, u64)>,
        adapter: String,
    ) -> TrafficStats {
        let mut stats = TrafficStats {
            ts_ms: now,
            running: true,
            adapter,
            adapter_found: totals.is_some(),
            started_at_ms: Some(self.started),
            ..TrafficStats::default()
        };
        if let Some((down, up)) = totals {
            let (before_down, before_up, secs) = match self.last {
                Some((at, d, u)) => (d, u, now.saturating_sub(at) as f64 / 1000.0),
                None => {
                    let (d, u) = self.baseline.take().unwrap_or_default();
                    (d, u, 0.0)
                }
            };
            let (extra_down, rate_down) = Self::delta(down, before_down, secs);
            let (extra_up, rate_up) = Self::delta(up, before_up, secs);
            self.accumulated.0 = self.accumulated.0.saturating_add(extra_down);
            self.accumulated.1 = self.accumulated.1.saturating_add(extra_up);
            self.last = Some((now, down, up));
            self.smooth = (
                smooth(self.smooth.0, rate_down, SMOOTHING_ALPHA),
                smooth(self.smooth.1, rate_up, SMOOTHING_ALPHA),
            );
            self.peak = (self.peak.0.max(rate_down), self.peak.1.max(rate_up));
            self.window.push_back((rate_down, rate_up));
            if self.window.len() > BURSTINESS_WINDOW {
                self.window.pop_front();
            }
            stats.down_bps = rate_down;
            stats.up_bps = rate_up;
            stats.total_down = down;
            stats.total_up = up;
        }
        stats.session_down = self.accumulated.0;
        stats.session_up = self.accumulated.1;
        stats.smooth_down_bps = self.smooth.0;
        stats.smooth_up_bps = self.smooth.1;
        stats.peak_down_bps = self.peak.0;
        stats.peak_up_bps = self.peak.1;
        let downs: Vec<f64> = self.window.iter().map(|w| w.0).collect();
        let ups: Vec<f64> = self.window.iter().map(|w| w.1).collect();
        stats.down_burst_pct = burstiness(&downs);
        stats.up_burst_pct = burstiness(&ups);
        stats
    }
}
