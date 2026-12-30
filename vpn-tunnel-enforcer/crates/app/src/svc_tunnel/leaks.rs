//! Background leak self-tests of a Hard (TUN) session (monitoring §3.3-3.4) and the re-checks
//! after a wake or a network change (RU audit item 11), for every TUN session wherever it runs.
//! The self-test runs every 30 s while a TUN session runs with the kill switch on (with it off
//! every run reads "possible leak", D-60) and after each network change: in this process when it
//! holds the WFP filters itself, else in the helper service, which sends each result with its
//! status (with "Always" its session runs before any app). Either way a leak marks the session
//! (history evidence) and is a toast. On a wake or a network change the filters are re-verified
//! at once where they live (the service does its own), and the DNS canary checks that the
//! system's DNS queries still end up at our engine (a plain lookup: no rights needed). Soft
//! blocks nothing to test.
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::Msg;
use vpnte_base::types::{KillSwitchLevel, Level, Notice};
use vpnte_core::settings::Settings;
use vpnte_core::store::Store;
use vpnte_probes::leak::{
    LeakEvent, LeakWatch, SelfTestResult, SelfTestVerdict, SelfTester, SystemEnv, WatchConfig,
    report, verdict,
};
use vpnte_probes::netmode::{Canary, CanaryLookup, WireLookup, dns_canary};
use vpnte_tunnel::api::{CaptureKind, TunStatus};
use vpnte_tunnel::lifecycle::Lifecycle;
use vpnte_winnet::adapters::{self, NetChange};
use vpnte_winnet::wfp::Protection;

use super::remote::Remote;
use super::scope::RunScope;
use crate::svc_core::notify::{NoticeCategory, Notifier};

/// Debounce of the network-change watches behind the leak runs and the re-checks.
const NET_SETTLE: Duration = Duration::from_millis(1500);
/// Routes and the TUN resolver settle after a wake or a network change before the canary asks.
const RECHECK_DELAY: Duration = Duration::from_secs(3);

/// The helper publishes the shown run already. A local monitor starting
/// later must not erase it. Keep the channels separate even when their
/// timestamps or complete result values happen to match.
pub(super) struct Samples {
    local: Arc<Mutex<Option<SelfTestResult>>>,
    service: watch::Receiver<Option<SelfTestResult>>,
}

impl Samples {
    pub(super) fn started(&self) {
        self.local.lock().take();
    }

    pub(super) fn latest_for(&self, in_service: bool) -> Option<SelfTestResult> {
        if in_service {
            let sample = self.service.borrow().clone();
            self.service.has_changed().ok()?;
            sample
        } else {
            self.local.lock().clone()
        }
    }
}

/// The running watch and the latest result (for the leak check card).
pub(super) struct Leaks {
    /// This process's own runs (idle unless it holds the filters).
    pub watch: LeakWatch,
    pub samples: Samples,
    status: watch::Receiver<TunStatus>,
    /// Woken by [`Leaks::resumed`].
    resume: Arc<Notify>,
    /// Only the listed apps use this process's VPN (p-app-split): its own runs' default-route
    /// read goes around it (the service marks its runs itself).
    listed_only: ListedOnly,
}

type ListedOnly = Arc<dyn Fn() -> bool + Send + Sync>;

impl Leaks {
    /// Starts the periodic self-test of this process, gated on "this process holds the filters
    /// (`local`), a TUN session runs and the kill switch is on"; every physical network change
    /// asks for a run as well. The service's results come from `remote`; each result is
    /// labelled by the running session's `scope` (appsplit-b4).
    pub fn spawn(
        status: watch::Receiver<TunStatus>,
        settings: Arc<Store<Settings>>,
        remote: &Remote,
        local: bool,
        scope: RunScope,
    ) -> Self {
        let tester = Arc::new(SelfTester::new(Arc::new(SystemEnv)));
        let level = settings.clone();
        let gate_status = status.clone();
        // An install from Settings moves the next TUN session into the service.
        let service = remote.clone();
        let gate = move || {
            let s = gate_status.borrow();
            local
                && !service.installed()
                && s.running
                && s.capture == Some(CaptureKind::Tun)
                && level.read(|x| x.kill_switch) != KillSwitchLevel::Off
        };
        let listed_only: ListedOnly = Arc::new(move || scope.listed());
        let kill_switch = move || settings.read(|s| s.kill_switch);
        let changes = if local {
            net_changes("leak runs")
        } else {
            None
        };
        Self {
            watch: LeakWatch::spawn(tester, WatchConfig::default(), gate, kill_switch, changes),
            samples: Samples {
                local: Arc::new(Mutex::new(None)),
                service: remote.self_tests(),
            },
            status,
            resume: Arc::new(Notify::new()),
            listed_only,
        }
    }

    /// The machine woke from sleep or the session was unlocked.
    pub fn resumed(&self) {
        self.resume.notify_one();
    }

    /// Hands every result (this process's and the service's) to the session and the user (once
    /// the lifecycle exists), and starts the re-checks after a wake or a network change
    /// (`protection`: this process's WFP handle, `None` when the filters are the service's).
    pub fn forward(
        &self,
        lifecycle: Lifecycle,
        notifier: Arc<Notifier>,
        protection: Option<Arc<Protection>>,
        cancel: CancellationToken,
    ) {
        let mut service = self.samples.service.clone();
        service.mark_changed(); // A take-over may have published its first result already.
        let results = Results {
            own: self.watch.subscribe(),
            service: Some(service),
            latest_local: self.samples.local.clone(),
            forwarded_service: None,
            listed_only: self.listed_only.clone(),
        };
        tokio::spawn(forward(
            results,
            lifecycle,
            notifier.clone(),
            cancel.clone(),
        ));
        let recheck = Recheck {
            protection,
            status: self.status.clone(),
            notifier,
        };
        let changes = net_changes("protection re-checks");
        tokio::spawn(recheck.run(self.resume.clone(), changes, cancel));
    }
}

/// A network-change watch of its own (each consumer needs one); it ends with its receiver.
fn net_changes(what: &'static str) -> Option<mpsc::Receiver<NetChange>> {
    adapters::watch_network(NET_SETTLE, CancellationToken::new())
        .inspect_err(|err| tracing::warn!(%err, what, "no network-change watch"))
        .ok()
}

/// Both sources of finished self-tests: this process's watch and the helper service.
struct Results {
    own: broadcast::Receiver<LeakEvent>,
    /// `None` once the service's channel closed.
    service: Option<watch::Receiver<Option<SelfTestResult>>>,
    latest_local: Arc<Mutex<Option<SelfTestResult>>>,
    /// Deduplicate notifications only. The card reads the helper watch directly.
    forwarded_service: Option<SelfTestResult>,
    listed_only: ListedOnly,
}

impl Results {
    /// The next finished run; `None` once this process's watch is gone (shutdown).
    async fn next(&mut self) -> Option<LeakEvent> {
        loop {
            tokio::select! {
                event = self.own.recv() => match event {
                    Ok(event) => {
                        let result = event.result.with_scope((self.listed_only)());
                        *self.latest_local.lock() = Some(result.clone());
                        let verdict = verdict(&result);
                        return Some(LeakEvent { verdict, result, ..event });
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
                result = next_service(&mut self.service) => {
                    let Some(result) = result else {
                        self.forwarded_service = None;
                        continue;
                    };
                    if self.forwarded_service.as_ref() == Some(&result) {
                        continue;
                    }
                    self.forwarded_service = Some(result.clone());
                    let verdict = verdict(&result);
                    return Some(LeakEvent { reason: "service", verdict, result });
                }
            }
        }
    }
}

/// A missing result or a closed channel clears only the service's card.
/// Once closed, pend until a local result or shutdown.
async fn next_service(
    rx: &mut Option<watch::Receiver<Option<SelfTestResult>>>,
) -> Option<SelfTestResult> {
    let Some(r) = rx.as_mut() else {
        return std::future::pending().await;
    };
    if r.changed().await.is_err() {
        *rx = None;
        return None;
    }
    r.borrow_and_update().clone()
}

async fn forward(
    mut results: Results,
    lifecycle: Lifecycle,
    notifier: Arc<Notifier>,
    cancel: CancellationToken,
) {
    loop {
        let event = tokio::select! {
            () = cancel.cancelled() => return,
            event = results.next() => event,
        };
        let Some(event) = event else {
            return;
        };
        if event.verdict == SelfTestVerdict::Leak {
            tracing::error!(
                reason = event.reason,
                "leak self-test: traffic left outside the tunnel"
            );
            lifecycle.leak_detected();
            let notice = Notice::new(Level::Error, Msg::new("app.tunnel.leakDetected"))
                .body(report(&event.result).headline);
            notifier.notify(notice, Some(NoticeCategory::LeakDetected));
        }
    }
}

/// What a wake or a network change re-checks at once: the filters where this process holds
/// them (`protection`; the service checks its own on the same events), and the DNS canary of
/// every TUN session.
struct Recheck {
    protection: Option<Arc<Protection>>,
    status: watch::Receiver<TunStatus>,
    notifier: Arc<Notifier>,
}

impl Recheck {
    async fn run(
        self,
        resume: Arc<Notify>,
        mut changes: Option<mpsc::Receiver<NetChange>>,
        cancel: CancellationToken,
    ) {
        loop {
            let why = tokio::select! {
                () = cancel.cancelled() => return,
                () = resume.notified() => "resume",
                Some(_) = next_change(&mut changes) => "network change",
            };
            self.tick(why).await;
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(RECHECK_DELAY) => {}
            }
            self.canary(why, &cancel).await;
        }
    }

    /// The watchdog's filter check now (it repairs what Windows dropped), off the runtime.
    async fn tick(&self, why: &'static str) {
        let Some(protection) = self.protection.clone() else {
            return;
        };
        tracing::info!(why, "protection re-verified now");
        if tokio::task::spawn_blocking(move || protection.watchdog_tick())
            .await
            .is_err()
        {
            tracing::warn!("protection watchdog tick did not finish");
        }
    }

    /// The DNS canary while a TUN session runs, here or in the service; an escape is a warning
    /// to the user. Proxy mode captures no DNS, so there is nothing to verify (and nothing is
    /// claimed).
    async fn canary(&self, why: &'static str, cancel: &CancellationToken) {
        let Some(found) = current_canary(&self.status, &WireLookup, cancel).await else {
            return;
        };
        tracing::info!(why, ?found, "DNS canary");
        if found == Canary::Escaped {
            let notice =
                Notice::new(Level::Warn, Msg::new("app.tunnel.dnsEscaped")).body(found.msg());
            self.notifier
                .notify(notice, Some(NoticeCategory::LeakDetected));
        }
    }
}

async fn next_change(changes: &mut Option<mpsc::Receiver<NetChange>>) -> Option<NetChange> {
    match changes {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// A DNS result belongs to one active TUN run. Empty results never warn.
async fn current_canary(
    status: &watch::Receiver<TunStatus>,
    lookup: &impl CanaryLookup,
    cancel: &CancellationToken,
) -> Option<Canary> {
    // An ordinary health update does not replace the session; a stop,
    // a switch to Proxy or a different engine run does.
    let owner = |s: &TunStatus| {
        if !s.running || s.capture != Some(CaptureKind::Tun) {
            return None;
        }
        Some((
            s.started_at?,
            s.pid?,
            s.session.as_ref().and_then(|e| e.tun_luid),
        ))
    };
    let mut status = status.clone();
    let run = owner(&status.borrow_and_update())?;
    let read = dns_canary(lookup);
    tokio::pin!(read);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            changed = status.changed() => {
                if changed.is_err() || owner(&status.borrow_and_update()) != Some(run) {
                    return None;
                }
            }
            found = &mut read => {
                return (!cancel.is_cancelled() && owner(&status.borrow()) == Some(run))
                    .then_some(found);
            }
        }
    }
}

#[cfg(test)]
mod canary_tests {
    use super::*;
    use std::net::IpAddr;

    fn active() -> TunStatus {
        TunStatus {
            running: true,
            pid: Some(12),
            started_at: Some(34),
            capture: Some(CaptureKind::Tun),
            ..TunStatus::default()
        }
    }

    /// The status may change in the same poll that returns an answer.
    struct Changes(watch::Sender<TunStatus>, TunStatus);

    impl CanaryLookup for Changes {
        async fn lookup(&self, _: &str, v6: bool) -> Result<Vec<IpAddr>, String> {
            if v6 {
                self.0.send_replace(self.1.clone());
                Ok(vec!["2001:db8::1".parse().unwrap()])
            } else {
                Ok(vec![IpAddr::from([192, 0, 2, 1])])
            }
        }
    }

    #[tokio::test]
    async fn stale_dns_answers_cannot_warn_for_a_replacement_tunnel() {
        let stop = CancellationToken::new();
        for next in [
            TunStatus::default(),
            TunStatus {
                capture: Some(CaptureKind::Proxy),
                ..active()
            },
            TunStatus {
                started_at: Some(35),
                ..active()
            },
            TunStatus {
                pid: Some(13),
                ..active()
            },
        ] {
            let (tx, rx) = watch::channel(active());
            assert_eq!(current_canary(&rx, &Changes(tx, next), &stop).await, None);
        }
        let (tx, rx) = watch::channel(active());
        let updated = TunStatus {
            proxy_reachable: false,
            ..active()
        };
        let lookup = Changes(tx, updated);
        assert_eq!(
            current_canary(&rx, &lookup, &stop).await,
            Some(Canary::Escaped)
        );
        stop.cancel();
        assert_eq!(current_canary(&rx, &lookup, &stop).await, None);
    }

    struct Pending(tokio::sync::Notify);
    impl CanaryLookup for Pending {
        async fn lookup(&self, _: &str, _: bool) -> Result<Vec<IpAddr>, String> {
            self.0.notify_one();
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn tunnel_end_or_shutdown_interrupts_an_unanswered_canary() {
        for shutdown in [true, false] {
            let stop = CancellationToken::new();
            let (tx, rx) = watch::channel(active());
            let lookup = Pending(tokio::sync::Notify::new());
            let interrupt = async {
                lookup.0.notified().await;
                if shutdown {
                    stop.cancel();
                } else {
                    tx.send_replace(TunStatus::default());
                }
            };
            let check = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                current_canary(&rx, &lookup, &stop),
            );
            let (result, ()) = tokio::join!(check, interrupt);
            assert_eq!(result.expect("the stale query is interrupted"), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use vpnte_base::types::UnixMs;
    use vpnte_probes::leak::{AddrProbe, Reach};

    use super::*;

    fn run(at: UnixMs, reached: bool) -> SelfTestResult {
        let reach = if reached {
            Reach::Reached {
                ip: "198.51.100.7".parse().expect("ip"),
            }
        } else {
            Reach::NotReached { curl_exit: 7 }
        };
        SelfTestResult {
            at,
            kill_switch: KillSwitchLevel::Standard,
            default_v4: Some("203.0.113.1".parse().expect("ip")),
            probes: vec![AddrProbe {
                alias: "Ethernet".into(),
                local: "192.0.2.10".parse().expect("ip"),
                reach,
                stderr_tail: None,
            }],
            inspection_complete: true,
            cross_checked: true,
            services_disagree: None,
            cancelled: false,
            default_direct: false,
        }
    }

    async fn next(results: &mut Results) -> LeakEvent {
        let next = tokio::time::timeout(Duration::from_secs(5), results.next());
        next.await.expect("in time").expect("open")
    }

    /// RU audit item 11: a run of the helper service is judged and passed on like this
    /// process's own, once per run although every status resends it; own runs pass as before.
    #[tokio::test]
    async fn service_runs_pass_once_each_and_own_runs_still_pass() {
        let (own, own_rx) = broadcast::channel(4);
        let service = watch::channel(None).0;
        let mut results = Results {
            own: own_rx,
            service: Some(service.subscribe()),
            forwarded_service: None,
            latest_local: Arc::new(Mutex::new(None)),
            listed_only: Arc::new(|| false),
        };
        service.send_replace(Some(run(1, true)));
        let first = next(&mut results).await;
        assert_eq!(
            (first.reason, first.verdict),
            ("service", SelfTestVerdict::Leak)
        );
        // The next status resends run 1: no news. Then run 2 arrives.
        service.send_replace(Some(run(1, true)));
        let quiet = tokio::time::timeout(Duration::from_millis(100), results.next()).await;
        assert!(quiet.is_err(), "a resent run is passed on once");
        service.send_replace(Some(run(2, false)));
        let second = next(&mut results).await;
        assert_eq!((second.result.at, second.verdict), (2, SelfTestVerdict::Ok));
        let local = LeakEvent {
            reason: "periodic",
            verdict: SelfTestVerdict::Ok,
            result: run(3, false),
        };
        own.send(local.clone()).expect("subscribed");
        assert_eq!(next(&mut results).await, local);
    }

    fn consume_clear(results: &mut Results) {
        use std::task::{Context, Waker};
        let mut pending = Box::pin(results.next());
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    #[tokio::test]
    async fn service_clear_cannot_erase_local_or_newer_evidence() {
        let (own, own_rx) = broadcast::channel(4);
        let service = watch::channel(None).0;
        let mut results = Results {
            own: own_rx,
            service: Some(service.subscribe()),
            forwarded_service: None,
            latest_local: Arc::new(Mutex::new(None)),
            listed_only: Arc::new(|| false),
        };
        service.send_replace(Some(run(1, false)));
        let local = next(&mut results).await.result;
        own.send(LeakEvent {
            reason: "periodic",
            verdict: SelfTestVerdict::Ok,
            result: local.clone(),
        })
        .unwrap();
        assert_eq!(next(&mut results).await.reason, "periodic");
        service.send_replace(None);
        consume_clear(&mut results);
        assert_eq!(
            *results.latest_local.lock(),
            Some(local),
            "even identical local data belongs to the local source"
        );
        service.send_replace(Some(run(2, false)));
        next(&mut results).await;
        *results.latest_local.lock() = Some(run(3, false));
        drop(service);
        consume_clear(&mut results);
        assert_eq!(*results.latest_local.lock(), Some(run(3, false)));
        assert!(results.service.is_none());
    }

    /// The helper may report the adopted run before monitor.start. Starting
    /// the monitor must not drop that sample or wait for a duplicate event.
    #[tokio::test]
    async fn a_takeover_sample_survives_monitor_start_and_follows_loss_and_resume() {
        let (_own, own_rx) = broadcast::channel(4);
        let service = watch::channel(None).0;
        let samples = Samples {
            local: Arc::new(Mutex::new(Some(run(1, true)))),
            service: service.subscribe(),
        };
        let mut results = Results {
            own: own_rx,
            service: Some(samples.service.clone()),
            forwarded_service: None,
            latest_local: samples.local.clone(),
            listed_only: Arc::new(|| false),
        };
        service.send_replace(Some(run(2, false)));
        assert_eq!(next(&mut results).await.result, run(2, false));
        assert_eq!(samples.latest_for(false), Some(run(1, true)));
        samples.started();
        assert_eq!(samples.latest_for(true), Some(run(2, false)));
        assert_eq!(samples.latest_for(false), None);
        service.send_replace(None);
        assert_eq!(
            samples.latest_for(true),
            None,
            "lost before the forwarder ran"
        );
        consume_clear(&mut results);
        service.send_replace(Some(run(2, true)));
        samples.started();
        assert_eq!(
            samples.latest_for(true),
            Some(run(2, true)),
            "same timestamp"
        );
        assert_eq!(next(&mut results).await.result, run(2, true));
        drop(service);
        assert_eq!(
            samples.latest_for(true),
            None,
            "closed, even with a last value"
        );
    }

    #[tokio::test]
    async fn missing_service_test_clears_the_card_and_a_same_time_replacement_is_visible() {
        let (_own, own_rx) = broadcast::channel(4);
        let service = watch::channel(None).0;
        let mut results = Results {
            own: own_rx,
            service: Some(service.subscribe()),
            forwarded_service: None,
            latest_local: Arc::new(Mutex::new(None)),
            listed_only: Arc::new(|| false),
        };
        service.send_replace(Some(run(5, false)));
        assert_eq!(next(&mut results).await.verdict, SelfTestVerdict::Ok);
        service.send_replace(Some(run(5, true)));
        assert_eq!(next(&mut results).await.verdict, SelfTestVerdict::Leak);
        service.send_replace(None);
        consume_clear(&mut results);
        assert!(results.latest_local.lock().is_none());
        service.send_replace(Some(run(5, true)));
        assert_eq!(next(&mut results).await.result, run(5, true));
        drop(service);
        consume_clear(&mut results);
        assert!(results.latest_local.lock().is_none());
    }

    /// p-app-split (a): with only the listed apps on this process's VPN, an own run's
    /// default-route read went around it: the run names that address as the direct one, never
    /// as the tunnel's.
    #[tokio::test]
    async fn own_runs_of_a_listed_scope_name_the_direct_address() {
        let (own, own_rx) = broadcast::channel(4);
        let mut results = Results {
            own: own_rx,
            service: None,
            forwarded_service: None,
            latest_local: Arc::new(Mutex::new(None)),
            listed_only: Arc::new(|| true),
        };
        let local = LeakEvent {
            reason: "periodic",
            verdict: SelfTestVerdict::Ok,
            result: run(3, false),
        };
        own.send(local).expect("subscribed");
        let got = next(&mut results).await;
        assert!(got.result.default_direct);
        let keys: Vec<_> = report(&got.result)
            .details
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert!(
            keys.iter().any(|k| k == "probes.leak.selfTest.directIp"),
            "{keys:?}"
        );
        assert!(
            !keys.iter().any(|k| k == "probes.leak.selfTest.tunIp"),
            "{keys:?}"
        );
    }

    /// The service's channel closing (the remote dropped) neither spins nor ends own runs.
    #[tokio::test]
    async fn a_closed_service_channel_is_quiet() {
        let (own, own_rx) = broadcast::channel(4);
        let service = watch::channel(None).0;
        let mut results = Results {
            own: own_rx,
            service: Some(service.subscribe()),
            forwarded_service: None,
            latest_local: Arc::new(Mutex::new(None)),
            listed_only: Arc::new(|| false),
        };
        drop(service);
        let pending = tokio::time::timeout(Duration::from_millis(100), results.next()).await;
        assert!(pending.is_err(), "nothing to pass on");
        assert!(results.service.is_none());
        let local = LeakEvent {
            reason: "periodic",
            verdict: SelfTestVerdict::Ok,
            result: run(4, false),
        };
        own.send(local.clone()).expect("subscribed");
        assert_eq!(next(&mut results).await, local);
    }
}
