//! Action flows over a fake tunnel and a throw-away backend: what each action publishes, and
//! when (the UI renders only pushed views).
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{ClientDevice, KillSwitchLevel};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::ops::{OperationRegistry, Source};
use vpnte_core::paths::DataDirs;
use vpnte_core::settings::Settings;
use vpnte_core::store::Store;
use vpnte_engine::routing::RulesDoc;
use vpnte_engine::routing::rulesets::{RuleSetService, RuleSetsDoc};
use vpnte_forensics::traffic::TrafficStats;
use vpnte_probes::geo::Geo;
use vpnte_probes::ip_monitor::IpEvidence;
use vpnte_probes::key_health::ProbeCtx;
use vpnte_probes::leak::CheckReport;
use vpnte_probes::ping::PingSample;
use vpnte_servers::model::ProfileId;
use vpnte_servers::refresh::RefreshCtx;
use vpnte_servers::store::Servers;
use vpnte_servers::subscription::{Hwids, SubscriptionFetcher};
use vpnte_tunnel::api::{TunError, TunStatus};
use vpnte_tunnel::fsm::{Transition, TunnelSnapshot, TunnelState};
use vpnte_tunnel::history::History;
use vpnte_tunnel::lifecycle::{ConnError, Done, SessionView, ShutdownReport};
use vpnte_winnet::wfp::{ExceptionKind, KillSwitchException, RemoveReport, Toggles};

use super::{Hub, feeds};
use crate::services::{Backend, Engines, KillSwitchStatus, TunnelOps};
use crate::svc_core::docs::{ProtectionDoc, SoftDoc, ThemesDoc};
use crate::svc_core::notify::Notifier;

/// A throw-away data dir under %TEMP%, removed on drop.
pub(super) struct TempDir(pub PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("vpnte-app-dashboard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A backend over `dir` without logging (the process-wide subscriber is app-base's test's).
fn backend(dir: &TempDir, tunnel: Arc<dyn TunnelOps>) -> Arc<Backend> {
    let resources = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../resources"));
    let dirs = DataDirs::new(dir.0.join("data"), dir.0.join("legacy"), resources);
    dirs.ensure().expect("dirs");
    let root = dirs.root.clone();
    let settings = Arc::new(Store::<Settings>::open(&root));
    let ops = OperationRegistry::new();
    let fetcher = Arc::new(SubscriptionFetcher::new(Hwids::current(), settings.clone()));
    let backend = Backend {
        lock: dirs.lock().expect("data lock"),
        log: Mutex::new(None),
        elevated: false,
        engines: Engines {
            singbox: dirs.resources.join("sing-box.exe"),
            xray: dirs.resources.join("xray.exe"),
        },
        protection: Arc::new(Store::<ProtectionDoc>::open(&root)),
        themes: Arc::new(Store::<ThemesDoc>::open(&root)),
        soft: Arc::new(Store::<SoftDoc>::open(&root)),
        cleanup: Arc::new(Store::open(&root)),
        rules: Arc::new(Store::<RulesDoc>::open(&root)),
        rule_sets: Arc::new(RuleSetService::new(
            Arc::new(Store::<RuleSetsDoc>::open(&root)),
            &dirs,
        )),
        history: History::open(&root),
        servers: Arc::new(Servers::open(&root)),
        refresh: RefreshCtx::new(fetcher, ops.clone()),
        ops,
        geo: Geo::new(false),
        notifier: Arc::new(Notifier::new(settings.clone()).expect("notifier")),
        settings,
        import: None,
        shutdown: CancellationToken::new(),
        exit_gate: Default::default(),
        clipboard: OnceLock::new(),
        tunnel: OnceLock::new(),
        dirs,
    };
    let _ = backend.tunnel.set(tunnel);
    Arc::new(backend)
}

/// A tunnel whose connect / switch run until [`TunnelOps::cancel`], then end cancelled.
pub(super) struct FakeTunnel {
    pub snapshot: watch::Sender<TunnelSnapshot>,
    pub session: watch::Sender<Option<SessionView>>,
    pub status: watch::Sender<TunStatus>,
    pub evidence: watch::Sender<IpEvidence>,
    pub traffic: watch::Sender<TrafficStats>,
    /// Released by `cancel`.
    pub gate: Mutex<CancellationToken>,
    /// What the next disconnect / leak check / shutdown answer.
    pub disconnect_warnings: Vec<Msg>,
    pub leak: Mutex<Option<CheckReport>>,
    before_check_returns: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub shutdown: Mutex<ShutdownReport>,
    prepared: std::sync::atomic::AtomicUsize,
    finished: std::sync::atomic::AtomicUsize,
    /// The saved kill-switch level `kill_switch` reports.
    pub level: Mutex<KillSwitchLevel>,
    /// Another program holds the system proxy (ks-b); `reclaim_proxy` clears it.
    pub proxy_taken: watch::Sender<bool>,
}

impl FakeTunnel {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            snapshot: watch::Sender::new(TunnelSnapshot::default()),
            session: watch::Sender::new(None),
            status: watch::Sender::new(TunStatus::default()),
            evidence: watch::Sender::new(IpEvidence::default()),
            traffic: watch::Sender::new(TrafficStats::default()),
            gate: Mutex::new(CancellationToken::new()),
            disconnect_warnings: vec![Msg::new("w.one"), Msg::new("w.two")],
            leak: Mutex::new(None),
            before_check_returns: Mutex::new(None),
            shutdown: Mutex::new(ShutdownReport::default()),
            prepared: Default::default(),
            finished: Default::default(),
            level: Mutex::new(KillSwitchLevel::Off),
            proxy_taken: watch::Sender::new(false),
        })
    }

    pub fn transition(&self, state: TunnelState, transition: Option<Transition>) {
        self.snapshot.send_modify(|s| {
            s.revision += 1;
            s.state = state;
            s.transition = transition;
        });
    }

    /// Holds a lane call until cancelled; ends it cancelled with a recovery warning.
    async fn held(&self, transition: Transition) -> Result<Done, ConnError> {
        let gate = {
            let mut gate = self.gate.lock();
            *gate = CancellationToken::new();
            gate.clone()
        };
        self.transition(TunnelState::Disconnected, Some(transition));
        gate.cancelled().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.transition(TunnelState::Disconnected, None);
        let err = TunError::new(ErrorKind::Cancelled, Msg::new("errors.cancelled"))
            .with_warning(Msg::new("w.recovery"));
        Err(ConnError::Failed(err))
    }
}

#[async_trait]
impl TunnelOps for FakeTunnel {
    async fn connect(&self, _source: Source) -> Result<Done, ConnError> {
        self.held(Transition::Connecting).await
    }
    async fn disconnect(&self, _source: Source) -> Result<Done, ConnError> {
        self.transition(TunnelState::Disconnected, None);
        Ok(Done {
            warnings: self.disconnect_warnings.clone(),
        })
    }
    fn cancel(&self) {
        self.gate.lock().cancel();
    }
    async fn switch_server(&self, _id: ProfileId, _source: Source) -> Result<Done, ConnError> {
        match self.held(Transition::Reconnecting).await {
            Ok(done) => Ok(done),
            Err(_) => Err(ConnError::Cancelled(Msg::new("errors.cancelled"))),
        }
    }
    async fn apply_settings_change(
        &self,
        _old: Settings,
        _new: Settings,
    ) -> Result<Done, ConnError> {
        Ok(Done {
            warnings: Vec::new(),
        })
    }
    fn snapshot(&self) -> watch::Receiver<TunnelSnapshot> {
        self.snapshot.subscribe()
    }
    fn session(&self) -> watch::Receiver<Option<SessionView>> {
        self.session.subscribe()
    }
    fn runtime_status(&self) -> watch::Receiver<TunStatus> {
        self.status.subscribe()
    }
    async fn kill_switch(&self) -> KillSwitchStatus {
        let mut status = KillSwitchStatus {
            settings: Default::default(),
            wfp: None,
        };
        status.settings.level = *self.level.lock();
        status
    }
    async fn set_kill_switch_level(&self, _level: KillSwitchLevel) -> AppResult<()> {
        Err(crate::svc_core::needs_admin())
    }
    async fn set_protection_toggles(&self, _toggles: Toggles) -> AppResult<()> {
        Err(crate::svc_core::needs_admin())
    }
    async fn add_exception(
        &self,
        _kind: ExceptionKind,
        _value: String,
        _label: String,
    ) -> AppResult<KillSwitchException> {
        Err(crate::svc_core::needs_admin())
    }
    async fn remove_exception(&self, _id: String) -> AppResult<()> {
        Err(crate::svc_core::needs_admin())
    }
    async fn cleanup_filters(
        &self,
        mode: vpnte_winnet::wfp::FilterCleanup,
    ) -> AppResult<RemoveReport> {
        assert_eq!(mode, vpnte_winnet::wfp::FilterCleanup::Manual);
        Err(crate::svc_core::needs_admin())
    }
    fn ip_evidence(&self) -> watch::Receiver<IpEvidence> {
        self.evidence.subscribe()
    }
    async fn leak_check(&self, _cancel: CancellationToken) -> AppResult<CheckReport> {
        if let Some(change) = self.before_check_returns.lock().take() {
            change();
        }
        self.leak
            .lock()
            .clone()
            .ok_or_else(|| AppError::new(ErrorKind::Network))
    }
    fn traffic(&self) -> watch::Receiver<TrafficStats> {
        self.traffic.subscribe()
    }
    async fn ping(
        &self,
        ids: Vec<ProfileId>,
        _cancel: CancellationToken,
    ) -> AppResult<Vec<(ProfileId, Option<PingSample>)>> {
        Ok(ids.into_iter().map(|id| (id, None)).collect())
    }
    fn probe_ctx(&self, _device: ClientDevice) -> ProbeCtx {
        unreachable!("not used by the start page")
    }
    fn tun_available(&self) -> bool {
        false
    }
    fn proxy_taken(&self) -> watch::Receiver<bool> {
        self.proxy_taken.subscribe()
    }
    async fn reclaim_proxy(&self) -> AppResult<()> {
        self.proxy_taken.send_replace(false);
        Ok(())
    }
    async fn resume_after_refusal(&self) -> bool {
        self.shutdown.lock().soft_restored
    }
    async fn finish_shutdown(&self, _budget: Duration) {
        self.finished
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    async fn prepare_shutdown(&self, _budget: Duration) -> ShutdownReport {
        self.prepared
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.shutdown.lock()
    }
}

/// A hub over a fake tunnel with its feeds running.
pub(super) fn setup(name: &str) -> (Arc<Hub>, Arc<FakeTunnel>, TempDir) {
    let dir = TempDir::new(name);
    let fake = FakeTunnel::new();
    let hub = Hub::new(backend(&dir, fake.clone()), None);
    feeds::spawn(&hub);
    (hub, fake, dir)
}

/// Fails the test instead of hanging it.
async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .expect("timed out")
}

mod cases {
    use vpnte_base::types::Verdict;
    use vpnte_core::ops::{FeatureKind, RunOpts};
    use vpnte_probes::leak::CheckStatus;
    use vpnte_ui::dashboard::DashboardApi;
    use vpnte_ui::panels::{PanelsApi, Selected};
    use vpnte_ui::tray::{QuitMode, TrayApi};
    use vpnte_view::swiss::{self, Busy};

    use super::super::traits::{Dashboard, Panels, Tray};
    use super::*;

    /// AT-00-003 / AT-00-008 #16-17: «Отмена» shows at once, holds until the connect is over,
    /// and answers with the recovery warning; the connect itself ends quietly cancelled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_is_held_until_the_connect_is_over() {
        let (hub, _fake, _dir) = setup("cancel");
        let dash = Dashboard(hub.clone());
        let mut view = dash.state();
        let (connect, (answer, saw_cancelling)) = within(async {
            tokio::join!(dash.connect(), async {
                let connecting = Some(swiss::Transition::Connecting);
                let _ = view.wait_for(|v| v.conn.transition == connecting).await;
                let mut watch = dash.state();
                tokio::join!(dash.cancel(), async {
                    let held = |v: &vpnte_ui::dashboard::DashboardView| {
                        v.conn.cancelling && v.conn.busy() == Some(Busy::Disconnecting)
                    };
                    watch.wait_for(held).await.is_ok()
                })
            })
        })
        .await;
        assert_eq!(connect.unwrap_err().kind, ErrorKind::Cancelled);
        assert_eq!(answer.unwrap().map(|m| m.key), Some("w.recovery".into()));
        assert!(saw_cancelling);
        let last = dash.state().borrow().clone();
        assert!(!last.conn.cancelling && last.conn.busy().is_none());
        assert_eq!(last.conn.state, swiss::TunnelState::Disconnected);
        assert!(!hub.servers.borrow().locked);
    }

    /// The panel's selection is published (and the list locked) before the switch runs; a
    /// cancelled switch answers `Cancelled` and unlocks the list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn select_publishes_first_and_maps_a_cancelled_switch() {
        let (hub, fake, _dir) = setup("select");
        let panels = Panels(hub.clone());
        let mut servers = panels.servers();
        let mut snap = fake.snapshot.subscribe();
        let (selected, saw_optimistic) = within(async {
            tokio::join!(panels.select_server("p-1"), async {
                let optimistic = servers
                    .wait_for(|v| v.active_id.as_deref() == Some("p-1") && v.locked)
                    .await
                    .is_ok();
                let _ = snap.wait_for(|s| s.transition.is_some()).await;
                fake.cancel();
                optimistic
            })
        })
        .await;
        assert!(saw_optimistic);
        assert_eq!(selected.unwrap(), Selected::Cancelled);
        let last = panels.servers().borrow().clone();
        assert_eq!(last.active_id, None, "no server list: nothing selected");
        assert!(!last.locked);
    }

    /// The exit cleanup: a failed Soft rollback refuses the exit under «Restore»; «Выйти без
    /// восстановления» exits and closes the feature operations.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quit_refuses_a_failed_restore_and_exits_when_skipped() {
        let (hub, fake, _dir) = setup("quit");
        let tray = Tray(hub.clone());
        *fake.shutdown.lock() = ShutdownReport {
            engines_stopped: true,
            ..ShutdownReport::default()
        };
        use std::sync::atomic::Ordering::SeqCst;
        let observers = hub.backend.shutdown.child_token();
        for attempt in 1..=2 {
            let refused = within(tray.quit(QuitMode::Restore)).await.unwrap_err();
            assert_eq!(refused.user_msg().key, "app.dashboard.restoreFailed");
            assert!(
                !observers.is_cancelled(),
                "refusal must not kill existing feeds"
            );
            assert_eq!(fake.prepared.load(SeqCst), attempt);
            assert_eq!(
                fake.finished.load(SeqCst),
                0,
                "no permanent slot/guard shutdown"
            );
        }
        within(tray.quit(QuitMode::SkipRestore))
            .await
            .expect("exit allowed");
        assert!(observers.is_cancelled());
        assert_eq!(fake.prepared.load(SeqCst), 3);
        assert_eq!(fake.finished.load(SeqCst), 1);
        let late = hub
            .backend
            .ops
            .run(FeatureKind::LeakCheck, RunOpts::default(), |_| async {
                Ok(())
            })
            .await;
        assert_eq!(late.unwrap_err().kind, ErrorKind::Conflict, "ops closed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refusal_is_cleared_only_when_the_lane_accepts() {
        let (hub, fake, _dir) = setup("quit-resume");
        within(Tray(hub.clone()).quit(QuitMode::Restore))
            .await
            .unwrap_err();
        hub.resume_after_refusal(&*fake).await;
        assert!(*hub.backend.exit_gate.lock().await);
        fake.shutdown.lock().soft_restored = true;
        within(Dashboard(hub.clone()).disconnect()).await.unwrap();
        assert!(!*hub.backend.exit_gate.lock().await);
        assert!(!hub.backend.shutdown.is_cancelled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quit_commits_once_after_successful_restore() {
        use std::sync::atomic::Ordering::SeqCst;
        let (hub, fake, _dir) = setup("quit-success");
        let observers = hub.backend.shutdown.child_token();
        *fake.shutdown.lock() = ShutdownReport {
            engines_stopped: true,
            soft_restored: true,
            ..ShutdownReport::default()
        };
        let tray = Tray(hub);
        let (a, b) = tokio::join!(
            within(tray.quit(QuitMode::Restore)),
            within(tray.quit(QuitMode::Restore)),
        );
        a.expect("first exit");
        b.expect("concurrent exit");
        assert!(observers.is_cancelled());
        assert_eq!(fake.prepared.load(SeqCst), 1);
        assert_eq!(fake.finished.load(SeqCst), 1);
    }

    /// The leak fact holds the last check's verdict; every transition clears it, and a failed
    /// run leaves none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn leak_verdict_lands_and_a_transition_clears_it() {
        let (hub, fake, _dir) = setup("leak");
        let dash = Dashboard(hub.clone());
        let report = |summary| CheckReport {
            ran_at: 0,
            summary,
            headline: Msg::new("probes.leak.check.summary.warn"),
            items: Vec::new(),
        };
        *fake.leak.lock() = Some(report(CheckStatus::Warn));
        assert_eq!(within(dash.run_leak_check()).await.unwrap(), Verdict::Warn);
        assert_eq!(dash.state().borrow().leak, Verdict::Warn);

        let mut view = dash.state();
        fake.transition(TunnelState::Disconnected, Some(Transition::Connecting));
        let _ = within(view.wait_for(|v| v.leak == Verdict::NotChecked)).await;
        fake.transition(TunnelState::Disconnected, None);
        let _ = within(view.wait_for(|v| v.conn.transition.is_none())).await;

        *fake.leak.lock() = Some(report(CheckStatus::Fail));
        assert_eq!(within(dash.run_leak_check()).await.unwrap(), Verdict::Fail);
        *fake.leak.lock() = None;
        assert!(within(dash.run_leak_check()).await.is_err());
        assert_eq!(dash.state().borrow().leak, Verdict::NotChecked);
    }

    /// A same-tick completion cannot lend a verdict to another session,
    /// even when the dashboard feed saw no different final phase (A -> B -> A).
    #[tokio::test]
    async fn route_check_refuses_a_replaced_session_on_the_page_and_tray() {
        let (hub, fake, _dir) = setup("route-replace");
        let dash = Dashboard(hub.clone());
        let tray = Tray(hub);
        *fake.leak.lock() = Some(CheckReport {
            ran_at: 1,
            summary: CheckStatus::Fail,
            headline: Msg::new("probes.leak.check.summary.fail"),
            items: Vec::new(),
        });
        for from_tray in [false, true] {
            let snapshots = fake.snapshot.clone();
            *fake.before_check_returns.lock() = Some(Box::new(move || {
                snapshots.send_modify(|s| s.revision += 1);
            }));
            let error = if from_tray {
                within(tray.check_route()).await.unwrap_err()
            } else {
                within(dash.run_leak_check()).await.unwrap_err()
            };
            assert_eq!(error.kind, ErrorKind::Cancelled);
            assert_eq!(dash.state().borrow().leak, Verdict::NotChecked);
        }
    }

    #[tokio::test]
    async fn a_network_change_retires_both_completed_and_in_flight_route_checks() {
        let (hub, fake, _dir) = setup("route-network");
        let dash = Dashboard(hub.clone());
        *fake.leak.lock() = Some(CheckReport {
            ran_at: 1,
            summary: CheckStatus::Warn,
            headline: Msg::new("probes.leak.check.summary.warn"),
            items: Vec::new(),
        });
        assert_eq!(within(dash.run_leak_check()).await.unwrap(), Verdict::Warn);
        hub.route_network_changed();
        assert_eq!(dash.state().borrow().leak, Verdict::NotChecked);

        let weak = Arc::downgrade(&hub);
        *fake.before_check_returns.lock() = Some(Box::new(move || {
            weak.upgrade().unwrap().route_network_changed();
        }));
        let error = within(Tray(hub).check_route()).await.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Cancelled);
        assert_eq!(dash.state().borrow().leak, Verdict::NotChecked);
        assert_eq!(within(dash.run_leak_check()).await.unwrap(), Verdict::Warn);
    }

    /// Disconnect answers its first recovery warning; Smart RU is saved and published before
    /// the call returns; the external-proxy column stays empty and says why.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_smart_ru_and_the_empty_proxy_column() {
        let (hub, _fake, _dir) = setup("misc");
        let dash = Dashboard(hub.clone());
        let warning = within(dash.disconnect()).await.unwrap();
        assert_eq!(warning.map(|m| m.key), Some("w.one".into()));

        let before = dash.state().borrow().smart_ru;
        within(dash.set_smart_ru(!before)).await.unwrap();
        assert_eq!(dash.state().borrow().smart_ru, !before);
        assert_eq!(hub.backend.settings.read(|s| s.smart_ru_split), !before);

        let panels = Panels(hub.clone());
        assert_eq!(*panels.proxies().borrow(), Default::default());
        let err = within(panels.proxy_start(1, "p-1")).await.unwrap_err();
        assert_eq!(err.user_msg().key, "app.dashboard.proxiesUnavailable");
        assert!(within(panels.proxy_refresh()).await.is_ok());
    }

    /// A kill-switch level saved in Settings shows on the start page at once, not at the next
    /// connect: the saved protection triggers a read-back (no tunnel transition happens here).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_saved_kill_switch_level_shows_at_once() {
        use vpnte_view::labels::FwState;

        let (hub, fake, _dir) = setup("kill-switch");
        let mut view = Dashboard(hub.clone()).state();
        let read_back = |state: FwState| {
            move |v: &vpnte_ui::dashboard::DashboardView| {
                v.firewall.state == state && !v.firewall.checking
            }
        };
        within(view.wait_for(read_back(FwState::Inactive)))
            .await
            .expect("first read-back");

        *fake.level.lock() = KillSwitchLevel::Standard;
        hub.backend
            .protection
            .update(|d| d.settings.level = KillSwitchLevel::Standard)
            .expect("level saved");
        within(view.wait_for(read_back(FwState::ProxyHold)))
            .await
            .expect("read back after the save");
        assert_eq!(fake.snapshot.borrow().revision, 0, "no transition ran");
    }

    /// ks-b: the soft tweaks' read-back says another program holds the system proxy: the start
    /// page shows the line; «Вернуть» goes to the tunnel and the line follows its next read-back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxy_taken_line_and_its_restore() {
        let (hub, fake, _dir) = setup("proxy-taken");
        let dash = Dashboard(hub.clone());
        let mut view = dash.state();
        assert!(!view.borrow().proxy_taken);
        fake.proxy_taken.send_replace(true);
        within(view.wait_for(|v| v.proxy_taken)).await.unwrap();
        within(dash.reclaim_proxy()).await.unwrap();
        within(view.wait_for(|v| !v.proxy_taken)).await.unwrap();
    }

    /// Lab L10-7 (p-wire5): the start page and the tray give one verdict for one fact. A settled
    /// session whose read equals the address without our VPN: no proof, or a proof that saw
    /// another address, stays a red leak on both; the run's proof that saw that very address is
    /// the server's own exit, and another VPN that owns this PC's default route explains it too:
    /// one calm line on the page, the neutral «Выход совпадает…» in the tray, never «Защищено»
    /// (review wire5-b1). Review wire5-a2: each case carries facts of its own that the page and
    /// the tray echo (the engine, the proxy address), so a wait ends only once the hub handled
    /// that case's status: the previous case's view may already match its verdict. The hub sees
    /// another VPN only where the test says so (the dev PC runs one of its own).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_page_and_the_tray_share_the_same_exit_verdict() {
        use std::net::IpAddr;

        use vpnte_base::types::Engine;
        use vpnte_probes::ip_monitor::IpVerdict;
        use vpnte_probes::public_ip::IpSample;
        use vpnte_tunnel::api::EngineRun;
        use vpnte_ui::dashboard::SameExit;
        use vpnte_ui::tray::TrayStatus;

        use super::super::project::ForeignSeen;

        let (hub, fake, _dir) = setup("same-exit");
        let (dash, tray) = (Dashboard(hub.clone()), Tray(hub.clone()));
        // The hub's own scan at start lands first; from then on the test decides what it sees.
        let scanned = super::super::feeds::scan_foreign();
        within(async {
            while hub.local.lock().foreign != scanned {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let home: IpAddr = "203.0.113.7".parse().expect("ip");
        let elsewhere: IpAddr = "198.51.100.42".parse().expect("ip");
        fake.evidence.send_replace(IpEvidence {
            real_ip: Some(home),
            last: Some(IpSample {
                ip: home,
                provider: 0,
                at: 1_700_000_000_000,
            }),
            fresh: true,
            verdict: IpVerdict::Failed,
            baseline: None,
        });
        fake.transition(TunnelState::Connected, None);
        let other = ForeignSeen {
            label: "Other VPN (10.66.0.1)".into(),
            default_route: true,
        };
        let cases = [
            (None, None, SameExit::No),
            (Some(elsewhere), None, SameExit::No),
            (Some(home), None, SameExit::Server),
            (None, Some(other), SameExit::OtherVpn),
        ];
        for (i, (proven, foreign, same)) in cases.into_iter().enumerate() {
            let leak = same == SameExit::No;
            let kind = if i % 2 == 0 {
                Engine::SingBox
            } else {
                Engine::Xray
            };
            let addr = format!("127.0.0.1:{}", 20_000 + i);
            hub.local.lock().foreign = foreign;
            fake.status.send_replace(TunStatus {
                running: true,
                proven_exit: proven,
                engine: Some(EngineRun { kind, reason: None }),
                proxy_addr: Some(addr.clone()),
                ..TunStatus::default()
            });
            let (mut view, mut state) = (dash.state(), tray.state());
            // Each wait's answer is read and its watch guard dropped in the same statement: a
            // guard held across the next await blocks the hub's next publish (send_if_modified
            // takes the write lock) on this current-thread runtime, and nothing ever times out
            // (CI 14.11.2026: hung 38 min where no other VPN is seen).
            let page = view.wait_for(|v| {
                v.engine.as_ref().map(|e| e.engine) == Some(kind)
                    && v.same_exit == same
                    && v.exit.leak == leak
            });
            let page = tokio::time::timeout(Duration::from_secs(5), page)
                .await
                .is_ok_and(|seen| seen.is_ok());
            let now = dash.state().borrow().clone();
            assert!(page, "{proven:?}: {:?} {:?}", now.same_exit, now.exit);
            let echoed = |t: &vpnte_ui::tray::TrayState| t.proxy_addr.as_deref() == Some(&addr);
            let tray_ok = tokio::time::timeout(Duration::from_secs(5), state.wait_for(echoed))
                .await
                .is_ok_and(|seen| seen.is_ok());
            let now = tray.state().borrow().clone();
            assert!(tray_ok, "{proven:?}: tray {now:?}");
            let shown = if leak {
                TrayStatus::Leak
            } else {
                TrayStatus::SameExit
            };
            assert_eq!(TrayStatus::of(&now), shown, "{proven:?}: tray {now:?}");
        }
    }
}
