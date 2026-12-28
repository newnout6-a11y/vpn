//! Request-lifetime vectors of ui-servers §7.4 / §7.5 (AT-00-003 / AT-00-004 / AT-00-008), run in
//! a real `VirtualDom` against a fake backend whose replies the test holds: a cancelled or
//! aborted run drops the backend future (so a late reply has nowhere to go), typed cancellation
//! is silent, a timeout is shown, history reloads never touch a running check, a soft stop keeps
//! the partial batch.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::time::Duration;

use dioxus::core::ScopeId;
use dioxus::prelude::*;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::ClientDevice;
use vpnte_base::{AppError, AppResult, ErrorKind};

use super::api::{CheckWatch, ServersApi};
use super::batch::BatchCtl;
use super::check_model::{CheckKey, CheckStage};
use super::links_model::{LinkSchemes, QrCode};
use super::live::{History, LiveCtl};
use super::live_model::*;
use super::model::*;
use crate::test_support::click;

mod refresh;

type Reply<T> = oneshot::Receiver<AppResult<T>>;
/// A key check's queued run: the stages and results it streams, then its held answer.
pub(super) type CheckAllRun = (
    Vec<(CheckKey, CheckStage)>,
    Vec<(CheckKey, KeyHealth)>,
    Reply<HealthReport>,
);

/// Counts futures dropped before they finished (= cancelled by the UI).
struct Track(Rc<Cell<u32>>, bool);

impl Drop for Track {
    fn drop(&mut self) {
        if !self.1 {
            self.0.set(self.0.get() + 1);
        }
    }
}

/// Backend whose live / history / batch replies are queued by the test.
#[derive(Default)]
pub(super) struct FakeApi {
    state: watch::Sender<ServersView>,
    live: RefCell<VecDeque<Reply<LiveCheck>>>,
    pings: RefCell<VecDeque<Reply<Option<u32>>>>,
    headers: RefCell<VecDeque<Reply<Vec<String>>>>,
    publish_on_mount: Cell<bool>,
    probes: RefCell<VecDeque<Reply<ProbeReport>>>,
    locations: RefCell<VecDeque<Reply<Option<GeoInfo>>>>,
    pending_history: RefCell<Option<Reply<Vec<LiveCheck>>>>,
    history: RefCell<VecDeque<AppResult<Vec<LiveCheck>>>>,
    batch: RefCell<VecDeque<Reply<BatchResult>>>,
    batch_ids: RefCell<Vec<String>>,
    batch_token: RefCell<Option<CancellationToken>>,
    batch_progress: RefCell<Option<mpsc::UnboundedSender<BatchProgress>>>,
    dropped: Rc<Cell<u32>>,
    links: watch::Sender<u64>,
    link: RefCell<Option<String>>,
    /// Imports the page asked for (`add`): a link must never cause one by itself.
    adds: Cell<u32>,
    check_all: RefCell<Option<CheckAllRun>>,
    /// A group's check (any group), and how many group checks the page started.
    check_group: RefCell<Option<CheckAllRun>>,
    group_checks: Cell<u32>,
    /// The app's answer to the TLS tricks editor, and the held replies of its saves.
    tricks: RefCell<Option<TricksView>>,
    tricks_saves: RefCell<VecDeque<Reply<()>>>,
}

impl FakeApi {
    /// Group checks the page started.
    pub(super) fn group_checks(&self) -> u32 {
        self.group_checks.get()
    }

    /// A queued list check the page has not started.
    pub(super) fn list_check_waiting(&self) -> bool {
        self.check_all.borrow().is_some()
    }
}

async fn held<T>(reply: Option<Reply<T>>, dropped: Rc<Cell<u32>>) -> AppResult<T> {
    let mut track = Track(dropped, false);
    let result = match reply {
        Some(rx) => rx.await.unwrap_or_else(|_| Err(AppError::cancelled())),
        None => Err(AppError::new(ErrorKind::Internal)),
    };
    track.1 = true;
    result
}

fn unused<T>() -> AppResult<T> {
    Err(AppError::new(ErrorKind::Internal))
}

/// Streams a queued check's stages and results, then holds its answer; a stop answers at once
/// with what landed, as the backend does.
async fn watched(
    run: Option<CheckAllRun>,
    watch: CheckWatch,
    dropped: Rc<Cell<u32>>,
) -> AppResult<HealthReport> {
    let Some((stages, stream, reply)) = run else {
        return unused();
    };
    for stage in stages {
        let _ = watch.stages.send(stage);
    }
    for result in &stream {
        let _ = watch.results.send(result.clone());
    }
    tokio::select! {
        answer = held(Some(reply), dropped) => answer,
        () = watch.stop.cancelled() => Ok(HealthReport {
            results: stream.into_iter().map(|(k, h)| (k.id, h)).collect(),
            not_checked: 0,
        }),
    }
}

#[async_trait::async_trait(?Send)]
impl ServersApi for FakeApi {
    fn state(&self) -> watch::Receiver<ServersView> {
        self.state.subscribe()
    }
    async fn tls_tricks(&self, _: &str) -> AppResult<Option<TricksView>> {
        Ok(*self.tricks.borrow())
    }
    async fn set_tls_tricks(&self, _: &str, choice: TricksChoice) -> AppResult<()> {
        let reply = self.tricks_saves.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await?;
        if let Some(view) = self.tricks.borrow_mut().as_mut() {
            view.choice = choice;
        }
        Ok(())
    }
    fn expanded_groups(&self) -> Vec<String> {
        if self.publish_on_mount.replace(false) {
            self.state
                .send_modify(|v| v.servers[0].name = "During mount".into());
        }
        Vec::new()
    }
    async fn save_expanded_groups(&self, _: Vec<String>) -> AppResult<()> {
        Ok(())
    }
    async fn resolve_ips(&self) -> AppResult<()> {
        Ok(())
    }
    async fn add(
        &self,
        _: String,
        _: AddTarget,
        _: ClientDevice,
        _: SubscriptionRequest,
    ) -> AppResult<ImportReport> {
        self.adds.set(self.adds.get() + 1);
        unused()
    }
    async fn remove(&self, _: &str) -> AppResult<()> {
        unused()
    }
    async fn restore(&self, _: &str) -> AppResult<()> {
        unused()
    }
    async fn purge(&self, _: &str) -> AppResult<()> {
        unused()
    }
    async fn select(&self, _: &str) -> AppResult<SelectOutcome> {
        unused()
    }
    async fn cancel_switch(&self) -> AppResult<()> {
        unused()
    }
    async fn ping_one(&self, _: &str) -> AppResult<Option<u32>> {
        let reply = self.pings.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn ping_many(
        &self,
        ids: Vec<String>,
        results: mpsc::UnboundedSender<(String, Option<u32>)>,
    ) -> AppResult<()> {
        for id in ids {
            let ms = self.ping_one(&id).await?;
            let _ = results.send((id, ms));
        }
        Ok(())
    }
    async fn verify_country(&self, _: &str) -> AppResult<CountryCheck> {
        unused()
    }
    async fn copy_key(&self, _: &str) -> AppResult<Duration> {
        unused()
    }
    async fn save_key(&self, _: &str) -> AppResult<Option<String>> {
        unused()
    }
    async fn export_all_keys(&self) -> AppResult<Option<ExportReport>> {
        unused()
    }
    async fn export_proxy_list(&self) -> AppResult<Option<ExportReport>> {
        unused()
    }
    async fn start_proxies(&self, _: Vec<String>) -> AppResult<ProxyStartReport> {
        unused()
    }
    async fn refresh_group(&self, _: &str) -> AppResult<RefreshOutcome> {
        unused()
    }
    async fn set_refresh_interval(&self, _: &str, _: Option<NonZeroU32>) -> AppResult<()> {
        unused()
    }
    async fn rename_group(&self, _: &str, _: String) -> AppResult<()> {
        unused()
    }
    async fn set_send_hwid(&self, _: &str, _: bool) -> AppResult<()> {
        unused()
    }
    async fn set_own_device_id(&self, _: &str, _: bool) -> AppResult<()> {
        unused()
    }
    async fn set_request_headers(&self, _: &str, _: String) -> AppResult<Vec<String>> {
        let reply = self.headers.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn delete_group(&self, _: &str, _: bool) -> AppResult<()> {
        unused()
    }
    async fn check_group_health(&self, _: &str) -> AppResult<HealthReport> {
        unused()
    }
    async fn check_group_health_watched(
        &self,
        _: &str,
        watch: CheckWatch,
    ) -> AppResult<HealthReport> {
        self.group_checks.set(self.group_checks.get() + 1);
        let run = self.check_group.borrow_mut().take();
        watched(run, watch, self.dropped.clone()).await
    }
    async fn check_all_health_watched(&self, watch: CheckWatch) -> AppResult<HealthReport> {
        let run = self.check_all.borrow_mut().take();
        watched(run, watch, self.dropped.clone()).await
    }
    async fn set_device(&self, _: &str, _: ClientDevice) -> AppResult<()> {
        unused()
    }
    async fn set_engine(&self, _: &str, _: vpnte_base::types::EnginePref) -> AppResult<()> {
        unused()
    }
    async fn set_whitelist_ready(&self, _: &str, _: bool) -> AppResult<()> {
        unused()
    }
    async fn probe(&self, _: &str) -> AppResult<ProbeReport> {
        let reply = self.probes.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn geo(&self, _: &str) -> AppResult<Option<GeoInfo>> {
        let reply = self.locations.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn live_check(
        &self,
        _: &str,
        _: LiveMode,
        _: mpsc::UnboundedSender<LiveProgress>,
    ) -> AppResult<LiveCheck> {
        let reply = self.live.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn live_history(&self, _: &str) -> AppResult<Vec<LiveCheck>> {
        if let Some(reply) = self.pending_history.take() {
            return held(Some(reply), self.dropped.clone()).await;
        }
        self.history
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Ok(Vec::new()))
    }
    async fn live_batch(
        &self,
        ids: Vec<String>,
        stop: CancellationToken,
        progress: mpsc::UnboundedSender<BatchProgress>,
    ) -> AppResult<BatchResult> {
        self.batch_ids.replace(ids);
        self.batch_token.replace(Some(stop));
        self.batch_progress.replace(Some(progress));
        let reply = self.batch.borrow_mut().pop_front();
        held(reply, self.dropped.clone()).await
    }
    async fn open_url(&self, _: String) -> AppResult<()> {
        Ok(())
    }
    async fn copy_text(&self, _: String) -> AppResult<()> {
        Ok(())
    }
    fn link_arrivals(&self) -> watch::Receiver<u64> {
        self.links.subscribe()
    }
    fn take_link(&self) -> Option<String> {
        self.link.borrow_mut().take()
    }
    async fn read_clipboard(&self) -> AppResult<String> {
        Ok("vless://fake".into())
    }
    async fn read_key_file(&self) -> AppResult<Option<String>> {
        Ok(None)
    }
    async fn scan_qr_file(&self) -> AppResult<Option<String>> {
        Ok(None)
    }
    async fn scan_qr_screen(&self, captured: oneshot::Sender<()>) -> AppResult<String> {
        let _ = captured.send(());
        Ok(String::new())
    }
    async fn key_qr(&self, _: &str) -> AppResult<QrCode> {
        Ok(QrCode::default())
    }
    async fn link_schemes(&self) -> AppResult<LinkSchemes> {
        Ok(LinkSchemes::default())
    }
    async fn set_link_scheme(&self, _: String, _: bool) -> AppResult<LinkSchemes> {
        Ok(LinkSchemes::default())
    }
    async fn adopt_link_schemes(&self) -> AppResult<LinkSchemes> {
        Ok(LinkSchemes::default())
    }
}

pub(super) fn fake() -> Rc<FakeApi> {
    Rc::new(FakeApi {
        state: watch::Sender::new(ServersView::default()),
        live: RefCell::default(),
        pings: RefCell::default(),
        headers: RefCell::default(),
        publish_on_mount: Cell::new(false),
        probes: RefCell::default(),
        locations: RefCell::default(),
        pending_history: RefCell::default(),
        history: RefCell::default(),
        batch: RefCell::default(),
        batch_ids: RefCell::default(),
        batch_token: RefCell::default(),
        batch_progress: RefCell::default(),
        dropped: Rc::default(),
        links: watch::Sender::new(0),
        link: RefCell::default(),
        adds: Cell::new(0),
        check_all: RefCell::default(),
        check_group: RefCell::default(),
        group_checks: Cell::new(0),
        tricks: RefCell::default(),
        tricks_saves: RefCell::default(),
    })
}

/// The controllers created by the test root.
#[derive(Clone, Default)]
struct Harness {
    live: Rc<Cell<Option<LiveCtl>>>,
    batch: Rc<Cell<Option<BatchCtl>>>,
}

fn root() -> Element {
    let harness = use_context::<Harness>();
    let live = use_hook(LiveCtl::new);
    let batch = use_hook(BatchCtl::new);
    harness.live.set(Some(live));
    harness.batch.set(Some(batch));
    rsx! {}
}

fn mount() -> (VirtualDom, LiveCtl, BatchCtl) {
    let harness = Harness::default();
    let mut dom = VirtualDom::new(root).with_root_context(harness.clone());
    dom.rebuild_in_place();
    let (live, batch) = (harness.live.get(), harness.batch.get());
    (dom, live.expect("live ctl"), batch.expect("batch ctl"))
}

use crate::test_support::settle;

fn receipt(id: &str) -> LiveCheck {
    LiveCheck {
        id: id.into(),
        host: "vpn.mock.net".into(),
        port: 443,
        ..LiveCheck::default()
    }
}

fn hold_live(api: &FakeApi) -> oneshot::Sender<AppResult<LiveCheck>> {
    let (tx, rx) = oneshot::channel();
    api.live.borrow_mut().push_back(rx);
    tx
}

/// §7.4 "Defect 2" (AT-00-003): start → cancel → start; the first run's backend future is
/// dropped, so its late result can never overwrite the second one.
#[tokio::test]
async fn cancelled_live_check_never_lands() {
    let (mut dom, ctl, _) = mount();
    let api = fake();
    let first = hold_live(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    assert!(dom.in_runtime(|| ctl.run.peek().is_some()));
    dom.in_runtime(|| ctl.cancel());
    settle(&mut dom, 4, 20).await;
    assert!(dom.in_runtime(|| ctl.run.peek().is_none()), "idle at once");
    assert_eq!(api.dropped.get(), 1, "the backend run was dropped");
    assert!(first.send(Ok(receipt("late"))).is_err(), "nowhere to land");
    let second = hold_live(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    second.send(Ok(receipt("fresh"))).expect("run alive");
    settle(&mut dom, 4, 20).await;
    let (result, history) =
        dom.in_runtime(|| (ctl.result.peek().clone(), ctl.history.peek().clone()));
    assert_eq!(result.map(|r| r.id), Some("fresh".to_owned()));
    assert_eq!(
        history.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        ["fresh"]
    );
}

/// §7.4 AT-00-003 / AT-00-004: typed cancellation shows nothing; a timeout is shown; the run
/// button is usable again afterwards.
#[tokio::test]
async fn cancellation_is_silent_and_timeout_is_shown() {
    let (mut dom, ctl, _) = mount();
    let api = fake();
    let run = hold_live(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    run.send(Err(AppError::cancelled())).expect("run alive");
    settle(&mut dom, 4, 20).await;
    assert_eq!(
        dom.in_runtime(|| (ctl.error.peek().clone(), ctl.run.peek().is_some())),
        (None, false)
    );
    let run = hold_live(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    run.send(Err(AppError::timeout())).expect("run alive");
    settle(&mut dom, 4, 20).await;
    let error = dom
        .in_runtime(|| ctl.error.peek().clone())
        .expect("timeout shown");
    assert_eq!(
        (error.kind, error.msg.key.as_ref()),
        (ErrorKind::Timeout, "errors.timeout")
    );
    assert!(dom.in_runtime(|| ctl.run.peek().is_none()));
}

/// §7.4 "second review" + L-7: a failed history load says so (typed state, no sentinel text);
/// retrying it while a check runs does not cancel the check; history merges by id, newest first.
#[tokio::test]
async fn history_retry_leaves_a_running_check_alone() {
    let (mut dom, ctl, _) = mount();
    let api = fake();
    api.history
        .borrow_mut()
        .push_back(Err(AppError::new(ErrorKind::Network)));
    dom.in_scope(ScopeId::APP, || ctl.load_history(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    assert_eq!(
        dom.in_runtime(|| *ctl.history_state.peek()),
        History::Failed
    );
    let run = hold_live(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
    api.history
        .borrow_mut()
        .push_back(Ok(vec![receipt("c1"), receipt("c0")]));
    dom.in_scope(ScopeId::APP, || ctl.load_history(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    assert_eq!(dom.in_runtime(|| *ctl.history_state.peek()), History::Ready);
    assert!(
        dom.in_runtime(|| ctl.run.peek().is_some()),
        "the check still runs"
    );
    assert_eq!(api.dropped.get(), 0);
    assert_eq!(
        dom.in_runtime(|| ctl.result.peek().clone()).map(|r| r.id),
        Some("c1".into())
    );
    run.send(Ok(receipt("c2"))).expect("run alive");
    settle(&mut dom, 4, 20).await;
    let ids: Vec<String> =
        dom.in_runtime(|| ctl.history.peek().iter().map(|c| c.id.clone()).collect());
    assert_eq!(ids, ["c2", "c1", "c0"]);
}

fn hold_batch(api: &FakeApi) -> oneshot::Sender<AppResult<BatchResult>> {
    let (tx, rx) = oneshot::channel();
    api.batch.borrow_mut().push_back(rx);
    tx
}

fn batch_progress(index: u16, status: ProgressStatus, stage: Stage) -> BatchProgress {
    BatchProgress {
        profile_id: format!("s{index}"),
        index,
        total: 3,
        status,
        stage: Some(stage),
        median_mbps: None,
    }
}

/// §7.5 "accepts only matching, increasing progress" — now by construction: progress arrives on
/// the run's own channel, in order; B-2: «Остановить» is a soft stop and the partial batch the
/// backend returns is shown (the old dialog threw it away).
#[tokio::test]
async fn soft_stop_keeps_the_partial_batch() {
    let (mut dom, _, ctl) = mount();
    let api = fake();
    let reply = hold_batch(&api);
    dom.in_runtime(|| ctl.reset(vec!["s0".into(), "s1".into(), "s2".into()]));
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone()));
    settle(&mut dom, 4, 20).await;
    let progress = api
        .batch_progress
        .borrow()
        .clone()
        .expect("progress channel");
    progress
        .send(batch_progress(0, ProgressStatus::Running, Stage::Dns))
        .expect("open");
    progress
        .send(batch_progress(
            0,
            ProgressStatus::Completed,
            Stage::Throughput,
        ))
        .expect("open");
    settle(&mut dom, 4, 20).await;
    let seen = dom
        .in_runtime(|| ctl.progress.peek().clone())
        .expect("progress shown");
    assert_eq!((seen.index, seen.status), (0, ProgressStatus::Completed));
    let token = api.batch_token.borrow().clone().expect("token passed");
    assert!(!token.is_cancelled());
    dom.in_runtime(|| ctl.stop());
    assert!(token.is_cancelled(), "soft stop goes through the token");
    assert!(dom.in_runtime(|| *ctl.stopping.peek()));
    let partial = BatchResult {
        cancelled: true,
        results: vec![receipt("s0")],
        errors: Vec::new(),
    };
    reply
        .send(Ok(partial.clone()))
        .expect("run alive after a soft stop");
    settle(&mut dom, 4, 20).await;
    assert_eq!(dom.in_runtime(|| ctl.result.peek().clone()), Some(partial));
    assert_eq!(
        dom.in_runtime(|| (ctl.run.peek().is_some(), *ctl.stopping.peek())),
        (false, false)
    );
    assert_eq!(api.dropped.get(), 0);
}

/// §7.5 "cancels on hide/unmount, ignoring a late error" + B-6: closing while running aborts —
/// the backend future is dropped, its late reply shows nothing, a new run starts clean.
#[tokio::test]
async fn closing_aborts_the_batch() {
    let (mut dom, _, ctl) = mount();
    let api = fake();
    let late = hold_batch(&api);
    dom.in_runtime(|| ctl.reset(vec!["s0".into()]));
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone()));
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| ctl.abort());
    settle(&mut dom, 4, 20).await;
    assert_eq!(api.dropped.get(), 1);
    assert!(late.send(Err(AppError::new(ErrorKind::Network))).is_err());
    assert_eq!(
        dom.in_runtime(|| (ctl.error.peek().clone(), ctl.result.peek().clone())),
        (None, None)
    );
    let reply = hold_batch(&api);
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone()));
    settle(&mut dom, 4, 20).await;
    reply.send(Err(AppError::timeout())).expect("run alive");
    settle(&mut dom, 4, 20).await;
    assert_eq!(
        dom.in_runtime(|| ctl.error.peek().clone()).map(|e| e.kind),
        Some(ErrorKind::Timeout)
    );
}

/// The batch never starts without a selection (the start button is disabled for it too).
#[tokio::test]
async fn empty_selection_does_not_start() {
    let (mut dom, _, ctl) = mount();
    let api = fake();
    dom.in_runtime(|| ctl.reset(Vec::new()));
    dom.in_scope(ScopeId::APP, || ctl.start(api.clone()));
    settle(&mut dom, 4, 20).await;
    assert!(dom.in_runtime(|| ctl.run.peek().is_none()));
    assert!(
        api.batch_token.borrow().is_none(),
        "the backend was not called"
    );
}

/// Literal i18n keys in a source file (`"ui.servers.add.title"`, `"servers.pingAll"`, …);
/// prefixes that end in a dot are completed at run time and checked separately.
fn literal_keys(source: &str) -> Vec<String> {
    const PREFIXES: [&str; 5] = [
        "ui.servers.",
        "servers.",
        "serverDetail.",
        "liveCheck.",
        "common.",
    ];
    let mut out = Vec::new();
    for part in source.split('"').skip(1).step_by(2) {
        let is_key = PREFIXES.iter().any(|p| part.starts_with(p))
            && !part.ends_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if is_key {
            out.push(part.to_owned());
        }
    }
    out
}

/// ui-pages §7.12 i18n gate for this package: every key the page asks for exists in both
/// languages (spec §2.4: "the build must fail on a missing key") — also the run-time ones (stage
/// captions, key-health reasons). The fragment rules are checked crate-wide.
#[test]
fn every_key_the_page_uses_exists() {
    let sources = [
        include_str!("actions.rs"),
        include_str!("actions/group.rs"),
        include_str!("actions/request.rs"),
        include_str!("actions/server.rs"),
        include_str!("add.rs"),
        include_str!("batch.rs"),
        include_str!("demo.rs"),
        include_str!("demo/backend.rs"),
        include_str!("demo/live.rs"),
        include_str!("demo_data.rs"),
        include_str!("detail.rs"),
        include_str!("facts.rs"),
        include_str!("group.rs"),
        include_str!("links.rs"),
        include_str!("live.rs"),
        include_str!("live_model.rs"),
        include_str!("live_present.rs"),
        include_str!("menu.rs"),
        include_str!("model.rs"),
        include_str!("page.rs"),
        include_str!("present.rs"),
        include_str!("qr.rs"),
        include_str!("report.rs"),
        include_str!("report/endpoint.rs"),
        include_str!("report/tunnel.rs"),
        include_str!("request.rs"),
        include_str!("row.rs"),
        include_str!("schemes.rs"),
        include_str!("verdict.rs"),
    ];
    let mut keys: Vec<String> = sources.iter().flat_map(|s| literal_keys(s)).collect();
    // Backend message keys the add dialog compares against (the app registers their text).
    keys.retain(|k| !super::add::NEEDS_HWID.contains(&k.as_str()));
    let stages = [
        Stage::Dns,
        Stage::Reachability,
        Stage::Tls,
        Stage::Http,
        Stage::Ports,
        Stage::Route,
        Stage::Infrastructure,
        Stage::Handshake,
        Stage::Egress,
        Stage::MediaStream,
        Stage::Throughput,
        Stage::Path,
        Stage::Pmtu,
    ];
    keys.extend(stages.map(|stage| format!("ui.servers.stage.{}", stage.key())));
    let reasons = [
        "auth-failed",
        "tls-failed",
        "timeout",
        "config-failed",
        "handshake-failed",
        "no-outbound",
        "hy2-auth-failed",
        "hy2-udp-blocked",
        "hy2-tls-failed",
        "hy2-config-failed",
        "hy2-handshake-failed",
    ];
    for code in reasons {
        assert_eq!(KeyHealthReason::from_code(code).code(), code);
        keys.push(format!("servers.health.reasons.{code}"));
    }
    crate::test_locales::assert_resolve(
        &crate::test_locales::catalogs(&[]),
        keys.iter().map(String::as_str),
    );
}

/// subs-a7 / subs-b3: after an import, and when the dialog closes, the request settings go back
/// to the new-group defaults: provider A's token header and HWID choice never reach provider B.
#[test]
fn the_add_form_forgets_the_request_settings() {
    use super::state::AddForm;

    let filled = || AddForm {
        input: "https://a.example/sub/token".into(),
        target: AddTarget::Group("g1".into()),
        request: SubscriptionRequest {
            send_hwid: true,
            headers: "X-Panel-Token: a-secret".into(),
            from_outside: false,
        },
        ..AddForm::default()
    };
    let mut f = filled();
    f.imported();
    assert_eq!(f.request, SubscriptionRequest::default());
    assert!(f.input.is_empty() && f.target == AddTarget::Auto);
    let mut f = filled();
    f.closed();
    assert_eq!(f.request, SubscriptionRequest::default());
    assert_eq!(
        f.input, "https://a.example/sub/token",
        "the pasted text stays a draft"
    );
}

/// RU-2026 item 4: a link Windows handed over stays a draft that names its origin until the user
/// confirms it; after the import, or when the dialog closes, the note goes with it.
#[test]
fn a_handed_over_link_note_ends_with_the_import_or_the_dialog() {
    use super::state::AddForm;

    let linked = || AddForm {
        input: "hiddify://import/https://sub.example/s".into(),
        from_link: true,
        ..AddForm::default()
    };
    let mut f = linked();
    f.imported();
    assert!(!f.from_link && f.input.is_empty());
    let mut f = linked();
    f.closed();
    assert!(!f.from_link);
    assert_eq!(f.input, "hiddify://import/https://sub.example/s");
}

/// phones-a11 (p-subs): a handed-over link is marked as coming from outside until the import;
/// closing the dialog keeps the mark with the draft.
#[test]
fn a_handed_over_link_is_marked_from_outside() {
    use super::state::AddForm;

    let mut f = AddForm::default();
    f.linked("hiddify://import/https://sub.example/s".into());
    assert!(f.request.from_outside);
    f.closed();
    assert!(f.request.from_outside, "the draft is still the link");
    f.imported();
    assert!(!f.request.from_outside);
}

/// p-subs: an encrypted app link offers the request for the provider; a panel that wants the
/// HWID offers the switch, only while it is off; other errors offer nothing.
#[test]
fn add_errors_offer_the_way_out() {
    use super::add::{ENCRYPTED_LINK, Help, NEEDS_HWID, help_for};

    for key in ENCRYPTED_LINK {
        assert_eq!(help_for(key, false), Some(Help::CopyRequest), "{key}");
    }
    for key in NEEDS_HWID {
        assert_eq!(help_for(key, false), Some(Help::HwidRetry), "{key}");
        assert_eq!(help_for(key, true), None, "{key}");
    }
    assert_eq!(help_for("servers.fetch.deviceLimit", false), None);
    assert_eq!(help_for("profiles.deeplink.localTarget", false), None);
}

/// The page's state and actions over a [`FakeApi`], with the link intake mounted as the page
/// mounts it.
fn page_root() -> Element {
    use super::actions::Actions;
    let api: Rc<dyn ServersApi> = use_context::<Rc<FakeApi>>();
    let slot = use_context::<Rc<RefCell<Option<Actions>>>>();
    let toasts = crate::widgets::Toasts::use_provider();
    let store = super::page::use_store(api.as_ref());
    let actions = use_hook(|| Actions {
        store,
        api: api.clone(),
        toasts,
    });
    super::links::use_link_intake(&actions);
    slot.replace(Some(actions));
    rsx! {}
}

fn mount_page(api: &Rc<FakeApi>) -> (VirtualDom, super::actions::Actions) {
    let slot: Rc<RefCell<Option<super::actions::Actions>>> = Rc::default();
    let mut dom = VirtualDom::new(page_root)
        .with_root_context(api.clone())
        .with_root_context(slot.clone());
    dom.rebuild_in_place();
    let actions = slot.borrow().clone().expect("page actions");
    (dom, actions)
}

/// As if Windows handed the app `link` (the root offers it to the inbox).
fn hand_over(api: &FakeApi, link: &str) {
    api.link.replace(Some(link.to_owned()));
    api.links.send_modify(|n| *n += 1);
}

const LINK: &str = "sing-box://import-remote-profile?url=https%3A%2F%2Fb.example%2Fs";

/// phones-a1 / b5 / a12: a handed-over link replaces a draft set up for another provider with
/// the new-group defaults (no token header, no HWID, no target group), opens the dialog, and
/// imports nothing until the user confirms.
#[tokio::test]
async fn a_handed_over_link_starts_from_the_new_group_defaults() {
    let api = fake();
    let (mut dom, actions) = mount_page(&api);
    dom.in_runtime(|| {
        let mut add = actions.store.add;
        let mut f = add.write();
        f.input = "https://a.example/sub".into();
        f.request.send_hwid = true;
        f.request.headers = "X-Panel-Token: secret".into();
        f.target = AddTarget::Group("a".into());
    });
    hand_over(&api, LINK);
    settle(&mut dom, 4, 20).await;
    let (f, open) = dom.in_runtime(|| {
        (
            actions.store.add.peek().clone(),
            *actions.store.add_open.peek(),
        )
    });
    assert!(open, "the add dialog opened");
    assert_eq!((f.input.as_str(), f.from_link), (LINK, true));
    let outside = SubscriptionRequest {
        from_outside: true,
        ..SubscriptionRequest::default()
    };
    assert_eq!(
        f.request, outside,
        "new-group defaults, marked as from outside"
    );
    assert_eq!(f.target, AddTarget::Auto);
    assert_eq!(api.adds.get(), 0, "nothing imported without the user");
    assert!(api.link.borrow().is_none(), "taken once");
}

/// phones-b6: a link that arrives while a source is read (or an import runs) waits and opens
/// once the dialog is free, instead of being overwritten by the read.
#[tokio::test]
async fn a_link_waits_while_the_dialog_reads() {
    let api = fake();
    let (mut dom, actions) = mount_page(&api);
    dom.in_runtime(|| {
        let mut add = actions.store.add;
        add.write().reading = true;
    });
    hand_over(&api, LINK);
    settle(&mut dom, 4, 20).await;
    assert!(dom.in_runtime(|| actions.store.add.peek().input.is_empty()));
    assert!(api.link.borrow().is_some(), "the link waits in the inbox");
    dom.in_runtime(|| {
        let mut add = actions.store.add;
        let mut f = add.write();
        f.reading = false;
        f.input = "vless://read-from-a-file".into();
    });
    settle(&mut dom, 4, 20).await;
    let f = dom.in_runtime(|| actions.store.add.peek().clone());
    assert_eq!((f.input.as_str(), f.from_link), (LINK, true));
    assert_eq!(api.adds.get(), 0);
}

/// p-left 7: an AmneziaWG server's save action names both formats its Save dialog offers
/// (`.conf` and the mihomo YAML); every other server keeps the plain label.
#[test]
fn an_amneziawg_server_offers_conf_or_yaml() {
    use super::actions::save_key_label;
    use super::model::ServerView;
    let (dom, _actions) = mount_page(&fake());
    let server = |protocol: &str| ServerView {
        protocol: protocol.into(),
        ..ServerView::default()
    };
    dom.in_runtime(|| {
        let (awg, vless) = (
            save_key_label(&server("amneziawg")),
            save_key_label(&server("vless")),
        );
        let text = |key| crate::lang::translate_now(key, &[]);
        assert_eq!(awg, text("ui.servers.key.saveAwg"));
        assert_eq!(vless, text("servers.saveKey"));
        assert_ne!(awg, vless);
    });
}

/// p-left 8 (no paranoia, owner 12.11.2026): the export and live-check texts state facts without
/// alarm, the HTTP box carries no disclaimer, and «Ключ скопирован» stays as it was.
#[test]
fn export_texts_stay_calm() {
    use crate::test_locales::text;
    use vpnte_base::i18n::Lang;
    let ru = |key| text(Lang::Ru, key);
    assert_eq!(
        ru("ui.servers.key.saved").as_deref(),
        Some("Ключ сохранён: {{path}}")
    );
    assert_eq!(
        ru("ui.servers.export.warning").as_deref(),
        Some("Файлы содержат ключи доступа")
    );
    assert_eq!(
        ru("ui.servers.live.sanBad").as_deref(),
        Some("Не совпадает")
    );
    assert_eq!(ru("ui.servers.live.httpNote"), None);
    assert_eq!(
        ru("ui.servers.key.copied").as_deref(),
        Some("Ключ скопирован")
    );
    assert_eq!(
        text(Lang::En, "ui.servers.key.saved").as_deref(),
        Some("Key saved: {{path}}")
    );
}

/// A key that answered (the fake's results).
pub(super) fn alive(at: i64) -> KeyHealth {
    KeyHealth {
        online: true,
        latency_ms: Some(320),
        reason: None,
        checked_at: at,
    }
}

/// Queues the list-wide check's stages and streamed results (about the key tag 0 each row of
/// the fake list holds) and holds its answer (a stop answers at once with the streamed results,
/// as the backend does).
pub(super) fn hold_check_all(
    api: &FakeApi,
    stages: Vec<(String, CheckStage)>,
    stream: Vec<(String, KeyHealth)>,
) -> oneshot::Sender<AppResult<HealthReport>> {
    let (run, tx) = queued(stages, stream);
    api.check_all.replace(Some(run));
    tx
}

/// [`hold_check_all`] for the next group check.
pub(super) fn hold_check_group(
    api: &FakeApi,
    stages: Vec<(String, CheckStage)>,
) -> oneshot::Sender<AppResult<HealthReport>> {
    let (run, tx) = queued(stages, Vec::new());
    api.check_group.replace(Some(run));
    tx
}

fn queued(
    stages: Vec<(String, CheckStage)>,
    stream: Vec<(String, KeyHealth)>,
) -> (CheckAllRun, oneshot::Sender<AppResult<HealthReport>>) {
    let key = |id: String| CheckKey { id, tag: 0 };
    let stages = stages.into_iter().map(|(id, s)| (key(id), s)).collect();
    let stream = stream.into_iter().map(|(id, h)| (key(id), h)).collect();
    let (tx, rx) = oneshot::channel();
    ((stages, stream, rx), tx)
}

/// The fake list's rows `ids` (one group-less row each, key tag 0).
pub(super) fn list_of(api: &FakeApi, ids: &[&str]) {
    let row = |id: &&str| ServerView {
        id: (*id).to_owned(),
        name: format!("Server {id}"),
        host: format!("{id}.example.net"),
        port: 443,
        protocol: "vless".into(),
        enabled: true,
        ..ServerView::default()
    };
    api.state
        .send_modify(|v| v.servers = ids.iter().map(row).collect());
}

/// p-small (RU-2026 item 6) + p-check-live: «Проверить работу» puts each result into its row as
/// it lands; a second click is «Отменить»: the backend answers what landed at once, the rows
/// without a result are not checked, and no toast (the strip says it); a finished run sums up in
/// one toast that names the keys left unchecked.
#[tokio::test]
async fn check_all_streams_rows_and_a_second_click_stops() {
    use super::state::{RunKey, RunState};
    let api = fake();
    list_of(&api, &["s1", "s2"]);
    let (mut dom, actions) = mount_page(&api);
    let stages = vec![
        ("s1".to_owned(), CheckStage::Queued),
        ("s2".to_owned(), CheckStage::Queued),
    ];
    let _held = hold_check_all(&api, stages, vec![("s1".into(), alive(1))]);
    dom.in_runtime(|| actions.check_all());
    settle(&mut dom, 4, 20).await;
    let (row, running) = dom.in_runtime(|| {
        let rows = actions.store.rows.peek();
        let row = rows.get("s1").and_then(|r| r.health.clone());
        (row, actions.store.current_run() == Some(RunKey::List))
    });
    assert_eq!(row, Some(alive(1)));
    assert!(running);
    dom.in_runtime(|| actions.check_all());
    settle(&mut dom, 4, 20).await;
    let (s2, state) = dom.in_runtime(|| {
        let rows = actions.store.rows.peek();
        let s2 = rows
            .get("s2")
            .and_then(|r| r.check.clone())
            .map(|c| c.stage);
        let checks = actions.store.checks.peek();
        (s2, checks.get(&RunKey::List).map(|c| c.state))
    });
    assert_eq!(s2, Some(CheckStage::NotChecked));
    assert_eq!(state, Some(RunState::Ended { stopped: true }));
    assert!(dom.in_runtime(|| actions.toasts.list()).is_empty());

    let done = hold_check_all(&api, Vec::new(), vec![("s2".into(), alive(2))]);
    dom.in_runtime(|| actions.check_all());
    settle(&mut dom, 4, 20).await;
    let report = HealthReport {
        results: vec![("s2".into(), alive(2))],
        not_checked: 1,
    };
    done.send(Ok(report)).expect("check pending");
    settle(&mut dom, 4, 20).await;
    let shown = dom.in_runtime(|| actions.toasts.list());
    assert_eq!(shown.len(), 1);
    assert!(
        shown[0]
            .description
            .as_ref()
            .is_some_and(|d| d.contains(". "))
    );
    assert_eq!(dom.in_runtime(|| actions.store.current_run()), None);
}

/// What the renderer was asked to show: dynamic texts, and the click listeners in mount order.
#[derive(Default)]
struct Seen {
    texts: Vec<String>,
    clicks: Vec<dioxus::core::ElementId>,
}

impl Seen {
    fn shows(&self, text: &str) -> bool {
        self.texts.iter().any(|t| t == text)
    }
}

impl dioxus::core::WriteMutations for Seen {
    fn append_children(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn assign_node_id(&mut self, _: &'static [u8], _: dioxus::core::ElementId) {}
    fn create_placeholder(&mut self, _: dioxus::core::ElementId) {}
    fn create_text_node(&mut self, value: &str, _: dioxus::core::ElementId) {
        self.texts.push(value.to_owned());
    }
    fn load_template(&mut self, _: dioxus::core::Template, _: usize, _: dioxus::core::ElementId) {}
    fn replace_node_with(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn replace_placeholder_with_nodes(&mut self, _: &'static [u8], _: usize) {}
    fn insert_nodes_after(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn insert_nodes_before(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn set_attribute(
        &mut self,
        _: &'static str,
        _: Option<&'static str>,
        _: &dioxus::core::AttributeValue,
        _: dioxus::core::ElementId,
    ) {
    }
    fn set_node_text(&mut self, value: &str, _: dioxus::core::ElementId) {
        self.texts.push(value.to_owned());
    }
    fn create_event_listener(&mut self, name: &'static str, id: dioxus::core::ElementId) {
        if name == "click" {
            self.clicks.push(id);
        }
    }
    fn remove_event_listener(&mut self, _: &'static str, _: dioxus::core::ElementId) {}
    fn remove_node(&mut self, _: dioxus::core::ElementId) {}
    fn push_root(&mut self, _: dioxus::core::ElementId) {}
}

/// Renders whatever work is due, a few rounds, into a fresh record.
async fn render(dom: &mut VirtualDom) -> Seen {
    let mut seen = Seen::default();
    for _ in 0..6 {
        tokio::select! {
            () = dom.wait_for_work() => {}
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        dom.render_immediate(&mut seen);
    }
    seen
}

/// The TLS tricks row of the detail for a connected server, over the page's actions.
fn tricks_root() -> Element {
    use super::actions::Actions;
    use super::state::Store;

    let api = use_context::<Rc<FakeApi>>();
    let toasts = crate::widgets::Toasts::use_provider();
    let scope = dioxus::core::current_scope_id();
    let store = use_hook(|| Store::new(scope, ServersView::default(), Vec::new()));
    use_context_provider(|| Actions {
        store,
        api: api.clone(),
        toasts,
    });
    rsx! {
        super::detail::TricksRow { id: "srv".to_owned(), connected: true }
    }
}

/// Item 18, the editor in a window: with the app's answer for a provider key under stealth the
/// row offers the default line «as in settings: strong», the presets and the provider's own
/// option; a pick shows the reconnecting note while it saves, a failed save says so, and a
/// saved pick shows what the backend reads back.
#[tokio::test]
async fn tricks_row_renders_the_apps_answer() {
    crate::lang::init_locales(&[]);
    dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
    let api = fake();
    let provider = TricksChoice::Custom {
        record: false,
        split: TricksSplit {
            len: (40, 60),
            interval_ms: (30, 50),
        },
    };
    api.tricks.replace(Some(TricksView {
        choice: provider,
        default_strong: true,
        provider: Some(provider),
    }));
    let mut dom = VirtualDom::new(tricks_root).with_root_context(api.clone());
    dom.rebuild_in_place();
    let text =
        |dom: &VirtualDom, key: &str| dom.in_runtime(|| crate::lang::translate_now(key, &[]));
    let key = |name: &str| format!("ui.servers.detail.tricks.{name}");
    let first = render(&mut dom).await;
    assert!(first.shows(&text(&dom, &key("label"))), "{:?}", first.texts);
    assert!(
        first.shows(&text(&dom, &key("custom"))),
        "{:?}",
        first.texts
    );
    let trigger = first.clicks[0];

    // The choices, in order: the default line under stealth, off, soft, strong, the provider's.
    click(&dom, trigger);
    let open = render(&mut dom).await;
    for name in ["defaultStrong", "off", "soft", "strong", "custom"] {
        assert!(
            open.shows(&text(&dom, &key(name))),
            "{name}: {:?}",
            open.texts
        );
    }
    assert!(!open.shows(&text(&dom, &key("defaultOff"))));
    assert_eq!(open.clicks.len(), 5, "one click per option");

    // «Сильно» while the save is held: the reconnecting note; then the save fails.
    let (tx, rx) = oneshot::channel();
    api.tricks_saves.borrow_mut().push_back(rx);
    click(&dom, open.clicks[3]);
    let saving = render(&mut dom).await;
    let reconnecting = text(&dom, "ui.servers.detail.reconnecting");
    assert!(saving.shows(&reconnecting), "{:?}", saving.texts);
    tx.send(Err(AppError::new(ErrorKind::Network)))
        .expect("held save");
    let failed = render(&mut dom).await;
    let save_failed = text(&dom, "ui.servers.detail.saveFailed");
    assert!(failed.shows(&save_failed), "{:?}", failed.texts);
    assert_eq!(api.tricks.borrow().map(|v| v.choice), Some(provider));

    // «Выкл.» saves; the row shows what the backend reads back.
    let (tx, rx) = oneshot::channel();
    api.tricks_saves.borrow_mut().push_back(rx);
    tx.send(Ok(())).expect("save");
    click(&dom, trigger);
    let open = render(&mut dom).await;
    click(&dom, open.clicks[1]);
    let saved = render(&mut dom).await;
    assert!(saved.shows(&text(&dom, &key("off"))), "{:?}", saved.texts);
    assert!(!saved.shows(&save_failed));
    assert_eq!(
        api.tricks.borrow().map(|v| v.choice),
        Some(TricksChoice::Off)
    );
}

/// Lab F-12 (p-live2): the header's ping and check buttons say different things in both
/// languages (both read «Проверить все» before).
#[test]
fn the_header_buttons_say_what_they_do() {
    use crate::test_locales::text;
    use vpnte_base::i18n::Lang;
    let page = include_str!("page.rs");
    for key in ["ui.servers.pingAllOpen", "ui.servers.checkAll.open"] {
        assert!(page.contains(key), "{key}");
    }
    for lang in [Lang::Ru, Lang::En] {
        let ping = text(lang, "ui.servers.pingAllOpen").unwrap();
        let check = text(lang, "ui.servers.checkAll.open").unwrap();
        assert_ne!(ping, check, "{lang:?}");
    }
    assert_eq!(
        text(Lang::Ru, "ui.servers.pingAllOpen").as_deref(),
        Some("Пинг всех")
    );
}
