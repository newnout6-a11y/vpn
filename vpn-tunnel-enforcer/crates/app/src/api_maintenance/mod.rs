//! The Maintenance page («Починка», advanced mode) over the backend (work package
//! `app-maintenance`): [`MaintenanceApi`] and [`MaintenanceService::start`].
//!
//! The page renders one pushed snapshot (`project`): tunnel phase, capture, the last caught
//! error and the old version's leftovers are re-projected by a task; protection, repair and
//! export progress are published by the actions that produce them. Privileged operations run
//! through the helper service or in an elevated process (NOADMIN §0); where neither is there
//! the page says so up front (p-noadmin-ui: the capability view, `api_helper`), the protection
//! read-back is `ProxyOnly` and a repair step is `blocked` with a calm reason, never reported as
//! done. Every mutation is refused while the tunnel connects, switches or disconnects;
//! state-changing work runs as a backend task, so leaving the page never stops it half-way.
mod export;
mod extras;
mod legacy;
mod network;
mod observation;
mod project;
mod protection;
mod repair;
mod report;
mod selftest;
mod smart_ru;

#[cfg(test)]
mod tests;

use std::any::Any;
use std::rc::Rc;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use vpnte_automation::adaptive::reaction::Verdicts;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_ui::maintenance::{
    CaptureView, ExportDone, LeakTestView, MaintenanceApi, MaintenanceState, NetCheckView,
    ProtectionView, RepairView, RouteTestView, SecretsImport, SystemReport,
};

use crate::services::Backend;
use crate::svc_tunnel::Built;
use crate::svc_tunnel::scope::RunScope;
pub(crate) use export::ExportSources;
pub(crate) use network::network_key_now;
pub(crate) use observation::observe_session;
pub(crate) use repair::{RepairHost, WindowsHost};
pub(crate) use selftest::other_vpn;

/// The UI context of this package for `vpnte_ui::launch`: `Rc<dyn MaintenanceApi>`. Call it
/// inside the tokio runtime after `backend.tunnel` was set (the projection task starts here
/// and stops with `backend.shutdown`).
impl MaintenanceService {
    pub fn start(backend: &Arc<Backend>, built: &Built) -> Self {
        let sources = ExportSources {
            feed: built.feed.clone(),
            journal: built.journal.clone(),
        };
        let verdicts = Some(built.automation.reactions.verdicts());
        let shared = Shared::start(
            backend.clone(),
            Arc::new(WindowsHost),
            Some(sources),
            verdicts,
            built.run_scope.clone(),
        );
        network::spawn(&shared);
        Self(shared)
    }

    /// Reuse this same service for both pages, including the claim on a
    /// diagnostics export from the instant either Save dialog opens.
    pub fn context(&self) -> Box<dyn Any> {
        let api: Rc<dyn MaintenanceApi> = Rc::new(self.clone());
        Box::new(api)
    }
}

/// [`MaintenanceApi`] over the backend.
#[derive(Clone)]
pub struct MaintenanceService(Arc<Shared>);

/// State shared by the actions and the projection task.
pub(crate) struct Shared {
    pub backend: Arc<Backend>,
    pub state: watch::Sender<MaintenanceState>,
    /// What the repair does to the machine (Windows; fakes in tests).
    pub host: Arc<dyn RepairHost>,
    /// The last system report as JSON, for the diagnostics export.
    pub last_report: Mutex<Option<serde_json::Value>>,
    /// The tunnel side's part of the diagnostics export (`None` in page tests).
    pub sources: Option<ExportSources>,
    /// Wakes the projection for a change no store event announces (an action of this page).
    pub dirty: Notify,
    /// The reactions' network memory the network check teaches (`None` in page tests).
    pub verdicts: Option<Arc<Verdicts>>,
    /// The current physical network: a change drops the network check in flight.
    pub epoch: network::NetEpoch,
    /// Held by the one diagnostics export, from the first click through the Save dialog.
    pub export_claim: std::sync::atomic::AtomicBool,
    /// The app scope the running session started with (the leak self-test's label).
    pub run_scope: RunScope,
}

impl Shared {
    /// Publishes the first snapshot and starts the projection task.
    pub fn start(
        backend: Arc<Backend>,
        host: Arc<dyn RepairHost>,
        sources: Option<ExportSources>,
        verdicts: Option<Arc<Verdicts>>,
        run_scope: RunScope,
    ) -> Arc<Self> {
        let shared = Arc::new(Self {
            backend,
            state: watch::Sender::new(MaintenanceState::default()),
            host,
            last_report: Mutex::new(None),
            sources,
            dirty: Notify::new(),
            verdicts,
            epoch: network::NetEpoch::default(),
            export_claim: std::sync::atomic::AtomicBool::new(false),
            run_scope,
        });
        project::spawn(&shared);
        shared
    }

    /// Asks the projection to re-read what an action may have changed.
    pub fn touch(&self) {
        self.dirty.notify_one();
    }
}

/// A refusal of this page: `Conflict` with its own sentence (shown as a warning).
pub(crate) fn refused(key: &'static str) -> AppError {
    AppError::msg(ErrorKind::Conflict, Msg::new(key))
}

#[async_trait(?Send)]
impl MaintenanceApi for MaintenanceService {
    fn state(&self) -> watch::Receiver<MaintenanceState> {
        self.0.state.subscribe()
    }

    async fn system_report(&self, cancel: CancellationToken) -> AppResult<SystemReport> {
        report::run(&self.0, cancel).await
    }

    async fn verify_protection(&self) -> AppResult<ProtectionView> {
        protection::verify(&self.0).await
    }

    async fn repair(&self) -> AppResult<RepairView> {
        repair::run(self.0.clone()).await
    }

    async fn leak_self_test(&self, cancel: CancellationToken) -> AppResult<LeakTestView> {
        selftest::leak(&self.0, cancel).await
    }

    async fn routing_self_test(&self, cancel: CancellationToken) -> AppResult<RouteTestView> {
        selftest::route(&self.0, cancel).await
    }

    async fn check_network(&self, cancel: CancellationToken) -> AppResult<NetCheckView> {
        network::check(&self.0, cancel).await
    }

    async fn export_diagnostics(&self, cancel: CancellationToken) -> AppResult<Option<ExportDone>> {
        export::run(self.0.clone(), cancel).await
    }

    async fn restart_capture(&self) -> AppResult<CaptureView> {
        project::settled(&self.0)?;
        Err(project::capture_refusal())
    }

    async fn open_snapshots_folder(&self) -> AppResult<()> {
        legacy::open_snapshots(&self.0).await
    }

    async fn delete_legacy_data(&self) -> AppResult<()> {
        legacy::delete(self.0.clone()).await
    }

    async fn retry_secrets_import(&self) -> AppResult<SecretsImport> {
        project::settled(&self.0)?;
        // The one-time import keeps no re-import primitive: never pretend keys were restored.
        Err(refused("app.maintenance.legacy.retryUnavailable"))
    }

    async fn set_aside_corrupt(&self, id: String) -> AppResult<()> {
        legacy::set_aside(self.0.clone(), id).await
    }
}
