//! The Settings page and the first-run wizard over the backend (work package `app-settings`):
//! [`SettingsApi`] and [`WizardApi`], plus [`contexts`], which also hands out the Logs page's
//! [`LogsApi`](vpnte_ui::logs::LogsApi) from `crate::api_logs`.
//!
//! The page renders pushed snapshots only: one task re-projects every section whenever a
//! store or the tunnel changes (`pump`). Actions run as backend tasks, so a page that unmounts
//! mid-call never leaves a half-done change behind. Privileged features exist only when the
//! process is elevated (NOADMIN §0): browser hardening answers `Permission` otherwise. Rotation,
//! adaptive bypass, location privacy and browser hardening act through the automation (`auto`);
//! diagnostics shares the Maintenance exporter. Config v2 uses these same stores via
//! a checked transaction. Deep packet capture remains unavailable in this build.
mod actions;
mod auto;
mod bypass;
mod launch;
mod project;
mod pump;
mod rules;
mod save;
mod service;
mod transfer;
mod wizard;

pub(crate) use pump::tunnel_note;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use std::any::Any;
use std::rc::Rc;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use vpnte_base::Msg;
use vpnte_ui::helper::{Capability, HelperApi};
use vpnte_ui::logs::LogsApi;
use vpnte_ui::settings::{
    DnsView, DomainsView, KillSwitchView, NotificationsView, OsNotifications, RotationView,
    SettingsApi, SettingsState,
};
use vpnte_ui::wizard::{WizardApi, WizardState};
use vpnte_winnet::autostart::{AutostartOs, RunValue};

use crate::api_helper::HelperService;
use crate::api_maintenance::MaintenanceService;
use crate::services::Backend;
use crate::svc_auto::Automation;
pub use wizard::WizardService;

/// The UI contexts of this package for `vpnte_ui::launch`: `Rc<dyn SettingsApi>`,
/// `Rc<dyn WizardApi>`, `Rc<dyn LogsApi>` and the capability view `Rc<dyn HelperApi>`. Call it
/// inside the tokio runtime (the projection tasks start here, stopped by `backend.shutdown`)
/// after `backend.tunnel` was set.
pub fn contexts(
    backend: &Arc<Backend>,
    automation: &Arc<Automation>,
    maintenance: MaintenanceService,
) -> Vec<Box<dyn Any>> {
    // Here, not in `Shared::start`: page tests must not change the process-wide list.
    bypass::spawn(backend);
    // Never fails on Windows in practice; an unknown path makes the autostart read-back fail
    // honestly instead of writing a broken value silently.
    let exe = std::env::current_exe().unwrap_or_else(|err| {
        tracing::warn!(%err, "own executable path unknown");
        std::path::PathBuf::new()
    });
    let autostart = Arc::new(RunValue { exe });
    let shared = Shared::start(
        backend.clone(),
        autostart,
        Some(automation.clone()),
        Some(maintenance),
    );
    let helper = HelperService::start(backend.clone());
    tokio::spawn(follow_helper(shared.clone(), helper.subscribe()));
    let settings: Rc<dyn SettingsApi> = Rc::new(SettingsService(shared.clone()));
    let wizard: Rc<dyn WizardApi> = Rc::new(WizardService(shared));
    let logs: Rc<dyn LogsApi> = Rc::new(crate::api_logs::LogsService::start(backend.clone()));
    let helper: Rc<dyn HelperApi> = Rc::new(helper);
    vec![
        Box::new(settings),
        Box::new(wizard),
        Box::new(logs),
        Box::new(helper),
    ]
}

/// The service installed from any page: the kill-switch section offers «Всегда» from now on
/// (the projection re-reads it) until `backend.shutdown`.
async fn follow_helper(shared: Arc<Shared>, mut helper: watch::Receiver<Capability>) {
    let shutdown = shared.backend.shutdown.clone();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            changed = helper.changed() => match changed {
                Ok(()) => shared.dirty.notify_one(),
                Err(_) => return,
            },
        }
    }
}

/// The Windows `Run` value as the autostart toggle drives it (a fake in tests).
pub(crate) type Autostart = Arc<dyn AutostartOs + Send + Sync>;

/// [`SettingsApi`] over the backend.
pub struct SettingsService(Arc<Shared>);

/// State shared by both APIs, their actions and the projection task.
pub(crate) struct Shared {
    pub backend: Arc<Backend>,
    pub autostart: Autostart,
    /// Rotation, adaptive bypass, location privacy, browser hardening (`None` in page tests).
    pub automation: Option<Arc<Automation>>,
    pub maintenance: Option<MaintenanceService>,
    transfer: std::sync::OnceLock<Arc<transfer::Service>>,
    pub state: watch::Sender<SettingsState>,
    pub kill: watch::Sender<KillSwitchView>,
    pub rotation: watch::Sender<RotationView>,
    pub dns: watch::Sender<DnsView>,
    pub domains: watch::Sender<DomainsView>,
    pub notifications: watch::Sender<NotificationsView>,
    pub wizard: watch::Sender<WizardState>,
    /// Facts no store holds: read from Windows or produced by an action of this package.
    pub local: Mutex<Local>,
    /// Wakes the projection task for a change without a store event (`local`).
    pub dirty: Notify,
    /// Serialises the settings writes of `save`, the wizard and the instant preferences, so
    /// the `old` handed to `apply_settings_change` is the value the write replaced.
    pub writes: tokio::sync::Mutex<()>,
}

/// See [`Shared::local`].
#[derive(Default)]
pub(crate) struct Local {
    /// Autostart as Windows reported it last (`None`: not read yet or unreadable).
    pub autostart: Option<bool>,
    pub os_notifications: OsNotifications,
    /// A forced Smart RU refresh of this page is running.
    pub rule_sets_refreshing: bool,
    /// Why the last refresh started here did not complete.
    pub rule_sets_error: Option<Msg>,
    /// The domain list picked for import, waiting for the user's action choice.
    pub domain_list: Option<rules::PickedList>,
    /// The browsers as the last status read or action reported (`None`: not read yet).
    pub browser: Option<vpnte_ui::settings::BrowserView>,
}

impl Shared {
    /// Publishes the first snapshots and starts the projection task.
    pub fn start(
        backend: Arc<Backend>,
        autostart: Autostart,
        automation: Option<Arc<Automation>>,
        maintenance: Option<MaintenanceService>,
    ) -> Arc<Self> {
        let shared = Arc::new(Self {
            backend,
            autostart,
            automation,
            maintenance,
            transfer: std::sync::OnceLock::new(),
            state: watch::Sender::new(SettingsState::default()),
            kill: watch::Sender::new(KillSwitchView::default()),
            rotation: watch::Sender::new(RotationView::default()),
            dns: watch::Sender::new(DnsView::default()),
            domains: watch::Sender::new(DomainsView::default()),
            notifications: watch::Sender::new(NotificationsView::default()),
            wizard: watch::Sender::new(WizardState::default()),
            local: Mutex::new(Local::default()),
            dirty: Notify::new(),
            writes: tokio::sync::Mutex::new(()),
        });
        if let Some(automation) = shared.automation.as_deref() {
            let _ = shared.transfer.set(transfer::Service::native(automation));
        }
        pump::spawn(&shared);
        shared
    }

    /// Records a change of `local` and wakes the projection.
    pub fn touch(&self, f: impl FnOnce(&mut Local)) {
        f(&mut self.local.lock());
        self.dirty.notify_one();
    }
}
