//! Rust v2 file workflow. The UI can name an opaque, single-use preview only.
//! Export and pick use native dialogs. Only the short, final publication owns
//! the settings and tunnel lanes; no GUI callback holds a document writer.
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};
use vpnte_automation::rotation::RotationConfig;
use vpnte_automation::scheduler::Schedules;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::store::Store;
use vpnte_core::transfer::{SelectedFile, encode};
use vpnte_ui::settings::{ConfigSection, ExportMode, ImportMode, ImportPreview};

use super::Shared;
use crate::services::Backend;
use crate::support::{blocking, detached, unavailable};
use dialogs::{Dialogs, Native};
use plan::{Docs, Plan};

mod dialogs;
mod plan;
mod policy;
mod prefs;
#[cfg(test)]
mod tests;

const TTL: Duration = Duration::from_secs(600);
struct Pending {
    id: u64,
    file: SelectedFile,
    before: Docs,
    expires: Instant,
    _cancel_expiry: DropGuard,
}
pub(super) struct Service {
    schedules: Arc<Store<Schedules>>,
    rotation: Arc<Store<RotationConfig>>,
    dialogs: Arc<dyn Dialogs>,
    // The gate also owns the monotonically increasing preview id.
    gate: Arc<AsyncMutex<u64>>,
    slot: Mutex<Option<Pending>>,
}

fn stale() -> AppError {
    AppError::conflict(Msg::new("core.transfer.stale"))
}
fn live(b: &Backend) -> AppResult<()> {
    if b.shutdown.is_cancelled() {
        Err(AppError::cancelled())
    } else {
        Ok(())
    }
}
impl Service {
    pub(super) fn native(automation: &crate::svc_auto::Automation) -> Arc<Self> {
        Self::new(
            automation.schedules.clone(),
            automation.rotation_doc.clone(),
            Arc::new(Native),
        )
    }
    fn new(
        schedules: Arc<Store<Schedules>>,
        rotation: Arc<Store<RotationConfig>>,
        dialogs: Arc<dyn Dialogs>,
    ) -> Arc<Self> {
        Arc::new(Self {
            schedules,
            rotation,
            dialogs,
            gate: Arc::new(AsyncMutex::new(0)),
            slot: Mutex::new(None),
        })
    }
    pub(super) fn get(shared: &Shared) -> AppResult<Arc<Self>> {
        shared
            .transfer
            .get()
            .cloned()
            .ok_or_else(|| unavailable("app.settings.transferUnavailable"))
    }
    fn begin(&self, b: &Backend) -> AppResult<OwnedMutexGuard<u64>> {
        live(b)?;
        self.gate
            .clone()
            .try_lock_owned()
            .map_err(|_| AppError::conflict(Msg::new("app.settings.transfer.busy")))
    }
    pub(super) fn discard(&self, id: u64) {
        self.slot.lock().take_if(|item| item.id == id);
    }
    pub(super) async fn export(
        self: Arc<Self>,
        b: Arc<Backend>,
        mode: ExportMode,
    ) -> AppResult<()> {
        let gate = self.begin(&b)?;
        let lang = b.lang();
        let full = mode == ExportMode::WithSecrets;
        if full
            && !self
                .dialogs
                .confirm(Msg::new("app.settings.transfer.secrets"), lang)
                .await?
        {
            return Err(AppError::cancelled());
        }
        live(&b)?;
        let path = self
            .dialogs
            .save(lang)
            .await?
            .ok_or_else(AppError::cancelled)?;
        blocking(move || {
            let _guard = gate;
            live(&b)?;
            let bytes = encode(&Docs::read(&b, &self).export(&b, &self, full)?)?;
            live(&b)?;
            self.dialogs
                .write(&path, bytes.as_slice(), full, &b.shutdown)
        })
        .await
    }

    pub(super) async fn pick(self: Arc<Self>, b: Arc<Backend>) -> AppResult<Option<ImportPreview>> {
        let mut serial = self.begin(&b)?;
        let Some(path) = self.dialogs.open(b.lang()).await? else {
            return Ok(None);
        };
        let name = path
            .file_name()
            .ok_or_else(stale)?
            .to_string_lossy()
            .chars()
            .filter(|c| policy::clean(*c))
            .collect();
        let id = serial.checked_add(1).ok_or_else(stale)?;
        *serial = id;
        let worker = b.clone();
        let svc = self.clone();
        let (preview, file, before) = blocking(move || {
            let file = SelectedFile::open(&path, || worker.shutdown.is_cancelled())?;
            let root = file.parse()?;
            let before = Docs::read(&worker, &svc);
            let preview = before.preview(id, name, &root)?;
            Ok((preview, file, before))
        })
        .await?;
        live(&b)?;
        let expires = Instant::now() + TTL;
        let cancel = CancellationToken::new();
        let weak = Arc::downgrade(&self);
        let shutdown = b.shutdown.clone();
        *self.slot.lock() = Some(Pending {
            id,
            file,
            before,
            expires,
            _cancel_expiry: cancel.clone().drop_guard(),
        });
        tokio::spawn(async move {
            tokio::select! {
                ()=cancel.cancelled()=>return,
                ()=tokio::time::sleep_until(expires)=>(),
                ()=shutdown.cancelled()=>(),
            }
            if let Some(service) = weak.upgrade() {
                service.discard(id);
            }
        });
        Ok(Some(preview))
    }

    pub(super) async fn apply(
        self: Arc<Self>,
        shared: Arc<Shared>,
        id: u64,
        sections: Vec<ConfigSection>,
        mode: ImportMode,
    ) -> AppResult<()> {
        let item = self
            .slot
            .lock()
            .take_if(|item| item.id == id)
            .ok_or_else(stale)?;
        if Instant::now() >= item.expires {
            return Err(stale());
        }
        let gate = self.begin(&shared.backend)?;
        let plan =
            blocking(move || Plan::build(item.before, &item.file.parse()?, &sections, mode, false))
                .await?;
        if plan.nothing_applied() {
            return Err(AppError::validation(
                Msg::new("app.settings.transfer.noChanges").arg("skipped", plan.skipped),
            ));
        }
        let lang = shared.backend.lang();
        live(&shared.backend)?;
        if plan.skipped > 0
            && !self
                .dialogs
                .confirm(
                    Msg::new("app.settings.transfer.partial").arg("skipped", plan.skipped),
                    lang,
                )
                .await?
        {
            return Err(AppError::cancelled());
        }
        live(&shared.backend)?;
        if plan.changes_network
            && !self
                .dialogs
                .confirm(Msg::new("app.settings.transfer.network"), lang)
                .await?
        {
            return Err(AppError::cancelled());
        }
        live(&shared.backend)?;
        policy::consent(
            &*self.dialogs,
            lang,
            &plan.before.protection.settings,
            &plan.after.protection.settings,
        )
        .await?;
        let svc = self.clone();
        let worker = shared.clone();
        let refresh = plan.refresh_preferences();
        detached(async move {
            let _gate = gate;
            let _writes = worker.writes.lock().await;
            let b = worker.backend.clone();
            live(&b)?;
            if !plan.changes_network {
                return blocking(move || publish(&plan, &b, &svc)).await;
            }
            let old = plan.before.protection.settings.clone();
            let next = plan.after.protection.settings.clone();
            let (previous, desired) = (old.level, next.level);
            let backend = b.clone();
            let check = svc.clone();
            let plan = blocking(move || {
                live(&backend)?;
                policy::verify_targets(
                    &plan.before.protection.settings,
                    &plan.after.protection.settings,
                )?;
                // Reject an already stale or unwritable plan before applying
                // any filters. Recheck in the callback to close the race.
                plan.stage(&backend, &check)?.preflight()?;
                Ok(plan)
            })
            .await?;
            live(&b)?;
            let target = b.clone();
            b.tunnel()?
                .apply_config_transfer(
                    old,
                    next,
                    Box::new(move |effective| {
                        if effective != &plan.after.protection.settings {
                            return Err(stale());
                        }
                        publish(&plan, &target, &svc)
                    }),
                )
                .await?;
            if previous != desired {
                crate::svc_journal::kill_switch_level(&b.dirs.root, desired);
            }
            Ok(())
        })
        .await?;
        shared.dirty.notify_one();
        if refresh {
            self.dialogs.refresh(&shared.backend);
        }
        Ok(())
    }
}

fn publish(plan: &Plan, b: &Backend, svc: &Service) -> AppResult<()> {
    live(b)?;
    let batch = plan.stage(b, svc)?;
    live(b)?;
    batch.commit()
}
