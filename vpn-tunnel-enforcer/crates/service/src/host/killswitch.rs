//! The kill switch as the host uses it: a seam over winnet's WFP `Protection` (blocking BFE work
//! on the blocking pool) so the pipe logic is testable without WFP. The settings are persisted in
//! the service's data folder: `strict` must hold from the next boot on, before any app runs.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::broadcast;
use vpnte_base::types::{KillSwitchLevel, Notice};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_winnet::wfp::{Protection, ProtectionSettings, RemoveReport};

use crate::proto::ProtectionWire;

/// The complete committed policy and the provenance needed by the active host.
pub struct SavedPolicy {
    pub settings: ProtectionSettings,
    pub recovered: bool,
}

pub fn encode_recovered_policy(level: KillSwitchLevel) -> serde_json::Result<Vec<u8>> {
    let settings = ProtectionSettings {
        level,
        ..Default::default()
    };
    let mut value = serde_json::to_value(settings)?;
    value["recoveredByAdministrator"] = true.into();
    serde_json::to_vec(&value)
}

pub fn decode_policy(bytes: &[u8]) -> Option<SavedPolicy> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Header {
        level: KillSwitchLevel,
        #[serde(default)]
        recovered_by_administrator: bool,
    }
    let header: Header = serde_json::from_slice(bytes).ok()?;
    let settings: ProtectionSettings = serde_json::from_slice(bytes).ok()?;
    (settings.level == header.level).then_some(SavedPolicy {
        settings,
        recovered: header.recovered_by_administrator,
    })
}

pub(super) fn recovered_policy_conflict() -> AppError {
    AppError::msg(
        ErrorKind::Conflict,
        Msg::new("winnet.wfp.error.levelUnconfirmed"),
    )
}

/// What the host needs from the kill switch.
#[async_trait]
pub trait KillSwitch: Send + Sync {
    /// Applies validated settings (toggles, exceptions, level) and persists them.
    async fn apply(&self, settings: ProtectionSettings) -> AppResult<()>;
    /// A machine policy established by an administrator after recovery.
    fn recovered_settings(&self) -> Option<&ProtectionSettings> {
        None
    }
    /// The stored level.
    fn level(&self) -> KillSwitchLevel;
    /// The level the filters enforce: a stored `strict` works as `standard` until "Always" can
    /// be kept safe (`Protection::set_always_available`).
    fn level_in_force(&self) -> KillSwitchLevel;
    /// Fresh status.
    async fn status(&self) -> ProtectionWire;
    /// Notices (traffic blocked, exception skipped, protection unverified).
    fn notices(&self) -> broadcast::Receiver<Notice>;
    /// Removes every object of our provider (refused while a session runs).
    async fn cleanup(&self) -> AppResult<RemoveReport>;
    /// The last user leaves: the level goes to off (saved, so a later start-up removes leftovers
    /// instead of applying them again), then every WFP object of ours goes. An error keeps the
    /// service and its user (review 4555679938).
    async fn remove_all(&self) -> AppResult<()>;
}

/// The real kill switch.
pub struct WfpKillSwitch {
    protection: Arc<Protection>,
    store: PathBuf,
    recovered: Option<ProtectionSettings>,
}

impl WfpKillSwitch {
    /// Wraps a started `protection`; settings changes are saved to `store`.
    pub fn new(protection: Arc<Protection>, store: PathBuf) -> Self {
        Self {
            protection,
            store,
            recovered: None,
        }
    }

    /// Called at the boot handoff with settings from the same committed snapshot.
    pub fn with_recovered_settings(mut self, settings: Option<ProtectionSettings>) -> Self {
        self.recovered = settings;
        self
    }
}

/// Written through a sibling file that reaches the disk first (one writer at a time: every
/// caller runs under the host's state lock).
fn save_settings(store: &Path, settings: &ProtectionSettings) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(settings).map_err(AppError::internal)?;
    crate::paths::write_synced(store, &bytes).map_err(AppError::internal)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> AppResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(AppError::internal)
}

#[async_trait]
impl KillSwitch for WfpKillSwitch {
    async fn apply(&self, settings: ProtectionSettings) -> AppResult<()> {
        if let Some(recovered) = self.recovered_settings() {
            return if recovered == &settings {
                Ok(())
            } else {
                Err(recovered_policy_conflict())
            };
        }
        let (protection, store) = (self.protection.clone(), self.store.clone());
        blocking(move || {
            let persist = |s: &ProtectionSettings| save_settings(&store, s);
            protection.update_settings(settings.toggles())?;
            protection.set_exceptions(settings.exceptions, &persist)?;
            protection.set_level(settings.level, &persist)?;
            save_settings(&store, &protection.settings())
        })
        .await?
    }

    fn recovered_settings(&self) -> Option<&ProtectionSettings> {
        self.recovered.as_ref()
    }

    fn level(&self) -> KillSwitchLevel {
        self.protection.settings().level
    }

    fn level_in_force(&self) -> KillSwitchLevel {
        self.protection.level_in_force()
    }

    async fn status(&self) -> ProtectionWire {
        let protection = self.protection.clone();
        match blocking(move || ProtectionWire::from(&protection.status())).await {
            Ok(status) => status,
            Err(_) => ProtectionWire::unknown(self.level()),
        }
    }

    fn notices(&self) -> broadcast::Receiver<Notice> {
        self.protection.notices()
    }

    async fn cleanup(&self) -> AppResult<RemoveReport> {
        if self.recovered_settings().is_some() {
            return Err(recovered_policy_conflict());
        }
        let (protection, store) = (self.protection.clone(), self.store.clone());
        blocking(move || {
            let persist = |s: &ProtectionSettings| save_settings(&store, s);
            protection.reset(&persist).map_err(AppError::from)
        })
        .await?
    }

    async fn remove_all(&self) -> AppResult<()> {
        if self.recovered_settings().is_some() {
            return Err(recovered_policy_conflict());
        }
        let (protection, store) = (self.protection.clone(), self.store.clone());
        blocking(move || {
            let persist = |s: &ProtectionSettings| save_settings(&store, s);
            protection.set_level(KillSwitchLevel::Off, &persist)?;
            vpnte_winnet::wfp::remove_all()
                .map(drop)
                .map_err(AppError::from)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovered_provenance_round_trips_without_reclassifying_legacy_documents() {
        for level in [
            KillSwitchLevel::Off,
            KillSwitchLevel::Standard,
            KillSwitchLevel::Strict,
        ] {
            let bytes = encode_recovered_policy(level).unwrap();
            let saved = decode_policy(&bytes).unwrap();
            assert!(saved.recovered);
            assert_eq!(saved.settings.level, level);
            assert_eq!(
                serde_json::from_slice::<ProtectionSettings>(&bytes).unwrap(),
                saved.settings
            );
            let old = serde_json::to_vec(&saved.settings).unwrap();
            assert!(!decode_policy(&old).unwrap().recovered);
        }
        for invalid in [
            br#"{}"#.as_slice(),
            br#"{"recoveredByAdministrator":true}"#,
            br#"{"level":"strict","recoveredByAdministrator":null}"#,
            br#"{"level":"strict","recoveredByAdministrator":"true"}"#,
            br#"{"level":"strict","recoveredByAdministrator":true,"recoveredByAdministrator":false}"#,
        ] {
            assert!(decode_policy(invalid).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn a_saved_explicit_choice_round_trips_without_a_fallback() {
        let dir = std::env::temp_dir().join(format!("vpnte-canonical-save-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let p = dir.join("protection.json");
        let wanted = ProtectionSettings {
            level: KillSwitchLevel::Standard,
            allow_lan: false,
            ..Default::default()
        };
        save_settings(&p, &wanted).unwrap();
        let reread: ProtectionSettings =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(reread, wanted);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
