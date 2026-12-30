//! The kill switch as the host uses it: a seam over winnet's WFP `Protection` (blocking BFE work
//! on the blocking pool) so the pipe logic is testable without WFP. The settings are persisted in
//! the service's data folder: `strict` must hold from the next boot on, before any app runs.
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::broadcast;
use vpnte_base::types::{KillSwitchLevel, Notice};
use vpnte_base::{AppError, AppResult};
use vpnte_winnet::wfp::{FilterCleanup, Protection, ProtectionSettings, RemoveReport};

use crate::proto::ProtectionWire;

/// What the host needs from the kill switch.
#[async_trait]
pub trait KillSwitch: Send + Sync {
    /// Applies validated settings (toggles, exceptions, level) and persists them.
    async fn apply(&self, settings: ProtectionSettings) -> AppResult<()>;
    /// The stored level.
    fn level(&self) -> KillSwitchLevel;
    /// The level the filters enforce: a stored `strict` works as `standard` until "Always" can
    /// be kept safe (`Protection::set_always_available`).
    fn level_in_force(&self) -> KillSwitchLevel;
    /// Fresh status.
    async fn status(&self) -> ProtectionWire;
    /// Notices (traffic blocked, exception skipped, protection unverified).
    fn notices(&self) -> broadcast::Receiver<Notice>;
    /// Explicit reset or narrowly scoped idle repair. Both refuse a live session.
    async fn cleanup(&self, mode: FilterCleanup) -> AppResult<RemoveReport>;
    /// The last user leaves: the level goes to off (saved, so a later start-up removes leftovers
    /// instead of applying them again), then every WFP object of ours goes. An error keeps the
    /// service and its user (review 4555679938).
    async fn remove_all(&self) -> AppResult<()>;
}

/// The real kill switch.
pub struct WfpKillSwitch {
    protection: Arc<Protection>,
    store: PathBuf,
}

impl WfpKillSwitch {
    /// Wraps a started `protection`; settings changes are saved to `store`.
    pub fn new(protection: Arc<Protection>, store: PathBuf) -> Self {
        Self { protection, store }
    }
}

/// The persisted settings: `Default` (kill switch off) when there are none. A file that exists
/// but cannot be read whole (a power loss mid-write, damage) fails closed: level `strict`, so the
/// start-up never lifts a block because of it (review service-a9).
pub fn load_settings(store: &Path) -> ProtectionSettings {
    load_with_retry(store, || read_policy(store), std::thread::sleep)
}

// The request is at most one frame. Leave ample room for the pretty-printed
// store, and reject an oversized file rather than trusting a clipped prefix.
const POLICY_LIMIT: usize = 4 * crate::proto::frame::MAX_FRAME;

fn read_policy(store: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    vpnte_core::paths::open_plain_input(store)?
        .take(POLICY_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > POLICY_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

// Startup runs before any filters are changed. Do not replace a known setting
// because an updater still has a short-lived sharing or byte-range lock.
// Never downgrade a previously locked, now missing file to the fresh-install case.
fn load_with_retry(
    store: &Path,
    mut read: impl FnMut() -> io::Result<Vec<u8>>,
    mut pause: impl FnMut(Duration),
) -> ProtectionSettings {
    let mut delays = [25, 75].into_iter();
    let mut retrying = false;
    loop {
        match read() {
            Ok(bytes) => {
                return serde_json::from_slice(&bytes).unwrap_or_else(|e| unreadable(store, &e));
            }
            Err(e) if !retrying && e.kind() == io::ErrorKind::NotFound => {
                return ProtectionSettings::default();
            }
            // Win32 ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION. Do not
            // retry malformed data or actual access denials.
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) => {
                let Some(ms) = delays.next() else {
                    return unreadable(store, &e);
                };
                retrying = true;
                pause(Duration::from_millis(ms));
            }
            Err(e) => return unreadable(store, &e),
        }
    }
}

fn unreadable(store: &Path, error: &dyn std::fmt::Display) -> ProtectionSettings {
    tracing::error!(path = %store.display(), %error, "kill-switch settings unreadable: strict");
    ProtectionSettings {
        level: KillSwitchLevel::Strict,
        ..ProtectionSettings::default()
    }
}

/// Written through a sibling file that reaches the disk first (one writer at a time: every
/// caller runs under the host's state lock).
fn save_settings(store: &Path, settings: &ProtectionSettings) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(settings).map_err(AppError::internal)?;
    if bytes.len() > POLICY_LIMIT {
        return Err(AppError::internal(io::Error::from(
            io::ErrorKind::InvalidData,
        )));
    }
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
        let (protection, store) = (self.protection.clone(), self.store.clone());
        blocking(move || {
            let persist = |s: &ProtectionSettings| save_settings(&store, s);
            protection
                .apply_settings(settings, &persist)
                .map_err(AppError::from)
        })
        .await?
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

    async fn cleanup(&self, mode: FilterCleanup) -> AppResult<RemoveReport> {
        let (protection, store) = (self.protection.clone(), self.store.clone());
        blocking(move || {
            match mode {
                FilterCleanup::RepairIdle { expected } => protection.repair_idle(expected),
                FilterCleanup::Manual => protection.reset(&|s| save_settings(&store, s)),
            }
            .map_err(AppError::from)
        })
        .await?
    }

    async fn remove_all(&self) -> AppResult<()> {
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

    fn fixture(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vpnte-ks-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path.join("protection.json")
    }

    #[test]
    fn sharing_retry_restores_the_saved_choice() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let store = fixture("sharing");
        let saved = ProtectionSettings {
            level: KillSwitchLevel::Standard,
            allow_lan: false,
            ..ProtectionSettings::default()
        };
        save_settings(&store, &saved).unwrap();
        let mut owner = Some(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&store)
                .unwrap(),
        );
        let observed = load_with_retry(
            &store,
            || read_policy(&store),
            |delay| {
                assert_eq!(delay, Duration::from_millis(25));
                drop(owner.take().unwrap());
            },
        );
        assert!(owner.is_none());
        assert_eq!(observed, saved);
        std::fs::remove_file(&store).unwrap();
        std::fs::remove_dir(store.parent().unwrap()).unwrap();
    }

    #[test]
    fn sharing_retry_is_bounded_and_never_turns_loss_into_off() {
        let store = Path::new("in-memory-only");
        for codes in [&[32, 33, 32][..], &[33, 2], &[5]] {
            let mut attempts = codes.iter();
            let mut delays = Vec::new();
            let observed = load_with_retry(
                store,
                || Err(io::Error::from_raw_os_error(*attempts.next().unwrap())),
                |d| delays.push(d.as_millis()),
            );
            assert_eq!(observed.level, KillSwitchLevel::Strict);
            assert_eq!(attempts.len(), 0);
            assert_eq!(delays, &[25, 75][..codes.len() - 1]);
        }
        let mut attempts = [
            Err(io::Error::from_raw_os_error(33)),
            Ok(br#"{"level":"strict"}"#.to_vec()),
        ]
        .into_iter();
        let observed = load_with_retry(store, || attempts.next().unwrap(), |_| {});
        assert_eq!(attempts.len(), 0);
        assert_eq!(observed.level, KillSwitchLevel::Strict);
    }

    #[test]
    fn oversized_policy_is_not_a_valid_prefix() {
        let store = fixture("ceiling");
        let mut bytes = br#"{"level":"off"}"#.to_vec();
        bytes.resize(POLICY_LIMIT + 1, b' ');
        std::fs::write(&store, &bytes).unwrap();
        assert_eq!(
            read_policy(&store).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(load_settings(&store).level, KillSwitchLevel::Strict);
        assert_eq!(
            std::fs::metadata(&store).unwrap().len(),
            (POLICY_LIMIT + 1) as u64
        );
        std::fs::remove_file(&store).unwrap();
        std::fs::remove_dir(store.parent().unwrap()).unwrap();
    }

    /// Review service-a9: no file is "off", a damaged one is "strict", a saved one reads back.
    #[test]
    fn damaged_settings_fail_closed() {
        let dir = std::env::temp_dir().join(format!("vpnte-ks-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let store = dir.join("protection.json");
        let _ = std::fs::remove_file(&store);
        assert_eq!(load_settings(&store).level, KillSwitchLevel::Off);
        for torn in [&b""[..], b"\0\0\0\0", br#"{"level":"str"#] {
            std::fs::write(&store, torn).expect("torn file");
            assert_eq!(load_settings(&store).level, KillSwitchLevel::Strict);
        }
        let standard = ProtectionSettings {
            level: KillSwitchLevel::Standard,
            ..ProtectionSettings::default()
        };
        save_settings(&store, &standard).expect("save");
        assert_eq!(load_settings(&store).level, KillSwitchLevel::Standard);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
