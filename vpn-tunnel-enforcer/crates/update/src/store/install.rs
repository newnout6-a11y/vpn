//! Installing a version (research §4.7 steps 1-4): the verified archive -> only the members the
//! signed feed lists, each checked -> the version's folder -> the engine reports the feed's version
//! inside this build's range -> every config the app would build now passes the engine's own
//! check -> `state.json` switched (atomic write). A retry must never delete a referenced copy.
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::state::{self, Choice};
use super::{EngineStore, exe_name};
use crate::download::{Verified, open_held, parse_sha, sha256_of};
use crate::feed::{EngineEntry, FEED_FILE, MemberEntry, SIG_FILE, verify};
use crate::policy::{self, engine_allowed};
use crate::version::Version;

/// No engine file comes near this; a larger member is not the one the feed means.
const MEMBER_CAP: u64 = 256 << 20;

/// How the app checks a new engine before it is switched on (implemented over `vpnte-engine`).
pub trait EngineCheck {
    /// The version `exe` reports (`sing-box version`, `xray version`).
    fn version(&self, id: &str, exe: &Path) -> impl Future<Output = io::Result<Version>>;
    /// Every config the app would build now for the current profile and modes (proxy and TUN,
    /// the Xray slots, Smart RU, the user's rules), checked by `exe`; `Err` carries the first
    /// refusal, redacted, for the user.
    fn check_configs(&self, id: &str, exe: &Path) -> impl Future<Output = Result<(), String>>;
}

/// Why a version was not installed.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("engine {0} cannot be updated by this build")]
    Unknown(String),
    #[error("version {0} is outside what this build allows")]
    NotAllowed(Version),
    #[error("the stored feed does not verify or does not list this version")]
    Feed,
    #[error("archive member {0} is missing or does not match the feed")]
    Member(String),
    #[error("the engine reports {got}, the feed says {want}")]
    VersionMismatch { got: String, want: Version },
    #[error("the engine refused our configuration: {0}")]
    ConfigRefused(String),
    #[error("file error: {0}")]
    Io(#[from] io::Error),
}

/// A version switched on (on trial until it starts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub id: String,
    pub version: Version,
    pub previous: Choice,
}

impl EngineStore {
    /// Installs `entry` from `archive` (downloaded and verified against the feed); `feed` and
    /// `sig` are the signed feed that lists it, stored with the version. A verified cache
    /// file is discarded after extraction or reuse, not on failed preflight.
    pub async fn install(
        &self,
        entry: &EngineEntry,
        feed: &[u8],
        sig: &str,
        archive: Verified,
        check: &impl EngineCheck,
    ) -> Result<Installed, InstallError> {
        let (id, version) = (entry.id.as_str(), entry.version);
        exe_name(id).ok_or_else(|| InstallError::Unknown(id.to_owned()))?;
        let newer = self.above_bundled(id, version);
        if !engine_allowed(id, version) || !entry.app.contains(policy::app_version()) || !newer {
            return Err(InstallError::NotAllowed(version));
        }
        match verify(feed, sig, self.keys) {
            Ok(signed) if signed.engine(id) == Some(entry) => {}
            _ => return Err(InstallError::Feed),
        }
        let _installation = self.installing.lock().await;
        let target = self.version_dir(id, version);
        let selection =
            |state: &state::StoreState| state.engine(id).map(|r| (r.active, r.previous));
        let before = match state::read_checked(&self.root) {
            Ok(state) => Some(state),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let original = before.as_ref().and_then(selection);
        let choice = Choice::Downloaded(version);
        let in_use =
            original.is_some_and(|(active, previous)| active == choice || previous == Some(choice));
        let exists = target.try_exists()?;
        let reuse = exists && (in_use || before.is_none());
        if reuse {
            // A second offer of this version must not unpack over a running engine
            // or its rollback copy. Reuse only the very same signed bytes; elevated
            // starts still apply the normal release pins. Check configs again.
            let Verified { path, file } = archive;
            drop(file);
            let _ = std::fs::remove_file(path);
            if self.checked_usable(id, version)?.is_none() {
                return Err(InstallError::Feed);
            }
            let (entry_copy, dir, resources) =
                (entry.clone(), target.clone(), self.resources.clone());
            let _held =
                tokio::task::spawn_blocking(move || hold_existing(&entry_copy, &dir, &resources))
                    .await
                    .map_err(io::Error::other)??;
            check_engine(entry, &target, check).await?;
        } else {
            // A fresh directory in the final location is required by the pin check.
            // Only a valid index can authorize replacing an orphan from a past run.
            if exists {
                std::fs::remove_dir_all(&target)?;
            }
            std::fs::create_dir_all(self.root.join(id))?;
            std::fs::create_dir(&target)?;
            if let Err(err) = self
                .stage(entry, (feed, sig), archive, &target, check)
                .await
            {
                let _ = std::fs::remove_dir_all(&target);
                return Err(err);
            }
        }
        let _guard = self.writing();
        let mut state = if before.is_some() {
            state::read_checked(&self.root)?
        } else {
            state::for_update(&self.root)?
        };
        if selection(&state) != original {
            return Err(io::Error::other("engine switched during validation").into());
        }
        let record = state.engine_mut(id);
        let previous = record.active;
        if previous != choice {
            record.previous = Some(previous);
            record.active = choice;
        }
        if !reuse || previous != choice {
            record.trial = Some(0);
        }
        if !reuse || !record.installed.contains_key(&version.to_string()) {
            record
                .installed
                .insert(version.to_string(), vpnte_base::types::now_ms());
        }
        state::write(&self.root, &state)?;
        self.prune_except(id, &state);
        tracing::info!(engine = id, %version, %previous, "engine installed");
        Ok(Installed {
            id: id.to_owned(),
            version,
            previous,
        })
    }

    /// Steps 1-3 into `dir`; `signed` = the feed bytes and their signature.
    async fn stage(
        &self,
        entry: &EngineEntry,
        (feed, sig): (&[u8], &str),
        archive: Verified,
        dir: &Path,
        check: &impl EngineCheck,
    ) -> Result<(), InstallError> {
        let (members, into) = (entry.files.clone(), dir.to_owned());
        let Verified { path, mut file } = archive;
        let extracted = tokio::task::spawn_blocking(move || {
            let result = extract(&mut file, &members, &into);
            drop(file);
            let _ = std::fs::remove_file(&path);
            result
        })
        .await
        .map_err(|e| InstallError::Io(io::Error::other(e)))?;
        extracted?;
        if entry.id == policy::SINGBOX {
            // sing-box loads Wintun from its own folder for the TUN; Wintun is never updated, so
            // the copy is the bundled file (the pin check holds it to the release pin).
            let wintun = self.resources.join("wintun.dll");
            if wintun.is_file() {
                std::fs::copy(&wintun, dir.join("wintun.dll"))?;
            }
        }
        std::fs::write(dir.join(FEED_FILE), feed)?;
        std::fs::write(dir.join(SIG_FILE), sig)?;
        check_engine(entry, dir, check).await
    }
}

async fn check_engine(
    entry: &EngineEntry,
    dir: &Path,
    check: &impl EngineCheck,
) -> Result<(), InstallError> {
    let exe = dir.join(exe_name(&entry.id).unwrap_or_default());
    let got = check.version(&entry.id, &exe).await?;
    if got != entry.version {
        return Err(InstallError::VersionMismatch {
            got: got.to_string(),
            want: entry.version,
        });
    }
    check
        .check_configs(&entry.id, &exe)
        .await
        .map_err(InstallError::ConfigRefused)
}

/// Re-hash existing files against the current signed entry without allowing a
/// writer to replace them between the check and the probe. Do not repair in place.
fn hold_existing(
    entry: &EngineEntry,
    dir: &Path,
    resources: &Path,
) -> Result<Vec<File>, InstallError> {
    let mut held = Vec::new();
    let exe = exe_name(&entry.id).ok_or(InstallError::Feed)?;
    if !entry.files.iter().any(|m| m.name == exe)
        || (entry.id == policy::SINGBOX && !entry.files.iter().any(|m| m.name == "libcronet.dll"))
    {
        return Err(InstallError::Feed);
    }
    for member in &entry.files {
        let pin = member_pin(member)?;
        let mut file = open_held(&dir.join(&member.name))?;
        if file.metadata()?.len() > MEMBER_CAP || sha256_of(&mut file)? != pin {
            return Err(InstallError::Member(member.name.clone()));
        }
        held.push(file);
    }
    if entry.id == policy::SINGBOX {
        let mut dll = open_held(&dir.join("wintun.dll"))?;
        let mut bundled = open_held(&resources.join("wintun.dll"))?;
        if dll.metadata()?.len() > MEMBER_CAP || sha256_of(&mut dll)? != sha256_of(&mut bundled)? {
            return Err(InstallError::Member("wintun.dll".into()));
        }
        held.push(dll);
    }
    Ok(held)
}

fn member_pin(member: &MemberEntry) -> Result<[u8; 32], InstallError> {
    if member.name.is_empty()
        || member.name.contains(['/', '\\', ':'])
        || member.name.starts_with('.')
    {
        return Err(InstallError::Member(member.name.clone()));
    }
    parse_sha(&member.sha256).ok_or_else(|| InstallError::Member(member.name.clone()))
}

/// Writes exactly the listed members of `archive` into `dir`, each checked against its SHA-256.
pub(super) fn extract(
    archive: &mut std::fs::File,
    members: &[MemberEntry],
    dir: &Path,
) -> Result<(), InstallError> {
    archive.seek(SeekFrom::Start(0))?;
    let bad = |m: &MemberEntry| InstallError::Member(m.name.clone());
    let mut zip = zip::ZipArchive::new(archive).map_err(|e| io::Error::other(e.to_string()))?;
    for member in members {
        let pin = member_pin(member)?;
        let mut from = zip.by_name(&member.path).map_err(|_| bad(member))?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(&member.name))?;
        let (mut hasher, mut total, mut buf) = (Sha256::new(), 0u64, vec![0u8; 1 << 16]);
        loop {
            let n = from.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MEMBER_CAP {
                return Err(bad(member));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        if <[u8; 32]>::from(hasher.finalize()) != pin {
            return Err(bad(member));
        }
    }
    Ok(())
}
