//! Install-only fresh policy evidence. Never infer Off from a missing policy during boot,
//! reinstall, rollback, or an inconclusive observation. This module only reads SCM and WFP.
mod files;

use std::io;
use std::path::{Path, PathBuf};

use vpnte_base::types::KillSwitchLevel;
use vpnte_winnet::wfp::{Engine, PROVIDER_KEY, ProtectionSettings, SUBLAYER_KEY};
use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS,
};
use windows::core::{HSTRING, PCWSTR};

use crate::paths::{self, DataFiles, SERVICE_NAME};
use crate::sddl::{self, SecurityDescriptor};

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the live handle and closes it once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn service_absent() -> io::Result<bool> {
    // SAFETY: null machine/database selects the local default manager.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map(Sc)
        .map_err(io::Error::other)?;
    // Unlike installed_binary(), having an installed service but unusual command line cannot
    // pass as absent. Access denial and marked-for-delete remain inconclusive.
    // SAFETY: live manager handle and NUL-terminated service name.
    match unsafe {
        OpenServiceW(
            manager.0,
            &HSTRING::from(SERVICE_NAME),
            SERVICE_QUERY_STATUS,
        )
    } {
        Ok(handle) => {
            drop(Sc(handle));
            Ok(false)
        }
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(true),
        Err(e) => Err(io::Error::other(e)),
    }
}

fn wfp_absent() -> io::Result<bool> {
    // Opening an engine session and enumerating does not add, repair or remove WFP objects.
    let engine = Engine::open_static().map_err(io::Error::other)?;
    Ok(engine
        .provider(&PROVIDER_KEY)
        .map_err(io::Error::other)?
        .is_none()
        && engine
            .sublayer(&SUBLAYER_KEY)
            .map_err(io::Error::other)?
            .is_none()
        && engine.owned_filters().map_err(io::Error::other)?.is_empty())
}

fn machine_absent() -> io::Result<bool> {
    Ok(service_absent()? && wfp_absent()?)
}

fn create_new_dir(path: &Path, acl: &str) -> io::Result<()> {
    if !files::plain_parents(path)? {
        return Err(io::Error::other(
            "unconfirmed fresh-install directory parent",
        ));
    }
    let sd = SecurityDescriptor::from_sddl(acl).map_err(io::Error::other)?;
    let attributes = sd.attributes();
    // SAFETY: the security descriptor backing these attributes and the path live through the
    // call. CreateDirectoryW fails if a competing installer already created this path.
    unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&attributes)) }
        .map_err(io::Error::other)
}

fn canonical_off() -> io::Result<Vec<u8>> {
    let seed = ProtectionSettings {
        level: KillSwitchLevel::Off,
        leak_protection: true,
        public_wifi_compat: true,
        allow_lan: true,
        exceptions: Vec::new(),
    };
    serde_json::to_vec_pretty(&seed).map_err(io::Error::other)
}

#[cfg(test)]
#[test]
fn seed_emits_all_explicit_fields() {
    let value: serde_json::Value = serde_json::from_slice(&canonical_off().unwrap()).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "level": "off", "leakProtection": true, "publicWifiCompat": true,
            "allowLan": true, "exceptions": [],
        })
    );
}

/// Single installer attempt, intentionally not persisted as a reusable permission or backup.
pub(super) struct Fresh {
    install: PathBuf,
    data: PathBuf,
}

impl Fresh {
    pub(super) fn preflight() -> io::Result<Option<Self>> {
        files::before_changes(Self::observe, std::thread::sleep)
    }

    fn observe() -> io::Result<Option<Self>> {
        let install = paths::install_dir()?;
        let data = paths::data_dir()?;
        if !files::absent(&install)? || !files::absent(&data)? || !machine_absent()? {
            return Ok(None);
        }
        Ok(Some(Self { install, data }))
    }

    /// A race creating any of these paths invalidates the fresh proof. Do not repair or remove
    /// those paths here and never clean up first-install directories automatically after failure:
    /// their existence ensures a retry is no longer treated as fresh.
    pub(super) fn reserve(&self, install: &Path, data: &DataFiles) -> io::Result<()> {
        if self.install != install || self.data != data.root || !machine_absent()? {
            return Err(io::Error::other(
                "fresh-install evidence changed before reservation",
            ));
        }
        create_new_dir(install, sddl::ADMIN_ONLY_DIR_SDDL)?;
        create_new_dir(&data.root, sddl::ADMIN_ONLY_DIR_SDDL)?;
        create_new_dir(&data.private, sddl::PRIVATE_DIR_SDDL)
    }

    fn secure_paths(&self, data: &DataFiles) -> io::Result<bool> {
        // For Windows directories, plain() also rejects all reparse points.
        Ok(files::plain(&self.install)?
            && files::plain(&self.data)?
            && files::plain(&data.private)?
            && sddl::path_admin_only(&self.install)
            && sddl::path_admin_only(&self.data)
            && sddl::path_private(&data.private))
    }

    /// Only after trusted install and effective directory DACL checks. A no-clobber publish
    /// against the final path is the commit point; a competing policy value always wins.
    pub(super) fn seed(&self, data: &DataFiles) -> io::Result<()> {
        if !self.secure_paths(data)? {
            return Err(io::Error::other("fresh-install directories not secured"));
        }
        let bytes = canonical_off()?;
        if !files::publish(&data.protection, &bytes, sddl::create_admin_owned, || {
            Ok(self.secure_paths(data)? && machine_absent()?)
        })? {
            return Err(io::Error::other("fresh-install policy was not seeded"));
        }
        Ok(())
    }
}
