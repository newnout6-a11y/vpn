//! The Start-menu shortcut that binds an AUMID to our exe, and the heal for a stale dev Electron
//! shortcut that hijacked the production AUMID on machines that once ran an old dev build.
use std::ffi::OsString;
use std::mem::ManuallyDrop;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use vpnte_base::{AppError, AppResult, Msg};
use windows::Win32::Foundation::PROPERTYKEY;
use windows::Win32::System::Com::StructuredStorage::{
    PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0, PropVariantClear,
    PropVariantToStringAlloc,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree, IPersistFile, STGM_READ,
};
use windows::Win32::System::Variant::VT_LPWSTR;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Programs, IShellLinkW, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    SHStrDupW, SLGP_RAWPATH, ShellLink,
};
use windows::core::{GUID, HSTRING, Interface, PWSTR};

use crate::win::{self, Apartment, Com};

/// `System.AppUserModel.ID` (propkey.h).
const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3),
    pid: 5,
};

/// What a shortcut points at and which AUMID it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shortcut {
    /// `System.AppUserModel.ID` stamped on the link.
    pub aumid: String,
    /// Target exe.
    pub target: PathBuf,
    /// Command-line arguments (usually empty).
    pub args: String,
    /// Tooltip text.
    pub description: String,
}

/// The per-user Start-menu programs folder (`%APPDATA%\Microsoft\Windows\Start Menu\Programs`).
pub fn user_programs_dir() -> AppResult<PathBuf> {
    known_folder(&FOLDERID_Programs)
}

/// The all-users Start-menu programs folder (`%ProgramData%\Microsoft\Windows\Start Menu\Programs`),
/// where the installer puts the app's link.
pub fn common_programs_dir() -> AppResult<PathBuf> {
    known_folder(&FOLDERID_CommonPrograms)
}

fn known_folder(id: &GUID) -> AppResult<PathBuf> {
    // SAFETY: on success the path is CoTaskMem-allocated and owned by us; freed after copying.
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).map_err(AppError::internal)?;
        let dir = PathBuf::from(OsString::from_wide(p.as_wide()));
        CoTaskMemFree(Some(p.0.cast_const().cast()));
        Ok(dir)
    }
}

/// Creates or rewrites the link at `path` so it matches `shortcut`; `Ok(true)` when it wrote.
///
/// Debug builds refuse the production AUMID: a dev shortcut owning it is exactly what once gave
/// the installed app's taskbar button a foreign icon.
pub fn ensure_shortcut(path: &Path, shortcut: &Shortcut) -> AppResult<bool> {
    if cfg!(debug_assertions) && shortcut.aumid == super::AUMID {
        return Err(AppError::validation(Msg::new(
            "winnet.toast.productionAumid",
        )));
    }
    let _com = Com::enter(Apartment::Sta);
    if read_link(path).is_ok_and(|current| current == *shortcut) {
        return Ok(false);
    }
    // Access denied (the all-users folder from a `--no-elevate` run) stays a Permission error.
    write_link(path, shortcut).map_err(|e| AppError::new(win::error_kind(&e)).with_source(e))?;
    Ok(true)
}

/// Reads target, arguments, description and AUMID of the link at `path`.
pub fn read_shortcut(path: &Path) -> AppResult<Shortcut> {
    let _com = Com::enter(Apartment::Sta);
    read_link(path).map_err(AppError::internal)
}

/// Deletes the link at `path`; `Ok(false)` when there was none.
pub fn remove_shortcut(path: &Path) -> AppResult<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn write_link(path: &Path, sc: &Shortcut) -> windows::core::Result<()> {
    // SAFETY: COM is initialised on this thread (`Com`); every string outlives its call.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(sc.target.as_os_str()))?;
        link.SetArguments(&HSTRING::from(sc.args.as_str()))?;
        link.SetDescription(&HSTRING::from(sc.description.as_str()))?;
        if let Some(dir) = sc.target.parent() {
            link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
        }
        let store: IPropertyStore = link.cast()?;
        store.SetValue(&PKEY_APP_USER_MODEL_ID, &lpwstr_variant(&sc.aumid)?.0)?;
        store.Commit()?;
        link.cast::<IPersistFile>()?
            .Save(&HSTRING::from(path.as_os_str()), true)
    }
}

fn read_link(path: &Path) -> windows::core::Result<Shortcut> {
    // SAFETY: COM is initialised on this thread (`Com`); buffers outlive the calls.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistFile>()?
            .Load(&HSTRING::from(path.as_os_str()), STGM_READ)?;
        link_fields(&link)
    }
}

fn link_fields(link: &IShellLinkW) -> windows::core::Result<Shortcut> {
    // SAFETY: live shell link on this COM thread, buffers outlive each call.
    unsafe {
        let mut buf = vec![0u16; 32_768];
        link.GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)?;
        let target = PathBuf::from(OsString::from_wide(win::until_nul(&buf)));
        link.GetArguments(&mut buf)?;
        let args = win::from_wide(&buf);
        link.GetDescription(&mut buf)?;
        let description = win::from_wide(&buf);
        let store: IPropertyStore = link.cast()?;
        let value = Variant(store.GetValue(&PKEY_APP_USER_MODEL_ID)?);
        let text = PropVariantToStringAlloc(&value.0)?;
        let aumid = text.to_string().unwrap_or_default();
        CoTaskMemFree(Some(text.0.cast_const().cast()));
        Ok(Shortcut {
            aumid,
            target,
            args,
            description,
        })
    }
}

/// A raw `PROPVARIANT`, cleared on drop: the windows 0.62 struct has no `Drop` of its own.
struct Variant(PROPVARIANT);

impl Drop for Variant {
    fn drop(&mut self) {
        // SAFETY: the variant came from the property store or `lpwstr_variant` and is owned here;
        // PropVariantClear frees its CoTaskMem string once.
        let _ = unsafe { PropVariantClear(&mut self.0) };
    }
}

/// A `VT_LPWSTR` variant: the type the shell expects for `System.AppUserModel.ID`
/// (`PROPVARIANT::from(&str)` would make a `VT_BSTR`).
fn lpwstr_variant(text: &str) -> windows::core::Result<Variant> {
    // SAFETY: SHStrDupW allocates with CoTaskMemAlloc, which `Variant`'s PropVariantClear frees.
    let p: PWSTR = unsafe { SHStrDupW(&HSTRING::from(text)) }?;
    Ok(Variant(PROPVARIANT {
        Anonymous: PROPVARIANT_0 {
            Anonymous: ManuallyDrop::new(PROPVARIANT_0_0 {
                vt: VT_LPWSTR,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: PROPVARIANT_0_0_0 { pwszVal: p },
            }),
        },
    }))
}

/// Delete only a verified VPNTE development shortcut. An arbitrary Electron
/// shortcut can mention the executable in its description, arguments or icon;
/// neither those fields nor a byte-pattern match prove ownership.
pub fn remove_hijacking_dev_shortcut(programs_dir: &Path) -> AppResult<bool> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
    };

    // Never follow a redirected .lnk or remove a different file that was
    // renamed over the one we checked. An open writer/deleter means retry
    // next start; there is no need to change permissions or force deletion.
    const MAX_LINK: u64 = 1024 * 1024;
    let path = programs_dir.join("Electron.lnk");
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .access_mode(FILE_GENERIC_READ.0 | DELETE.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || meta.len() > MAX_LINK
    {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_LINK + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() || !bytes.starts_with(&0x4cu32.to_le_bytes()) {
        return Ok(false);
    }
    let _com = Com::enter(Apartment::Sta);
    let sc = read_link_stream(&bytes).map_err(AppError::internal)?;
    if !is_our_dev_shortcut(&sc) {
        return Ok(false);
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the same open file we just inspected was opened with DELETE.
    // The info structure lives for the whole call. No path is reopened.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| AppError::new(win::error_kind(&e)).with_source(e))?;
    drop(file);
    tracing::info!("removed a stale dev Electron.lnk that hijacked the taskbar icon");
    Ok(true)
}

fn read_link_stream(bytes: &[u8]) -> windows::core::Result<Shortcut> {
    use windows::Win32::Foundation::E_OUTOFMEMORY;
    use windows::Win32::System::Com::IPersistStream;
    use windows::Win32::UI::Shell::SHCreateMemStream;
    // SAFETY: the bounded input outlives the stream. Read the stored fields
    // only; do not Resolve the target, launch it or open a second file.
    unsafe {
        let stream = SHCreateMemStream(Some(bytes))
            .ok_or_else(|| windows::core::Error::from_hresult(E_OUTOFMEMORY))?;
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistStream>()?.Load(&stream)?;
        link_fields(&link)
    }
}

fn is_our_dev_shortcut(sc: &Shortcut) -> bool {
    use std::path::{Component, Prefix};

    if !matches!(sc.aumid.as_str(), super::AUMID | super::DEV_AUMID) || !sc.target.is_absolute() {
        return false;
    }
    let mut parts = sc.target.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || parts.next() != Some(Component::RootDir)
    {
        return false;
    }
    for expected in ["electron.exe", "dist", "electron", "node_modules"] {
        if !matches!(parts.next_back(), Some(Component::Normal(s)) if s.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    parts.all(|part| matches!(part, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use crate::toast::{AUMID, DEV_AUMID};

    fn dev_shortcut(target: PathBuf) -> Shortcut {
        Shortcut {
            aumid: DEV_AUMID.into(),
            target,
            args: "--autostart".into(),
            description: "VPN Tunnel Enforcer".into(),
        }
    }

    #[test]
    fn shortcut_round_trips_and_is_idempotent() {
        let dir = TempDir::new("lnk");
        let link = dir.path().join("VPN Tunnel Enforcer.lnk");
        let wanted = dev_shortcut(std::env::current_exe().unwrap());
        assert!(ensure_shortcut(&link, &wanted).unwrap());
        assert_eq!(read_shortcut(&link).unwrap(), wanted);
        assert!(!ensure_shortcut(&link, &wanted).unwrap());
        let moved = Shortcut {
            args: String::new(),
            ..wanted
        };
        assert!(ensure_shortcut(&link, &moved).unwrap());
        assert_eq!(read_shortcut(&link).unwrap().args, "");
        assert!(remove_shortcut(&link).unwrap());
        assert!(!remove_shortcut(&link).unwrap());
    }

    /// A link made without an AUMID (as NSIS makes the installer's) reads with an empty AUMID;
    /// stamping it keeps target, arguments and description.
    #[test]
    fn unstamped_link_reads_empty_and_can_be_stamped() {
        let dir = TempDir::new("lnk");
        let link = dir.path().join("plain.lnk");
        let exe = std::env::current_exe().unwrap();
        {
            let _com = Com::enter(Apartment::Sta);
            // SAFETY: COM is initialised on this thread; every string outlives its call.
            unsafe {
                let plain: IShellLinkW =
                    CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap();
                plain.SetPath(&HSTRING::from(exe.as_os_str())).unwrap();
                plain.SetDescription(&HSTRING::from("plain")).unwrap();
                let file = plain.cast::<IPersistFile>().unwrap();
                file.Save(&HSTRING::from(link.as_os_str()), true).unwrap();
            }
        }
        let found = read_shortcut(&link).unwrap();
        assert_eq!(found.aumid, "");
        assert_eq!(found.target, exe);
        let stamped = Shortcut {
            aumid: DEV_AUMID.into(),
            ..found
        };
        assert!(ensure_shortcut(&link, &stamped).unwrap());
        assert_eq!(read_shortcut(&link).unwrap(), stamped);
    }

    /// Both Start-menu folders resolve (read only) and differ: per user vs. the installer's.
    #[test]
    fn programs_folders_resolve() {
        let (user, common) = (user_programs_dir().unwrap(), common_programs_dir().unwrap());
        for dir in [&user, &common] {
            assert!(
                dir.is_absolute() && dir.ends_with(r"Start Menu\Programs"),
                "{dir:?}"
            );
        }
        assert_ne!(user, common);
    }

    /// Debug builds refuse to stamp the production AUMID on any shortcut.
    #[test]
    fn debug_builds_never_write_the_production_aumid() {
        let dir = TempDir::new("lnk");
        let link = dir.path().join("x.lnk");
        let prod = Shortcut {
            aumid: AUMID.into(),
            ..dev_shortcut(std::env::current_exe().unwrap())
        };
        let err = ensure_shortcut(&link, &prod).unwrap_err();
        assert_eq!(err.user_msg().key, "winnet.toast.productionAumid");
        assert!(!link.exists());
    }

    #[test]
    fn dev_electron_target_requires_our_identity_and_exact_local_path() {
        let mut sc = dev_shortcut(PathBuf::from(
            r"C:\proj\node_modules\electron\dist\electron.exe",
        ));
        assert!(is_our_dev_shortcut(&sc));
        sc.aumid = AUMID.into();
        sc.target = PathBuf::from("c:/p/NODE_MODULES/Electron/dist/ELECTRON.EXE");
        assert!(is_our_dev_shortcut(&sc));
        for other in ["other.editor", ""] {
            sc.aumid = other.into();
            assert!(!is_our_dev_shortcut(&sc));
        }
        sc.aumid = DEV_AUMID.into();
        sc.description = sc.target.to_string_lossy().into_owned();
        sc.args = sc.description.clone();
        for path in [
            r"C:\Program Files\Some Electron App\app.exe",
            r"C:\proj\other-node_modules\electron\dist\electron.exe",
            r"C:\proj\node_modules\electron\dist\electron.exe.bak",
            r"node_modules\electron\dist\electron.exe",
            r"\\share\apps\node_modules\electron\dist\electron.exe",
        ] {
            sc.target = PathBuf::from(path);
            assert!(!is_our_dev_shortcut(&sc));
        }
    }

    #[test]
    fn a_path_in_arbitrary_bytes_is_never_an_owned_shortcut() {
        let dir = TempDir::new("other-lnk");
        let file = dir.path().join("Electron.lnk");
        let text = br"C:\proj\node_modules\electron\dist\electron.exe";
        std::fs::write(&file, text).unwrap();
        assert!(!remove_hijacking_dev_shortcut(dir.path()).unwrap());
        assert_eq!(std::fs::read(&file).unwrap(), text);
        std::fs::File::create(&file)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        assert!(!remove_hijacking_dev_shortcut(dir.path()).unwrap());
        assert!(file.exists());
    }

    /// AT-00-004 (taskbarIdentity): a dev Electron.lnk is deleted, a user's one stays, and an
    /// absent one is a no-op. Uses real `.lnk` files in a temp folder.
    #[test]
    fn hijacking_dev_shortcut_is_removed_and_others_stay() {
        let dir = TempDir::new("lnk");
        assert!(!remove_hijacking_dev_shortcut(dir.path()).unwrap());

        let electron = dir.path().join("Electron.lnk");
        let dev = dev_shortcut(PathBuf::from(
            r"C:\proj\node_modules\electron\dist\electron.exe",
        ));
        ensure_shortcut(&electron, &dev).unwrap();
        assert!(remove_hijacking_dev_shortcut(dir.path()).unwrap());
        assert!(!electron.exists());

        let other = Shortcut {
            aumid: "other.editor".into(),
            ..dev.clone()
        };
        ensure_shortcut(&electron, &other).unwrap();
        assert!(!remove_hijacking_dev_shortcut(dir.path()).unwrap());
        assert_eq!(read_shortcut(&electron).unwrap(), other);

        let mut user = dev_shortcut(PathBuf::from(r"C:\Program Files\Some Electron App\app.exe"));
        user.description = dev.target.to_string_lossy().into_owned();
        ensure_shortcut(&electron, &user).unwrap();
        assert!(!remove_hijacking_dev_shortcut(dir.path()).unwrap());
        assert!(electron.exists());
    }
}
