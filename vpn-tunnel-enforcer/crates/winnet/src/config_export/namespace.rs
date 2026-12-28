//! Resolve the dialog path on a local or removable disk volume without
//! following symlinks or junctions (name-surrogate reparse points), while
//! allowing Cloud Files (OneDrive) and CompactOS directories. Keep the parent
//! directory chain pinned open without `FILE_SHARE_DELETE` through publication.
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::Path;

use vpnte_base::{AppError, AppResult, Msg};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ADD_FILE, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK,
    FileAttributeTagInfo, GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFileType, GetVolumeInformationByHandleW, GetVolumeNameForVolumeMountPointW, OPEN_EXISTING,
    QueryDosDeviceW,
};
use windows::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE};
use windows::core::HSTRING;

use crate::win::from_wide;

use super::{check, handle, unsafe_path};

/// Windows `<winnt.h>` `IsReparseTagNameSurrogate`: bit 29 (`0x2000_0000`) marks
/// reparse points that redirect a path to another object (symlinks, junctions,
/// mount points, AppExecLinks). Non-surrogate tags such as Cloud Files
/// (OneDrive, `0x9000*01A`) and WOF/CompactOS (`0x80000017`) represent ordinary
/// local entries backed by a filesystem filter driver.
pub(super) const fn is_name_surrogate_reparse(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}

pub(super) struct Destination<'a> {
    drive: &'a str,
    dirs: Vec<&'a str>,
    pub(super) leaf: &'a str,
}

impl<'a> Destination<'a> {
    pub(super) fn parse(path: &'a Path) -> AppResult<Self> {
        // Don't let Path::components silently collapse "dir\.\file" or
        // repeated separators before we check the original spelling.
        let s = path.to_str().ok_or_else(unsafe_path)?;
        let drive = s.get(..3).ok_or_else(unsafe_path)?;
        if !drive.as_bytes()[0].is_ascii_alphabetic()
            || !drive.ends_with(":\\")
            || s.encode_utf16().count() > 32_640
        {
            return Err(unsafe_path());
        }
        let mut dirs: Vec<_> = s[3..].split('\\').collect();
        if dirs.len() > 257 || !dirs.iter().all(|part| valid_component(part)) {
            return Err(unsafe_path());
        }
        let leaf = dirs.pop().ok_or_else(unsafe_path)?;
        Ok(Self { drive, dirs, leaf })
    }
}

fn valid_component(part: &str) -> bool {
    if part.is_empty()
        || part.ends_with([' ', '.'])
        || part.encode_utf16().count() > 255
        || part
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "CONIN$" | "CONOUT$" | "AUX" | "NUL" | "PRN" | "CLOCK$"
    ) {
        return false;
    }
    !["LPT", "COM"].iter().any(|base| {
        stem.strip_prefix(base).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

fn is_local_drive_type(kind: u32) -> bool {
    kind == DRIVE_FIXED || kind == DRIVE_REMOVABLE
}

pub(super) fn is_remote_device(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    [
        r"\device\mup",
        r"\device\lanmanredirector",
        r"\device\webdavredirector",
        r"\device\rdpdr",
        r"\device\vboxminirdr",
        r"\device\hgfs",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn device(name: &str) -> AppResult<String> {
    let mut target = [0; 1024];
    // SAFETY: a NUL-terminated DOS device name and a fixed-size output buffer.
    let n = unsafe { QueryDosDeviceW(&HSTRING::from(name), Some(&mut target)) };
    if n == 0 {
        return Err(unsafe_path());
    }
    let target = from_wide(&target);
    if target.is_empty() || is_remote_device(&target) {
        return Err(unsafe_path());
    }
    Ok(target)
}

fn volume_root(drive: &str) -> AppResult<String> {
    let dos_target = device(drive.trim_end_matches('\\'))?;
    // SAFETY: syntactically checked drive root (`X:\`).
    if !is_local_drive_type(unsafe { GetDriveTypeW(&HSTRING::from(drive)) }) {
        return Err(unsafe_path());
    }
    let mut name = [0; 64];
    // SAFETY: syntactically checked drive root; Win32 supplies the GUID path.
    if unsafe { GetVolumeNameForVolumeMountPointW(&HSTRING::from(drive), &mut name) }.is_ok() {
        let root = from_wide(&name);
        if let Some(id) = root
            .strip_prefix(r"\\?\")
            .and_then(|s| s.strip_suffix('\\'))
            .filter(|s| s.starts_with("Volume{") && s.ends_with('}'))
            && device(id).is_ok_and(|vol_dev| vol_dev == dos_target)
            // SAFETY: the system-supplied volume root includes the trailing separator.
            && is_local_drive_type(unsafe { GetDriveTypeW(&HSTRING::from(&root)) })
        {
            return Ok(root);
        }
    }
    // Local virtual / SUBST / VeraCrypt drives may not expose a MountMgr GUID
    // volume path; fall back to the Win32 device namespace (`\\?\X:\`) once
    // `GetDriveTypeW` and `QueryDosDeviceW` have ruled out remote providers.
    Ok(format!(r"\\?\{drive}"))
}

fn volume_info(root: HANDLE) -> AppResult<(u32, bool)> {
    // winnt.h: file system preserves and enforces access-control lists.
    const FILE_PERSISTENT_ACLS: u32 = 8;
    let (mut serial, mut flags) = (0, 0);
    // SAFETY: open disk root and correctly sized output buffers.
    unsafe {
        GetVolumeInformationByHandleW(root, None, Some(&mut serial), None, Some(&mut flags), None)
    }
    .map_err(|_| unsafe_path())?;
    Ok((serial, flags & FILE_PERSISTENT_ACLS != 0))
}

fn reparse_tag(h: HANDLE) -> AppResult<u32> {
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: live handle and exact struct size for `FileAttributeTagInfo`.
    unsafe {
        GetFileInformationByHandleEx(
            h,
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|_| unsafe_path())?;
    Ok(tag.ReparseTag)
}

fn info(h: HANDLE, serial: u32, directory: bool) -> AppResult<BY_HANDLE_FILE_INFORMATION> {
    let mut meta = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the caller retains this live handle; meta is a valid out-pointer.
    unsafe {
        if GetFileType(h) != FILE_TYPE_DISK {
            return Err(unsafe_path());
        }
        GetFileInformationByHandle(h, &mut meta)
    }
    .map_err(|_| unsafe_path())?;
    let attrs = meta.dwFileAttributes;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0) != directory
        || attrs & FILE_ATTRIBUTE_DEVICE.0 != 0
        || meta.dwVolumeSerialNumber != serial
    {
        return Err(unsafe_path());
    }
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 && is_name_surrogate_reparse(reparse_tag(h)?) {
        return Err(unsafe_path());
    }
    Ok(meta)
}

fn pin(path: &str, parent: bool) -> AppResult<File> {
    let access =
        FILE_READ_ATTRIBUTES.0 | FILE_TRAVERSE.0 | if parent { FILE_ADD_FILE.0 } else { 0 };
    // SAFETY: NUL-free, existing path built from a verified local root and
    // checked components. `OPEN_REPARSE_POINT` inspects the final component
    // without following symlinks or junctions.
    let h = unsafe {
        CreateFileW(
            &HSTRING::from(path),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|_| unsafe_path())?;
    // SAFETY: CreateFileW returned a fresh, owned handle.
    Ok(unsafe { File::from_raw_handle(h.0) })
}

pub(super) struct Parent<'a> {
    drive: &'a str,
    root: String,
    serial: u32,
    pub(super) persistent_acls: bool,
    chain: Vec<File>,
    pub(super) prefix: String,
}

impl<'a> Parent<'a> {
    pub(super) fn open(dest: &Destination<'a>, cancelled: &impl Fn() -> bool) -> AppResult<Self> {
        let root = volume_root(dest.drive)?;
        let mut prefix = root.clone();
        let mut chain = Vec::with_capacity(dest.dirs.len() + 1);
        let mut serial = 0;
        let mut persistent_acls = false;
        for i in 0..=dest.dirs.len() {
            check(cancelled)?;
            let last = i == dest.dirs.len();
            if i > 0 {
                prefix.push_str(dest.dirs[i - 1]);
            }
            let dir = pin(&prefix, last)?;
            let h = handle(&dir);
            if i == 0 {
                (serial, persistent_acls) = volume_info(h)?;
            } else {
                prefix.push('\\');
            }
            info(h, serial, true)?;
            chain.push(dir);
        }
        Ok(Self {
            drive: dest.drive,
            root,
            serial,
            persistent_acls,
            chain,
            prefix,
        })
    }

    pub(super) fn verify(&self, cancelled: &impl Fn() -> bool) -> AppResult<()> {
        if volume_root(self.drive)? != self.root {
            return Err(unsafe_path());
        }
        for dir in &self.chain {
            check(cancelled)?;
            info(handle(dir), self.serial, true)?;
        }
        Ok(())
    }

    /// Only an ordinary file on this volume can be replaced. Remember its
    /// identity and metadata across staging, ignoring reads by other programs.
    pub(super) fn existing_target(
        &self,
        leaf: &str,
    ) -> AppResult<Option<BY_HANDLE_FILE_INFORMATION>> {
        let path = HSTRING::from(format!("{}{leaf}", self.prefix));
        // SAFETY: validated prefix + leaf; `OPEN_REPARSE_POINT` inspects the
        // target itself without following a symlink or junction.
        let h = match unsafe {
            CreateFileW(
                &path,
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        } {
            Ok(h) => h,
            Err(err)
                if err.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                    || err.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
            {
                return Ok(None);
            }
            Err(err) if err.code() == ERROR_SHARING_VIOLATION.to_hresult() => {
                return Err(AppError::conflict(Msg::new(
                    "winnet.configExport.chooseAnother",
                )));
            }
            Err(_) => return Err(unsafe_path()),
        };
        // SAFETY: fresh handle owned solely by this temporary `File`.
        let file = unsafe { File::from_raw_handle(h.0) };
        let mut meta = info(handle(&file), self.serial, false)?;
        meta.ftLastAccessTime = Default::default();
        Ok(Some(meta))
    }

    pub(super) fn verify_file(&self, h: HANDLE, len: usize) -> AppResult<()> {
        let meta = info(h, self.serial, false)?;
        if meta.nNumberOfLinks != 1 || meta.nFileSizeHigh != 0 || meta.nFileSizeLow as usize != len
        {
            return Err(unsafe_path());
        }
        Ok(())
    }
}
