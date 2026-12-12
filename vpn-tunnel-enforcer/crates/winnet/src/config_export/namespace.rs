//! Resolve the dialog path without following any reparse point. Keep the
//! entire trusted chain open without FILE_SHARE_DELETE through publication.
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::Path;

use vpnte_base::AppResult;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ADD_FILE, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, FILE_TYPE_DISK, GetDriveTypeW, GetFileInformationByHandle, GetFileType,
    GetVolumeInformationByHandleW, GetVolumeNameForVolumeMountPointW, OPEN_EXISTING,
    QueryDosDeviceW, READ_CONTROL,
};
use windows::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows::core::HSTRING;

use crate::win::from_wide;

use super::{Descriptor, check, handle, unsafe_path};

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

fn device(name: &str) -> AppResult<String> {
    let mut target = [0; 1024];
    // SAFETY: a NUL-terminated DOS device name and a fixed-size output buffer.
    let n = unsafe { QueryDosDeviceW(&HSTRING::from(name), Some(&mut target)) };
    if n == 0 {
        return Err(unsafe_path());
    }
    // The first string is the active target. Never follow redirected drives,
    // SUBST subdirectories or remote providers to inspect their contents.
    let target = from_wide(&target);
    let number = target
        .strip_prefix(r"\Device\HarddiskVolume")
        .ok_or_else(unsafe_path)?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unsafe_path());
    }
    Ok(target)
}

fn volume_root(drive: &str) -> AppResult<String> {
    let expected = device(drive.trim_end_matches('\\'))?;
    let mut name = [0; 64];
    // SAFETY: syntactically checked drive root; Win32 supplies the GUID path.
    unsafe { GetVolumeNameForVolumeMountPointW(&HSTRING::from(drive), &mut name) }
        .map_err(|_| unsafe_path())?;
    let root = from_wide(&name);
    let id = root
        .strip_prefix(r"\\?\")
        .and_then(|s| s.strip_suffix('\\'))
        .filter(|s| s.starts_with("Volume{") && s.ends_with('}'))
        .ok_or_else(unsafe_path)?;
    if device(id)? != expected ||
        // SAFETY: the system-supplied volume root includes the trailing separator.
        unsafe { GetDriveTypeW(&HSTRING::from(&root)) } != DRIVE_FIXED
    {
        return Err(unsafe_path());
    }
    Ok(root)
}

fn ntfs(root: HANDLE) -> AppResult<u32> {
    // winnt.h: file system preserves and enforces access-control lists.
    const FILE_PERSISTENT_ACLS: u32 = 8;
    let (mut serial, mut flags, mut fs) = (0, 0, [0; 32]);
    // SAFETY: open disk root and correctly sized output buffers.
    unsafe {
        GetVolumeInformationByHandleW(
            root,
            None,
            Some(&mut serial),
            None,
            Some(&mut flags),
            Some(&mut fs),
        )
    }
    .map_err(|_| unsafe_path())?;
    if flags & FILE_PERSISTENT_ACLS == 0 || !from_wide(&fs).eq_ignore_ascii_case("NTFS") {
        return Err(unsafe_path());
    }
    Ok(serial)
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
        || attrs & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DEVICE.0) != 0
        || meta.dwVolumeSerialNumber != serial
    {
        return Err(unsafe_path());
    }
    Ok(meta)
}

fn pin(path: &str, parent: bool) -> AppResult<File> {
    let access = READ_CONTROL.0
        | FILE_READ_ATTRIBUTES.0
        | FILE_TRAVERSE.0
        | if parent { FILE_ADD_FILE.0 } else { 0 };
    // SAFETY: NUL-free, existing path built from a volume GUID and checked
    // components. OPEN_REPARSE_POINT applies to the final component on each step.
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
    chain: Vec<File>,
    pub(super) prefix: String,
}

impl<'a> Parent<'a> {
    pub(super) fn open(
        dest: &Destination<'a>,
        user: &str,
        cancelled: &impl Fn() -> bool,
    ) -> AppResult<Self> {
        let root = volume_root(dest.drive)?;
        let mut prefix = root.clone();
        let mut chain = Vec::with_capacity(dest.dirs.len() + 1);
        let mut serial = 0;
        for i in 0..=dest.dirs.len() {
            check(cancelled)?;
            let last = i == dest.dirs.len();
            if i > 0 {
                prefix.push_str(dest.dirs[i - 1]);
            }
            let dir = pin(&prefix, last)?;
            let h = handle(&dir);
            if i == 0 {
                serial = ntfs(h)?;
            } else {
                prefix.push('\\');
            }
            info(h, serial, true)?;
            Descriptor::query(h)?.verify_directory(user, last)?;
            chain.push(dir);
        }
        Ok(Self {
            drive: dest.drive,
            root,
            serial,
            chain,
            prefix,
        })
    }

    pub(super) fn handle(&self) -> HANDLE {
        handle(self.chain.last().expect("includes at least the root"))
    }

    pub(super) fn verify(&self, user: &str, cancelled: &impl Fn() -> bool) -> AppResult<()> {
        if volume_root(self.drive)? != self.root {
            return Err(unsafe_path());
        }
        for (i, dir) in self.chain.iter().enumerate() {
            check(cancelled)?;
            let h = handle(dir);
            info(h, self.serial, true)?;
            Descriptor::query(h)?.verify_directory(user, i + 1 == self.chain.len())?;
        }
        Ok(())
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
