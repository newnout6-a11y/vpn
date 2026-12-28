//! Desktop configuration exports. Writes atomically via a unique staging file
//! with `delete_on_close` armed before the first byte and commits through a
//! handle-pinned `FileRenameInfo` (replacing an existing regular file once the
//! user confirmed overwrite in the Save dialog). Secret exports on ACL-capable
//! local volumes (NTFS/ReFS) receive a protected private DACL (`SYSTEM` + user)
//! at creation time without rejecting normal user folders that carry extra
//! Windows/sandbox ACEs, OneDrive cloud-file folders, or removable USB drives.
use std::fs::File;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_SHARING_VIOLATION, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_RENAME_INFO_0, FILE_SHARE_NONE, FileDispositionInfo, FileRenameInfo, READ_CONTROL,
    SetFileInformationByHandle,
};
use windows::Win32::System::Com::CoCreateGuid;
use windows::core::HSTRING;

mod acl;
mod namespace;
#[cfg(test)]
mod tests;

use acl::Descriptor;
use namespace::{Destination, Parent};

const LIMIT: usize = 16 << 20;
const CHUNK: usize = 64 << 10;

/// Save to a user-selected path on a local or removable disk volume. A caller
/// must obtain the user's consent before supplying secrets. Blocking: use the
/// app's I/O lane. Cancellation before the final rename leaves any existing
/// destination untouched. A completed rename wins a concurrent cancellation;
/// no post-commit error.
pub fn save(
    path: &Path,
    data: &[u8],
    with_secrets: bool,
    cancelled: impl Fn() -> bool,
) -> AppResult<()> {
    check(&cancelled)?;
    if data.len() > LIMIT {
        return Err(AppError::validation(Msg::new(
            "winnet.configExport.tooLarge",
        )));
    }
    if data.is_empty() {
        return Err(write_failed());
    }
    let dest = Destination::parse(path)?;
    let parent = Parent::open(&dest, &cancelled)?;
    let previous = parent.existing_target(dest.leaf)?;
    let private_user = if with_secrets && parent.persistent_acls {
        Some(crate::single_instance::user_sid().map_err(|_| unsafe_path())?)
    } else {
        None
    };
    check(&cancelled)?;
    let mut stage = Stage::new(&parent, private_user.as_deref())?;
    emit(&mut stage.file, data, &cancelled)?;
    stage.file.sync_all().map_err(|_| write_failed())?;
    parent.verify(&cancelled)?;
    // NTFS can discount a pending-delete link. Recheck the complete, synced
    // file only after clearing that flag, with rollback still armed on Drop.
    stage.delete_on_close(false)?;
    stage.verify(&parent, private_user.as_deref(), data.len())?;
    let target = Rename::new(
        &format!("{}{}", parent.prefix, dest.leaf),
        previous.is_some(),
    )?;
    check(&cancelled)?;
    if parent.existing_target(dest.leaf)? != previous {
        return Err(AppError::conflict(Msg::new(
            "winnet.configExport.chooseAnother",
        )));
    }
    stage.publish(&target)
}

fn check(cancelled: &impl Fn() -> bool) -> AppResult<()> {
    if cancelled() {
        Err(AppError::cancelled())
    } else {
        Ok(())
    }
}

fn unsafe_path() -> AppError {
    AppError::msg(
        ErrorKind::Permission,
        Msg::new("winnet.configExport.unsafePath"),
    )
}

fn write_failed() -> AppError {
    AppError::msg(
        ErrorKind::Internal,
        Msg::new("winnet.configExport.writeFailed"),
    )
}

fn emit(output: &mut impl Write, data: &[u8], cancelled: &impl Fn() -> bool) -> AppResult<()> {
    for part in data.chunks(CHUNK) {
        check(cancelled)?;
        output.write_all(part).map_err(|_| write_failed())?;
    }
    check(cancelled)
}

fn handle(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

/// Owns the one handle used from CreateNew through publication. Rollback is
/// by this handle only, never by reopening or unlinking a path.
struct Stage {
    file: File,
    // True only while the OS has not yet armed deletion and the name
    // has not been published. Never issue a second disposition on success.
    needs_cleanup: bool,
}

impl Stage {
    fn new(parent: &Parent, private_user: Option<&str>) -> AppResult<Self> {
        let sd = private_user.map(Descriptor::private).transpose()?;
        // SAFETY: no inputs; the OS generates the opaque staging name.
        let id = unsafe { CoCreateGuid() }
            .map_err(|_| write_failed())?
            .to_u128();
        let path = HSTRING::from(format!("{}.vpnte-export-{id:032x}.tmp", parent.prefix));
        let attrs = sd.as_ref().map(Descriptor::attributes);
        let access = FILE_GENERIC_WRITE.0
            | FILE_READ_ATTRIBUTES.0
            | DELETE.0
            | if sd.is_some() { READ_CONTROL.0 } else { 0 };
        // SAFETY: the name and optional non-inheritable descriptor live through the call.
        // CREATE_NEW never acquires a pre-existing staging file.
        let h = unsafe {
            CreateFileW(
                &path,
                access,
                FILE_SHARE_NONE,
                attrs.as_ref().map(std::ptr::from_ref),
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|_| write_failed())?;
        // SAFETY: CreateFileW returned a fresh handle owned solely by this File.
        let mut stage = Self {
            file: unsafe { File::from_raw_handle(h.0) },
            needs_cleanup: true,
        };
        stage.verify(parent, private_user, 0)?;
        // Mark for deletion before the first byte: even a process exit during
        // writing leaves no partial file behind.
        stage.delete_on_close(true)?;
        Ok(stage)
    }

    fn verify(&self, parent: &Parent, private_user: Option<&str>, len: usize) -> AppResult<()> {
        let h = handle(&self.file);
        parent.verify_file(h, len)?;
        if let Some(user) = private_user {
            Descriptor::query(h)?.verify_file(user)?;
        }
        Ok(())
    }

    fn delete_on_close(&mut self, delete: bool) -> AppResult<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
        // SAFETY: a live DELETE handle and the exact fixed-size info class.
        unsafe {
            SetFileInformationByHandle(
                handle(&self.file),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }
        .map_err(|_| write_failed())?;
        self.needs_cleanup = !delete;
        Ok(())
    }

    fn publish(mut self, target: &Rename) -> AppResult<()> {
        // SAFETY: valid source handle, properly aligned `FILE_RENAME_INFO`
        // buffer sized to hold the header plus full UTF-16 destination path.
        unsafe {
            SetFileInformationByHandle(
                handle(&self.file),
                FileRenameInfo,
                target.as_ptr(),
                target.byte_len(),
            )
        }
        .map_err(|err| {
            if err.code() == ERROR_ALREADY_EXISTS.to_hresult()
                || err.code() == ERROR_FILE_EXISTS.to_hresult()
                || err.code() == ERROR_SHARING_VIOLATION.to_hresult()
            {
                AppError::conflict(Msg::new("winnet.configExport.chooseAnother"))
            } else {
                write_failed()
            }
        })?;
        self.needs_cleanup = false;
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.needs_cleanup && self.delete_on_close(true).is_err() {
            tracing::warn!("could not confirm private export staging cleanup");
        }
    }
}

/// Dynamically sized, 8-byte aligned `FILE_RENAME_INFO` buffer.
///
/// Win32 `SetFileInformationByHandle(FileRenameInfo)` rejects a non-null
/// `RootDirectory` with `ERROR_INVALID_PARAMETER (87)` and resolves bare names
/// relative to CWD, so we always supply the full pinned destination path
/// (`\\?\Volume{...}\...` or `\\?\X:\...`) with `RootDirectory = NULL`.
struct Rename {
    words: Vec<u64>,
    len: usize,
}

const RENAME_NAME_OFFSET: usize = std::mem::offset_of!(FILE_RENAME_INFO, FileName);

const _: () = {
    assert!(align_of::<u64>() >= align_of::<FILE_RENAME_INFO>());
    assert!(RENAME_NAME_OFFSET >= size_of::<FILE_RENAME_INFO_0>() + size_of::<HANDLE>() + 4);
};

impl Rename {
    fn new(full_path: &str, replace: bool) -> AppResult<Self> {
        let units: Vec<u16> = full_path.encode_utf16().collect();
        if units.is_empty() || units.len() > 32_760 {
            return Err(unsafe_path());
        }
        let name_bytes = units.len() * size_of::<u16>();
        let total = RENAME_NAME_OFFSET + name_bytes + size_of::<u16>();
        let mut words = vec![0u64; total.div_ceil(size_of::<u64>())];
        let base = words.as_mut_ptr().cast::<u8>();
        // SAFETY: `words` is 8-byte aligned (`>= align_of::<FILE_RENAME_INFO>()`)
        // and allocated for at least `total` bytes covering header + UTF-16 + NUL.
        unsafe {
            let info = base.cast::<FILE_RENAME_INFO>();
            // The dialog may have confirmed an existing file. A new path must
            // remain create-only even if another writer wins the final race.
            (*info).Anonymous = FILE_RENAME_INFO_0 {
                Flags: u32::from(replace),
            };
            (*info).RootDirectory = HANDLE::default();
            (*info).FileNameLength = name_bytes as u32;
            std::ptr::copy_nonoverlapping(
                units.as_ptr(),
                base.add(RENAME_NAME_OFFSET).cast::<u16>(),
                units.len(),
            );
        }
        Ok(Self { words, len: total })
    }

    fn as_ptr(&self) -> *const std::ffi::c_void {
        self.words.as_ptr().cast()
    }

    fn byte_len(&self) -> u32 {
        self.len as u32
    }
}
