//! Private desktop configuration exports. Both export forms use the same
//! restrictions; a classification mistake must never weaken file permissions.
//! No process launch, post-creation ACL repair or path-based replacement.
use std::fs::File;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HANDLE};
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

/// Save to a **new** name on a fixed local NTFS volume. A caller must obtain the
/// user's consent before supplying secrets. Blocking: use the app's I/O lane.
/// Cancellation before the final rename leaves the chosen name untouched. A
/// completed rename wins a concurrent cancellation; no post-commit error.
pub fn save(
    path: &Path,
    data: &[u8],
    _with_secrets: bool,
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
    let user = crate::single_instance::user_sid().map_err(|_| unsafe_path())?;
    let parent = Parent::open(&dest, &user, &cancelled)?;
    check(&cancelled)?;
    let mut stage = Stage::new(&parent, &user)?;
    emit(&mut stage.file, data, &cancelled)?;
    stage.file.sync_all().map_err(|_| write_failed())?;
    parent.verify(&user, &cancelled)?;
    // NTFS can discount a pending-delete link. Recheck the complete, synced
    // file only after clearing that flag, with rollback still armed on Drop.
    stage.delete_on_close(false)?;
    stage.verify(&parent, &user, data.len())?;
    let target = Rename::new(parent.handle(), dest.leaf)?;
    check(&cancelled)?;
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
    fn new(parent: &Parent, user: &str) -> AppResult<Self> {
        let sd = Descriptor::private(user)?;
        // SAFETY: no inputs; the OS generates the opaque staging name.
        let id = unsafe { CoCreateGuid() }
            .map_err(|_| write_failed())?
            .to_u128();
        let path = HSTRING::from(format!("{}.vpnte-export-{id:032x}.tmp", parent.prefix));
        let attrs = sd.attributes();
        // SAFETY: the name and non-inheritable descriptor live through the call.
        // CREATE_NEW never acquires a pre-existing staging file.
        let h = unsafe {
            CreateFileW(
                &path,
                FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | DELETE.0,
                FILE_SHARE_NONE,
                Some(&attrs),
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
        stage.verify(parent, user, 0)?;
        // Mark for deletion before the first byte: even a process exit during
        // writing leaves no partial plaintext file behind.
        stage.delete_on_close(true)?;
        Ok(stage)
    }

    fn verify(&self, parent: &Parent, user: &str, len: usize) -> AppResult<()> {
        let h = handle(&self.file);
        parent.verify_file(h, len)?;
        Descriptor::query(h)?.verify_file(user)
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
        // SAFETY: valid source handle and pinned parent. The structure's
        // layout is checked below, and the name fits the embedded buffer.
        unsafe {
            SetFileInformationByHandle(
                handle(&self.file),
                FileRenameInfo,
                std::ptr::from_ref(target).cast(),
                size_of::<Rename>() as u32,
            )
        }
        .map_err(|err| {
            if err.code() == ERROR_ALREADY_EXISTS.to_hresult()
                || err.code() == ERROR_FILE_EXISTS.to_hresult()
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

/// FILE_RENAME_INFO has a flexible array member. A full NTFS component
/// fits here with room for a zero, without a reinterpretation of a Vec<u8>.
#[repr(C)]
struct Rename {
    options: FILE_RENAME_INFO_0,
    directory: HANDLE,
    bytes: u32,
    name: [u16; 256],
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Rename, options) == offset_of!(FILE_RENAME_INFO, Anonymous));
    assert!(offset_of!(Rename, directory) == offset_of!(FILE_RENAME_INFO, RootDirectory));
    assert!(offset_of!(Rename, bytes) == offset_of!(FILE_RENAME_INFO, FileNameLength));
    assert!(offset_of!(Rename, name) == offset_of!(FILE_RENAME_INFO, FileName));
};

impl Rename {
    fn new(directory: HANDLE, leaf: &str) -> AppResult<Self> {
        let units = leaf.encode_utf16().collect::<Vec<_>>();
        if !(1..=255).contains(&units.len()) {
            return Err(unsafe_path());
        }
        let mut name = [0; 256];
        name[..units.len()].copy_from_slice(&units);
        Ok(Self {
            // All bits clear, including ReplaceIfExists. Never replace an old
            // version or a new object that appeared while the dialog was open.
            options: FILE_RENAME_INFO_0 { Flags: 0 },
            directory,
            bytes: (units.len() * 2) as u32,
            name,
        })
    }
}
