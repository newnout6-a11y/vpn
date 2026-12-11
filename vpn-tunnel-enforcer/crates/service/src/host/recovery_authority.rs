//! Narrow authority for an explicit policy choice during passive startup recovery.
//! No registry, WFP or active-service authority is delegated here.
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, Prefix};

use crate::host::killswitch::encode_recovered_policy;
use tokio::net::windows::named_pipe::NamedPipeServer;
use vpnte_base::types::KillSwitchLevel;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_TOKEN, HANDLE};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, PSID, RevertToSelf,
    SECURITY_IMPERSONATION_LEVEL, SECURITY_MAX_SID_SIZE, SecurityIdentification, TOKEN_ELEVATION,
    TOKEN_QUERY, TokenElevation, TokenImpersonationLevel, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinInteractiveSid,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::{BOOL, HSTRING, Owned};

use crate::paths::DataFiles;
use crate::sddl::{self, SecurityDescriptor};

mod publication;
use publication::publish;

/// Call synchronously immediately after the recovery request is read, on the actual
/// server end. The Listener rejects remote clients. No caller-reported identity, PID
/// or executable path participates in this decision.
pub(crate) fn elevated_client(pipe: &NamedPipeServer) -> bool {
    let mut token = HANDLE::default();
    // SAFETY: both calls use the current OS thread and valid local out pointers.
    unsafe {
        match OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) {
            Ok(()) => {
                drop(Owned::new(token));
                return false;
            }
            Err(e) if e.code() == ERROR_NO_TOKEN.to_hresult() => {}
            Err(_) => return false,
        }
        if ImpersonateNamedPipeClient(HANDLE(pipe.as_raw_handle())).is_err() {
            return false;
        }
    }
    let _revert = Revert;
    // SAFETY: current thread impersonates the client; token is owned on success.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) }.is_err() {
        return false;
    }
    // SAFETY: fresh token handle returned by OpenThreadToken and closed once.
    let token = unsafe { Owned::new(token) };
    let mut level = SECURITY_IMPERSONATION_LEVEL::default();
    let mut elevation = TOKEN_ELEVATION::default();
    // SAFETY: each fixed-size Windows token class matches its corresponding output type.
    let elevated = unsafe {
        query(*token, TokenImpersonationLevel, &mut level)
            && level.0 >= SecurityIdentification.0
            && query(*token, TokenElevation, &mut elevation)
            && elevation.TokenIsElevated != 0
    };
    elevated && member(*token, WinInteractiveSid) && member(*token, WinBuiltinAdministratorsSid)
}

struct Revert;
impl Drop for Revert {
    fn drop(&mut self) {
        // SAFETY: the guard exists only on the thread after successful impersonation.
        if unsafe { RevertToSelf() }.is_err() {
            // A thread that cannot drop its borrowed identity must not continue.
            std::process::abort();
        }
    }
}

unsafe fn query<T>(
    token: HANDLE,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
    out: &mut T,
) -> bool {
    let mut used = 0;
    let capacity = size_of::<T>() as u32;
    // SAFETY: caller matches T to the class; out and remaining length stay live.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some((out as *mut T).cast()),
            capacity,
            &mut used,
        )
    }
    .is_ok()
        && used == capacity
}

fn member(token: HANDLE, kind: WELL_KNOWN_SID_TYPE) -> bool {
    let mut buf = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>())];
    let sid = PSID(buf.as_mut_ptr().cast());
    let mut len = size_of_val(&buf) as u32;
    let mut enabled = BOOL(0);
    // SAFETY: aligned SID buffer, explicit token and live local out pointers. The
    // membership API checks enabled groups and rejects deny-only administrator SIDs.
    unsafe {
        CreateWellKnownSid(kind, None, Some(sid), &mut len).is_ok()
            && CheckTokenMembership(Some(token), sid, &mut enabled).is_ok()
            && enabled.as_bool()
    }
}

/// A positively observed missing policy in specific trusted directories. Fields remain
/// private so neither a request nor a caller can synthesize or weaken the evidence.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RecoveryEvidence {
    root: FILE_ID_INFO,
    private: FILE_ID_INFO,
}

/// Only an absent canonical name is eligible. An existing file (valid, malformed,
/// oversized, or unreadable), a link, an untrusted ACL or an ambiguous error may not
/// be changed. In-place mutation of malformed files is deliberately unsupported.
pub(crate) fn observe_choice(data: &DataFiles) -> io::Result<RecoveryEvidence> {
    let paths = PolicyPaths::open(data)?;
    must_be_missing(&data.protection)?;
    Ok(RecoveryEvidence {
        root: paths.root,
        private: paths.private,
    })
}

/// Commits only a selected level, without accepting settings fields from the client.
/// Run as the service after authorizing and reverting the request thread first.
pub(crate) fn commit_choice(
    data: &DataFiles,
    expected: &RecoveryEvidence,
    level: KillSwitchLevel,
) -> io::Result<()> {
    let paths = PolicyPaths::open(data)?;
    if paths.root != expected.root || paths.private != expected.private {
        return Err(refused());
    }
    must_be_missing(&data.protection)?;
    let bytes = encode_recovered_policy(level).map_err(io::Error::other)?;
    publish(&data.protection, &bytes, create_private_new)
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unconfirmed machine policy recovery",
    )
}

fn must_be_missing(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "existing policy retained",
        )),
    }
}

/// Hold every directory in the canonical path, opening each without following a
/// reparse point and without delete sharing. Check ACLs of the held app directories,
/// and reject UNC, remote and non-fixed-drive targets. No directories are created here.
struct PolicyPaths {
    _held: Vec<File>,
    root: FILE_ID_INFO,
    private: FILE_ID_INFO,
}

impl PolicyPaths {
    fn open(data: &DataFiles) -> io::Result<Self> {
        if data.root != crate::paths::data_dir()? {
            return Err(refused());
        }
        let canonical = DataFiles::new(&data.root);
        if data.private != canonical.private || data.protection != canonical.protection {
            return Err(refused());
        }
        let mut components = data.private.components();
        if !matches!(
            components.next(),
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_))
        ) || components.next() != Some(Component::RootDir)
            || !components.all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(refused());
        }
        let dirs: Vec<_> = data.private.ancestors().filter(|p| p.has_root()).collect();
        let drive = dirs.last().ok_or_else(refused)?;
        // SAFETY: drive name has a root separator, and the HSTRING stays live.
        let drive_kind = unsafe { GetDriveTypeW(&HSTRING::from(drive.as_os_str())) };
        const DRIVE_FIXED: u32 = 3;
        if drive_kind != DRIVE_FIXED {
            return Err(refused());
        }
        let mut held = Vec::with_capacity(dirs.len());
        let (mut root, mut private) = (None, None);
        for path in dirs.into_iter().rev() {
            let handle = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES.0)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(path)?;
            let m = handle.metadata()?;
            if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                return Err(refused());
            }
            if path == data.root {
                if !sddl::path_admin_only(path) {
                    return Err(refused());
                }
                root = Some(file_id(&handle)?);
            } else if path == data.private {
                if !sddl::path_private(path) {
                    return Err(refused());
                }
                private = Some(file_id(&handle)?);
            }
            held.push(handle);
        }
        Ok(Self {
            _held: held,
            root: root.ok_or_else(refused)?,
            private: private.ok_or_else(refused)?,
        })
    }
}

fn file_id(file: &File) -> io::Result<FILE_ID_INFO> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: FileIdInfo matches FILE_ID_INFO and the owned file stays live.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileIdInfo,
            (&raw mut id).cast(),
            size_of_val(&id) as u32,
        )
    }
    .map_err(io::Error::other)?;
    Ok(id)
}

fn create_private_new(path: &Path) -> io::Result<File> {
    // No dependency on inherited ACEs, including inherit-only rules on the parent.
    let descriptor = SecurityDescriptor::from_sddl("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
        .map_err(io::Error::other)?;
    let attributes = descriptor.attributes();
    // SAFETY: both Windows inputs remain live until this non-overwriting create returns.
    let handle = unsafe {
        CreateFileW(
            &HSTRING::from(path.as_os_str()),
            FILE_GENERIC_WRITE.0,
            Default::default(),
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| {
        windows::Win32::Foundation::WIN32_ERROR::from_error(&e).map_or_else(
            || io::Error::other(e),
            |e| io::Error::from_raw_os_error(e.0 as i32),
        )
    })?;
    // SAFETY: fresh handle, transferred to File once.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

#[cfg(test)]
mod tests;
