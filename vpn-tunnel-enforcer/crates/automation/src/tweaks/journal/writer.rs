//! Which process saved the journal last. A crash watcher rolls back only what its own app left:
//! once another process (the next start, an uninstall helper) has written the journal, the
//! obligations are that process's to handle, and a late watcher must not undo a session it
//! did not see start.
use std::io::{self, Error, ErrorKind};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, FILETIME, HANDLE,
    STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows::core::Owned;

/// A process across PID reuse: its id and its start time (FILETIME ticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Writer {
    pub pid: u32,
    pub started: u64,
}

impl Writer {
    /// This process (`started` = 0 if Windows cannot tell: never equal to a real start).
    pub fn current() -> Self {
        // SAFETY: plain calls; the pseudo handle of the current process needs no closing.
        let (pid, handle) = unsafe { (GetCurrentProcessId(), GetCurrentProcess()) };
        Self {
            pid,
            started: started(handle).unwrap_or(0),
        }
    }

    /// The process `pid` behind `handle` (opened with at least
    /// `PROCESS_QUERY_LIMITED_INFORMATION`).
    pub fn of_process(pid: u32, handle: HANDLE) -> windows::core::Result<Self> {
        Ok(Self {
            pid,
            started: started(handle)?,
        })
    }

    /// Legacy status helper. A maintenance rollback uses the checked form: it
    /// must not mistake an unreadable process or a failed wait for an exit.
    pub fn is_running(self) -> bool {
        self.try_is_running().unwrap_or(false)
    }

    /// Check PID, start time and exit state. A PID reused after reboot (including
    /// by a `SYSTEM` or PPL service that denies `OpenProcess`) is not the writer.
    /// An inaccessible process that could still be a live elevated instance of
    /// this executable returns `Err` so rollback fails closed.
    pub fn try_is_running(self) -> io::Result<bool> {
        if self.pid == 0 || self.started == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        // SAFETY: plain call with a nonzero PID; the handle is owned at once.
        let handle = match unsafe { OpenProcess(access, false, self.pid) } {
            Ok(handle) => handle,
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(false),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                return self.check_access_denied(e);
            }
            Err(e) => return Err(Error::other(e)),
        };
        // SAFETY: a fresh handle of ours.
        let handle = unsafe { Owned::new(handle) };
        if started(*handle).map_err(Error::other)? != self.started {
            return Ok(false);
        }
        // SAFETY: a valid handle with SYNCHRONIZE; a zero timeout only polls.
        match unsafe { WaitForSingleObject(*handle, 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(Error::last_os_error()),
        }
    }

    fn check_access_denied(self, denied: windows::core::Error) -> io::Result<bool> {
        // Some system processes (e.g. `audiodg.exe`) deny `PROCESS_SYNCHRONIZE`
        // while still allowing `PROCESS_QUERY_LIMITED_INFORMATION`.
        // SAFETY: plain call with a nonzero PID; the handle is owned at once.
        match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, self.pid) } {
            Ok(handle) => {
                // SAFETY: a fresh handle of ours.
                let handle = unsafe { Owned::new(handle) };
                if started(*handle).map_err(Error::other)? != self.started {
                    return Ok(false);
                }
                let mut code = 0u32;
                // SAFETY: `handle` carries `PROCESS_QUERY_LIMITED_INFORMATION` and `code` is valid.
                unsafe { GetExitCodeProcess(*handle, &mut code) }.map_err(Error::other)?;
                return Ok(code == STILL_ACTIVE.0 as u32);
            }
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(false),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {}
            Err(e) => return Err(Error::other(e)),
        }

        // `SYSTEM`/PPL services and elevated processes deny `OpenProcess` to an
        // unelevated caller, but ToolHelp still exposes every process's image
        // basename without elevation.
        let snapshot_exe = lookup_exe_name(self.pid)?;
        let own_exe = current_exe_name();
        classify_access_denied(snapshot_exe.as_deref(), own_exe.as_deref(), denied)
    }
}

fn classify_access_denied(
    snapshot_exe: Option<&str>,
    own_exe: Option<&str>,
    denied: windows::core::Error,
) -> io::Result<bool> {
    let Some(actual_exe) = snapshot_exe else {
        // The PID disappeared between `OpenProcess` and the snapshot.
        return Ok(false);
    };
    if let Some(expected_exe) = own_exe
        && !same_image_name(actual_exe, expected_exe)
    {
        // A foreign `SYSTEM`/PPL process (e.g. `svchost.exe`, `System`, `lsass.exe`)
        // reused the old PID after crash or reboot.
        return Ok(false);
    }
    // Same image name (or own exe unknown): could be a live elevated instance of
    // this app, so fail closed without relying on wall-clock heuristics.
    Err(Error::new(ErrorKind::PermissionDenied, denied))
}

fn same_image_name(left: &str, right: &str) -> bool {
    let a: Vec<u16> = left.encode_utf16().collect();
    let b: Vec<u16> = right.encode_utf16().collect();
    // SAFETY: valid UTF-16 slices; `CompareStringOrdinal` performs exact Windows
    // case-insensitive ordinal comparison (matching NTFS/loader filename rules).
    unsafe { CompareStringOrdinal(&a, &b, true) == CSTR_EQUAL }
}

fn current_exe_name() -> Option<String> {
    std::env::current_exe()
        .ok()?
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

fn lookup_exe_name(pid: u32) -> io::Result<Option<String>> {
    // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 snapshots all processes; handle is owned at once.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(Error::other)?;
    // SAFETY: a fresh snapshot handle returned by `CreateToolhelp32Snapshot`.
    let snap = unsafe { Owned::new(snap) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` is initialized and `snap` is a live snapshot handle.
    if let Err(err) = unsafe { Process32FirstW(*snap, &mut entry) } {
        return if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
            Ok(None)
        } else {
            Err(Error::other(err))
        };
    }
    loop {
        if entry.th32ProcessID == pid {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            return Ok(Some(String::from_utf16_lossy(&entry.szExeFile[..len])));
        }
        // SAFETY: `snap` is live and `entry` holds the previous record.
        if let Err(err) = unsafe { Process32NextW(*snap, &mut entry) } {
            return if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                Ok(None)
            } else {
                Err(Error::other(err))
            };
        }
    }
}

fn started(handle: HANDLE) -> windows::core::Result<u64> {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: four valid out-pointers for the duration of the call.
    unsafe { GetProcessTimes(handle, created, exited, kernel, user)? };
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_a_start_time() {
        let me = Writer::current();
        assert_eq!(me.pid, std::process::id());
        assert_ne!(me.started, 0);
        // SAFETY: the pseudo handle of the current process.
        let again = Writer::of_process(me.pid, unsafe { GetCurrentProcess() }).unwrap();
        assert_eq!(again, me);
    }

    /// A live process is running; the same PID with another start time (PID reuse), a PID that
    /// was never used and an exited child are not.
    #[test]
    fn only_the_live_process_itself_is_running() {
        let me = Writer::current();
        assert!(me.is_running());
        assert!(me.try_is_running().unwrap());
        assert!(Writer { pid: 0, ..me }.try_is_running().is_err());
        assert!(Writer { started: 0, ..me }.try_is_running().is_err());
        assert!(
            !Writer {
                started: me.started + 1,
                ..me
            }
            .is_running()
        );
        assert!(
            !Writer {
                pid: u32::MAX - 3,
                started: 1
            }
            .is_running()
        );

        // This test binary again, with a filter that matches nothing: it exits at once.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "no-such-test", "--quiet"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let handle = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&child));
        let it = Writer::of_process(child.id(), handle).unwrap();
        child.wait().unwrap();
        // Still openable (we hold its handle), but exited.
        assert!(!it.is_running());
    }

    /// PID 4 (`System`) denies `OpenProcess` to unelevated callers on Windows 11.
    /// Reusing a writer's old PID for a foreign `SYSTEM`/PPL process must report
    /// `Ok(false)` rather than aborting `--restore-proxy` with `ERROR_ACCESS_DENIED`.
    #[test]
    fn foreign_system_pid_is_not_treated_as_running_or_error() {
        let me = Writer::current();
        let system = Writer {
            pid: 4,
            started: me.started,
        };
        assert!(!system.try_is_running().unwrap());
    }

    #[test]
    fn access_denied_classification_distinguishes_foreign_and_same_image() {
        let denied = || windows::core::Error::from_hresult(ERROR_ACCESS_DENIED.to_hresult());

        // Disappeared between OpenProcess and snapshot -> dead.
        assert!(!classify_access_denied(None, Some("vpn-tunnel-enforcer.exe"), denied()).unwrap());
        // Foreign SYSTEM/PPL image -> dead.
        assert!(
            !classify_access_denied(
                Some("svchost.exe"),
                Some("vpn-tunnel-enforcer.exe"),
                denied()
            )
            .unwrap()
        );
        // Same image name (ASCII or Unicode case-folded) -> could be live elevated app -> fail closed.
        for (actual, expected) in [
            ("VPN-TUNNEL-ENFORCER.EXE", "vpn-tunnel-enforcer.exe"),
            ("КЛИЕНТ.EXE", "клиент.exe"),
        ] {
            let err = classify_access_denied(Some(actual), Some(expected), denied()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }
        // Unknown own exe -> fail closed.
        let err = classify_access_denied(Some("svchost.exe"), None, denied()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }
}
