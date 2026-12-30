use std::collections::HashMap;

use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTSEnumerateProcessesW, WTSFreeMemory,
};

/// Session id of every process from the session list. Unlike `ProcessIdToSessionId` it opens no
/// process, so it covers another user's processes, which a standard user cannot open. Empty when
/// the list is unavailable: then no process counts as another session's.
pub fn sessions() -> HashMap<u32, u32> {
    let mut info: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: two valid out pointers; on success `info` is freed with WTSFreeMemory below.
    let listed = unsafe {
        WTSEnumerateProcessesW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
    };
    if listed.is_err() || info.is_null() {
        return HashMap::new();
    }
    // SAFETY: on success `info` points to `count` initialised entries owned by wtsapi32 until
    // the free below.
    let map = unsafe { std::slice::from_raw_parts(info, count as usize) }
        .iter()
        .map(|p| (p.ProcessId, p.SessionId))
        .collect();
    // SAFETY: `info` came from WTSEnumerateProcessesW and is freed exactly once.
    unsafe { WTSFreeMemory(info.cast()) };
    map
}
