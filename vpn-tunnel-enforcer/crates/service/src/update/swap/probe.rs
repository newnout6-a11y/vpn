//! A staged exe must start on this Windows before it takes the service's place (svcupd-a9): its
//! trial counts inside the new exe, so one that never reaches its own code (an import this
//! Windows lacks, an antivirus that refuses the new file) would never roll back. It runs once,
//! with an argument no build accepts: the usage exit code shows that the loader and `main` ran.
use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::GetBinaryTypeW;
use windows::Win32::System::WindowsProgramming::{SCS_32BIT_BINARY, SCS_64BIT_BINARY};
use windows::core::HSTRING;

/// `vpnte-service.exe`'s exit code for bad arguments (main.rs).
const USAGE_EXIT: i32 = 2;
/// The usage line takes milliseconds; an antivirus may scan a new file for some seconds first.
const WAIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(50);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows may display a modal "Unsupported 16-Bit Application" dialog
/// inside CreateProcess for a non-program named .exe, before the child
/// timeout even starts. Only pass a Windows image to the real start probe.
fn check_image(exe: &Path) -> io::Result<()> {
    let mut kind = 0;
    // SAFETY: the NUL-terminated path and writable result live through the call.
    unsafe { GetBinaryTypeW(&HSTRING::from(exe.as_os_str()), &mut kind) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))?;
    match kind {
        SCS_32BIT_BINARY | SCS_64BIT_BINARY => Ok(()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// `Ok` when `exe` started and answered a bad argument with its usage exit code. Blocking.
pub fn probe(exe: &Path) -> io::Result<()> {
    check_image(exe)?;
    let mut child = Command::new(exe)
        .arg("--start-probe")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            // Our own child: it goes with the probe.
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(POLL);
    };
    match status.code() {
        Some(USAGE_EXIT) => Ok(()),
        code => Err(io::Error::other(format!("exit code {code:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::testkit::TempDir;

    /// AT-06-003: reject a non-program before spawn and a real program if it returns
    /// anything other than the service's usage code.
    #[test]
    fn only_an_exe_that_starts_and_answers_with_its_usage_code_passes() {
        let dir = TempDir::new("probe");
        let fake = dir.path().join("vpnte-service-9.9.9.exe");
        std::fs::write(&fake, b"not a program").expect("fake");
        check_image(&fake).expect_err("invalid executable must never reach CreateProcess");
        assert!(probe(&fake).is_err());
        // The test binary itself starts, but its harness refuses the argument with code 101.
        let me = std::env::current_exe().expect("test exe");
        check_image(&me).expect("Windows image");
        let err = probe(&me).expect_err("not the usage code");
        assert!(err.to_string().contains("exit code"), "{err}");
    }
}
