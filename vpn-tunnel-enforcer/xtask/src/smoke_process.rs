//! Bounded helpers for the disposable installer smoke test. Pipes read only
//! after wait can block on a full buffer or a descendant retaining a writer.
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CAP: u64 = 1 << 20;

/// Never reuse, run from, or recursively remove a pre-existing temp folder.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir();
        for _ in 0..64 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = parent.join(format!("vpnte-smoke-{}-{id}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no fresh smoke-test directory"))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_output(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(CAP + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CAP {
        return Err(io::Error::other("smoke command output exceeds 1 MiB"));
    }
    Ok(bytes)
}

fn pause(deadline: Instant) {
    std::thread::sleep(
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50)),
    );
}

fn stop(child: &mut Child) -> io::Result<()> {
    // Stop only this command's tree. Give taskkill its own finite budget.
    #[cfg(windows)]
    if let Ok(mut tool) = Command::new("taskkill.exe")
        .args(["/PID", &child.id().to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let limit = Instant::now() + Duration::from_secs(3);
        while matches!(tool.try_wait(), Ok(None)) {
            if Instant::now() >= limit {
                let _ = tool.kill();
                break;
            }
            pause(limit);
        }
    }
    let _ = child.kill();
    let limit = Instant::now() + Duration::from_secs(3);
    while child.try_wait()?.is_none() {
        if Instant::now() >= limit {
            return Err(io::Error::other("smoke command exit not confirmed"));
        }
        pause(limit);
    }
    Ok(())
}

pub(crate) fn run(mut cmd: Command, timeout: Duration) -> io::Result<Option<Output>> {
    let scratch = Scratch::new()?;
    let out = scratch.path().join("stdout");
    let err = scratch.path().join("stderr");
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(File::create_new(&out)?)
        .stderr(File::create_new(&err)?)
        .spawn()?;
    drop(cmd);
    let deadline = Instant::now() + timeout;
    loop {
        let status = match child.try_wait() {
            Ok(Some(status)) => status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    stop(&mut child)?;
                    return Ok(None);
                }
                if [&out, &err]
                    .iter()
                    .any(|p| fs::metadata(p).is_ok_and(|m| m.len() > CAP))
                {
                    stop(&mut child)?;
                    return Err(io::Error::other("smoke command output exceeds 1 MiB"));
                }
                pause(deadline);
                continue;
            }
            Err(e) => {
                let _ = stop(&mut child);
                return Err(e);
            }
        };
        return Ok(Some(Output {
            status,
            stdout: read_output(&out)?,
            stderr: read_output(&err)?,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn child_fixture() {
        match std::env::var("VPNTE_SMOKE_TEST_CHILD").as_deref() {
            Ok("busy") => std::thread::sleep(Duration::from_secs(30)),
            Ok("output") => {
                io::stdout().write_all(&vec![b'x'; 200_000]).unwrap();
                io::stderr().write_all(&vec![b'y'; 200_000]).unwrap();
            }
            Ok("oversized") => io::stdout()
                .write_all(&vec![b'a'; CAP as usize + 1])
                .unwrap(),
            _ => {}
        }
    }

    fn child(mode: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        let tests = module_path!().split_once("::").unwrap().1;
        cmd.args(["--exact", &format!("{tests}::child_fixture"), "--nocapture"])
            .env("VPNTE_SMOKE_TEST_CHILD", mode);
        cmd
    }

    #[test]
    fn large_stdout_and_stderr_are_drained_and_bounded() {
        let timeout = Duration::from_secs(5);
        let out = run(child("output"), timeout).unwrap().unwrap();
        assert!(out.status.success());
        assert!(out.stdout.len() >= 200_000 && out.stderr.len() >= 200_000);
        assert!(run(child("oversized"), timeout).is_err());
    }

    #[test]
    fn silent_child_cannot_stall_the_smoke_test() {
        assert!(
            run(child("busy"), Duration::from_millis(150))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn scratch_lifetime_is_private_to_one_step() {
        let a = Scratch::new().unwrap();
        let b = Scratch::new().unwrap();
        let first = a.path().to_owned();
        assert_ne!(first, b.path());
        fs::write(first.join("temporary"), b"owned").unwrap();
        drop(a);
        assert!(!first.exists());
        assert!(b.path().exists());
    }
}
