//! Git target: `http.proxy` / `https.proxy` in the user's global config through `git config
//! --global` (Git's curl backend speaks `socks5h://` natively; `http://` at a SOCKS port would
//! break every clone and fetch). A read failure aborts the apply: the old "error = no proxy"
//! baseline made the rollback delete the user's real proxy (spec G7).
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vpnte_base::types::ProxyKind;
use vpnte_core::net::HostPort;
use vpnte_winnet::registry::{Access, Hive, Key, View};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

use super::endpoint::proxy_url;
use super::journal::{Feature, GitKey, Target, Val};

/// A `git config` call that has not finished by then is killed (the old app used 10 s).
const TIMEOUT: Duration = Duration::from_secs(10);

/// A Git key must fit in one journal value; never truncate or merge a list.
const MAX_VALUE: usize = 4096;

pub(super) fn reversible(value: &str) -> bool {
    value.len() <= MAX_VALUE && !value.chars().any(char::is_control)
}

/// How to run Git, and which file `--global` means for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCli {
    /// `git.exe`.
    pub exe: PathBuf,
    /// Passed to the child as `GIT_CONFIG_GLOBAL` (tests use a temp file); `None` = the user's
    /// own global config. Our own environment is never changed.
    pub global_file: Option<PathBuf>,
}

impl GitCli {
    /// Git for Windows from its HKLM install record first (an admin-only directory, so no user
    /// process can have replaced the binary; it also matters when the app runs elevated), else
    /// the first `git.exe` on `PATH`.
    pub fn find() -> Option<GitCli> {
        let exe = registered_git().or_else(|| {
            let path = std::env::var_os("PATH")?;
            std::env::split_paths(&path)
                .map(|dir| dir.join("git.exe"))
                .find(|exe| exe.is_absolute() && exe.is_file())
        })?;
        Some(GitCli {
            exe,
            global_file: None,
        })
    }

    /// Current value; exit code 1 = not set.
    pub fn read(&self, key: GitKey) -> io::Result<Val> {
        // A regular --get hides earlier values. --replace-all would destroy
        // them and an eventual rollback would restore only the last one.
        let out = self.run(&["--null", "--get-all", key.name()])?;
        match out.code {
            0 => out
                .stdout
                .strip_suffix('\0')
                .filter(|text| reversible(text)) // rejects any second value's embedded NUL
                .map(|text| Val::Text(text.to_owned()))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Git proxy is not a single reversible value",
                    )
                }),
            1 if out.stdout.is_empty() => Ok(Val::Absent),
            code => Err(failed("git config --get-all", code)),
        }
    }

    /// One key, one value. Git itself refuses to set/unset a multi-valued key,
    /// even if the second value appeared between our baseline read and write.
    pub fn write(&self, key: GitKey, value: &Val) -> io::Result<bool> {
        let args = match value {
            Val::Text(v) if reversible(v) => vec![key.name(), v],
            Val::Absent => vec!["--unset", key.name()],
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a git config value",
                ));
            }
        };
        let out = self.run(&args)?;
        // Exit 5 on --unset may mean either absent or ambiguous.
        if out.code == 0
            || (out.code == 5 && *value == Val::Absent && self.read(key)? == Val::Absent)
        {
            Ok(false)
        } else {
            Err(failed("git config", out.code))
        }
    }

    fn run(&self, args: &[&str]) -> io::Result<Output> {
        let mut cmd = Command::new(&self.exe);
        cmd.args(["config", "--global"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0);
        if let Some(file) = &self.global_file {
            cmd.env("GIT_CONFIG_GLOBAL", file);
        }
        let mut child = cmd.spawn()?;
        let started = Instant::now();
        // Drain concurrently: even one unusually long value can fill the pipe
        // before Git exits. Reading one byte beyond "value + NUL" bounds both
        // allocation and parsing without accepting a prefix as the real value.
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let pipe = child.stdout.take();
        let wait = || -> io::Result<_> {
            std::thread::Builder::new().spawn(move || {
                let output = pipe
                    .ok_or_else(|| io::Error::other("no Git output pipe"))
                    .and_then(read_output);
                let _ = send.send(output);
            })?;
            let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "git config timed out");
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if started.elapsed() > TIMEOUT {
                    return Err(timed_out());
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let stdout = receive
                .recv_timeout(TIMEOUT.saturating_sub(started.elapsed()))
                .map_err(|_| timed_out())??;
            Ok((status, stdout))
        };
        let (status, stdout) = wait().inspect_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
        })?;
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout,
        })
    }
}

fn read_output(pipe: impl Read) -> io::Result<String> {
    let mut stdout = String::new();
    pipe.take((MAX_VALUE + 2) as u64)
        .read_to_string(&mut stdout)?;
    if stdout.len() > MAX_VALUE + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Git proxy value too large",
        ));
    }
    Ok(stdout)
}

struct Output {
    code: i32,
    stdout: String,
}

fn failed(what: &str, code: i32) -> io::Error {
    io::Error::other(format!("{what} exited with {code}"))
}

/// `HKLM\SOFTWARE\GitForWindows` `InstallPath` + `\cmd\git.exe` (location inferred, spec §6.8).
fn registered_git() -> Option<PathBuf> {
    let key = Key::open(
        Hive::LocalMachine,
        r"SOFTWARE\GitForWindows",
        Access::Read,
        View::Native,
    )
    .ok()??;
    let dir = key.string("InstallPath").ok()??;
    let exe = Path::new(&dir).join("cmd").join("git.exe");
    exe.is_file().then_some(exe)
}

/// Both keys = the proxy URL.
pub fn plan(addr: &HostPort, kind: ProxyKind) -> Vec<(Feature, Target, Val)> {
    let url = proxy_url(addr, kind);
    GitKey::ALL
        .into_iter()
        .map(|key| (Feature::DevGit, Target::Git { key }, Val::Text(url.clone())))
        .collect()
}

#[cfg(test)]
mod tests;
