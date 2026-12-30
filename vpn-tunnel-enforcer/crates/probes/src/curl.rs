//! Windows' own `curl.exe` as a probe child: the one launcher of the leak self-test and the
//! diagnostics endpoint checks.
//!
//! WHY curl and not our own sockets: the kill switch permits our own executable, so a probe from
//! our process proves nothing; `curl.exe` is deliberately left unpermitted and measures what an
//! arbitrary unprivileged app experiences (B-LT-4, B-SD-5). It is started by absolute path
//! (`%SystemRoot%\System32\curl.exe`): a PATH search from an elevated process would run any
//! planted `curl.exe` as admin (B-LT-3).
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use vpnte_base::http::probe_body::ECHO_LIMIT;

/// The final line comes from curl, never from a header or the page's HTML.
/// Even when curl 7.x cannot cap a chunked transfer, we bound its pipes below.
const MEASURE: &str = "\n%{http_code}|%{local_ip}|%{remote_ip}|%{num_connects}|%{time_total}|%{remote_port}|%{http_connect}|%{size_header}|%{size_download}";
const HEADER_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy)]
struct SessionProxy {
    port: u16,
    connect: bool,
}

/// No .curlrc, proxy, redirects, globbing, cookies or content from a portal redirect.
pub(crate) fn request(max_time_s: u64) -> Vec<String> {
    request_args(max_time_s, None)
}

fn request_args(max_time_s: u64, proxy: Option<SessionProxy>) -> Vec<String> {
    let mut args = vec!["-q".into()];
    match proxy {
        Some(proxy) => args.extend(["--proxy".into(), format!("http://127.0.0.1:{}", proxy.port)]),
        None => args.extend(["--noproxy".into(), "*".into()]),
    }
    args.extend([
        "--globoff".into(),
        "-sS".into(),
        "--include".into(),
        "--max-time".into(),
        max_time_s.to_string(),
        "--max-filesize".into(),
        ECHO_LIMIT.to_string(),
        "--write-out".into(),
        MEASURE.into(),
    ]);
    args
}

/// WinINet uses the HTTP side of our mixed inbound, not SOCKS. Use only the
/// known session port, never a proxy address supplied by the system.
pub(crate) async fn via_proxy(url: &str, port: u16, seconds: u64) -> CurlOutcome {
    let proxy = Some(SessionProxy {
        port,
        connect: url.starts_with("https://"),
    });
    let mut args = request_args(seconds, proxy);
    args.push(url.to_owned());
    run(args, Duration::from_secs(seconds + 3), proxy).await
}

/// Keep the headers local to the transport. Do not expose cookies to the
/// caller. A valid-looking body delivered as a fragment is not an IP echo.
fn unpack(transfer: &str, proxy: Option<SessionProxy>) -> Option<String> {
    let (wire, meta) = transfer.rsplit_once('\n')?;
    let (meta, body_len) = meta.trim_end().rsplit_once('|')?;
    let (meta, head_len) = meta.rsplit_once('|')?;
    let (meta, connect) = meta.rsplit_once('|')?;
    let (meta, port) = meta.rsplit_once('|')?;
    let status = meta.split_once('|')?.0.parse::<u16>().ok()?;
    let body_len = body_len.parse::<usize>().ok()?;
    let head_len = head_len.parse::<usize>().ok()?;
    if head_len > HEADER_LIMIT || body_len > ECHO_LIMIT || wire.len() != head_len + body_len {
        return None;
    }
    let (headers, body) = wire.split_at_checked(head_len)?;
    if status == 0 {
        // A negative control needs evidence of no response at all.
        return wire.is_empty().then(|| format!("\n{meta}"));
    }
    // Verify curl's socket rather than trusting the arguments. A successful
    // proxy handshake is never itself a response from the origin.
    let mut expect_connect = proxy.is_some_and(|p| p.connect);
    if connect.parse::<u16>().ok()? != if expect_connect { 200 } else { 0 } {
        return None;
    }
    if let Some(proxy) = proxy
        && (port.parse::<u16>().ok()? != proxy.port || meta.split('|').nth(2)? != "127.0.0.1")
    {
        return None;
    }
    let mut blocks = headers
        .strip_suffix("\r\n\r\n")?
        .split("\r\n\r\n")
        .peekable();
    while let Some(block) = blocks.next() {
        let mut lines = block.split("\r\n");
        let mut first = lines.next()?.split_ascii_whitespace();
        if !first.next()?.starts_with("HTTP/") {
            return None;
        }
        let code = first.next()?.parse::<u16>().ok()?;
        if expect_connect {
            if code != 200 || blocks.peek().is_none() {
                return None;
            }
            expect_connect = false;
            continue;
        }
        if blocks.peek().is_some() {
            if !(100..200).contains(&code) || code == 101 {
                return None;
            }
            continue;
        }
        if code != status {
            return None;
        }
        let mut declared = None;
        let mut transfer_encoding = false;
        for line in lines {
            let (field, value) = line.split_once(':')?;
            if field.is_empty()
                || field.trim() != field
                || field.eq_ignore_ascii_case("content-range")
            {
                return None;
            }
            if field.eq_ignore_ascii_case("content-length") {
                if declared.is_some() {
                    return None;
                }
                declared = Some(value.trim().parse::<usize>().ok()?);
            }
            transfer_encoding |= field.eq_ignore_ascii_case("transfer-encoding");
        }
        if declared.is_some_and(|n| n != body_len || transfer_encoding) {
            return None;
        }
    }
    Some(format!("{body}\n{meta}"))
}

/// Wire evidence of one transfer. Never log the body or the local address.
pub(crate) struct Response<'a> {
    pub body: &'a str,
    pub status: u16,
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    pub connects: u32,
    pub seconds: f64,
}

impl CurlOutcome {
    /// Decode only the last line. A failed process or an incomplete transfer
    /// is never a successful read even if it happened to write a valid IP.
    pub(crate) fn response(&self) -> Option<Response<'_>> {
        let (body, metadata) = self.stdout.rsplit_once('\n')?;
        if !self.launched || self.exit.is_none() || body.len() > ECHO_LIMIT {
            return None;
        }
        let mut fields = metadata.trim_end().split('|');
        let status = fields.next()?.parse().ok()?;
        let addr = |s: &str| {
            if s.is_empty() {
                Some(None)
            } else {
                s.parse().ok().map(Some)
            }
        };
        let local = addr(fields.next()?)?;
        let remote = addr(fields.next()?)?;
        let connects = fields.next()?.parse().ok()?;
        let seconds: f64 = fields.next()?.parse().ok()?;
        if fields.next().is_some() || !seconds.is_finite() || seconds < 0.0 {
            return None;
        }
        Some(Response {
            body,
            status,
            local,
            remote,
            connects,
            seconds,
        })
    }

    /// A complete HTTP 200 from a single connection with known socket endpoints.
    pub(crate) fn complete(&self) -> Option<Response<'_>> {
        self.response().filter(|r| {
            self.exit == Some(0)
                && r.status == 200
                && r.connects == 1
                && r.remote.is_some()
                && r.local.is_some()
        })
    }
}

/// Characters of stderr kept as evidence.
pub(crate) const STDERR_TAIL: usize = 200;

/// Do not inherit a proxy or a bypass of the explicit session proxy.
const PROXY_VARS: [&str; 8] = [
    "no_proxy",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

/// What one curl run produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurlOutcome {
    /// Exit code; `None` when the process was killed (deadline) or could not be waited for.
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// False when the process could not be started at all.
    pub launched: bool,
}

impl CurlOutcome {
    /// The process could not be started.
    pub fn not_launched() -> Self {
        Self::default()
    }

    /// Last [`STDERR_TAIL`] characters of stderr, trimmed; `None` when empty.
    pub fn stderr_tail(&self) -> Option<String> {
        let text = self.stderr.trim();
        if text.is_empty() {
            return None;
        }
        let skip = text.chars().count().saturating_sub(STDERR_TAIL);
        Some(text.chars().skip(skip).collect())
    }
}

/// `%SystemRoot%\System32\curl.exe`, from `GetSystemDirectoryW` (never a PATH search).
pub fn curl_path() -> Option<PathBuf> {
    let mut buf = [0u16; 260];
    // SAFETY: the buffer is valid for its length; the call writes at most that many UTF-16 units.
    let len =
        unsafe { windows::Win32::System::SystemInformation::GetSystemDirectoryW(Some(&mut buf)) };
    let len = usize::try_from(len)
        .ok()
        .filter(|&n| n > 0 && n < buf.len())?;
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])).join("curl.exe"))
}

/// Runs `curl.exe` hidden, in the app's kill-on-close job, without proxy variables, and kills it
/// after `timeout` (dropping the future kills it too).
pub async fn run_curl(args: Vec<String>, timeout: Duration) -> CurlOutcome {
    run(args, timeout, None).await
}

async fn run(args: Vec<String>, timeout: Duration, proxy: Option<SessionProxy>) -> CurlOutcome {
    let Some(exe) = curl_path().filter(|p| p.is_file()) else {
        return CurlOutcome::not_launched();
    };
    let Ok(job) = vpnte_winnet::process::app_job() else {
        return CurlOutcome::not_launched();
    };
    let mut cmd = tokio::process::Command::new(exe);
    let measured = args.iter().any(|arg| arg == MEASURE);
    cmd.args(&args);
    for var in PROXY_VARS {
        cmd.env_remove(var);
    }
    let Ok(mut child) = vpnte_winnet::process::spawn_hidden(&mut cmd, job) else {
        return CurlOutcome::not_launched();
    };
    // curl never reads stdin here; closing it avoids any wait on input.
    drop(child.stdin.take());
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return CurlOutcome::not_launched();
    };
    let read = async { tokio::try_join!(child.wait(), limited(stdout), limited(stderr)) };
    match tokio::time::timeout(timeout, read).await {
        Ok(Ok((status, stdout, stderr))) => CurlOutcome {
            exit: status.code(),
            stdout: if measured {
                unpack(&stdout, proxy).unwrap_or_default()
            } else {
                stdout
            },
            stderr,
            launched: true,
        },
        // Deadline (the dropped child is killed: `kill_on_drop`) or a failed wait.
        Ok(Err(_)) | Err(_) => CurlOutcome {
            launched: true,
            ..CurlOutcome::default()
        },
    }
}

async fn limited(pipe: impl AsyncRead + Unpin) -> std::io::Result<String> {
    const LIMIT: usize = HEADER_LIMIT + ECHO_LIMIT + 1024;
    let mut bytes = Vec::new();
    pipe.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > LIMIT {
        return Err(std::io::ErrorKind::FileTooLarge.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
