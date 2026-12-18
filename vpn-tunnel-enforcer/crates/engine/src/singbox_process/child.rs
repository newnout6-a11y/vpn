//! One engine child process (sing-box or Xray): hidden spawn inside its own kill-on-close Job,
//! config written to stdin, line pumps into a ring + rotating log + subscribers, exit waiter.
//! Shared by `singbox_process` and `xray_process`; nothing here knows engine specifics beyond
//! the optional readiness marker.
use std::borrow::Cow;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use regex::Regex;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Notify, broadcast, watch};
use tokio::task::JoinHandle;
use vpnte_base::types::Engine;
use vpnte_core::logging::RotatingFile;
use vpnte_core::{net, redact};
use vpnte_winnet::process::{Job, app_job, ctrl_break, spawn_hidden};

use crate::pin;
use crate::tags::{
    DNS_BOOTSTRAP, DNS_BOOTSTRAP_GOOGLE, DNS_BOOTSTRAP_ISP, DNS_BOOTSTRAP_QUAD9, DNS_BOOTSTRAP_TCP,
    DNS_BOOTSTRAP_YANDEX, DNS_DIRECT, DNS_REMOTE, DNS_RESOLVER,
};

mod line;
use line::{MAX_LINE_BYTES, OMITTED};

/// Raw output lines kept per process: fault window, exit tail, live view.
pub(crate) const RING_LINES: usize = 500;
/// Byte cap of the ring (the failure diagnostics read at most this much of a slot's log).
pub(crate) const RING_BYTES: usize = 256 * 1024;
/// How long the waiter lets the pumps drain after the exit before publishing it. The last
/// lines (sing-box `FATAL`, Xray `Failed to start:`) can trail the exit notification.
const DRAIN: Duration = Duration::from_millis(250);
/// Exit code of a process we terminate.
pub const KILL_CODE: i32 = 1;
/// How long a stop waits for the engine's own exit after CTRL_BREAK before it kills. sing-box
/// closes its inbounds (the TUN: Wintun session and adapter) and outbounds; that takes well
/// under a second here, and sing-box itself gives up after 10 s (`FatalStopTimeout`).
pub const GRACEFUL_STOP: Duration = Duration::from_secs(3);
/// How a stop was requested (`EngineChild::state`); ordered, so `fetch_max` never downgrades.
const RUNNING: u8 = 0;
/// CTRL_BREAK requested: an exit now is the engine's own, clean one.
const ASKED: u8 = 1;
/// Terminated by us (stop fallback, compensation, drop).
const KILLED: u8 = 2;
/// Exit tail: last non-empty lines and its character cap (old `stderrTail`).
const TAIL_LINES: usize = 6;
const TAIL_CHARS: usize = 800;
/// Buffered raw lines per subscriber before it lags.
const SUBSCRIBER_BACKLOG: usize = 1024;
/// Secret values shorter than this are not scrubbed: they would mangle ordinary words.
const MIN_SECRET_LEN: usize = 6;

/// How an engine process ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitInfo {
    /// When the exit was observed.
    pub at: SystemTime,
    /// Process exit code (`-1` = 0xFFFFFFFF); [`KILL_CODE`] when we terminated it, 0 after a
    /// graceful stop of sing-box or Xray.
    pub code: Option<i32>,
    /// Last 6 non-empty output lines, redacted, joined with `\n`, at most 800 chars.
    pub stderr_tail: String,
    /// The app asked for this exit (stop, compensation, drop): not a crash.
    pub user_initiated: bool,
    /// The engine ended by itself after our CTRL_BREAK, without the kill: sing-box closed its
    /// TUN (Wintun removes the adapter only then). `false` = killed, crashed, or never asked.
    pub graceful: bool,
    /// Loopback ports the engine reported it could not bind (`listen tcp 127.0.0.1:<p>: bind: …`).
    pub bind_failures: Vec<u16>,
    /// The English WSAEACCES text appeared without a parsable address.
    pub access_denied: bool,
}

impl ExitInfo {
    /// The engine died because one of `ports` could not be bound (or Windows refused a socket
    /// with WSAEACCES): the caller may retry once with fresh ports. Matches on Go's
    /// locale-independent `listen … bind:` prefix, so it also works on Russian Windows.
    pub fn binds_any(&self, ports: &[u16]) -> bool {
        self.access_denied || self.bind_failures.iter().any(|p| ports.contains(p))
    }
}

static BIND_FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"listen (?:tcp|udp)[46]? 127\.0\.0\.1:(\d{1,5}): bind:").expect("static regex")
});
static WSAEACCES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)WSAEACCES|An attempt was made to access a socket in a way forbidden")
        .expect("static regex")
});

/// Ports from `listen … 127.0.0.1:<p>: bind:` lines, and whether the WSAEACCES text appeared.
pub(crate) fn bind_evidence<'a>(lines: impl Iterator<Item = &'a str>) -> (Vec<u16>, bool) {
    let mut ports = Vec::new();
    let mut denied = false;
    for line in lines {
        let mut bound = false;
        for cap in BIND_FAILURE.captures_iter(line) {
            bound = true;
            if let Ok(port) = cap[1].parse::<u16>()
                && !ports.contains(&port)
            {
                ports.push(port);
            }
        }
        denied |= !bound && WSAEACCES.is_match(line);
    }
    (ports, denied)
}

/// Exact secret values taken from an engine config (and given by the caller), masked in every
/// line before it reaches a log, an error or the UI. Engine output is untrusted text: Xray echoes
/// config values in build errors (`invalid "password": <publicKey>`), and our own 32-hex slot
/// credentials are not caught by the generic redactor.
#[derive(Clone, Default)]
pub(crate) struct Scrubber {
    /// Longest first, so a secret containing another is replaced whole.
    secrets: Arc<[String]>,
}

impl Scrubber {
    /// Secrets of `config` (JSON values under `redact::is_secret_key` keys) and `extra`.
    pub(crate) fn new(config: &[u8], extra: &[&str]) -> Self {
        let mut found: Vec<String> = extra
            .iter()
            .filter(|s| worth_scrubbing(s))
            .map(|s| (*s).to_owned())
            .collect();
        if let Ok(doc) = serde_json::from_slice::<Value>(config) {
            collect_secrets(&doc, false, &mut found);
        }
        found.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        found.dedup();
        Self {
            secrets: found.into(),
        }
    }

    /// Exact secrets replaced by `<redacted>` (what goes into the log file, which redacts the rest).
    pub(crate) fn exact<'a>(&self, line: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(line);
        for secret in self.secrets.iter() {
            if out.contains(secret.as_str()) {
                out = Cow::Owned(out.replace(secret.as_str(), redact::REDACTED));
            }
        }
        out
    }

    /// Exact secrets, then the app-wide log redaction: safe for errors, tails and the UI.
    pub(crate) fn clean(&self, line: &str) -> String {
        redact::for_log(&self.exact(line)).into_owned()
    }

    /// The old `stderrTail` of non-empty `lines`: the last 6, cleaned, joined, ≤ 800 chars.
    pub(crate) fn tail<S: AsRef<str>>(&self, lines: &[S]) -> String {
        let last = &lines[lines.len().saturating_sub(TAIL_LINES)..];
        let cleaned: Vec<String> = last.iter().map(|l| self.clean(l.as_ref())).collect();
        cleaned.join("\n").chars().take(TAIL_CHARS).collect()
    }
}

fn collect_secrets(v: &Value, secret: bool, out: &mut Vec<String>) {
    match v {
        Value::String(s) if secret && worth_scrubbing(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|i| collect_secrets(i, secret, out)),
        Value::Object(map) => {
            for (key, value) in map {
                collect_secrets(value, redact::is_secret_key(key), out);
            }
        }
        _ => {}
    }
}

/// Our DNS server tags: what the secret-named `server` key holds in DNS rules and resolvers. A
/// reference, not a secret, and the name engine lines carry (`dns/https[dns-remote]`). A test
/// checks this list against every server tag a generated config carries.
const DNS_TAGS: [&str; 9] = [
    DNS_REMOTE,
    DNS_RESOLVER,
    DNS_BOOTSTRAP,
    DNS_DIRECT,
    DNS_BOOTSTRAP_YANDEX,
    DNS_BOOTSTRAP_QUAD9,
    DNS_BOOTSTRAP_GOOGLE,
    DNS_BOOTSTRAP_TCP,
    DNS_BOOTSTRAP_ISP,
];

/// Long enough, not one of our DNS tags, and not a private / loopback address (`127.0.0.1`, the
/// TUN `/30`): those carry no secret and must stay readable (`binds_any` evidence, adapter lines).
fn worth_scrubbing(s: &str) -> bool {
    if s.len() < MIN_SECRET_LEN || DNS_TAGS.contains(&s) {
        return false;
    }
    let host = s.split('/').next().unwrap_or(s);
    match host.parse::<IpAddr>() {
        Ok(ip) => net::is_public_ip(ip),
        Err(_) => true,
    }
}

/// Last raw lines of one process with the instant they were read.
#[derive(Default)]
struct Ring {
    lines: VecDeque<(Instant, Arc<str>)>,
    bytes: usize,
}

impl Ring {
    fn push(&mut self, at: Instant, line: Arc<str>) {
        self.bytes += line.len();
        self.lines.push_back((at, line));
        while self.lines.len() > RING_LINES || self.bytes > RING_BYTES {
            match self.lines.pop_front() {
                Some((_, old)) => self.bytes -= old.len(),
                None => break,
            }
        }
    }
}

/// What the pumps feed and the owner reads.
struct Output {
    ring: Mutex<Ring>,
    log: Option<RotatingFile>,
    log_failed: AtomicBool,
    scrub: Scrubber,
    lines: broadcast::Sender<Arc<str>>,
    marker: Option<Marker>,
    ready: watch::Sender<bool>,
}

/// The line that marks an engine ready. One-shot: the first match flips the ready watch, later
/// lines change nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Marker {
    /// A line that contains the text (sing-box: `sing-box started (`).
    Contains(&'static str),
    /// A line that contains the first text and ends with the second (speed3 S3-02, Xray:
    /// `[Warning] core: Xray 26.11.9 started`; its launch banner has no ` started`).
    Around(&'static str, &'static str),
}

impl Marker {
    pub(crate) fn matches(self, line: &str) -> bool {
        match self {
            Marker::Contains(text) => line.contains(text),
            Marker::Around(inner, end) => line.contains(inner) && line.ends_with(end),
        }
    }
}

impl Output {
    fn on_line(&self, mut raw: String) {
        let trimmed = raw.trim_end_matches(['\r', '\n']).len();
        raw.truncate(trimmed);
        if raw.len() > MAX_LINE_BYTES {
            raw = OMITTED.into();
        }
        if raw.trim().is_empty() {
            return;
        }
        let marks_ready = self.marker.is_some_and(|m| m.matches(&raw));
        let raw: Arc<str> = raw.into();
        if let Some(log) = &self.log {
            // Small appends to an already open file: cheaper than a writer thread per pipe.
            match log.write_line(&self.scrub.exact(&raw)) {
                Ok(()) => self.log_failed.store(false, Ordering::Relaxed),
                Err(err) => {
                    if !self.log_failed.swap(true, Ordering::Relaxed) {
                        tracing::warn!(error = %err, "engine log write failed");
                    }
                }
            }
        }
        // No subscriber is the normal case.
        let _ = self.lines.send(raw.clone());
        self.ring.lock().push(Instant::now(), raw);
        // After the push: whoever wakes on readiness finds the line in the tail.
        if marks_ready {
            self.ready.send_replace(true);
        }
    }

    /// `stop` = the stop state read at the exit ([`RUNNING`] = nobody asked: a crash).
    fn exit_info(&self, at: SystemTime, code: Option<i32>, stop: u8) -> ExitInfo {
        let lines = self.snapshot(None);
        let (bind_failures, access_denied) = bind_evidence(lines.iter().map(|l| &**l));
        ExitInfo {
            at,
            code,
            stderr_tail: self.scrub.tail(&lines),
            user_initiated: stop != RUNNING,
            graceful: stop == ASKED,
            bind_failures,
            access_denied,
        }
    }

    /// Raw lines read at or after `since` (all when `None`), oldest first. The lock covers only
    /// the copy: redaction is slow next to a pump's push, and the pumps wait for this lock.
    fn snapshot(&self, since: Option<Instant>) -> Vec<Arc<str>> {
        let ring = self.ring.lock();
        ring.lines
            .iter()
            .filter(|(at, _)| since.is_none_or(|s| *at >= s))
            .map(|(_, line)| line.clone())
            .collect()
    }
}

/// Reads one pipe line by line until EOF. Engines print UTF-8; anything else is kept lossily.
fn pump<R: AsyncRead + Unpin + Send + 'static>(pipe: R, out: Arc<Output>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::with_capacity(MAX_LINE_BYTES + 1);
        loop {
            match line::next(&mut reader, &mut buf).await {
                Ok(None) => break,
                Ok(Some(line)) => out.on_line(line),
                Err(err) => {
                    tracing::debug!(error = %err, "engine pipe read ended");
                    break;
                }
            }
        }
    })
}

/// Process-local proof that a new engine log has been opened in this directory
/// since observation began. Never made from a timestamp or a pre-existing path.
/// The service creates a fresh observer when the session changes Windows user.
pub struct SessionLogs {
    dir: std::path::PathBuf,
    files: Mutex<std::collections::BTreeMap<String, Arc<LogOpen>>>,
}

#[derive(Default)]
struct LogOpen {
    token: Arc<()>,
    ready: AtomicBool,
}

static OBSERVERS: Mutex<Vec<std::sync::Weak<SessionLogs>>> = Mutex::new(Vec::new());

impl SessionLogs {
    pub fn observe(dir: std::path::PathBuf) -> Arc<Self> {
        let logs = Arc::new(Self {
            dir,
            files: Mutex::default(),
        });
        let mut observers = OBSERVERS.lock();
        observers.retain(|w| w.strong_count() > 0);
        observers.push(Arc::downgrade(&logs));
        logs
    }

    /// An opaque identity, comparable with `Arc::ptr_eq`. No identity while
    /// opening, after uncertain rotation, or for a stem never started here.
    pub fn current(&self, stem: &str) -> Option<Arc<()>> {
        let files = self.files.lock();
        let file = files.get(stem)?;
        file.ready
            .load(Ordering::Acquire)
            .then(|| file.token.clone())
    }

    fn begin(dir: &Path, stem: &str) -> Arc<LogOpen> {
        let file = Arc::new(LogOpen::default());
        for logs in OBSERVERS.lock().iter().filter_map(std::sync::Weak::upgrade) {
            if logs.dir == dir {
                logs.files.lock().insert(stem.to_owned(), file.clone());
            }
        }
        file
    }
}

/// Opens `<dir>/<stem>.log` for a new engine session. Rotate as before, but
/// grant readers a token only if no lines from the old file could remain.
fn open_session_log(dir: &Path, stem: &str) -> Option<RotatingFile> {
    // Revoke before rotation. No observer lock is held over filesystem work.
    let opening = SessionLogs::begin(dir, stem);
    let current = dir.join(format!("{stem}.log"));
    let fresh = match std::fs::metadata(&current) {
        Err(err) => err.kind() == io::ErrorKind::NotFound,
        Ok(m) if m.len() == 0 => true,
        Ok(_) => std::fs::rename(&current, dir.join(format!("{stem}.1.log")))
            .inspect_err(
                |err| tracing::warn!(error = %err, stem, "engine log rotation at start failed"),
            )
            .is_ok(),
    };
    let writer = RotatingFile::engine(dir, stem)
        .inspect_err(|err| tracing::warn!(error = %err, stem, "engine log unavailable"))
        .ok()?;
    opening.ready.store(fresh, Ordering::Release);
    Some(writer)
}

/// How to start one engine process.
pub(crate) struct Spec<'a> {
    pub engine: Engine,
    pub exe: &'a Path,
    pub args: &'a [&'a str],
    /// Written to stdin, which is then closed (the engines read it to EOF).
    pub config: &'a [u8],
    /// Logs directory and file stem (`sing-box`, `xray-a`); `None` = no log file.
    pub log: Option<(&'a Path, &'a str)>,
    /// The line that marks the engine ready.
    pub marker: Option<Marker>,
    pub scrub: Scrubber,
}

/// A running (or exited) engine process. Dropping it kills the process: the Job closes.
pub(crate) struct EngineChild {
    pid: u32,
    job: Job,
    out: Arc<Output>,
    exit: watch::Receiver<Option<ExitInfo>>,
    ready: watch::Receiver<bool>,
    /// [`RUNNING`] / [`ASKED`] / [`KILLED`], read by the waiter at the exit.
    state: Arc<AtomicU8>,
    kill: Arc<Notify>,
}

impl EngineChild {
    /// Spawns the engine (runtime). Errors only when the process cannot be created or put into
    /// its job, or (elevated) when an engine file differs from its pin; everything later (bad
    /// config, early exit) shows up on the exit watch.
    pub(crate) fn spawn(spec: Spec<'_>) -> io::Result<Self> {
        pin::check(spec.engine, spec.exe)?;
        Self::launch(spec)
    }

    /// [`Self::spawn`] without the pin check (tests start stand-in programs with it).
    pub(crate) fn launch(spec: Spec<'_>) -> io::Result<Self> {
        let lease = super::activity::starting()?;
        let job = Job::kill_on_close()?;
        let mut cmd = Command::new(spec.exe);
        cmd.args(spec.args);
        // The engines dir: wintun.dll / libcronet.dll sit next to the exe.
        if let Some(dir) = spec.exe.parent().filter(|d| !d.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        let mut child = spawn_hidden(&mut cmd, &job)?;
        let pid = child.id().unwrap_or_default();
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (ready_tx, ready) = watch::channel(false);
        let out = Arc::new(Output {
            ring: Mutex::default(),
            log: spec.log.and_then(|(dir, stem)| open_session_log(dir, stem)),
            log_failed: AtomicBool::new(false),
            scrub: spec.scrub,
            lines: broadcast::channel(SUBSCRIBER_BACKLOG).0,
            marker: spec.marker,
            ready: ready_tx,
        });
        if let Some(mut stdin) = stdin {
            let config = spec.config.to_vec();
            // A task, not an inline write: a child that never reads stdin must not block us.
            tokio::spawn(async move {
                if let Err(err) = stdin.write_all(&config).await {
                    tracing::debug!(error = %err, "engine config write ended early");
                }
                // Dropping the pipe closes it: the engine reads its config to EOF.
            });
        }
        let pumps = [
            stdout.map(|p| pump(p, out.clone())),
            stderr.map(|p| pump(p, out.clone())),
        ]
        .into_iter()
        .flatten()
        .collect();
        let (exit_tx, exit) = watch::channel(None);
        let state = Arc::new(AtomicU8::new(RUNNING));
        let kill = Arc::new(Notify::new());
        tokio::spawn(wait_exit(
            child,
            lease,
            pumps,
            out.clone(),
            state.clone(),
            kill.clone(),
            exit_tx,
        ));
        Ok(Self {
            pid,
            job,
            out,
            exit,
            ready,
            state,
            kill,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// `Some` once the process has exited (the reaped handle is the proof).
    pub(crate) fn exit_watch(&self) -> watch::Receiver<Option<ExitInfo>> {
        self.exit.clone()
    }

    pub(crate) fn exited(&self) -> Option<ExitInfo> {
        self.exit.borrow().clone()
    }

    pub(crate) fn ready_watch(&self) -> watch::Receiver<bool> {
        self.ready.clone()
    }

    /// Raw lines for in-process consumers (traffic history, live log view). Not redacted.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Arc<str>> {
        self.out.lines.subscribe()
    }

    /// The last `n` lines, redacted, oldest first.
    pub(crate) fn tail(&self, n: usize) -> Vec<String> {
        let lines = self.out.snapshot(None);
        lines[lines.len().saturating_sub(n)..]
            .iter()
            .map(|line| self.out.scrub.clean(line))
            .collect()
    }

    /// Raw lines read at or after `since` (all when `None`), oldest first: classifier input only.
    pub(crate) fn raw_lines(&self, since: Option<Instant>) -> Vec<Arc<str>> {
        self.out.snapshot(since)
    }

    /// The first line satisfying `pred`, redacted.
    pub(crate) fn find_line(&self, pred: impl Fn(&str) -> bool) -> Option<String> {
        let line = self.out.snapshot(None).into_iter().find(|l| pred(l))?;
        Some(self.out.scrub.clean(&line))
    }

    /// Requests termination (idempotent); the exit is reported as user-initiated.
    pub(crate) fn kill(&self) {
        self.state.store(KILLED, Ordering::SeqCst);
        // Terminating our private job ends exactly this engine; the handle path is the fallback.
        if let Err(err) = self.job.terminate(KILL_CODE.unsigned_abs()) {
            tracing::warn!(error = %err, "engine job termination failed; killing the process");
            self.kill.notify_one();
        }
    }

    /// Test hook: ends the process the way a crash would (not user-initiated).
    #[cfg(test)]
    pub(crate) fn crash(&self) {
        let _ = self.job.terminate(77);
    }

    /// [`Self::kill`], then waits up to `within` for the exit. `None` = exit not confirmed
    /// ("killed" only means a signal was sent); the call can be repeated.
    pub(crate) async fn kill_and_wait(&self, within: Duration) -> Option<ExitInfo> {
        self.kill();
        let mut exit = self.exit.clone();
        tokio::time::timeout(within, exited(&mut exit))
            .await
            .ok()
            .flatten()
    }

    /// The stop: CTRL_BREAK to the engine's console group, up to `grace` for its own exit (a
    /// TerminateProcess'ed sing-box leaves its Wintun adapter and one of our TUN names behind),
    /// then [`Self::kill_and_wait`] with `within`. An exited process returns its exit at once; a
    /// repeated call after a kill goes straight to the kill. `None` = exit not confirmed.
    pub(crate) async fn stop_and_wait(
        &self,
        grace: Duration,
        within: Duration,
    ) -> Option<ExitInfo> {
        if let Some(info) = self.exited() {
            return Some(info);
        }
        let asked = match self.state.fetch_max(ASKED, Ordering::SeqCst) {
            RUNNING => self.ask().await,
            // A concurrent stop asked already: give the engine the same grace.
            ASKED => true,
            _ => false,
        };
        if asked {
            let mut exit = self.exit.clone();
            match tokio::time::timeout(grace, exited(&mut exit)).await {
                Ok(Some(info)) => return Some(info),
                // The waiter is gone without an exit: the kill below still runs.
                Ok(None) => {}
                Err(_) => tracing::warn!(
                    pid = self.pid,
                    "engine stop escalated: no exit within the grace period"
                ),
            }
        }
        self.kill_and_wait(within).await
    }

    /// Delivers CTRL_BREAK (blocking pool: it holds a process-wide console lock for ~50 ms).
    async fn ask(&self) -> bool {
        let pid = self.pid;
        match tokio::task::spawn_blocking(move || ctrl_break(pid)).await {
            Ok(Ok(())) => true,
            // A process with a console of its own (tests that keep it) cannot attach: the kill
            // follows, and a killed sing-box may leave its TUN adapter behind.
            Ok(Err(err)) => {
                tracing::warn!(error = %err, pid, "graceful stop not delivered; killing");
                false
            }
            Err(err) => {
                tracing::warn!(error = %err, pid, "graceful stop task failed; killing");
                false
            }
        }
    }
}

/// Resolves with the exit published on `rx` (`None` only if its waiter task is gone).
pub(crate) async fn exited(rx: &mut watch::Receiver<Option<ExitInfo>>) -> Option<ExitInfo> {
    rx.wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|info| info.clone())
}

impl Drop for EngineChild {
    fn drop(&mut self) {
        // The job closes right after this: its member dies, and that exit was our decision.
        self.state.store(KILLED, Ordering::SeqCst);
    }
}

/// Owns the child until it exits, then publishes [`ExitInfo`] once the pumps drained. The
/// process handle stays open until every exit receiver is gone (the owner dropped): Windows
/// never reuses the PID of a process with an open handle, so a late CTRL_BREAK to `pid` can
/// never reach someone else's process.
async fn wait_exit(
    mut child: Child,
    lease: super::activity::Lease,
    pumps: Vec<JoinHandle<()>>,
    out: Arc<Output>,
    state: Arc<AtomicU8>,
    kill: Arc<Notify>,
    tx: watch::Sender<Option<ExitInfo>>,
) {
    let mut warned = false;
    let status = loop {
        tokio::select! {
            status = child.wait() => match status {
                Ok(status) => break status,
                // Never report an exit we did not observe: wait again (warn once, not 4x/s).
                Err(err) => {
                    if !std::mem::replace(&mut warned, true) {
                        tracing::warn!(error = %err, "waiting for the engine failed; retrying");
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            },
            () = kill.notified() => {
                if let Err(err) = child.start_kill() {
                    tracing::warn!(error = %err, "engine kill failed");
                }
            }
        }
    };
    // Read at the exit, not after the drain: a stop requested while a crash drains stays a crash.
    let (at, stop) = (SystemTime::now(), state.load(Ordering::SeqCst));
    // An owner may drop its Job before the OS reports exit. The waiter, not
    // that owner or a retained log receiver, owns the lease until the reap.
    drop(lease);
    // Dropping a Tokio JoinHandle detaches the task. Do not leave a reader behind
    // forever if another process inherited the write end of an engine pipe.
    let mut pumps = pumps;
    if tokio::time::timeout(DRAIN, futures_util::future::join_all(&mut pumps))
        .await
        .is_err()
    {
        for pump in pumps {
            pump.abort();
        }
    }
    tx.send_replace(Some(out.exit_info(at, status.code(), stop)));
    tx.closed().await;
    drop(child);
}

/// Runs a one-shot engine command (`version`, config check, `rule-set match`) in the app job:
/// optional stdin (then closed), all output collected, killed when `within` passes.
pub(crate) async fn run_once<S: AsRef<OsStr>>(
    engine: Engine,
    exe: &Path,
    args: &[S],
    stdin: Option<&[u8]>,
    within: Duration,
) -> io::Result<std::process::Output> {
    pin::check(engine, exe)?;
    let _lease = super::activity::starting()?;
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) {
        cmd.current_dir(dir);
    }
    let mut child = spawn_hidden(&mut cmd, app_job()?)?;
    let pipe = child.stdin.take();
    let feed = async move {
        if let (Some(mut pipe), Some(bytes)) = (pipe, stdin)
            && let Err(err) = pipe.write_all(bytes).await
        {
            tracing::debug!(error = %err, "engine stdin write ended early");
        }
    };
    // Dropping the futures on timeout drops the child, and `kill_on_drop` ends it.
    let run = async { tokio::join!(feed, child.wait_with_output()).1 };
    tokio::time::timeout(within, run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "engine command timed out"))?
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod observed_logs {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn a_new_session_without_xray_never_inherits_its_file() {
        let d = TempDir::new("new-log-owner");
        let old = SessionLogs::observe(d.path().to_owned());
        let xray = open_session_log(d.path(), "xray-b").expect("old Xray B");
        xray.write_line("old session").expect("old line");
        drop(xray);
        assert!(old.current("xray-b").is_some());
        let new = SessionLogs::observe(d.path().to_owned());
        drop(open_session_log(d.path(), "sing-box").expect("new sing-box"));
        assert!(new.current("sing-box").is_some());
        assert!(new.current("xray-b").is_none());
        let xray = open_session_log(d.path(), "xray-b").expect("new Xray B");
        let first = new.current("xray-b").expect("opened for this owner");
        xray.write_line("new session").expect("new line");
        drop(xray);
        assert!(
            std::fs::read_to_string(d.path().join("xray-b.1.log"))
                .expect("previous")
                .contains("old session")
        );
        assert!(
            !std::fs::read_to_string(d.path().join("xray-b.log"))
                .expect("current")
                .contains("old session")
        );
        drop(open_session_log(d.path(), "xray-b").expect("same filename again"));
        let next = new.current("xray-b").expect("new file");
        assert!(!Arc::ptr_eq(&first, &next));
    }

    #[test]
    fn uncertain_rotation_does_not_issue_a_read_token() {
        let d = TempDir::new("unavailable-rotation");
        let observer = SessionLogs::observe(d.path().to_owned());
        let first = open_session_log(d.path(), "xray-a").expect("first");
        first.write_line("previous session").expect("line");
        drop(first);
        assert!(observer.current("xray-a").is_some());
        std::fs::create_dir(d.path().join("xray-a.1.log")).expect("occupied previous name");
        drop(open_session_log(d.path(), "xray-a").expect("writing remains best effort"));
        assert!(observer.current("xray-a").is_none());
    }
}
