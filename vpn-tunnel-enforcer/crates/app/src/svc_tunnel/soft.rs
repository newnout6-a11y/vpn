//! [`SoftProxy`] over the automation crate's journalled Soft tweaks (NOADMIN §2): the per-user
//! system proxy, the proxy variables and the opted-in dev targets of `soft.json`.
//!
//! While the journal holds Soft values two guards run (ks-b): the crash watcher
//! ([`crate::crash_watch`]), which rolls them back if the app dies without doing so, and the
//! system-proxy watch ([`taken`]), which notices another program taking the proxy over.
//!
//! The session follows «Не через прокси» ([`follow`]): the engine re-reads the rules at every
//! restart, crash restarts included, so an entry the rules no longer justify is taken out of the
//! running session at once instead of at the next connection (owner answer 4, pbypass-a1).
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vpnte_automation::tweaks::{
    DevTargets, Feature, Journal, ProxyOwner, Soft, Target, Val, env, sysproxy,
};
use vpnte_base::types::{Level, Notice, ProxyKind, UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::net::HostPort;
use vpnte_core::store::Store;
use vpnte_tunnel::lifecycle::SoftProxy;

use crate::crash_watch;
use crate::svc_core::docs::SoftDoc;
use crate::svc_core::notify::Notifier;

pub(crate) mod taken;

/// One Soft write at a time in this process (apply, rollback, «Вернуть», the read-back and the
/// list follower): a follower write after the session's rollback would point the proxy at a
/// port nothing listens on.
static WRITES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The running session as applied, for the follower: one per process, like the system proxy.
static SESSION: Mutex<Option<Arc<Applied>>> = Mutex::new(None);

/// The follower task (started with the first session; again after its runtime ended).
static FOLLOWER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// The system-proxy step of the last Proxy-mode connect (p-connect-live): the start page shows
/// it after the runtime's own steps. One per process, like the system proxy.
static PROXY_STEP: LazyLock<watch::Sender<Option<ProxyStep>>> =
    LazyLock::new(|| watch::Sender::new(None));

/// When the session's system proxy was written and how it went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProxyStep {
    pub started_at: UnixMs,
    /// How long the write took, once it ended.
    pub ms: Option<u64>,
    /// It holds; `false`: the write failed (the lifecycle reports why).
    pub ok: bool,
}

/// The system-proxy step for the start page.
pub(crate) fn proxy_steps() -> watch::Receiver<Option<ProxyStep>> {
    PROXY_STEP.subscribe()
}

/// First wait before a failed follower write is tried again; it doubles per try.
const RETRY: Duration = Duration::from_secs(5);
/// Tries after a failed write before the follower waits for the next change of the list.
const RETRIES: u32 = 6;

/// What bringing the running session up to date did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Follow {
    /// Nothing to do: no session, or it holds the next list already.
    Current,
    /// The next list was applied.
    Applied,
    /// Another program holds the system proxy: the change waits for the proxy to come back
    /// («Вернуть», or the other program letting go).
    NotOurs,
    /// The write failed and was undone: tried again later (fixlists-b6).
    Failed,
}

#[derive(Clone)]
struct Applied {
    soft: Soft,
    journal: Arc<Journal>,
    addr: HostPort,
    kind: ProxyKind,
    dev: DevTargets,
}

/// The Soft tweaks of this process (one journal, opened once by `build`).
pub(super) struct SoftTweaks {
    pub soft: Soft,
    pub journal: Arc<Journal>,
    pub doc: Arc<Store<SoftDoc>>,
    pub notifier: Arc<Notifier>,
}

impl SoftTweaks {
    /// Writes the Soft tweaks for `addr` (`SoftProxy::apply` times it as a step).
    async fn apply_now(&self, addr: &str, kind: ProxyKind) -> AppResult<()> {
        let addr = host_port(addr)?;
        let _writes = WRITES.lock().await;
        // Before the first write, so a crash halfway through is covered as well.
        if tokio::task::spawn_blocking(crash_watch::arm).await.is_err() {
            tracing::warn!("crash watcher start panicked");
        }
        let dev = self.doc.read(|d| d.dev_targets);
        let report = match self.soft.apply(addr.clone(), kind, dev).await {
            Ok(report) => report,
            Err(e) => {
                self.follow_journal().await;
                return Err(e);
            }
        };
        if !report.not_detected.is_empty() {
            tracing::info!(skipped = ?report.not_detected, "soft: selected dev tools not installed");
        }
        if !report.dropped.is_complete() {
            tracing::warn!(
                failed = report.dropped.failed.len(),
                "soft: deselected dev tools not restored"
            );
        }
        *SESSION.lock() = Some(Arc::new(Applied {
            soft: self.soft.clone(),
            journal: self.journal.clone(),
            addr,
            kind,
            dev,
        }));
        follow();
        self.watch_proxy();
        self.read_back().await;
        Ok(())
    }

    /// Restores every Soft value still journalled; `Err` keeps the rest journalled for a retry.
    /// Values the user changed since are kept, and the user is told so.
    pub async fn restore(&self) -> AppResult<()> {
        let _writes = WRITES.lock().await;
        // The session ends (or pauses) here, also when a value stays journalled for a retry:
        // only the lifecycle's next apply may point the proxy at a port again.
        *SESSION.lock() = None;
        // Pending journal entries are rollback obligations, not a live port.
        taken::publish(false);
        let report = self.soft.rollback().await?;
        self.follow_journal().await;
        if let Some(kept) = report.kept_msg() {
            self.notifier.notify(Notice::new(Level::Info, kept), None);
        }
        match report.failure_msg() {
            Some(msg) => Err(AppError::msg(ErrorKind::Internal, msg)),
            None => Ok(()),
        }
    }

    /// «Вернуть»: points the system proxy at the session's port again after another program
    /// took it; the user's original setting still comes back when the session ends.
    pub async fn reclaim(&self) -> AppResult<()> {
        // The click may wait behind a stop or an apply reusing the same
        // port. Re-validate this exact session under the writer lock.
        let requested = SESSION.lock().clone();
        let _writes = WRITES.lock().await;
        let current = SESSION.lock().clone();
        retake(requested.as_ref(), current.as_ref()).await?;
        if current.is_some() {
            self.read_back().await;
        }
        Ok(())
    }

    /// The guards end once nothing of the session is journalled any more; failed values keep
    /// them, so a crash still finds a watcher for the retry.
    async fn follow_journal(&self) {
        if self.soft.is_applied() {
            return;
        }
        // Both stops wait briefly (a thread join, a process exit): off the async workers.
        let stopped = tokio::task::spawn_blocking(|| {
            taken::stop();
            crash_watch::disarm();
        });
        if stopped.await.is_err() {
            tracing::warn!("session guards stop panicked");
        }
    }

    /// Starts the system-proxy watch of this session (a no-op while it runs).
    fn watch_proxy(&self) {
        taken::start(refresh_taken);
    }

    /// Publishes the "taken" read-back at once (after an apply or «Вернуть»), not only on the
    /// next registry change.
    async fn read_back(&self) {
        let _ = tokio::task::spawn_blocking(refresh_taken).await;
    }
}

/// A read begun before rollback must not re-enable the reclaim action
/// afterwards. Do the actual read without holding the session lock.
fn refresh_taken() {
    let Some(requested) = SESSION.lock().clone() else {
        return;
    };
    let taken = is_taken(&requested.soft, &requested.journal);
    let current = SESSION.lock();
    if retained(Some(&requested), current.as_ref()).is_some() {
        taken::publish(taken);
    }
}

/// Our session journalled a system proxy and the setting now holds another one.
fn is_taken(soft: &Soft, journal: &Journal) -> bool {
    journal.is_applied(Feature::SoftProxy) && soft.proxy_owner_blocking() == ProxyOwner::User
}

/// Identity of the application of the settings, not their values or address.
fn retained<'a>(
    requested: Option<&Arc<Applied>>,
    current: Option<&'a Arc<Applied>>,
) -> Option<&'a Applied> {
    let requested = requested?;
    current
        .filter(|s| Arc::ptr_eq(requested, s))
        .map(Arc::as_ref)
}

/// Takes the system proxy back and applies a list change skipped while another program held it
/// (fixlists-a1: the journal's value is the list of the moment the proxy was lost). Call it
/// holding [`WRITES`].
async fn retake(
    requested: Option<&Arc<Applied>>,
    current: Option<&Arc<Applied>>,
) -> AppResult<Follow> {
    let Some(session) = retained(requested, current) else {
        return Ok(Follow::Current);
    };
    if session.soft.reclaim_proxy().await? {
        tracing::info!("soft: system proxy taken back from another program");
    }
    Ok(bring_up_to_date(session).await)
}

/// Starts the list follower unless it runs.
fn follow() {
    let mut slot = FOLLOWER.lock();
    if slot.as_ref().is_none_or(JoinHandle::is_finished) {
        *slot = Some(tokio::spawn(follow_list(sysproxy::changes())));
    }
}

/// Brings the running session up to date at once, after every change of the list, when the
/// system proxy changes hands (a change skipped meanwhile, fixlists-a1) and, after a failed
/// write, with a growing pause a few times (fixlists-b6).
async fn follow_list(mut changes: tokio::sync::watch::Receiver<u64>) {
    let mut owner = taken::subscribe();
    let mut failures = 0;
    loop {
        failures = match catch_up().await {
            Follow::Failed => failures + 1,
            _ => 0,
        };
        let pause = retry_after(failures);
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = owner.changed() => {}
            () = tokio::time::sleep(pause.unwrap_or_default()), if pause.is_some() => {}
        }
    }
}

/// The pause before the next try after `failures` failed writes in a row; `None`: no try
/// before the next change.
fn retry_after(failures: u32) -> Option<Duration> {
    (1..=RETRIES)
        .contains(&failures)
        .then(|| RETRY * 2u32.pow(failures - 1))
}

/// Brings the running session up to date and publishes its read-back.
async fn catch_up() -> Follow {
    let _writes = WRITES.lock().await;
    let Some(s) = SESSION.lock().clone() else {
        return Follow::Current;
    };
    let done = bring_up_to_date(&s).await;
    if done == Follow::Applied {
        let _ = tokio::task::spawn_blocking(refresh_taken).await;
    }
    done
}

/// Applies `s` again when its journalled values hold another list than the next one. A session
/// that ended is left to its rollback, another program's proxy to the user («Вернуть», ks-b).
async fn bring_up_to_date(s: &Applied) -> Follow {
    let next = sysproxy::next();
    let mut want = vec![(
        Feature::SoftProxy,
        Target::SystemProxy,
        sysproxy::encode(&sysproxy::applied_with(&s.addr, &next)),
    )];
    want.extend(env::plan_with(&s.addr, s.kind, &next));
    let held = |(feature, target, value): &(Feature, Target, Val)| {
        s.journal
            .records(*feature)
            .iter()
            .any(|r| r.target == *target && r.applied == *value)
    };
    if !s.soft.is_applied() || want.iter().all(held) {
        return Follow::Current;
    }
    if !matches!(s.soft.proxy_owner().await, Ok(ProxyOwner::Ours)) {
        return Follow::NotOurs;
    }
    match s.soft.apply(s.addr.clone(), s.kind, s.dev).await {
        Ok(_) => {
            tracing::info!("soft: the running session took the changed bypass list");
            Follow::Applied
        }
        Err(e) => {
            tracing::warn!(error = %e, "soft: changed bypass list not applied; tried again");
            Follow::Failed
        }
    }
}

fn host_port(addr: &str) -> AppResult<HostPort> {
    HostPort::parse(addr).map_err(|e| {
        AppError::validation(Msg::new("tunnel.runtime.proxyAddressInvalid")).with_source(e)
    })
}

fn points_here(journal: &Journal, addr: &HostPort) -> bool {
    let want = sysproxy::encode(&sysproxy::applied(addr));
    journal
        .records(Feature::SoftProxy)
        .iter()
        .any(|r| r.applied == want)
}

/// A successful request to a mixed port does not prove Windows still uses
/// it, or that the same engine owns it. Do not reclaim a changed setting.
pub(crate) async fn check_proxy_binding(port: Option<u16>, pid: Option<u32>) -> Result<(), Msg> {
    let unknown = || Msg::new("app.maintenance.route.proxyUnknown");
    let (Some(port), Some(pid)) = (port.filter(|&p| p != 0), pid.filter(|&p| p != 0)) else {
        return Err(unknown());
    };
    let _writes = WRITES.lock().await;
    let current = SESSION.lock().clone().ok_or_else(unknown)?;
    let bound = tokio::task::spawn_blocking(move || check_binding(&current, port, pid))
        .await
        .ok()
        .flatten()
        .ok_or_else(unknown)?;
    bound
        .then_some(())
        .ok_or_else(|| Msg::new("app.maintenance.route.proxyChanged"))
}

fn check_binding(current: &Applied, port: u16, pid: u32) -> Option<bool> {
    use vpnte_winnet::process::{Transport, listener_owner};

    if current.addr != HostPort::new("127.0.0.1", port).ok()?
        || !points_here(&current.journal, &current.addr)
    {
        return Some(false);
    }
    match current.soft.proxy_owner_blocking() {
        ProxyOwner::Unreadable => None,
        ProxyOwner::User => Some(false),
        ProxyOwner::Ours => {
            let local = std::net::Ipv4Addr::LOCALHOST.into();
            let owner = listener_owner(Transport::Tcp, port, &[local]).ok()?;
            Some(owner.is_some_and(|row| row.pid == pid))
        }
    }
}

#[cfg(test)]
mod tests;

#[async_trait]
impl SoftProxy for SoftTweaks {
    fn applied(&self) -> Option<bool> {
        // The journal holds exactly what Soft wrote and has not restored yet: the obligation the
        // state machine tracks. The value itself is read back by `is_configured`.
        Some(self.soft.is_applied())
    }

    async fn apply(&self, addr: &str, kind: ProxyKind) -> AppResult<()> {
        let started_at = now_ms();
        let began = std::time::Instant::now();
        let step = |ms, ok| PROXY_STEP.send_replace(Some(ProxyStep { started_at, ms, ok }));
        step(None, true);
        let applied = self.apply_now(addr, kind).await;
        let ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        step(Some(ms), applied.is_ok());
        applied
    }

    async fn rollback(&self) -> AppResult<()> {
        self.restore().await
    }

    async fn is_configured(&self, addr: &str, _kind: ProxyKind) -> AppResult<bool> {
        // Proof of Soft (NOADMIN §2): the system proxy still holds the value we journalled, and
        // that value points at this `addr` (WinINet takes the mixed inbound for every protocol).
        // Under the write lock: the follower changes the list and the value together.
        let _writes = WRITES.lock().await;
        let addr = host_port(addr)?;
        let owner = self.soft.proxy_owner().await?;
        Ok(owner == ProxyOwner::Ours && points_here(&self.journal, &addr))
    }

    async fn taken(&self) -> bool {
        // The ks-b watch's own test: an unreadable value is not "taken" (a restart then writes
        // it again and reads it back).
        let (soft, journal) = (self.soft.clone(), self.journal.clone());
        tokio::task::spawn_blocking(move || is_taken(&soft, &journal))
            .await
            .unwrap_or(false)
    }
}
