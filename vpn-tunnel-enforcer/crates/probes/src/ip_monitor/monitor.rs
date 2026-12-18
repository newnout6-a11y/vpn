//! The running monitor: one state behind a lock, the periodic read task, rebaselines and the
//! suspend guard of protected transitions.
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::public_ip::{Family, IpRoute, IpSample};

use super::{
    AdoptError, ConnId, DEFAULT_INTERVAL, IpEvidence, IpVerdict, MAX_INTERVAL, MIN_INTERVAL,
    Sampler, verdict,
};

/// The current connection: who the reads belong to and how they leave.
#[derive(Debug, Clone)]
struct Session {
    conn: ConnId,
    route: IpRoute,
}

struct State {
    session: Option<Session>,
    evidence: IpEvidence,
    suspended: u32,
    /// Cancelled (and replaced) to abort every in-flight read.
    reads: CancellationToken,
    /// Bumped with `reads`: a read that started in an older epoch is dropped.
    epoch: u64,
    timer: Option<CancellationToken>,
    last_alive: Option<Instant>,
}

impl State {
    fn abort_reads(&mut self) {
        self.reads.cancel();
        self.reads = CancellationToken::new();
        self.epoch += 1;
    }

    fn current(&self, conn: ConnId, epoch: u64) -> bool {
        self.epoch == epoch && self.session.as_ref().is_some_and(|s| s.conn == conn)
    }

    fn unknown(&mut self) {
        self.evidence.fresh = false;
        self.evidence.verdict = IpVerdict::NotChecked;
    }

    fn family(&self) -> Family {
        self.evidence.baseline.map_or(Family::V4, Family::of)
    }
}

/// Shared by the handle and the timer task; the tests drive it directly (`pub(super)`).
pub(super) struct Inner {
    sampler: Arc<dyn Sampler>,
    state: Mutex<State>,
    tx: watch::Sender<IpEvidence>,
    pub(super) interval: watch::Sender<Duration>,
    adopt: tokio::sync::Mutex<()>,
}

/// Outcome of one read attempt as seen by the monitor.
enum Read {
    Finished {
        epoch: u64,
        sample: Option<IpSample>,
    },
    Stale,
    Cancelled,
}

impl Inner {
    /// Publish the latest evidence, not a snapshot taken before a concurrent
    /// start/stop. Never hold the state lock while waiting for watch readers.
    fn publish(&self) {
        self.tx.send_if_modified(|current| {
            let state = self.state.lock();
            let evidence = &state.evidence;
            if current.same_view(evidence) {
                false
            } else {
                *current = evidence.clone();
                true
            }
        });
    }

    async fn read(&self, conn: ConnId, family: Family, cancel: &CancellationToken) -> Read {
        let (route, reads, epoch) = {
            let state = self.state.lock();
            match &state.session {
                Some(session) if session.conn == conn => {}
                _ => return Read::Stale,
            }
            let route = state.session.as_ref().map(|s| s.route.clone());
            (route, state.reads.clone(), state.epoch)
        };
        let Some(route) = route else {
            return Read::Stale;
        };
        let sample = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Read::Cancelled,
            _ = reads.cancelled() => return Read::Stale,
            sample = self.sampler.sample(&route, family, &reads) => sample,
        };
        Read::Finished { epoch, sample }
    }

    /// Check the epoch in the same critical section that records the outcome.
    /// A failed read can go stale too: do not clear a newer session's proof.
    fn observe(&self, conn: ConnId, read: Read) -> IpEvidence {
        let mut state = self.state.lock();
        let Read::Finished { epoch, sample } = read else {
            return state.evidence.clone();
        };
        if !state.current(conn, epoch) || state.suspended > 0 {
            return state.evidence.clone();
        }
        if let Some(sample) = sample {
            let via_tun = state.session.as_ref().is_some_and(|s| s.route.is_tun());
            let e = &mut state.evidence;
            e.last = Some(sample);
            e.fresh = true;
            e.verdict = verdict(sample.ip, e.baseline, e.real_ip);
            // Liveness only from a proven tunnel path showing the adopted exit (B-IP-4).
            if via_tun && e.verdict == IpVerdict::Passed {
                state.last_alive = Some(Instant::now());
            }
        } else {
            state.unknown();
        }
        let snapshot = state.evidence.clone();
        drop(state);
        self.publish();
        snapshot
    }

    fn snapshot(&self) -> IpEvidence {
        self.state.lock().evidence.clone()
    }

    /// Whether the periodic read task is armed (tests).
    #[cfg(test)]
    pub(super) fn timer_armed(&self) -> bool {
        self.state.lock().timer.is_some()
    }

    /// One background read: skipped while suspended, family pinned to the baseline (B-IP-3).
    pub(super) async fn tick(&self, conn: ConnId) {
        let (family, reads) = {
            let state = self.state.lock();
            if state.suspended > 0 {
                return;
            }
            (state.family(), state.reads.clone())
        };
        let read = self.read(conn, family, &reads).await;
        self.observe(conn, read);
    }
}

/// The public-IP monitor (cheap to clone; one per app).
#[derive(Clone)]
pub struct IpMonitor {
    pub(super) inner: Arc<Inner>,
}

impl IpMonitor {
    /// A stopped monitor reading through `sampler` (production: `Arc::new(IpReader::new())`).
    pub fn new(sampler: Arc<dyn Sampler>) -> Self {
        let state = State {
            session: None,
            evidence: IpEvidence::default(),
            suspended: 0,
            reads: CancellationToken::new(),
            epoch: 0,
            timer: None,
            last_alive: None,
        };
        Self {
            inner: Arc::new(Inner {
                sampler,
                state: Mutex::new(state),
                tx: watch::Sender::new(IpEvidence::default()),
                interval: watch::Sender::new(DEFAULT_INTERVAL),
                adopt: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// Starts monitoring connection `conn` over `route`, reading every `every` (clamped to
    /// 5–300 s; the first background read after one period). Drops the previous baseline;
    /// the tunnel adopts a new one with [`IpMonitor::adopt_baseline`]. Runtime.
    pub fn start(&self, conn: ConnId, route: IpRoute, every: Duration) {
        let token = CancellationToken::new();
        {
            let mut state = self.inner.state.lock();
            if let Some(old) = state.timer.replace(token.clone()) {
                old.cancel();
            }
            state.abort_reads();
            state.session = Some(Session { conn, route });
            state.evidence.baseline = None;
            state.last_alive = None;
            state.unknown();
        }
        self.set_interval(every);
        self.inner.publish();
        tokio::spawn(timer(
            Arc::downgrade(&self.inner),
            conn,
            token,
            self.inner.interval.subscribe(),
        ));
    }

    /// Stops the background reads, aborts reads in flight and drops the baseline. The home IP
    /// and the last sample stay (the sample is marked stale).
    pub fn stop(&self) {
        {
            let mut state = self.inner.state.lock();
            if let Some(timer) = state.timer.take() {
                timer.cancel();
            }
            state.abort_reads();
            state.session = None;
            state.evidence.baseline = None;
            state.last_alive = None;
            state.unknown();
        }
        self.inner.publish();
    }

    /// Changes the background period (clamped to 5–300 s). Returns true when the timer was
    /// rescheduled; the same period changes nothing (AT-07-012).
    pub fn set_interval(&self, every: Duration) -> bool {
        let every = every.clamp(MIN_INTERVAL, MAX_INTERVAL);
        self.inner.interval.send_if_modified(|current| {
            let changed = *current != every;
            *current = every;
            changed
        })
    }

    /// User "refresh": one read of the current connection (family pinned to the baseline),
    /// never adopts (B-LT-8). While suspended or for another connection it returns the stored
    /// evidence without a read.
    pub async fn refresh(&self, conn: ConnId) -> IpEvidence {
        let (family, reads) = {
            let state = self.inner.state.lock();
            if state.suspended > 0 {
                return state.evidence.clone();
            }
            (state.family(), state.reads.clone())
        };
        let read = self.inner.read(conn, family, &reads).await;
        self.inner.observe(conn, read)
    }

    /// Adopts a fresh sample of connection `conn` as its VPN exit. Serialised with other
    /// adoptions and allowed while suspended (it ends a protected transition). With `expected`
    /// the read is pinned to its family and must equal it. A sample equal to the user's real
    /// IP is refused and turns the verdict `Failed` (B-IP-2). Only the tunnel calls this, after
    /// it proved the TUN routes.
    pub async fn adopt_baseline(
        &self,
        conn: ConnId,
        expected: Option<IpAddr>,
        cancel: &CancellationToken,
    ) -> Result<IpAddr, AdoptError> {
        self.adopt_baseline_after(conn, expected, async {}, cancel)
            .await
    }

    /// [`IpMonitor::adopt_baseline`] whose exit read runs while `home` re-reads the user's real
    /// IP ([`IpMonitor::set_real_ip`]); the sample is judged only once `home` is done, so an exit
    /// equal to the real IP is still refused (speed audit conn3: one wave less before SECURE).
    pub async fn adopt_baseline_after(
        &self,
        conn: ConnId,
        expected: Option<IpAddr>,
        home: impl Future<Output = ()>,
        cancel: &CancellationToken,
    ) -> Result<IpAddr, AdoptError> {
        let _serial = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(AdoptError::Cancelled),
            guard = self.inner.adopt.lock() => guard,
        };
        let family = expected.map_or(Family::V4, Family::of);
        // The exit may finish while the home read is still pending. Stop both
        // halves together when this session ends, then recheck at commit.
        let reads = {
            let state = self.inner.state.lock();
            if state.session.as_ref().is_none_or(|s| s.conn != conn) {
                return Err(AdoptError::Stale);
            }
            state.reads.clone()
        };
        let ((), read) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(AdoptError::Cancelled),
            _ = reads.cancelled() => return Err(AdoptError::Stale),
            pair = async { tokio::join!(home, self.inner.read(conn, family, cancel)) } => pair,
        };
        let (epoch, sample) = match read {
            Read::Finished { epoch, sample } => (epoch, sample),
            Read::Stale => return Err(AdoptError::Stale),
            Read::Cancelled => return Err(AdoptError::Cancelled),
        };
        let result = {
            let mut state = self.inner.state.lock();
            if cancel.is_cancelled() {
                return Err(AdoptError::Cancelled);
            }
            if reads.is_cancelled() || !state.current(conn, epoch) {
                return Err(AdoptError::Stale);
            }
            let Some(sample) = sample else {
                state.unknown();
                drop(state);
                self.inner.publish();
                return Err(AdoptError::NoSample);
            };
            let via_tun = state.session.as_ref().is_some_and(|s| s.route.is_tun());
            let e = &mut state.evidence;
            e.last = Some(sample);
            e.fresh = true;
            let result = if e.real_ip == Some(sample.ip) {
                e.verdict = IpVerdict::Failed;
                Err(AdoptError::RealIp)
            } else if expected.is_some_and(|ip| ip != sample.ip) {
                e.verdict = IpVerdict::Indeterminate;
                Err(AdoptError::Mismatch { seen: sample.ip })
            } else {
                e.baseline = Some(sample.ip);
                e.verdict = IpVerdict::Passed;
                Ok(sample.ip)
            };
            if result.is_ok() && via_tun {
                state.last_alive = Some(Instant::now());
            }
            result
        };
        self.inner.publish();
        result
    }

    /// Records the user's public IP measured before the tunnel came up (tunnel lifecycle).
    pub fn set_real_ip(&self, ip: Option<IpAddr>) {
        {
            let mut state = self.inner.state.lock();
            state.evidence.real_ip = ip;
        }
        self.inner.publish();
    }

    /// Forgets the baseline (the exit is about to change) and aborts reads in flight.
    pub fn invalidate_baseline(&self) {
        {
            let mut state = self.inner.state.lock();
            state.abort_reads();
            state.evidence.baseline = None;
            state.last_alive = None;
            state.unknown();
        }
        self.inner.publish();
    }

    /// A changed exit of connection `conn` that the run's own proof through its server saw
    /// (`proven`) becomes the baseline (p-fix-connectlive), as does that exit when the
    /// post-connect adoption gave up: only a fresh read showing exactly it, never the user's real
    /// IP, never during an adoption. Returns whether it was adopted.
    pub fn readopt(&self, conn: ConnId, proven: IpAddr) -> bool {
        let Ok(_serial) = self.inner.adopt.try_lock() else {
            return false;
        };
        {
            let mut state = self.inner.state.lock();
            let session = state.session.as_ref().filter(|s| s.conn == conn);
            let (current, via_tun) = (session.is_some(), session.is_some_and(|s| s.route.is_tun()));
            let e = &mut state.evidence;
            let seen = e.fresh && e.last.map(|s| s.ip) == Some(proven);
            let open = match e.verdict {
                IpVerdict::Indeterminate => true,
                IpVerdict::NotChecked => e.baseline.is_none(),
                IpVerdict::Passed | IpVerdict::Failed => false,
            };
            if !current || !seen || !open || e.real_ip == Some(proven) {
                return false;
            }
            e.baseline = Some(proven);
            e.verdict = IpVerdict::Passed;
            if via_tun {
                state.last_alive = Some(Instant::now());
            }
        }
        self.inner.publish();
        true
    }

    /// Silences the monitor for a protected transition: aborts reads in flight, skips
    /// background reads and refreshes until every guard is dropped. Guards nest.
    pub fn suspend(&self) -> SuspendGuard {
        let mut state = self.inner.state.lock();
        state.suspended += 1;
        state.abort_reads();
        SuspendGuard {
            inner: self.inner.clone(),
        }
    }

    /// True while at least one [`SuspendGuard`] lives.
    pub fn is_suspended(&self) -> bool {
        self.inner.state.lock().suspended > 0
    }

    /// Current evidence.
    pub fn evidence(&self) -> IpEvidence {
        self.inner.snapshot()
    }

    /// Evidence changes (address, verdict, baseline, home IP or freshness).
    pub fn subscribe(&self) -> watch::Receiver<IpEvidence> {
        self.inner.tx.subscribe()
    }

    /// When a read through the TUN-bound route last showed the adopted exit: the only public-IP
    /// evidence the watchdog may count as "the tunnel carries traffic" (B-IP-4).
    pub fn last_alive(&self) -> Option<Instant> {
        self.inner.state.lock().last_alive
    }
}

/// Keeps the monitor suspended while alive; dropping it resumes (without an immediate read).
#[must_use = "the monitor resumes when the guard is dropped"]
pub struct SuspendGuard {
    inner: Arc<Inner>,
}

impl Drop for SuspendGuard {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock();
        state.suspended = state.suspended.saturating_sub(1);
    }
}

/// Background reads of connection `conn` until `token` is cancelled or the monitor is gone.
async fn timer(
    inner: Weak<Inner>,
    conn: ConnId,
    token: CancellationToken,
    mut interval: watch::Receiver<Duration>,
) {
    let mut every = *interval.borrow_and_update();
    loop {
        tokio::select! {
            biased;
            _ = token.cancelled() => return,
            changed = interval.changed() => {
                if changed.is_err() {
                    return;
                }
                // A new period restarts the wait (AT-07-012).
                every = *interval.borrow_and_update();
            }
            _ = tokio::time::sleep(every) => {
                let Some(inner) = inner.upgrade() else { return };
                tokio::select! {
                    biased;
                    _ = token.cancelled() => return,
                    _ = inner.tick(conn) => {}
                }
            }
        }
    }
}
