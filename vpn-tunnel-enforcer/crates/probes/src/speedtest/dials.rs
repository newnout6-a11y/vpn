//! The run's new connections. Through a session each one reaches the user's VPN server as a new
//! TCP flow, which the engine carries over a new TLS / REALITY handshake with the server (keys
//! without mux), so each first takes one reservation of the server's handshake budget, the one
//! every check shares (`discipline::budget`: at most 3 a minute, 400 ms apart). A wait is named
//! to the page and never skipped or shortened; a held server (a freeze verdict) defers the dial.
//! A direct run dials no server of ours: it only counts. The gate sits on reqwest's connector
//! (a tower layer), so it sees every connection the client opens, whatever request opened it.
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{UnixMs, now_ms};

use crate::discipline::{BudgetError, Endpoint, HandshakeBudget, MIN_GAP, WINDOW};

/// Longest wait for a slot: one window and a little, so only a hold after a freeze verdict
/// defers a dial (redialling into a freeze would extend it).
pub(super) const SLOT_WAIT: Duration = WINDOW.saturating_add(Duration::from_secs(5));
/// The connect itself, once its slot came (the app's usual connect limit).
const CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// Why a dial did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum DialError {
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error("connect timed out")]
    Timeout,
}

/// Waits in progress: their ends, and since when at least one runs.
#[derive(Debug, Default)]
struct Waits {
    ends: Vec<UnixMs>,
    since: Option<Instant>,
    /// Time spent with at least one dial waiting, the running stretch left out.
    done: Duration,
}

/// The run's connection gate and counter (shared by the client's connector and the run).
#[derive(Debug)]
pub(super) struct Dials {
    /// The VPN server every new connection reaches; `None` = a direct run (or a loopback server:
    /// no network in between that could freeze it).
    server: Option<Endpoint>,
    budget: &'static HandshakeBudget,
    cancel: CancellationToken,
    opened: AtomicU32,
    waits: Mutex<Waits>,
    /// The end of the soonest wait, while one runs (the page counts it down).
    slot_at: watch::Sender<Option<UnixMs>>,
    /// The budget deferred a dial: how long until its slot.
    deferred: Mutex<Option<Duration>>,
}

impl Dials {
    /// The gate of one run; `cancel` is the run's (a child token ends with [`Dials::close`]).
    pub(super) fn new(
        server: Option<Endpoint>,
        budget: &'static HandshakeBudget,
        cancel: &CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Dials {
            server,
            budget,
            cancel: cancel.child_token(),
            opened: AtomicU32::new(0),
            waits: Mutex::default(),
            slot_at: watch::Sender::new(None),
            deferred: Mutex::new(None),
        })
    }

    /// The run is over: a dial still waiting gives its slot back and none starts any more
    /// (hyper finishes a connect it raced in the background, after the request needing it).
    pub(super) fn close(&self) {
        self.cancel.cancel();
    }

    /// Connections the run opened so far.
    pub(super) fn opened(&self) -> u32 {
        self.opened.load(Ordering::Relaxed)
    }

    /// The soonest end of a wait for a slot, while one runs.
    pub(super) fn slot_at(&self) -> watch::Receiver<Option<UnixMs>> {
        self.slot_at.subscribe()
    }

    /// How long the server stays held when its next slot is past [`SLOT_WAIT`] (a freeze
    /// verdict's quiet time): a run then would only be deferred dial by dial.
    pub(super) fn held(&self) -> Option<Duration> {
        let wait = self.budget.wait_for(self.server.as_ref()?);
        (wait > SLOT_WAIT).then_some(wait)
    }

    /// How long the budget deferred a dial, when it did.
    pub(super) fn deferred(&self) -> Option<Duration> {
        *self.deferred.lock()
    }

    /// Time spent waiting for slots so far (the run's own time limit leaves it out).
    pub(super) fn waited(&self) -> Duration {
        let waits = self.waits.lock();
        waits.done + waits.since.map_or(Duration::ZERO, |s| s.elapsed())
    }

    /// How many of `n` new connections, one after another, the budget lets start within
    /// `limit` (all of them on a direct run; nothing is reserved).
    pub(super) fn slots_within(&self, n: usize, limit: Duration) -> usize {
        let Some(server) = &self.server else {
            return n;
        };
        (self.budget.waits_in_turn(server, n, MIN_GAP).into_iter())
            .take_while(|wait| wait.is_none_or(|w| w <= limit))
            .count()
    }

    /// `work` within `limit`, the time spent waiting for slots meanwhile not counted (a timer
    /// of the run never runs out on a wait the budget imposed); `None` once it ran out.
    pub(super) async fn within<T>(
        &self,
        limit: Duration,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        let (start, before) = (Instant::now(), self.waited());
        let mut work = std::pin::pin!(work);
        loop {
            let at = start + limit + self.waited().saturating_sub(before);
            if Instant::now() >= at {
                return None;
            }
            tokio::select! {
                done = &mut work => return Some(done),
                () = tokio::time::sleep_until(at) => {}
            }
        }
    }

    /// Admits one new connection: through a session it takes the next slot of the server's
    /// budget first (waiting for it, the wait named on `slot_at`); counted once admitted.
    pub(super) async fn admit(&self) -> Result<(), DialError> {
        if self.cancel.is_cancelled() {
            return Err(BudgetError::Cancelled.into());
        }
        if let Some(server) = &self.server {
            // Ends the named wait however the dial ends: a round that is over drops the dials
            // still waiting.
            let mut wait = None;
            let taken = self
                .budget
                .acquire_noting(server, SLOT_WAIT, &self.cancel, |left| {
                    wait = Some(Waiting {
                        dials: self,
                        end: self.wait_started(left),
                    });
                })
                .await;
            drop(wait);
            if let Err(BudgetError::Deferred { retry_after }) = taken {
                *self.deferred.lock() = Some(retry_after);
            }
            taken?;
        }
        self.opened.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn wait_started(&self, wait: Duration) -> UnixMs {
        let end = now_ms() + i64::try_from(wait.as_millis()).unwrap_or(i64::MAX / 2);
        let mut waits = self.waits.lock();
        waits.ends.push(end);
        waits.since.get_or_insert_with(Instant::now);
        self.slot_at.send_replace(waits.ends.iter().min().copied());
        end
    }

    fn wait_ended(&self, end: UnixMs) {
        let mut waits = self.waits.lock();
        if let Some(i) = waits.ends.iter().position(|e| *e == end) {
            waits.ends.swap_remove(i);
        }
        if waits.ends.is_empty()
            && let Some(since) = waits.since.take()
        {
            waits.done += since.elapsed();
        }
        self.slot_at.send_replace(waits.ends.iter().min().copied());
    }
}

/// A named wait for a slot; ends with it.
struct Waiting<'a> {
    dials: &'a Dials,
    end: UnixMs,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.dials.wait_ended(self.end);
    }
}

/// The tower layer that puts [`Dials`] in front of reqwest's connector.
#[derive(Clone)]
pub(super) struct DialLayer(pub Arc<Dials>);

impl<S> tower_layer::Layer<S> for DialLayer {
    type Service = Gated<S>;

    fn layer(&self, inner: S) -> Gated<S> {
        Gated {
            inner,
            dials: self.0.clone(),
        }
    }
}

/// The connector behind the gate: a connection is dialled once admitted, within
/// [`CONNECT_LIMIT`] from then (the wait for its slot is not part of the connect).
#[derive(Clone)]
pub(super) struct Gated<S> {
    inner: S,
    dials: Arc<Dials>,
}

impl<S, R> tower_service::Service<R> for Gated<S>
where
    S: tower_service::Service<R> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: From<DialError>,
    R: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<S::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: R) -> Self::Future {
        // The service polled ready serves this call; a clone takes its place (tower's rule for
        // moving a service into a future).
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let dials = self.dials.clone();
        Box::pin(async move {
            dials.admit().await?;
            match tokio::time::timeout(CONNECT_LIMIT, inner.call(req)).await {
                Ok(conn) => conn,
                Err(_) => Err(DialError::Timeout.into()),
            }
        })
    }
}
