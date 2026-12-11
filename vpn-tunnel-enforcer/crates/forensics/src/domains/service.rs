//! The history as a service: Clash API polling while the engine runs, log-line observation and
//! the delayed writer.
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::now_ms;
use vpnte_base::{AppError, AppResult};
use vpnte_core::store::Store;

use super::history::History;
use super::{DomainRecord, DomainsDoc, PERSIST_DELAY};
use crate::connections::{
    ClashEndpoint, ClashPoller, ClashSnapshot, FailureCounter, POLL_INTERVAL, PollError,
    SourceHealth,
};

/// Called with the host of every newly seen connection.
pub type NewConnectionHook = Arc<dyn Fn(&str) + Send + Sync>;

/// A borrowed successful snapshot of this specific run, including empty snapshots.
/// Use only in memory for quick accounting. Never log the payload or persist raw
/// ids or rules. The hook must not do I/O or call polling start/stop: a replacement
/// waits for it to finish so a stale callback cannot cross the run boundary.
pub type SnapshotHook = Arc<dyn Fn(&ClashSnapshot) + Send + Sync>;

struct Shared {
    history: Mutex<History>,
    store: Arc<Store<DomainsDoc>>,
    health: watch::Sender<SourceHealth>,
    revision: watch::Sender<u64>,
    /// Serialises replacing/stopping a run with acceptance of its last outstanding
    /// poll. Cancellation alone loses the race against an already-ready HTTP response.
    run: Mutex<u64>,
    dirty: Notify,
    /// Serialises persists so an older document never overwrites a newer one.
    write: tokio::sync::Mutex<()>,
    on_new: Option<NewConnectionHook>,
}

impl Shared {
    fn changed(&self) {
        self.revision.send_modify(|r| *r = r.wrapping_add(1));
        self.dirty.notify_one();
    }

    /// Called only under HistoryService.poller, never with a history lock.
    fn next_run(&self, reset: bool) -> u64 {
        let mut current = self.run.lock();
        *current = current.wrapping_add(1);
        if reset {
            self.history.lock().end_run();
        }
        self.health.send_replace(SourceHealth::Idle);
        *current
    }

    fn on_poll(
        &self,
        run: u64,
        outcome: Result<ClashSnapshot, PollError>,
        failures: &mut FailureCounter,
        new_hosts: &mut Vec<String>,
        hook: Option<&SnapshotHook>,
    ) {
        let current = self.run.lock();
        if *current != run {
            return;
        }
        let health = failures.record(outcome.is_ok());
        if let Ok(snapshot) = outcome {
            let changed = self
                .history
                .lock()
                .merge_snapshot(&snapshot, now_ms(), new_hosts);
            if changed {
                self.changed();
            }
            // No history or store lock held. The generation barrier covers acceptance
            // and delivery together, so returning from stop/replacement fences both.
            if let Some(hook) = hook {
                hook(&snapshot);
            }
        }
        if let Some(health) = health {
            let flipped = self.health.send_if_modified(|h| {
                let flip = *h != health;
                *h = health;
                flip
            });
            if flipped && health == SourceHealth::Unavailable {
                tracing::warn!("traffic history source unavailable: Clash API polls keep failing");
            }
        }
        // The legacy callback is reentrant and is not the accounting hook.
        drop(current);
        for host in new_hosts.drain(..) {
            if let Some(hook) = &self.on_new {
                if *self.run.lock() != run {
                    break;
                }
                hook(&host);
            }
        }
    }

    /// Writes the pending changes, if any; on failure they stay pending.
    async fn persist(self: &Arc<Self>) -> AppResult<()> {
        let _order = self.write.lock().await;
        let Some(doc) = self.history.lock().take_doc() else {
            return Ok(());
        };
        let shared = Arc::clone(self);
        let written = tokio::task::spawn_blocking(move || shared.store.replace(doc))
            .await
            .unwrap_or_else(|err| Err(AppError::internal(err)));
        if written.is_err() {
            self.history.lock().dirty = true;
        }
        written
    }
}

/// Writes a change [`PERSIST_DELAY`] after the first unsaved one, so a busy tunnel costs one
/// write per 10 s and a crash loses at most that much.
async fn write_behind(shared: Arc<Shared>, cancel: CancellationToken) {
    let mut failing = false;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            () = shared.dirty.notified() => {}
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(PERSIST_DELAY) => {}
        }
        match shared.persist().await {
            Ok(()) => failing = false,
            Err(err) if !failing => {
                tracing::warn!(error = %err, "traffic history not saved");
                failing = true;
            }
            Err(_) => {}
        }
    }
}

/// The history as a service: polls the engine's Clash API while it runs, observes engine log
/// lines, writes changes at most [`PERSIST_DELAY`] after they happen and on [`Self::flush`].
pub struct HistoryService {
    shared: Arc<Shared>,
    poller: Mutex<Option<ClashPoller>>,
    writer: CancellationToken,
}

impl HistoryService {
    /// Loads the stored history and starts the delayed writer (inside a tokio runtime).
    pub fn open(store: Arc<Store<DomainsDoc>>, on_new: Option<NewConnectionHook>) -> Self {
        let shared = Arc::new(Shared {
            history: Mutex::new(History::new(store.snapshot())),
            store,
            health: watch::Sender::new(SourceHealth::Idle),
            revision: watch::Sender::new(0),
            run: Mutex::new(0),
            dirty: Notify::new(),
            write: tokio::sync::Mutex::new(()),
            on_new,
        });
        let writer = CancellationToken::new();
        tokio::spawn(write_behind(Arc::clone(&shared), writer.clone()));
        Self {
            shared,
            poller: Mutex::new(None),
            writer,
        }
    }

    /// Replaces the configured server hosts (they and DoH resolvers are never "sites").
    pub fn set_server_hosts<S: AsRef<str>>(&self, hosts: impl IntoIterator<Item = S>) {
        self.shared.history.lock().set_infra(hosts);
        self.shared.revision.send_modify(|r| *r = r.wrapping_add(1));
    }

    /// Starts polling the Clash API of a new engine run (replaces a previous poller).
    pub fn start_polling(&self, endpoint: &ClashEndpoint) -> AppResult<()> {
        self.start(endpoint, None)
    }

    /// Like [`Self::start_polling`], with an in-memory [`SnapshotHook`] bound only
    /// to this run. No additional HTTP requests or log lines are produced.
    pub fn start_polling_with_snapshot(
        &self,
        endpoint: &ClashEndpoint,
        hook: SnapshotHook,
    ) -> AppResult<()> {
        self.start(endpoint, Some(hook))
    }

    fn start(&self, endpoint: &ClashEndpoint, hook: Option<SnapshotHook>) -> AppResult<()> {
        // Keep replacement atomic even when creation of the new poller fails.
        let mut active = self.poller.lock();
        let replacing = active.is_some();
        drop(active.take());
        let run = self.shared.next_run(replacing);
        let shared = Arc::clone(&self.shared);
        let mut failures = FailureCounter::default();
        let mut new_hosts = Vec::new();
        *active = Some(ClashPoller::spawn(
            endpoint,
            POLL_INTERVAL,
            move |outcome| {
                shared.on_poll(run, outcome, &mut failures, &mut new_hosts, hook.as_ref());
            },
        )?);
        Ok(())
    }

    /// Stops polling (engine stopped) and writes the pending changes.
    pub async fn stop_polling(&self) -> AppResult<()> {
        {
            let mut active = self.poller.lock();
            drop(active.take());
            self.shared.next_run(true);
        }
        self.flush().await
    }

    /// Feeds one engine stdout / stderr line (the DNS answer observer).
    pub fn observe_log_line(&self, line: &str) {
        if self.shared.history.lock().observe_log_line(line, now_ms()) {
            self.shared.changed();
        }
    }

    /// Records newest first. UI reads are side-effect free: nothing is queued here.
    pub fn list(&self) -> Vec<DomainRecord> {
        self.shared.history.lock().list()
    }

    /// Health of the connections source.
    pub fn health(&self) -> watch::Receiver<SourceHealth> {
        self.shared.health.subscribe()
    }

    /// Revision counter, bumped whenever the list may have changed.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.shared.revision.subscribe()
    }

    /// Empties the history and saves at once; engine logs are not touched (B-22). The site-name
    /// cache is cleared separately (`Enricher::clear`).
    pub async fn clear(&self) -> AppResult<()> {
        self.shared.history.lock().clear();
        self.shared.changed();
        self.shared.persist().await
    }

    /// Writes pending changes now (engine stop, app exit).
    pub async fn flush(&self) -> AppResult<()> {
        self.shared.persist().await
    }
}

impl Drop for HistoryService {
    fn drop(&mut self) {
        self.writer.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connections::parse_snapshot, test_support::TempDir};

    #[tokio::test]
    async fn stale_completion_cannot_merge_deliver_or_change_the_new_runs_health() {
        let root = TempDir::new("history-generation");
        let service = HistoryService::open(Arc::new(Store::open(root.path())), None);
        let shared = &service.shared;
        let mut failures = FailureCounter::default();
        let mut hosts = Vec::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook: SnapshotHook = {
            let shared = Arc::clone(shared);
            let seen = Arc::clone(&seen);
            Arc::new(move |s| {
                assert!(
                    shared.run.try_lock().is_none(),
                    "replacement waits for delivery"
                );
                assert!(
                    shared.history.try_lock().is_some(),
                    "no history lock during callback"
                );
                seen.lock().push(s.connections.len());
            })
        };
        let mut deliver = |run, body: &[u8]| {
            shared.on_poll(
                run,
                parse_snapshot(body),
                &mut failures,
                &mut hosts,
                Some(&hook),
            );
        };
        let old = shared.next_run(false);
        deliver(
            old,
            br#"{"connections":[{"id":"reused","metadata":{"host":"old.example"}}]}"#,
        );
        let current = shared.next_run(true);
        deliver(
            old,
            br#"{"connections":[{"id":"late","metadata":{"host":"late.example"}}]}"#,
        );
        deliver(current, b"bad");
        assert_eq!(*service.health().borrow(), SourceHealth::Idle);
        assert_eq!(*seen.lock(), [1]);
        assert_eq!(service.list().len(), 1);
        deliver(
            current,
            br#"{"connections":[{"id":"reused","metadata":{"host":"new.example"}}]}"#,
        );
        deliver(current, br#"{"connections":null}"#);
        for _ in 0..crate::connections::FAILURE_LIMIT {
            deliver(old, b"bad");
        }
        assert_eq!(*seen.lock(), [1, 1, 0]);
        assert_eq!(*service.health().borrow(), SourceHealth::Ok);
        assert!(service.list().iter().any(|r| r.domain == "new.example"));
        service.stop_polling().await.unwrap();
        deliver(
            current,
            br#"{"connections":[{"id":"after","metadata":{"host":"stopped.example"}}]}"#,
        );
        assert_eq!(service.list().len(), 2);
        assert_eq!(*seen.lock(), [1, 1, 0]);
        assert_eq!(*service.health().borrow(), SourceHealth::Idle);
    }
}
