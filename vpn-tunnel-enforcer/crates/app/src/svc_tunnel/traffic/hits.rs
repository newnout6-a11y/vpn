//! Attribute only the *active* engine's successful connection snapshots. Neither
//! recording the hits nor refreshing their counters starts another network request.
use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::watch;
use uuid::Uuid;
use vpnte_base::{AppError, AppResult};
use vpnte_core::store::Store;
use vpnte_engine::routing::RulesDoc;
use vpnte_engine::routing::hits::{ConnSample, HitTracker, RuleIndex, rule_set_digest};
use vpnte_forensics::connections::ClashSnapshot;
use vpnte_forensics::domains::SnapshotHook;
use vpnte_tunnel::api::{RuleSetProof, TunStatus};

use super::Run;

type Counts = BTreeMap<Uuid, u64>;

/// At most one bounded set of pending UUID counters; no host, connection id,
/// rule text, server or controller credential is ever written to this queue.
struct Batch {
    proof: RuleSetProof,
    counts: Counts,
}

pub(super) struct RuleHits {
    store: Arc<Store<RulesDoc>>,
    pending: Mutex<Option<Batch>>,
    /// Held only by blocking workers. A caller cancelling flush cannot expose
    /// the in-flight write to the next flush or cause it to be applied twice.
    write: Mutex<()>,
}

impl RuleHits {
    pub(super) fn new(store: Arc<Store<RulesDoc>>) -> Arc<Self> {
        Arc::new(Self {
            store,
            pending: Mutex::new(None),
            write: Mutex::new(()),
        })
    }

    /// Build this once per engine, not per logical server switch. A kept run
    /// may have been started with rules no longer in the user's document.
    pub(super) fn hook(
        self: &Arc<Self>,
        run: Run,
        status: watch::Receiver<TunStatus>,
    ) -> Option<SnapshotHook> {
        let proof = run.proof?;
        let rules = self.store.read(|doc| {
            (rule_set_digest(&doc.domain_rules) == Some(proof.0))
                .then(|| RuleIndex::new(&doc.domain_rules))
        })?;
        let tracker = Mutex::new(HitTracker::default());
        let target = self.clone();
        Some(Arc::new(move |snapshot: &ClashSnapshot| {
            // The poller also fences late completions after replacement. This
            // covers the gap before the sampler observes a new status.
            if !run.matches(&status.borrow()) {
                return;
            }
            let mut tracker = tracker.lock();
            tracker.observe_indexed(
                &rules,
                snapshot.connections.iter().map(|c| ConnSample {
                    id: &c.id,
                    host: &c.metadata.host,
                    rule: &c.rule,
                    chains: &c.chains,
                }),
            );
            let counts = tracker.take();
            drop(tracker);
            if !counts.is_empty() {
                target.merge(Batch { proof, counts }, false);
            }
        }))
    }

    fn merge(&self, batch: Batch, retry: bool) {
        let mut pending = self.pending.lock();
        match pending.as_mut() {
            Some(active) if active.proof == batch.proof => {
                for (id, n) in batch.counts {
                    let total = active.counts.entry(id).or_default();
                    *total = total.saturating_add(n);
                }
            }
            // Never replace a newer snapshot's counters on an old I/O error.
            Some(_) if retry => {}
            _ => *pending = Some(batch),
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.lock().is_some()
    }

    pub(super) async fn flush(self: &Arc<Self>) -> AppResult<()> {
        let target = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = target.write.lock();
            let Some(batch) = target.pending.lock().take() else {
                return Ok(());
            };
            // Check under the actual write transaction. Reusing the id of a
            // rule with another pattern/action must not credit that new rule.
            let written = target.store.update(|doc| {
                if rule_set_digest(&doc.domain_rules) == Some(batch.proof.0) {
                    doc.add_hits(&batch.counts);
                }
            });
            if written.is_err() {
                target.merge(batch, true);
            }
            written
        })
        .await
        .map_err(AppError::internal)?
    }
}
