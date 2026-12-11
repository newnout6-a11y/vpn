//! A ticket is a generation fence, not authorization. Only verified stable absence under
//! trusted parents can offer the control; ambiguous permissions, reads or a return to normal
//! invalidate it. No timer runs in an active service.
use super::recovery_authority::{RecoveryEvidence, commit_choice, observe_choice};
use crate::paths::DataFiles;
use parking_lot::Mutex;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vpnte_base::types::KillSwitchLevel;

const STABLE: Duration = Duration::from_secs(45);
struct Run<E> {
    observed: E,
    since: Instant,
    count: u32,
    serial: u64,
}
struct Track<E> {
    run: Option<Run<E>>,
    serial: u64,
    salt: u64,
}
impl<E: PartialEq> Track<E> {
    fn note(&mut self, value: Option<E>, now: Instant) {
        let Some(v) = value else {
            self.run = None;
            return;
        };
        if let Some(r) = &mut self.run
            && r.observed == v
        {
            r.count = r.count.saturating_add(1);
            return;
        }
        self.serial = self.serial.wrapping_add(1);
        self.run = Some(Run {
            observed: v,
            since: now,
            count: 1,
            serial: self.serial,
        });
    }
    fn ticket(&self, now: Instant) -> Option<String> {
        let r = self.run.as_ref()?;
        if r.count < 3 || now.saturating_duration_since(r.since) < STABLE {
            return None;
        }
        Some(format!("{:016x}{:016x}", self.salt, r.serial))
    }
}
pub(crate) struct RecoveryDesk {
    state: Mutex<Track<RecoveryEvidence>>,
    data: Arc<DataFiles>,
    writing: AtomicBool,
}
pub(crate) struct CommitLease(Arc<LeaseInner>);
struct LeaseInner(Arc<RecoveryDesk>);
impl Drop for LeaseInner {
    fn drop(&mut self) {
        self.0.writing.store(false, Ordering::Release);
    }
}
impl RecoveryDesk {
    pub(crate) fn new(data: DataFiles) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Track {
                run: None,
                serial: 0,
                salt: RandomState::new().hash_one(("policy-epoch", std::process::id())),
            }),
            data: Arc::new(data),
            writing: AtomicBool::new(false),
        })
    }
    pub(crate) fn read_primary(
        &self,
        good: impl FnOnce(&[u8]) -> bool,
    ) -> std::io::Result<Vec<u8>> {
        let read = self.data.read_committed_policy();
        if self.writing.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let evidence = if read.as_ref().is_ok_and(|b| good(b)) {
            None
        } else {
            observe_choice(&self.data).ok()
        };
        self.state.lock().note(evidence, Instant::now());
        read
    }
    pub(crate) fn ticket(&self) -> Option<String> {
        if self.writing.load(Ordering::Acquire) {
            None
        } else {
            self.state.lock().ticket(Instant::now())
        }
    }
    /// Caller already checked the actual OS token for this exact first frame. A single
    /// writer is admitted, and its lease prevents activation closing the response early.
    pub(crate) fn begin(self: &Arc<Self>, ticket: &str) -> Option<CommitLease> {
        if !crate::per_user::valid_recovery_ticket(ticket)
            || self.state.lock().ticket(Instant::now()).as_deref() != Some(ticket)
        {
            return None;
        }
        self.writing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(CommitLease(Arc::new(LeaseInner(self.clone()))))
    }
}
impl CommitLease {
    pub(crate) async fn commit(&self, ticket: String, level: KillSwitchLevel) -> bool {
        let hold = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let d = &hold.0;
            // The OS re-observes and pins the real path while the comparison is made. No permission
            // to write is inferred from the ticket or from the polling thread's earlier read.
            let Ok(now) = observe_choice(&d.data) else {
                return false;
            };
            let state = d.state.lock();
            if state.ticket(Instant::now()).as_deref() != Some(&ticket)
                || state.run.as_ref().is_none_or(|r| r.observed != now)
            {
                return false;
            }
            drop(state);
            commit_choice(&d.data, &now, level).is_ok()
        })
        .await
        .unwrap_or(false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_or_unreadable_and_recovered_never_have_a_ticket() {
        let t = Instant::now();
        let mut s = Track {
            run: None,
            serial: 0,
            salt: 31,
        };
        for i in 0..3 {
            s.note(Some(1), t + Duration::from_secs(i));
        }
        assert!(s.ticket(t + Duration::from_secs(3)).is_none());
        s.note(None, t + STABLE);
        assert!(s.ticket(t + STABLE).is_none());
    }
    #[test]
    fn stable_issue_gets_one_ticket_and_returning_authority_invalidates_old_choice() {
        let t = Instant::now();
        let mut s = Track {
            run: None,
            serial: 0,
            salt: 31,
        };
        for i in [0, 23, 45] {
            s.note(Some(7), t + Duration::from_secs(i));
        }
        let initial = s.ticket(t + STABLE).unwrap();
        assert_eq!(s.ticket(t + STABLE).unwrap(), initial);
        s.note(None, t + STABLE);
        assert!(s.ticket(t + STABLE).is_none());
        for i in [50, 80, 99] {
            s.note(Some(7), t + Duration::from_secs(i));
        }
        assert_ne!(s.ticket(t + Duration::from_secs(99)).unwrap(), initial);
    }
}
