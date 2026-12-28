//! Request ids restart on every Hello. Keep each reply mailbox with the writing
//! and reading halves it belongs to, never with the long-lived runtime.
use std::collections::{HashMap, hash_map::Entry};

use parking_lot::Mutex;
use tokio::sync::oneshot;

/// A reserved id stays in the map until its caller lets go, even if the
/// dispatcher has already delivered the answer. No replacement to remove by
/// accident when a cancelled waiter is dropped.
type Waiting<T> = HashMap<u64, Option<Slot<T>>>;

struct Slot<T> {
    sender: oneshot::Sender<T>,
    observe: bool,
}

pub(super) struct Calls<T>(Mutex<Option<Waiting<T>>>);

impl<T> Default for Calls<T> {
    fn default() -> Self {
        Self(Mutex::new(Some(HashMap::new())))
    }
}

impl<T> Calls<T> {
    pub(super) fn register(&self, id: u64, observe: bool) -> Option<Ticket<'_, T>> {
        let mut guard = self.0.lock();
        let Entry::Vacant(slot) = guard.as_mut()?.entry(id) else {
            return None;
        };
        let (tx, rx) = oneshot::channel();
        slot.insert(Some(Slot {
            sender: tx,
            observe,
        }));
        Some(Ticket {
            id,
            calls: self,
            rx,
        })
    }

    /// Apply a requested observation in frame order, before waking its
    /// caller. Never hold the ticket map across the callback.
    pub(super) fn resolve(&self, id: u64, result: T, observe: impl FnOnce(&T)) {
        let slot = self.0.lock().as_mut().and_then(|m| m.get_mut(&id)?.take());
        if let Some(slot) = slot {
            if slot.observe && !slot.sender.is_closed() {
                observe(&result);
            }
            let _ = slot.sender.send(result);
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.0.lock().is_none()
    }

    /// A hand-over still preparing inputs must never register after this point.
    pub(super) fn close(&self) {
        let waiting = self.0.lock().take();
        drop(waiting);
    }
}

pub(super) struct Ticket<'a, T> {
    id: u64,
    calls: &'a Calls<T>,
    rx: oneshot::Receiver<T>,
}

impl<T> Ticket<'_, T> {
    pub(super) async fn receive(mut self) -> Option<T> {
        (&mut self.rx).await.ok()
    }
}

impl<T> Drop for Ticket<'_, T> {
    fn drop(&mut self) {
        if let Some(waiting) = self.calls.0.lock().as_mut() {
            waiting.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn same_id_on_old_and_new_link_keeps_both_replies_separate() {
        let old = Calls::default();
        let new = Calls::default();
        let a = old.register(7, false).unwrap();
        let b = new.register(7, false).unwrap();
        old.resolve(7, "old", |_| {});
        new.resolve(7, "new", |_| {});
        assert_eq!(b.receive().await, Some("new"));
        assert_eq!(a.receive().await, Some("old"));
    }

    #[tokio::test]
    async fn lost_link_cannot_clear_or_take_over_a_reused_request_id() {
        let old = Calls::default();
        let new = Calls::default();
        let a = old.register(7, false).unwrap();
        let b = new.register(7, false).unwrap();
        old.close();
        assert!(old.closed());
        assert!(old.register(7, false).is_none());
        old.resolve(7, "late answer", |_| {});
        assert_eq!(a.receive().await, None);
        assert!(!new.closed());
        new.resolve(7, "current", |_| {});
        assert_eq!(b.receive().await, Some("current"));
    }

    #[tokio::test]
    async fn cancelled_caller_drops_only_its_slot_and_never_replaces_another() {
        let calls = Calls::default();
        let a = calls.register(8, false).unwrap();
        let b = calls.register(9, false).unwrap();
        assert!(calls.register(8, false).is_none());
        drop(a);
        calls.resolve(8, 0, |_| {});
        assert!(!calls.0.lock().as_ref().unwrap().contains_key(&8));
        calls.resolve(9, 42, |_| {});
        assert!(calls.register(9, false).is_none());
        assert_eq!(b.receive().await, Some(42));
        assert!(calls.0.lock().as_ref().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_an_expected_status_is_observed_once_before_its_ticket_wakes() {
        let calls = Calls::default();
        let status = calls.register(1, true).unwrap();
        let other = calls.register(2, false).unwrap();
        drop(calls.register(3, true).unwrap());
        let mut observed = Vec::new();
        for id in [4, 3, 2, 1, 1] {
            calls.resolve(id, id, |value| observed.push(*value));
        }
        assert_eq!(observed, [1]);
        assert_eq!(status.receive().await, Some(1));
        assert_eq!(other.receive().await, Some(2));
    }
}
