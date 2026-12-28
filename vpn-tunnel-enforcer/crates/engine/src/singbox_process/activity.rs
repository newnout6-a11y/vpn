//! A repair must not mistake this process's own probe, proxy or one-shot
//! engines for orphans. Never queue a repair behind a long-running engine.
//! This is process-local: the helper service has separate engine directories.
use std::io;

use tokio::sync::{RwLock, RwLockReadGuard};

static LOCAL: RwLock<()> = RwLock::const_new(());

#[derive(Debug, thiserror::Error)]
#[error("local engine repair in progress")]
struct Repairing;

pub(super) fn repair_in_progress(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<Repairing>())
}

pub(super) type Lease = RwLockReadGuard<'static, ()>;

pub(super) fn starting() -> io::Result<Lease> {
    start(&LOCAL)
}

fn start(activity: &RwLock<()>) -> io::Result<RwLockReadGuard<'_, ()>> {
    activity
        .try_read()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, Repairing))
}

/// Runs a bounded, synchronous local repair only when no engine in *this*
/// process is in use or starting. A colliding start fails as a setup conflict,
/// never as a verdict about a server. Normal launches do not exclude each other.
pub fn while_local_engines_idle<T>(sweep: impl FnOnce() -> T) -> Option<T> {
    repair(&LOCAL, sweep)
}

fn repair<T>(activity: &RwLock<()>, sweep: impl FnOnce() -> T) -> Option<T> {
    let _exclusive = activity.try_write().ok()?;
    Some(sweep())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launches_overlap_but_a_repair_never_overlaps_either_way() {
        let gate = RwLock::new(());
        let first = start(&gate).unwrap();
        let second = start(&gate).unwrap();
        assert!(repair(&gate, || ()).is_none());
        drop(first);
        assert!(repair(&gate, || ()).is_none());
        drop(second);
        assert_eq!(
            repair(&gate, || {
                let err = start(&gate).unwrap_err();
                assert!(repair_in_progress(&err));
                assert!(!repair_in_progress(&io::ErrorKind::WouldBlock.into()));
                assert!(repair(&gate, || ()).is_none());
                9
            }),
            Some(9)
        );
        assert!(start(&gate).is_ok());
    }
}
