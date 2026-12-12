//! Compensating, restart-safe settings imports. The app owns the data lock.
//! Reserve the selected writers before the first file change. A sealed undo
//! record contains exact previous bytes (including an absent seeded file).
//! It is retired after the last replacement and before any watcher sees success.
//! This is not an atomic multi-file rename for arbitrary external processes.
use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use parking_lot::MutexGuard;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::*;

/// Only recognized settings stores are recoverable. No path from a configuration
/// file or an unsealed record is used as a destination.
const STORES: [&str; 7] = [
    "settings.json",
    "protection.json",
    "profiles.json",
    "schedules.json",
    "rules.json",
    "themes.json",
    "rotation.json",
];
const RECORD: &str = "config-import.pending";
const MAX_TOTAL: usize = 64 * 1024 * 1024;
const MAX_RECORD: u64 = 96 * 1024 * 1024;

fn stale() -> AppError {
    AppError::conflict(Msg::new("core.transfer.stale"))
}
fn failed() -> AppError {
    AppError::msg(ErrorKind::Internal, Msg::new("core.transfer.write"))
}
fn incomplete() -> AppError {
    AppError::conflict(Msg::new("core.transfer.recovery"))
}
fn current(path: &Path) -> AppResult<Option<Vec<u8>>> {
    match with_retry(|| read_bounded(path, MAX_TOTAL as u64)) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(failed()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    name: String,
    previous: Option<String>,
    replacement: [u8; 32],
}

impl Drop for Saved {
    fn drop(&mut self) {
        if let Some(value) = self.previous.as_mut() {
            value.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    items: Vec<Saved>,
}

fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn purpose(root: &Path) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vpnte:settings-undo:v1\0")
        .chain_update(root.as_os_str().as_encoded_bytes())
        .finalize()
        .into()
}

impl Journal {
    fn sealed(&self, root: &Path) -> AppResult<Vec<u8>> {
        let raw = Zeroizing::new(serde_json::to_vec(self).map_err(|_| failed())?);
        let sealed = crate::dpapi::protect(&raw, Some(&purpose(root))).map_err(|_| failed())?;
        if sealed.len() as u64 > MAX_RECORD {
            return Err(failed());
        }
        Ok(sealed)
    }

    fn open(root: &Path, sealed: &[u8]) -> AppResult<Self> {
        let raw =
            crate::dpapi::unprotect(sealed, Some(&purpose(root))).map_err(|_| incomplete())?;
        let journal: Self = serde_json::from_slice(&raw).map_err(|_| incomplete())?;
        let mut names = BTreeSet::new();
        if journal.version != 1
            || journal.items.is_empty()
            || journal.items.len() > STORES.len()
            || journal
                .items
                .iter()
                .any(|s| !STORES.contains(&s.name.as_str()) || !names.insert(s.name.as_str()))
        {
            return Err(incomplete());
        }
        Ok(journal)
    }

    fn rollback(&self, root: &Path, sealed: &[u8], count: usize) -> AppResult<()> {
        let mut ok = true;
        for item in self.items.iter().take(count).rev() {
            // Keep undoing independent entries on I/O failure; never erase
            // a different document that someone edited in the meantime.
            if item.restore(root).is_err() {
                ok = false;
            }
        }
        if !ok || retire(root, sealed).is_err() {
            return Err(incomplete());
        }
        Ok(())
    }
}

impl Saved {
    fn prior(&self) -> AppResult<Option<Zeroizing<Vec<u8>>>> {
        self.previous
            .as_ref()
            .map(|raw| {
                let bytes = Zeroizing::new(STANDARD.decode(raw).map_err(|_| incomplete())?);
                if bytes.len() > MAX_TOTAL {
                    return Err(incomplete());
                }
                Ok(bytes)
            })
            .transpose()
    }

    fn restore(&self, root: &Path) -> AppResult<()> {
        let name = STORES
            .iter()
            .find(|&&x| x == self.name)
            .ok_or_else(incomplete)?;
        let path = root.join(name);
        let original = self.prior()?;
        let found = current(&path)?;
        if found.as_ref() == original.as_deref() {
            return Ok(());
        }
        if found.as_deref().map(digest) != Some(self.replacement) {
            return Err(incomplete());
        }
        match original {
            Some(bytes) => write_atomic(&path, &bytes),
            None => with_retry(|| std::fs::remove_file(&path)),
        }
        .map_err(|_| incomplete())
    }
}

fn retire(root: &Path, ours: &[u8]) -> AppResult<()> {
    let path = root.join(RECORD);
    if !with_retry(|| read_bounded(&path, MAX_RECORD)).is_ok_and(|data| data == ours) {
        return Err(incomplete());
    }
    with_retry(|| std::fs::remove_file(&path)).map_err(|_| incomplete())
}

/// A retained record needs review, not another import. Does not read contents.
pub fn batch_pending(root: &Path) -> bool {
    !matches!(std::fs::symlink_metadata(root.join(RECORD)), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Run under the application data lock, before legacy import or opening any
/// settings store. Never treats an invalid receipt as permission to write.
pub fn recover_batch(root: &Path) -> AppResult<bool> {
    let path = root.join(RECORD);
    sweep_temp_files(&path);
    let sealed = match with_retry(|| read_bounded(&path, MAX_RECORD)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(incomplete()),
    };
    Journal::open(root, &sealed)?.rollback(root, &sealed, STORES.len())?;
    Ok(true)
}

type Action<'a> = Box<dyn FnOnce() + 'a>;

struct Edit<'a> {
    name: &'static str,
    next: Vec<u8>,
    update: Action<'a>,
    notify: Action<'a>,
    quarantine: Action<'a>,
}

/// Blocking operation, for one app-owned data directory. Build, stage and
/// consume on the same thread; do not hold across an await. Dropping an
/// uncommitted batch releases the writers without publishing anything.
pub struct Batch<'a> {
    root: PathBuf,
    locks: Vec<MutexGuard<'a, ()>>,
    reserved: BTreeSet<&'static str>,
    edits: Vec<Edit<'a>>,
    journal: Journal,
    hooks: Vec<Action<'a>>,
    rejected: bool,
    old_len: usize,
    new_len: usize,
}

impl<'a> Batch<'a> {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            locks: Vec::new(),
            reserved: BTreeSet::new(),
            edits: Vec::new(),
            journal: Journal {
                version: 1,
                items: Vec::new(),
            },
            hooks: Vec::new(),
            rejected: false,
            old_len: 0,
            new_len: 0,
        }
    }

    /// The unchanged case also checks and holds the writer (for example, a
    /// schedule may depend on existing profiles not selected for import).
    pub fn stage<T: Document>(
        &mut self,
        store: &'a Store<T>,
        before: &T,
        after: &T,
    ) -> AppResult<()> {
        if self.rejected {
            return Err(stale());
        }
        self.rejected = true;
        let result = self.stage_checked(store, before, after);
        self.rejected = result.is_err();
        result
    }

    fn stage_checked<T: Document>(
        &mut self,
        store: &'a Store<T>,
        before: &T,
        after: &T,
    ) -> AppResult<()> {
        if !STORES.contains(&T::FILE)
            || store.path() != self.root.join(T::FILE)
            || !self.reserved.insert(T::FILE)
        {
            return Err(failed());
        }
        // Never invert another feature's lock order. Ask for a fresh preview
        // if a concurrent writer is still busy.
        self.locks.push(store.writer.try_lock().ok_or_else(stale)?);
        store.require_writable()?;
        if !store.read(|d| d == before) {
            return Err(stale());
        }
        if before == after {
            return Ok(());
        }
        let original = current(store.path())?;
        if original.is_some() != store.persisted.load(Ordering::Relaxed) {
            return Err(stale());
        }
        match &original {
            Some(bytes) if !matches!(decode::<T>(bytes), Decoded::Current(v) if &v == before) => {
                return Err(stale());
            }
            _ => {}
        }
        // Seal exactly the clone that will become the live state.
        let doc = after.clone();
        let next = encode(&doc)?;
        self.old_len = self
            .old_len
            .saturating_add(original.as_ref().map_or(0, Vec::len));
        self.new_len = self.new_len.saturating_add(next.len());
        if self.old_len > MAX_TOTAL || self.new_len > MAX_TOTAL {
            return Err(failed());
        }
        self.journal.items.push(Saved {
            name: T::FILE.into(),
            previous: original.map(|b| STANDARD.encode(b)),
            replacement: digest(&next),
        });
        self.edits.push(Edit {
            name: T::FILE,
            next,
            update: Box::new(move || {
                store.persisted.store(true, Ordering::Relaxed);
                *store.state.write() = doc;
            }),
            notify: Box::new(move || store.changes.send_modify(|g| *g += 1)),
            quarantine: Box::new(move || {
                *store.mode.write() = Mode::ReadOnly(ReadOnlyReason::Unreadable)
            }),
        });
        Ok(())
    }

    /// Infallible bookkeeping only, while the writers are reserved, after
    /// all changes are in memory and before the first store notification.
    pub fn on_commit(&mut self, action: impl FnOnce() + 'a) {
        self.hooks.push(Box::new(action));
    }

    /// Detect a known pending recovery before asking a policy owner to
    /// make any changes. Commit still creates its own record exclusively.
    pub fn preflight(&self) -> AppResult<()> {
        if self.rejected {
            return Err(stale());
        }
        if self.edits.is_empty() {
            return Ok(());
        }
        match std::fs::symlink_metadata(self.root.join(RECORD)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(incomplete()),
        }
    }

    pub fn commit(self) -> AppResult<()> {
        self.commit_with(|_, path, next, replace| publish_atomic(path, next, replace))
    }

    fn commit_with(
        self,
        mut put: impl FnMut(usize, &Path, &[u8], bool) -> io::Result<()>,
    ) -> AppResult<()> {
        if self.rejected {
            return Err(stale());
        }
        if self.edits.is_empty() {
            return Ok(());
        }
        let sealed = self.journal.sealed(&self.root)?;
        publish_atomic(&self.root.join(RECORD), &sealed, false).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                incomplete()
            } else {
                failed()
            }
        })?;
        let mut written = 0;
        let attempt = (|| {
            for (i, (edit, saved)) in self.edits.iter().zip(&self.journal.items).enumerate() {
                let path = self.root.join(edit.name);
                let expected = saved.prior()?;
                if current(&path)?.as_ref() != expected.as_deref() {
                    return Err(stale());
                }
                put(i, &path, &edit.next, expected.is_some()).map_err(|_| failed())?;
                written += 1;
            }
            retire(&self.root, &sealed)
        })();
        if let Err(error) = attempt {
            if self.journal.rollback(&self.root, &sealed, written).is_err() {
                for edit in self.edits {
                    (edit.quarantine)();
                }
                return Err(incomplete());
            }
            return Err(error);
        }
        let mut notices = Vec::with_capacity(self.edits.len());
        for edit in self.edits {
            (edit.update)();
            notices.push(edit.notify);
        }
        for hook in self.hooks {
            hook();
        }
        for notify in notices {
            notify();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
