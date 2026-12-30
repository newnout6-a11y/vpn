//! One persistence mechanism for every JSON document: loaded once, kept in memory, written through
//! atomically on change, with a change notification for the services that depend on it.
//!
//! On-disk form: a pretty-printed JSON object whose first key is `"schemaVersion"`. A file written by a
//! newer version is opened read-only and never overwritten (storage B28); a corrupt file is moved aside
//! (or, if it holds secrets, kept untouched and opened read-only) instead of stopping the app (B16).
mod batch;
pub use batch::{Batch, batch_pending, recover_batch};
use std::fs::OpenOptions;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::watch;
use vpnte_base::types::now_ms;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
#[cfg(windows)]
use windows::core::HSTRING;

/// Key of the format version in every document.
pub const SCHEMA_KEY: &str = "schemaVersion";

/// Antivirus scanners and the search indexer hold freshly written files for a moment; these waits
/// (≈0.8 s in total) cover that without hanging the caller.
#[cfg(windows)]
const RETRY_DELAYS_MS: [u64; 5] = [20, 50, 100, 200, 400];

/// A persisted document type. Each crate owns its documents (contract §3.4).
pub trait Document:
    Serialize + DeserializeOwned + Default + Clone + PartialEq + Send + Sync + 'static
{
    /// Path under the data root, `/`-separated (`"settings.json"`, `"history/connections.json"`).
    const FILE: &'static str;
    /// Current `schemaVersion`.
    const VERSION: u32;
    /// A corrupt file that holds secrets is kept untouched and opened read-only instead of being moved
    /// aside, so the user decides what happens to the keys.
    const HOLDS_SECRETS: bool = false;
    /// Optional per-document limit, in bytes, on reads and on publication. A larger
    /// existing document is unreadable, never treated as missing or quarantined.
    const MAX_BYTES: Option<u64> = None;
}

/// Whether changes to a document are persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Normal operation.
    Writable,
    /// Changes are refused; the file on disk is left exactly as it is.
    ReadOnly(ReadOnlyReason),
}

/// Why a document is read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyReason {
    /// Written by a newer app version (the value is its `schemaVersion`).
    NewerVersion(u32),
    /// Not valid JSON or not the expected shape, and it holds secrets or could not be moved aside.
    Corrupt,
    /// The file exists but could not be read (locked or access denied).
    Unreadable,
}

/// The single in-memory owner of one document.
pub struct Store<T: Document> {
    path: PathBuf,
    state: RwLock<T>,
    mode: RwLock<Mode>,
    /// Where a corrupt file was moved (reported by [`Store::notice`]).
    moved_aside: RwLock<Option<PathBuf>>,
    /// The notice this open raised, when the previous start did not raise the same one.
    new_notice: Option<Msg>,
    /// Serialises writers so two concurrent updates cannot lose each other's change.
    writer: Mutex<()>,
    changes: watch::Sender<u64>,
    /// Touched only under the writer lock. Distinguishes an unclaimed seed
    /// from an unexpected deletion between opening and batch import.
    persisted: AtomicBool,
}

impl<T: Document> Store<T> {
    /// Loads `T::FILE` under `root`. A missing file gives `T::default()`; no file is created until the
    /// first change. Never fails: problems become a read-only [`Mode`] or a [`Store::notice`].
    /// Temp files left next to the document by a write that crashed before its rename are removed.
    pub fn open(root: &Path) -> Self {
        Self::open_with_initial(root, T::default)
    }

    /// Like open, but seed an absent document in memory without claiming its path.
    /// Existing, unreadable and future documents keep the normal load policy. The first
    /// actual user edit persists the seed and the edit together, as one document.
    pub fn open_with_initial(root: &Path, missing: impl FnOnce() -> T) -> Self {
        let path = T::FILE
            .split('/')
            .fold(root.to_path_buf(), |dir, part| dir.join(part));
        let stale = sweep_temp_files(&path);
        if stale > 0 {
            tracing::info!(file = T::FILE, count = stale, "stale temp files removed");
        }
        let mut seeded = false;
        let (doc, mode, moved_aside) = load::<T>(&path, || {
            seeded = true;
            missing()
        });
        let persisted = !seeded && moved_aside.is_none();
        let notice = notice_of(T::FILE, mode, moved_aside.as_deref());
        let fresh = new_this_start(&path, notice.as_ref());
        let new_notice = notice.filter(|_| fresh);
        Self::loaded(path, doc, mode, moved_aside, new_notice, persisted)
    }

    /// Open an existing document under the caller's lock, without startup cleanup,
    /// quarantine or a notice-marker write. Only a genuinely absent path returns
    /// None. The extra predicate sees the exact (BOM-stripped) bytes decoded into
    /// this store, e.g. to disallow dropping an invalid record during uninstall.
    pub fn open_checked(
        root: &Path,
        valid: impl FnOnce(&[u8], &T) -> bool,
    ) -> io::Result<Option<Self>> {
        let path = root.join(T::FILE);
        let bytes = match with_retry(|| read_document::<T>(&path)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let Decoded::Current(doc) = decode::<T>(&bytes) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
        if !valid(bytes, &doc) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(Self::loaded(
            path,
            doc,
            Mode::Writable,
            None,
            None,
            true,
        )))
    }

    fn loaded(
        path: PathBuf,
        doc: T,
        mode: Mode,
        moved_aside: Option<PathBuf>,
        new_notice: Option<Msg>,
        persisted: bool,
    ) -> Self {
        Self {
            path,
            state: RwLock::new(doc),
            mode: RwLock::new(mode),
            moved_aside: RwLock::new(moved_aside),
            new_notice,
            writer: Mutex::new(()),
            changes: watch::channel(0).0,
            persisted: AtomicBool::new(persisted),
        }
    }

    /// Import into an absent path, never replacing or quarantining an existing document.
    /// Publication (not an earlier existence check) decides the winner. Call while holding
    /// the app data lock and before opening the normal store for this document.
    pub fn install_new(root: &Path, doc: &T) -> AppResult<bool> {
        let bytes = encode(doc)?;
        match publish_atomic(&root.join(T::FILE), &bytes, false) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// On retry, confirm that a non-secret document already contains the
    /// exact bytes we would publish, without interpreting a changed document,
    /// rewriting it, or claiming to know who created it. This is intentionally
    /// not an ownership test; never use it to authorize replacing a file.
    pub fn contains_exact(root: &Path, doc: &T) -> bool {
        if T::HOLDS_SECRETS {
            return false;
        }
        let path = root.join(T::FILE);
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return false;
        }
        let Ok(expected) = encode(doc) else {
            return false;
        };
        read_bounded(&path, expected.len() as u64).is_ok_and(|bytes| bytes == expected)
    }

    /// Full path of the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Runs `f` on the current document (the lock is held only for the duration of `f`, so `f`
    /// must not call [`Store::update`] on the same store: that would deadlock).
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.state.read())
    }

    /// A copy of the current document.
    pub fn snapshot(&self) -> T {
        self.state.read().clone()
    }

    /// Read back a persisted snapshot without startup cleanup or quarantine. An
    /// in-memory value, a missing file and a newer schema are not confirmation.
    pub fn matches_disk(&self, expected: &T) -> bool {
        read_document::<T>(&self.path).is_ok_and(
            |bytes| matches!(decode::<T>(&bytes), Decoded::Current(doc) if &doc == expected),
        )
    }

    /// A cheap preflight for operations spanning several documents. It does not
    /// reserve the writer; update rechecks under its lock and can still fail on I/O.
    pub fn require_writable(&self) -> AppResult<()> {
        match self.mode() {
            Mode::Writable => Ok(()),
            Mode::ReadOnly(_) => Err(AppError::conflict(
                Msg::new("core.store.readOnly").arg("file", T::FILE),
            )),
        }
    }

    /// Applies `f` to a copy, writes the copy atomically and only then makes it current. A change that
    /// leaves the document equal makes no write (AT-09-013). On any error the in-memory state stays
    /// the old one. `f` must not call `update` on the same store (writers are serialised). Blocking
    /// file I/O: async callers with large documents use `spawn_blocking`.
    pub fn update<R>(&self, f: impl FnOnce(&mut T) -> R) -> AppResult<R> {
        let _writer = self.writer.lock();
        self.require_writable()?;
        let mut next = self.snapshot();
        let out = f(&mut next);
        if *self.state.read() == next {
            return Ok(out);
        }
        let bytes = encode(&next)?;
        write_atomic(&self.path, &bytes).map_err(|e| {
            let mut err = AppError::from(e);
            err.msg = Some(Msg::new("core.store.writeFailed").arg("file", T::FILE));
            err
        })?;
        self.persisted.store(true, Ordering::Relaxed);
        *self.state.write() = next;
        self.changes.send_modify(|generation| *generation += 1);
        Ok(out)
    }

    /// A conditional replacement under the writer lock, e.g. for a previewed
    /// import or its compensation. Never overwrite a newer unrelated edit.
    pub fn replace_if_current(&self, expected: &T, next: &T) -> AppResult<()> {
        self.update(|current| {
            if current != expected {
                return Err(AppError::conflict(Msg::new("core.transfer.stale")));
            }
            current.clone_from(next);
            Ok(())
        })?
    }

    /// Replaces the whole document (same rules as [`Store::update`]).
    pub fn replace(&self, next: T) -> AppResult<()> {
        self.update(|doc| *doc = next)
    }

    /// A receiver whose value (a generation counter) changes after every persisted change.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Whether changes are persisted.
    pub fn mode(&self) -> Mode {
        *self.mode.read()
    }

    /// One-line warning or banner for the UI: read-only reasons, or a corrupt file moved aside at open.
    pub fn notice(&self) -> Option<Msg> {
        notice_of(T::FILE, self.mode(), self.moved_aside.read().as_deref())
    }

    /// The notice this start's open raised, when the previous start did not raise the same one:
    /// what an event journal records once (a document left read-only stays so at every start).
    /// Remembered next to the document as `<file>.notice`, removed by an open without a notice;
    /// every open of the document in one process gives the same answer.
    pub fn new_notice(&self) -> Option<Msg> {
        self.new_notice.clone()
    }

    /// The user's choice for a corrupt or unreadable document: move the file aside as
    /// `<name>.corrupt-<unix ms>.json` and continue with an empty document. Refused for a file written
    /// by a newer version (that data is valid, just not ours to change).
    pub fn set_aside(&self) -> AppResult<()> {
        let _writer = self.writer.lock();
        match self.mode() {
            Mode::Writable => return Ok(()),
            Mode::ReadOnly(ReadOnlyReason::NewerVersion(_)) => {
                return Err(AppError::conflict(
                    Msg::new("core.store.readOnly").arg("file", T::FILE),
                ));
            }
            Mode::ReadOnly(_) => {}
        }
        let moved = match set_aside_file(&self.path) {
            Ok(moved) => Some(moved),
            // Already gone (deleted by hand): nothing to keep, just start empty.
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                let mut err = AppError::from(e);
                err.msg = Some(Msg::new("core.store.writeFailed").arg("file", T::FILE));
                return Err(err);
            }
        };
        self.persisted.store(false, Ordering::Relaxed);
        *self.state.write() = T::default();
        *self.mode.write() = Mode::Writable;
        *self.moved_aside.write() = moved;
        self.changes.send_modify(|generation| *generation += 1);
        Ok(())
    }
}

/// The notice of a document in `mode` (and moved aside to `moved_aside` at open).
fn notice_of(file: &str, mode: Mode, moved_aside: Option<&Path>) -> Option<Msg> {
    let key = match mode {
        Mode::ReadOnly(ReadOnlyReason::NewerVersion(_)) => "core.store.newerVersion",
        Mode::ReadOnly(ReadOnlyReason::Corrupt) => "core.store.corruptKept",
        Mode::ReadOnly(ReadOnlyReason::Unreadable) => "core.store.unreadable",
        Mode::Writable => {
            let name = moved_aside?.file_name()?.to_string_lossy();
            return Some(
                Msg::new("core.store.corruptSetAside")
                    .arg("file", file)
                    .arg("backup", name),
            );
        }
    };
    Some(Msg::new(key).arg("file", file))
}

/// This process: the opens of one document in one start share their answer.
static RUN: LazyLock<String> = LazyLock::new(|| format!("{}-{}", std::process::id(), now_ms()));

/// `<file>.notice`: the notice the last open raised, in which run, and whether it was new then.
#[derive(Serialize, Deserialize)]
struct Marker {
    run: String,
    new: bool,
    notice: Msg,
}

/// Whether `notice`, raised by this open of the document at `path`, is new this start. A marker
/// that cannot be written makes the same notice new again at the next start (a repeat, nothing
/// lost); `None` (a clean open) removes the marker, so the next notice is new.
fn new_this_start(path: &Path, notice: Option<&Msg>) -> bool {
    let mut marker_path = path.as_os_str().to_owned();
    marker_path.push(".notice");
    let marker_path = PathBuf::from(marker_path);
    let Some(notice) = notice else {
        if let Err(err) = std::fs::remove_file(&marker_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(%err, path = %marker_path.display(), "notice marker not removed");
        }
        return false;
    };
    let before = read_bounded(&marker_path, 64 * 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Marker>(&bytes).ok());
    let new = match before {
        Some(m) if m.run == *RUN && m.notice == *notice => return m.new,
        Some(m) => m.notice != *notice,
        None => true,
    };
    let marker = Marker {
        run: RUN.clone(),
        new,
        notice: notice.clone(),
    };
    let written = serde_json::to_vec(&marker)
        .map_err(io::Error::other)
        .and_then(|bytes| std::fs::write(&marker_path, bytes));
    if let Err(err) = written {
        tracing::debug!(%err, path = %marker_path.display(), "notice marker not written");
    }
    new
}

enum Decoded<T> {
    Current(T),
    /// A newer version; the content is shown read-only when it still fits the current shape.
    Newer(u32, Option<T>),
    Corrupt(serde_json::Error),
}

/// Bound bytes read from the same handle that was measured. A file can grow
/// after metadata is queried, so the stream limit is mandatory.
fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = crate::paths::open_plain_input(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn read_document<T: Document>(path: &Path) -> io::Result<Vec<u8>> {
    match T::MAX_BYTES {
        Some(limit) => read_bounded(path, limit),
        None => std::fs::read(path),
    }
}

fn load<T: Document>(path: &Path, missing: impl FnOnce() -> T) -> (T, Mode, Option<PathBuf>) {
    let bytes = match with_retry(|| read_document::<T>(path)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return (missing(), Mode::Writable, None);
        }
        Err(e) => {
            tracing::warn!(file = T::FILE, error = %e, "document unreadable; opened read-only");
            return (
                T::default(),
                Mode::ReadOnly(ReadOnlyReason::Unreadable),
                None,
            );
        }
    };
    match decode::<T>(&bytes) {
        Decoded::Current(doc) => (doc, Mode::Writable, None),
        Decoded::Newer(version, doc) => {
            tracing::warn!(
                file = T::FILE,
                version,
                "document written by a newer version; read-only"
            );
            let mode = Mode::ReadOnly(ReadOnlyReason::NewerVersion(version));
            (doc.unwrap_or_default(), mode, None)
        }
        Decoded::Corrupt(e) => {
            // Only the error position is logged: serde messages can quote values (keys, hosts).
            let (category, line, column) = (e.classify(), e.line(), e.column());
            let corrupt = (T::default(), Mode::ReadOnly(ReadOnlyReason::Corrupt), None);
            if T::HOLDS_SECRETS {
                tracing::warn!(
                    file = T::FILE,
                    ?category,
                    line,
                    column,
                    "corrupt document with secrets kept read-only"
                );
                return corrupt;
            }
            match set_aside_file(path) {
                Ok(moved) => {
                    tracing::warn!(
                        file = T::FILE,
                        ?category,
                        line,
                        column,
                        "corrupt document moved aside; starting from defaults"
                    );
                    (T::default(), Mode::Writable, Some(moved))
                }
                Err(err) => {
                    tracing::warn!(file = T::FILE, error = %err, "corrupt document could not be moved aside; read-only");
                    corrupt
                }
            }
        }
    }
}

fn decode<T: Document>(bytes: &[u8]) -> Decoded<T> {
    // Notepad and some editors prepend a UTF-8 BOM, which the JSON parser rejects.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut map = match serde_json::from_slice::<Map<String, Value>>(bytes) {
        Ok(map) => map,
        Err(e) => return Decoded::Corrupt(e),
    };
    // A missing or non-integer version is read as the current one: we always write it, so its absence
    // means a hand-made file, which is better loaded than discarded.
    let version = map.remove(SCHEMA_KEY).and_then(|v| v.as_u64());
    let parsed = serde_json::from_value::<T>(Value::Object(map));
    match version {
        Some(v) if v > u64::from(T::VERSION) => {
            Decoded::Newer(u32::try_from(v).unwrap_or(u32::MAX), parsed.ok())
        }
        _ => match parsed {
            Ok(doc) => Decoded::Current(doc),
            Err(e) => Decoded::Corrupt(e),
        },
    }
}

/// Serialises a document with `"schemaVersion"` first, pretty-printed with two spaces.
fn encode<T: Document>(doc: &T) -> AppResult<Vec<u8>> {
    let failed = |e: serde_json::Error| {
        // In practice the only way to get here is a DPAPI refusal while sealing a secret.
        AppError::msg(
            ErrorKind::Internal,
            Msg::new("core.store.encodeFailed").arg("file", T::FILE),
        )
        .with_source(e)
    };
    let Value::Object(body) = serde_json::to_value(doc).map_err(failed)? else {
        return Err(AppError::internal(anyhow::anyhow!(
            "document {} does not serialise to a JSON object",
            T::FILE
        )));
    };
    let mut out = Map::with_capacity(body.len() + 1);
    out.insert(SCHEMA_KEY.to_owned(), T::VERSION.into());
    out.extend(body.into_iter().filter(|(k, _)| k != SCHEMA_KEY));
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(out)).map_err(failed)?;
    bytes.push(b'\n');
    if T::MAX_BYTES.is_some_and(|limit| bytes.len() as u64 > limit) {
        return Err(AppError::msg(
            ErrorKind::Internal,
            Msg::new("core.store.writeFailed").arg("file", T::FILE),
        ));
    }
    Ok(bytes)
}

/// Writes `bytes` to `path` so that a reader sees either the old or the new file, never a torn one:
/// temp file `<name>.<rand>.tmp` in the same directory (create-new, write, flush to disk), then
/// `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`. The rename is retried while another process holds
/// the target; the temp file is removed on failure. Creates the parent directory if needed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_atomic(path, bytes, true)
}

fn publish_atomic(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "target has no file name");
    let dir = path.parent().ok_or_else(invalid)?;
    let name = path.file_name().ok_or_else(invalid)?.to_string_lossy();
    std::fs::create_dir_all(dir)?;
    // A temp collision is not a destination conflict and the colliding file is not ours.
    let (tmp, mut file) = (0..8)
        .find_map(|_| {
            let tmp = dir.join(format!("{name}.{:016x}.tmp", fastrand::u64(..)));
            match OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(file) => Some(Ok((tmp, file))),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => None,
                Err(err) => Some(Err(err)),
            }
        })
        .unwrap_or_else(|| Err(io::Error::other("could not reserve a temporary file")))?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        with_retry(|| move_file(&tmp, path, replace))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Removes the `<name>.<16 hex>.tmp` siblings of `path` (the temp names of [`write_atomic`]) and
/// returns how many went. Safe only at [`Store::open`]: the data-dir lock keeps other instances out
/// and no write of this document has started yet, so every match is the leftover of a crash.
fn sweep_temp_files(path: &Path) -> usize {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let prefix = format!("{}.", name.to_string_lossy());
    let is_temp = |file: &str| {
        file.strip_prefix(prefix.as_str())
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_temp))
        .filter(|entry| std::fs::remove_file(entry.path()).is_ok())
        .count()
}

/// Moves a corrupt file to `<stem>.corrupt-<unix ms>.json` next to it and returns the new path.
fn set_aside_file(path: &Path) -> io::Result<PathBuf> {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let mut stamp = now_ms();
    loop {
        let target = path.with_file_name(format!("{stem}.corrupt-{stamp}.json"));
        match with_retry(|| move_file(path, &target, false)) {
            Ok(()) => return Ok(target),
            // Two corruptions within one millisecond: never overwrite an earlier backup.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => stamp += 1,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(windows)]
fn move_file(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    let flags = if replace {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_WRITE_THROUGH
    };
    let (from, to) = (HSTRING::from(from), HSTRING::from(to));
    // SAFETY: both arguments are NUL-terminated UTF-16 strings that outlive the call.
    unsafe { MoveFileExW(&from, &to, flags) }.map_err(|e| {
        // A Win32 error wrapped as HRESULT 0x8007xxxx: unwrap it so `io::ErrorKind` is meaningful.
        let code = e.code().0 as u32;
        if code & 0xFFFF_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((code & 0xFFFF) as i32)
        } else {
            io::Error::other(e)
        }
    })
}

/// Retries `op` while it fails with a sharing violation or access denied (transient holders).
#[cfg(windows)]
fn with_retry<R>(mut op: impl FnMut() -> io::Result<R>) -> io::Result<R> {
    let transient = |e: &io::Error| {
        e.raw_os_error().is_some_and(|c| {
            c == ERROR_SHARING_VIOLATION.0 as i32 || c == ERROR_ACCESS_DENIED.0 as i32
        })
    };
    let mut delays = RETRY_DELAYS_MS.iter();
    loop {
        match op() {
            Err(e) if transient(&e) => match delays.next() {
                Some(ms) => std::thread::sleep(Duration::from_millis(*ms)),
                None => return Err(e),
            },
            other => return other,
        }
    }
}

#[cfg(not(windows))]
fn move_file(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    if replace {
        std::fs::rename(from, to)
    } else {
        // Preserve the no-clobber guarantee for backups, even if a same-name
        // destination appeared concurrently. These files are siblings.
        std::fs::hard_link(from, to)?;
        std::fs::remove_file(from)
    }
}

#[cfg(not(windows))]
fn with_retry<R>(mut op: impl FnMut() -> io::Result<R>) -> io::Result<R> {
    op()
}

#[cfg(test)]
mod tests;
