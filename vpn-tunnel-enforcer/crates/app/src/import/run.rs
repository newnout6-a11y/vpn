//! The orchestration: marker, old directory, key, the steps, notes, marker.
use std::path::Path;

use serde_json::Value;
use vpnte_automation::hardening;
use vpnte_automation::tweaks::{self, legacy::LegacySources};
use vpnte_base::Msg;
use vpnte_core::legacy::{ChromiumKey, DocError, KeyError, LegacyDir};
use vpnte_core::paths::{DataDirs, ENV_LEGACY_DIR};
use vpnte_core::store::{Document, Store};

pub(super) use super::receipt::MARKER;
use super::receipt::{Inputs, Marker, write_marker};
use super::{ImportReport, steps};

/// What the import reads from the machine besides the two directories, injected so that tests
/// never touch this user's real state.
pub(super) struct Host<'a> {
    /// The process is elevated: Hard mode (TUN) and the strict kill switch can work.
    pub elevated: bool,
    /// Where the old app kept its Soft-mode receipts and how to read the current values;
    /// `None` skips their adoption.
    pub tweaks: Option<(&'a LegacySources, &'a dyn tweaks::Backend)>,
    /// Where the old app kept its browser-policy and location receipts and how to read the
    /// registry; `None` skips their adoption (adopted second, after the Soft receipts).
    pub hardening: Option<(
        &'a hardening::legacy::LegacySources,
        &'a dyn hardening::System,
    )>,
}

/// Imports the old data once, before any store is opened. `None` = nothing to import (or done
/// earlier). Blocking (file reads, DPAPI): call it before the UI starts.
pub fn import_if_needed(dirs: &DataDirs) -> Option<ImportReport> {
    if Marker::read(&dirs.root).is_some() {
        return None;
    }
    // The receipts belong to this account's own old install: an old dir redirected through
    // `VPNTE_LEGACY_DIR` (tests, CI, a copied install) is not theirs, so they are left alone.
    let own_install = std::env::var_os(ENV_LEGACY_DIR).is_none_or(|v| v.is_empty());
    let sources = LegacySources::current_user();
    let system = own_install.then(tweaks::SoftSystem::current_user);
    let marks = hardening::legacy::LegacySources::new(&dirs.legacy_electron);
    let registry = own_install.then(hardening::WinSystem::new);
    let host = Host {
        elevated: vpnte_winnet::elevation::is_elevated(),
        tweaks: system
            .as_ref()
            .map(|system| (&sources, system as &dyn tweaks::Backend)),
        hardening: registry
            .as_ref()
            .map(|sys| (&marks, sys as &dyn hardening::System)),
    };
    run(dirs, &host)
}

/// The import with an explicit host (see [`import_if_needed`]).
pub(super) fn run(dirs: &DataDirs, host: &Host<'_>) -> Option<ImportReport> {
    let marker = dirs.root.join(MARKER);
    if !matches!(std::fs::symlink_metadata(&marker), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        // A newer, damaged or inaccessible marker is neither permission to
        // discard data nor a reason to run a second, competing import.
        return Marker::read(&dirs.root).is_none().then(|| ImportReport {
            notes: vec![Msg::new("app.import.retry").arg("files", MARKER)],
            ..ImportReport::default()
        });
    }
    let legacy = LegacyDir::at(&dirs.legacy_electron);
    // The old app's Soft-mode leftovers live outside its data dir and carry their own marker.
    let mut adopted = ImportReport::default();
    if let Some((sources, system)) = host.tweaks
        && !steps::tweaks(&mut adopted, &dirs.root, sources, system, &legacy)
    {
        // Hardening also uses the journal's legacyImported bit: do not mark
        // it before the first transaction has succeeded.
        adopted
            .notes
            .push(Msg::new("app.import.retry").arg("files", "tweaks.json"));
        return Some(adopted);
    }
    if let Some((sources, system)) = host.hardening
        && !steps::hardening(&mut adopted, &dirs.root, sources, system)
    {
        // The global receipt would suppress the next attempt. As for soft
        // recovery, finish adoption before materializing any preferences.
        adopted
            .notes
            .push(Msg::new("app.import.retry").arg("files", "hardening.json"));
        return Some(adopted);
    }
    let present = match legacy.stores_present() {
        Ok(present) => present,
        Err(err) => {
            // "Nothing to import" ends the import for good, so it must have been observed.
            tracing::warn!(%err, "old data dir not readable; import retried at the next start");
            adopted
                .notes
                .push(Msg::new("app.import.retry").arg("files", "*.json"));
            return Some(adopted);
        }
    };
    // A standalone rolling backup may be all that survived a failed old save.
    let backup = dirs.legacy_electron.join("live-server-checks.json.bak");
    if present.is_empty()
        && matches!(std::fs::symlink_metadata(&backup), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        if !write_marker(&marker, &Marker::empty(&adopted)) {
            adopted
                .notes
                .push(Msg::new("app.import.retry").arg("files", MARKER));
        }
        return (adopted != ImportReport::default()).then_some(adopted);
    }
    tracing::info!(stores = present.len(), "importing the old version's data");
    let mut cx = Ctx::new(&dirs.root, legacy, host.elevated, adopted);
    steps::all(&mut cx);
    Some(cx.finish(&marker))
}

/// State of one import run, shared by the steps.
pub(super) struct Ctx<'a> {
    /// New data root (documents are written under it).
    pub root: &'a Path,
    /// The process is elevated (see [`Host::elevated`]).
    pub elevated: bool,
    pub report: ImportReport,
    legacy: LegacyDir,
    key: Option<ChromiumKey>,
    /// `Local State` could not be read right now (an I/O error, not a missing or bad key).
    key_transient: bool,
    /// Old files that could not be read and new documents that could not be written right now:
    /// no marker, the next start imports again.
    retry: Vec<String>,
    /// Nonfatal skips (including conflicts) are not an authorization to discard old data.
    skipped: usize,
    inputs: Inputs,
}

impl<'a> Ctx<'a> {
    fn new(root: &'a Path, legacy: LegacyDir, elevated: bool, report: ImportReport) -> Self {
        let (key, key_transient) = match legacy.chromium_key() {
            Ok(key) => (Some(key), false),
            // Data from before encryption has no key; encrypted values are counted as locked.
            Err(KeyError::Missing) => (None, false),
            Err(err) => {
                tracing::warn!(%err, "old app's key unavailable: its secrets stay locked");
                (None, matches!(err, KeyError::Io(_)))
            }
        };
        Self {
            root,
            elevated,
            report,
            legacy,
            key,
            key_transient,
            retry: Vec::new(),
            skipped: 0,
            inputs: Inputs::new(),
        }
    }

    /// The old `store` with its secrets opened; `None` when absent or not importable (noted).
    pub fn open(&mut self, store: &str) -> Option<Value> {
        let file = format!("{store}.json");
        match self.legacy.read_stamped(store) {
            Ok(None) => None,
            Ok(Some((doc, stamp))) => {
                self.inputs.insert(file.clone(), stamp);
                let opened = doc.open(self.key.as_ref());
                self.report.locked += opened.locked.len() + opened.invalid.len();
                // Do not publish a partial document just because Local State is busy today.
                if self.key_transient && !opened.locked.is_empty() {
                    self.retry.push(file);
                    return None;
                }
                Some(opened.value)
            }
            // Held by another program, or a permission problem: worth another try.
            Err(DocError::Io(err)) => {
                tracing::warn!(%err, store, "old file not readable");
                self.retry.push(file);
                None
            }
            Err(err) => {
                self.skipped += 1;
                tracing::warn!(%err, store, "old file not imported");
                let key = match err {
                    DocError::Newer { .. } => "app.import.fileNewer",
                    _ => "app.import.fileInvalid",
                };
                self.note(Msg::new(key).arg("file", file));
                None
            }
        }
    }

    /// Adds a note for the user.
    pub fn note(&mut self, msg: Msg) {
        self.report.notes.push(msg);
    }

    /// The rolling backup `<store>.json.bak` (only the live-check history had one); `None` when
    /// absent or not importable, and while the main file waits for a retry (held by another
    /// program: the next start imports the main file itself). Plain JSON: nothing is sealed.
    pub fn open_backup(&mut self, store: &str) -> Option<Value> {
        let main = format!("{store}.json");
        if self.retry.contains(&main) {
            return None;
        }
        match self.legacy.read_backup_stamped(store) {
            Ok(doc) => doc.map(|(doc, stamp)| {
                self.inputs.insert(format!("{main}.bak"), stamp);
                doc.open(self.key.as_ref()).value
            }),
            Err(DocError::Io(err)) => {
                tracing::warn!(%err, store, "old backup not readable");
                self.retry.push(format!("{main}.bak"));
                None
            }
            Err(err) => {
                self.skipped += 1;
                tracing::warn!(%err, store, "old backup not imported");
                None
            }
        }
    }

    /// Records `(file, rows)` as imported.
    pub fn imported(&mut self, file: &str, rows: usize) {
        self.report.imported.push((file.to_owned(), rows));
    }

    /// Writes `doc` as a new document. One that already exists in the new data dir is the
    /// user's (or this import's, before a crash) and is kept; a default one has nothing in it.
    pub fn write_new<T: Document>(&mut self, doc: T, rows: usize) {
        if doc == T::default() {
            return;
        }
        match Store::<T>::install_new(self.root, &doc) {
            Ok(true) => self.imported(T::FILE, rows),
            Ok(false)
                if T::FILE != vpnte_core::settings::Settings::FILE
                    && Store::<T>::contains_exact(self.root, &doc) =>
            {
                // A retry can meet a previously imported rule, theme or
                // protection document. Exact bytes prove representation
                // only; never use this to adopt the user's settings.
                self.imported(T::FILE, rows);
                tracing::debug!(file = T::FILE, "legacy document already represented");
            }
            Ok(false) => self.kept(T::FILE),
            Err(err) => self.write_failed(T::FILE, &err),
        }
    }

    /// An existing target is not evidence that the old value made it to the new store.
    pub fn kept(&mut self, file: &str) {
        tracing::info!(file, "existing target kept; source not retired");
        self.skipped += 1;
        if file == vpnte_core::settings::Settings::FILE {
            // Last document installed: a genuine edit, or interruption before the marker.
            // Never replace, merge or stamp completion without evidence.
            self.retry.push(file.to_owned());
        }
    }

    pub fn waiting_for(&self, stores: &[&str]) -> bool {
        self.retry.iter().any(|file| {
            file.strip_suffix(".json")
                .is_some_and(|s| stores.contains(&s))
        })
    }

    pub fn ready(&self) -> bool {
        self.retry.is_empty()
    }

    /// A new document could not be written: the next start imports again.
    pub fn write_failed(&mut self, file: &str, err: &dyn std::fmt::Display) {
        tracing::warn!(%err, file, "imported document not written");
        self.retry.push(file.to_owned());
    }
}

impl Ctx<'_> {
    /// The closing notes, then the marker unless something has to be retried.
    fn finish(mut self, marker: &Path) -> ImportReport {
        if self.report.locked > 0 {
            if self.key_transient {
                self.retry.push("Local State".to_owned());
            }
            let count = self.report.locked;
            self.note(Msg::new("app.import.locked").arg("count", count));
        }
        let leftovers = self.legacy.plaintext_leftovers();
        if !leftovers.is_empty() {
            self.note(Msg::new("app.import.leftovers").arg("files", leftovers.join(", ")));
        }
        if self.retry.is_empty() {
            let done =
                Marker::electron(&self.report, self.skipped, std::mem::take(&mut self.inputs));
            if !write_marker(marker, &done) {
                self.note(Msg::new("app.import.retry").arg("files", MARKER));
            }
        } else {
            tracing::warn!(files = ?self.retry, "import incomplete; retried at the next start");
            let files = self.retry.join(", ");
            self.note(Msg::new("app.import.retry").arg("files", files));
        }
        // Keys only: the arguments are counts and old file names, but no reader needs them here.
        let notes: Vec<&str> = self.report.notes.iter().map(|m| m.key.as_ref()).collect();
        tracing::info!(
            documents = self.report.imported.len(),
            locked = self.report.locked,
            dropped = self.report.dropped,
            ?notes,
            "old version's data imported"
        );
        self.report
    }
}
