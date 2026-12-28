//! The service's own exe swap (task point 4, decisions D-S3 / D-S5). The verified new exe waits in
//! the staging folder; the swap gives the running image a second name (a hard link: Windows
//! refuses to replace the entry of a running exe that has only one), replaces the entry with the
//! new file in one step written through to the disk, and the service exits for the SCM to start
//! what is there now. The new exe is on trial: each start counts first, a start that runs
//! [`TRIAL_RUN`] ends the trial, and the start after [`TRIAL_STARTS`] that did not brings the
//! previous exe back the same way; that version is never taken again.
//!
//! Power loss at any step leaves `vpnte-service.exe` the old or the new file, never neither (the
//! replace is one directory operation): before the marker, the old exe and the staged file (the
//! next start swaps it in); marker and link written, entry not replaced, the old exe (its start
//! drops both and swaps the staged file in again); entry replaced, the new exe (its start counts
//! the trial); during a rollback before the entry went back, the new exe (it rolls back again);
//! rollback done, the old exe (the kept marker skips the failed version from then on).
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpnte_update::download::{open_held, parse_sha, sha256_of};
use vpnte_update::feed::{FEED_FILE, PublicKey, SIG_FILE, ServiceEntry, read_local, verify};
use vpnte_update::fetch::{Freshness, freshness};
use vpnte_update::version::Version;
use windows::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows::core::HSTRING;

mod probe;

pub use probe::probe;

/// Starts of a fresh exe that may end early; the next one rolls back.
pub const TRIAL_STARTS: u32 = 3;
/// A start that runs this long ends the trial.
pub const TRIAL_RUN: Duration = Duration::from_secs(30);
/// The record of a staged exe that passed its start probe ([`Probed`]).
const PROBED_FILE: &str = "probed.json";

/// The files of a swap, all inside the install folder (one volume: every move is a rename).
#[derive(Debug, Clone)]
pub struct SwapFiles {
    /// `vpnte-service.exe`, what the SCM starts.
    pub exe: PathBuf,
    /// `update\`, admin-only: the staged exe with the signed feed it came from and the record
    /// of its start probe, the marker.
    pub staging: PathBuf,
    /// Why a staged file may not run (`crate::sddl::untrusted_reason`; tests: temp folders).
    pub vet: fn(&Path) -> Option<String>,
}

impl SwapFiles {
    /// The files around the service exe `exe`.
    pub fn new(exe: &Path) -> Self {
        let dir = exe.parent().unwrap_or(Path::new(""));
        Self {
            exe: exe.to_owned(),
            staging: dir.join("update"),
            vet: crate::sddl::untrusted_reason,
        }
    }

    /// Over a temp folder (which users may write): nothing is vetted.
    #[cfg(test)]
    pub(crate) fn unvetted(exe: &Path) -> Self {
        Self {
            vet: |_| None,
            ..Self::new(exe)
        }
    }

    fn marker(&self) -> PathBuf {
        self.staging.join("swap.json")
    }

    fn prev(&self) -> PathBuf {
        self.staging.join("vpnte-service.prev.exe")
    }

    fn failed(&self) -> PathBuf {
        self.staging.join("vpnte-service.failed.exe")
    }

    fn probed(&self) -> PathBuf {
        self.staging.join(PROBED_FILE)
    }

    /// Where the exe of `version` is staged.
    pub fn staged(&self, version: Version) -> PathBuf {
        self.staging.join(format!("vpnte-service-{version}.exe"))
    }
}

/// A swap in progress, or the record of one that failed its trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Marker {
    pub from: Version,
    pub to: Version,
    /// Starts of `to` so far.
    pub starts: u32,
}

impl Marker {
    /// `to` used up its trial: rolled back, never taken again.
    pub fn spent(&self) -> bool {
        self.starts >= TRIAL_STARTS
    }
}

// Tiny service-owned JSON receipts. Bound the actual read, including growth
// after open. Never accept a clipped prefix as a complete trial record.
const RECEIPT_LIMIT: usize = 64 * 1024;

pub(super) fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    let mut bytes = Vec::new();
    vpnte_core::paths::open_plain_input(path)?
        .take(RECEIPT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > RECEIPT_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Absence permits cleaning leftovers; a sharing error or a damaged marker does not.
pub(crate) fn read_marker(files: &SwapFiles) -> io::Result<Option<Marker>> {
    match read_record(&files.marker()) {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// The marker, when one is there and reads. For observations only.
pub fn marker(files: &SwapFiles) -> Option<Marker> {
    read_marker(files).ok().flatten()
}

fn write_marker(files: &SwapFiles, marker: &Marker) -> io::Result<()> {
    crate::paths::write_synced(&files.marker(), &serde_json::to_vec(marker)?)
}

/// What the start of the service found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtStart {
    /// Nothing pending (leftovers of an earlier swap removed).
    Normal,
    /// This exe is a fresh swap on trial, start `n`: [`settled`] ends the trial once it ran
    /// [`TRIAL_RUN`].
    Trial(u32),
    /// The previous exe (this version) is back in place: exit for the SCM to start it.
    RolledBack(Version),
    /// The first start of the previous exe after release `0` failed its trial and was rolled
    /// back (reported once; a release refused before it ran never gives this: svcfix-b4).
    After(Version),
}

/// The first thing at every start of the service `own`: counts the trial of a fresh exe or
/// rolls a failed one back.
pub fn at_start(files: &SwapFiles, own: Version) -> io::Result<AtStart> {
    let Some(mut m) = read_marker(files)? else {
        remove(&files.prev());
        remove(&files.failed());
        return Ok(AtStart::Normal);
    };
    if own == m.to {
        if m.spent() {
            rollback(files)?;
            return Ok(AtStart::RolledBack(m.from));
        }
        m.starts += 1;
        write_marker(files, &m)?;
        return Ok(AtStart::Trial(m.starts));
    }
    // The old exe (power lost before the replace, or rolled back) or one an installer put here.
    // A spent trial's marker stays: it is the record that `to` failed.
    let spent = own == m.from && m.spent();
    if !spent {
        std::fs::remove_file(files.marker())?;
    }
    // The failed exe's second name exists only right after a rollback made it.
    let after = spent && files.failed().exists();
    remove(&files.prev());
    remove(&files.failed());
    Ok(if after {
        AtStart::After(m.to)
    } else {
        AtStart::Normal
    })
}

/// A timer for an earlier start must not settle the next swap. Both this
/// operation and swap_in run synchronously on the service's one runtime thread.
pub fn settled(files: &SwapFiles, own: Version, start: u32) -> io::Result<bool> {
    let Some(m) = read_marker(files)? else {
        return Ok(false);
    };
    if m.to != own || m.starts != start || !(1..=TRIAL_STARTS).contains(&start) {
        return Ok(false);
    }
    // Keep the rollback image as long as the trial can still be counted.
    std::fs::remove_file(files.marker())?;
    remove(&files.prev());
    Ok(true)
}

/// Removes the staged exes, the feed kept with them and the probe's record (a release the
/// newest feed no longer offers, or one the app did not ask for: svcupd-a3).
pub fn drop_staged(files: &SwapFiles) {
    let Ok(entries) = std::fs::read_dir(&files.staging) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let staged = name.starts_with("vpnte-service-") && name.ends_with(".exe");
        if staged || [FEED_FILE, SIG_FILE, PROBED_FILE].contains(&name.as_str()) {
            remove(&entry.path());
        }
    }
}

/// An installer put its own exe in place: nothing the feed staged or swapped counts any more
/// (a rollback's older service must not take the newer one back at its start: svcupd-a7).
pub fn forget(files: &SwapFiles) {
    drop_staged(files);
    for path in [files.marker(), files.prev(), files.failed()] {
        remove(&path);
    }
}

// The one marker and backup still belong to our own trial, including
// start number TRIAL_STARTS up until it settles or rolls back. Neither a
// successful nor a failed probe of the next version may take them over.
fn require_free_slot(files: &SwapFiles, own: Version) -> io::Result<()> {
    if read_marker(files)?.is_some_and(|m| m.to == own) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

/// The last start has consumed the budget, but that is not proof of a
/// rollback. The previous image stays in place until the outcome is known.
pub(crate) fn installation_settled(files: &SwapFiles) -> bool {
    match read_marker(files) {
        Ok(None) => true,
        Ok(Some(m)) if m.spent() => matches!(files.prev().try_exists(), Ok(false)),
        _ => false,
    }
}

/// `to` is never taken here (its exe does not start on this Windows): the same record a spent
/// trial leaves.
pub fn refuse(files: &SwapFiles, from: Version, to: Version) {
    let starts = TRIAL_STARTS;
    if let Err(err) = require_free_slot(files, from)
        .and_then(|()| write_marker(files, &Marker { from, to, starts }))
    {
        tracing::warn!(%err, "refused service update not recorded");
    }
}

/// The fresh exe on trial cannot work here (svcupd-a8): its trial ends now, the previous exe goes
/// back and this version is skipped from then on; the caller exits for the SCM to start it.
pub fn give_up(files: &SwapFiles) -> io::Result<Version> {
    let mut m = read_marker(files)?.ok_or(io::ErrorKind::NotFound)?;
    m.starts = TRIAL_STARTS;
    write_marker(files, &m)?;
    rollback(files)?;
    Ok(m.from)
}

/// `version` failed its trial here earlier: never taken again.
pub fn failed_before(files: &SwapFiles, version: Version) -> bool {
    marker(files).is_some_and(|m| m.spent() && m.to == version)
}

/// Puts the staged exe of `to` in place of the running one (`from`); the caller then exits for
/// the SCM to start it.
pub fn swap_in(files: &SwapFiles, staged: &Path, from: Version, to: Version) -> io::Result<()> {
    // Do not erase recovery evidence while its owner cannot be established.
    require_free_slot(files, from)?;
    // The new bytes reach the disk before any name points at them.
    OpenOptions::new().write(true).open(staged)?.sync_all()?;
    write_marker(
        files,
        &Marker {
            from,
            to,
            starts: 0,
        },
    )?;
    let prev = files.prev();
    match std::fs::remove_file(&prev) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::hard_link(&files.exe, &prev)?;
    replace(staged, &files.exe)
}

/// Back to the previous exe: the failing running image gets a second name first (a power loss
/// right after it leaves that name behind: the repeat skips it).
fn rollback(files: &SwapFiles) -> io::Result<()> {
    if !files.failed().exists() {
        std::fs::hard_link(&files.exe, files.failed())?;
    }
    replace(&files.prev(), &files.exe)
}

/// `from` takes the place of `to` in one directory operation, on the disk before it returns.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    // SAFETY: two valid, NUL-terminated paths that outlive the call.
    unsafe {
        MoveFileExW(
            &HSTRING::from(from.as_os_str()),
            &HSTRING::from(to.as_os_str()),
            flags,
        )
    }
    .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

fn remove(path: &Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::debug!(path = %path.display(), error = %e, "update leftover kept for now");
    }
}

/// A verified release staged for the swap: its exe, its version and the engine versions it was
/// staged with (the swap judges the release's engines by them: svcfix-a1, fixr3-a2).
#[derive(Debug, Clone)]
pub struct Staged {
    pub exe: PathBuf,
    pub version: Version,
    pub engines: BTreeMap<String, Version>,
}

/// The record the check writes next to a staged exe once its start probe passed, last of all
/// its files: the release and bytes that passed, and the engine versions Tunnel mode had to run
/// for it (engine id -> version). Only this record says that the probe passed: an exe left by a
/// probe that never finished (a stop, a crash, a power loss) is never ready (fixr3-a1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Probed {
    pub version: Version,
    pub sha256: String,
    pub engines: BTreeMap<String, Version>,
}

impl Probed {
    /// The record is of `entry`'s exe: the same release and the same bytes.
    fn names(&self, entry: &ServiceEntry) -> bool {
        let sha = parse_sha(&self.sha256);
        self.version == entry.version && sha.is_some() && sha == parse_sha(&entry.sha256)
    }
}

/// Records that the staged exe of `entry` passed its start probe here, staged with the engine
/// versions `engines` (written again when a later check judged the same exe with other ones).
pub fn passed(
    files: &SwapFiles,
    entry: &ServiceEntry,
    engines: BTreeMap<String, Version>,
) -> io::Result<()> {
    let probed = Probed {
        version: entry.version,
        sha256: entry.sha256.clone(),
        engines,
    };
    crate::paths::write_synced(&files.probed(), &serde_json::to_vec(&probed)?)
}

fn probed(files: &SwapFiles) -> Option<Probed> {
    read_record(&files.probed()).ok()
}

/// The staged exe that may go in for the service `own`: the signed feed kept next to it
/// verifies with `keys`, has not expired and is at least as recent as `max_seq` (a release the
/// owner withdrew stays out, svcupd-a3) and lists a service above `own` that did not fail its
/// trial here, the file has that entry's size and SHA-256 and passed its start probe here
/// ([`Probed`]), and neither it nor the folder admits writes by users (it will run as SYSTEM).
pub fn ready(files: &SwapFiles, keys: &[PublicKey], own: Version, max_seq: u64) -> Option<Staged> {
    ready_at(files, keys, own, max_seq, jiff::Timestamp::now())
}

fn ready_at(
    files: &SwapFiles,
    keys: &[PublicKey],
    own: Version,
    max_seq: u64,
    now: jiff::Timestamp,
) -> Option<Staged> {
    let (bytes, sig) = read_local(&files.staging).ok()?;
    let feed = verify(&bytes, std::str::from_utf8(&sig).ok()?, keys).ok()?;
    // A release may have waited on disk since the original check. Use the
    // same age and sequence policy as a live mirror; never replace the
    // installed service from expired metadata.
    if freshness(&feed, max_seq, now) != Freshness::Fresh {
        return None;
    }
    let entry = feed.service.as_ref()?;
    if entry.version <= own || failed_before(files, entry.version) {
        return None;
    }
    let path = files.staged(entry.version);
    if let Some(reason) = [&files.staging, &path]
        .into_iter()
        .find_map(|p| (files.vet)(p))
    {
        tracing::error!(%reason, "staged service update not used");
        return None;
    }
    let probed = probed(files).filter(|p| p.names(entry))?;
    holds(&path, entry).then_some(Staged {
        exe: path,
        version: entry.version,
        engines: probed.engines,
    })
}

/// The file at `path` has `entry`'s size and SHA-256.
fn holds(path: &Path, entry: &ServiceEntry) -> bool {
    let Ok(mut file) = open_held(path) else {
        return false;
    };
    if file.metadata().map(|m| m.len()).ok() != Some(entry.size) {
        return false;
    }
    sha256_of(&mut file).is_ok_and(|sha| Some(sha) == parse_sha(&entry.sha256))
}

/// What is staged after the feed `bytes` / `sig` (verified, the newest accepted) was read: the
/// staged exe of `entry` (the feed's service above `own`, not failed here) that passed its start
/// probe here stays, byte for byte, with this feed next to it (a staged release is only taken
/// with a feed not older than the accepted one) and the record of its probe as it was (its
/// engines are judged by the versions it was staged with, not by this feed's: fixr3-a2); every
/// other staged file goes (a withdrawn release: svcupd-a3; an exe whose probe never finished,
/// fixr3-a1). A check for another release no longer drops what the feed still offers
/// (svcfix-b3).
pub fn keep_listed(
    files: &SwapFiles,
    own: Version,
    entry: Option<&ServiceEntry>,
    bytes: &[u8],
    sig: &str,
) {
    let listed = entry
        .filter(|e| e.version > own && !failed_before(files, e.version))
        .filter(|e| probed(files).is_some_and(|p| p.names(e)))
        .filter(|e| holds(&files.staged(e.version), e));
    let Some(entry) = listed else {
        return drop_staged(files);
    };
    let keep = files.staged(entry.version);
    let Ok(staged) = std::fs::read_dir(&files.staging) else {
        return;
    };
    for item in staged.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let other = name.starts_with("vpnte-service-") && name.ends_with(".exe");
        if other && item.path() != keep {
            remove(&item.path());
        }
    }
    // A previous interruption may have left matching JSON but a missing or
    // stale signature. Only skip the rewrite if both files are identical.
    match read_local(&files.staging) {
        Ok((kept, old_sig)) if kept == bytes && old_sig == sig.as_bytes() => return,
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) => {}
        Err(err) => {
            // A sharing violation is not a withdrawal. ready() still requires
            // a valid signed pair at the current sequence before any swap.
            tracing::warn!(%err, "staged feed temporarily unreadable, keeping the listed exe");
            return;
        }
    }
    let kept = std::fs::write(files.staging.join(FEED_FILE), bytes)
        .and_then(|()| std::fs::write(files.staging.join(SIG_FILE), sig));
    if let Err(err) = kept {
        tracing::warn!(%err, "staged service update not re-kept: dropped");
        drop_staged(files);
    }
}

#[cfg(test)]
mod tests;
