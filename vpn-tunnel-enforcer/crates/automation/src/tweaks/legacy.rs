//! One-time adoption of what the old Electron app may have left applied (spec §2.15, §6.8
//! "Legacy import"): its receipts become journal records, so the normal Soft rollback (startup
//! recovery outside Soft mode) cleans up exactly the old app's values. Old files are only read:
//! never deleted, restored whole, imported or executed. Whole-file backups serve only to tell
//! the user's lines from ours.
use std::io::Read;
use std::path::{Path, PathBuf};

use vpnte_base::Msg;
use vpnte_core::legacy::LegacyDir;

use super::block;
use super::env_dir;
use super::journal::{
    Backend, BlockKind, Feature, Journal, LegacyKey, Record, StudioOption, Target, Val,
};
use super::studio;

mod receipts;

/// Receipts are a few hundred bytes; anything far larger is not one.
const MAX_FILE: u64 = 1 << 20;

/// Where the old app kept its receipts and touched files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacySources {
    /// `%USERPROFILE%\.vpnte` (env and Git receipts).
    pub receipts_dir: Option<PathBuf>,
    /// `%USERPROFILE%\.gradle\gradle.properties` (the old app ignored `GRADLE_USER_HOME`).
    pub gradle_props: Option<PathBuf>,
    /// `%APPDATA%\Google` (every `AndroidStudio*` version the old app patched).
    pub studio_root: Option<PathBuf>,
}

impl LegacySources {
    /// The old app's locations for the account this process runs as.
    pub fn current_user() -> Self {
        let profile = env_dir("USERPROFILE");
        let appdata =
            env_dir("APPDATA").or_else(|| Some(profile.as_ref()?.join(r"AppData\Roaming")));
        Self {
            receipts_dir: profile.as_ref().map(|p| p.join(".vpnte")),
            gradle_props: profile.map(|p| p.join(".gradle").join("gradle.properties")),
            studio_root: appdata.map(|a| a.join("Google")),
        }
    }
}

/// Outcome of the one-time import.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyReport {
    /// Old obligations now in the journal.
    pub adopted: usize,
    /// Still-ambiguous keys. A failed journal commit also counts as unresolved.
    pub unresolved: usize,
    /// The one-time journal marker could not be committed. Do not mark the
    /// overall migration complete or run a second importer until this retries.
    pub retry: bool,
    /// Existing settings that may be leftovers but cannot be safely attributed
    /// to the old application. Only key names are reported, never values.
    pub notice: Option<Msg>,
}

/// Number of settings still requiring review, not a basis for any system write.
pub fn unresolved(keys: &[LegacyKey], backend: &dyn Backend, src: &LegacySources) -> usize {
    receipts::remaining(keys, backend, src).len()
}

/// Runs once per data dir. Later calls only recheck still-ambiguous key names.
/// `backend` reads current values (a `SoftSystem`); nothing is written to the system.
pub fn import(journal: &Journal, backend: &dyn Backend, src: &LegacySources) -> LegacyReport {
    import_with_settings(journal, backend, src, None)
}

/// As [`import`], with optional corroborating evidence from the Electron app's
/// validated settings. No secret is opened and an unreadable override cannot
/// be replaced by a guess about a different proxy.
pub fn import_with_settings(
    journal: &Journal,
    backend: &dyn Backend,
    src: &LegacySources,
    legacy: Option<&LegacyDir>,
) -> LegacyReport {
    if journal.legacy_imported() {
        let keys = receipts::remaining(&journal.legacy_pending(), backend, src);
        return LegacyReport {
            adopted: 0,
            unresolved: keys.len(),
            retry: false,
            notice: receipts::notice(src, &keys),
        };
    }
    let (mut records, pending) = src
        .receipts_dir
        .as_deref()
        .map(|dir| receipts::collect(dir, backend, legacy))
        .unwrap_or_default();
    if let Some(props) = &src.gradle_props {
        records.extend(gradle_record(props));
    }
    if let Some(root) = &src.studio_root {
        records.extend(studio_records(root, backend));
    }
    let adopted = match journal.adopt_legacy_with_pending(records, Some(pending)) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "old app leftovers not adopted");
            return LegacyReport {
                adopted: 0,
                unresolved: 1,
                retry: true,
                notice: Some(Msg::new("automation.tweaks.legacyNotRecorded")),
            };
        }
    };
    if adopted > 0 {
        tracing::info!(adopted, "old app leftovers adopted into the tweak journal");
    }
    let keys = journal.legacy_pending();
    LegacyReport {
        adopted,
        unresolved: keys.len(),
        retry: false,
        notice: receipts::notice(src, &keys),
    }
}

/// A text file of at most [`MAX_FILE`] bytes, including when a writer
/// grows it between the metadata check and the last read.
fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut content = String::new();
    file.take(MAX_FILE + 1).read_to_string(&mut content).ok()?;
    (content.len() as u64 <= MAX_FILE).then_some(content)
}

/// The old Gradle lines as one `Lines` record (the `.vpn-backup` is never restored, D-06).
fn gradle_record(props: &Path) -> Option<Record> {
    let content = read_text(props)?;
    let backup = read_text(&props.with_file_name("gradle.properties.vpn-backup"));
    let lines = block::legacy_gradle_lines(&content, backup.as_deref());
    if lines.is_empty() {
        return None;
    }
    let applied = Val::Text(lines.join("\n"));
    let target = Target::Lines {
        path: props.to_path_buf(),
        lines,
    };
    Some(record(
        Feature::DevGradle,
        target,
        Val::Absent,
        applied,
        false,
    ))
}

/// Every `AndroidStudio*` version: the old vmoptions block, and the `other.xml` options when the
/// old app left its provenance (`.vpn-created`, or `.vpn-backup` with the originals).
fn studio_records(root: &Path, backend: &dyn Backend) -> Vec<Record> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for dir in entries.filter_map(Result::ok) {
        let named = dir
            .file_name()
            .to_string_lossy()
            .starts_with("AndroidStudio");
        if !named || !dir.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let dir = dir.path();
        let vm = Target::Block {
            kind: BlockKind::VmOptions,
            path: studio::vmoptions_file(&dir),
        };
        if let Ok(applied @ Val::Text(_)) = backend.read(&vm) {
            records.push(record(Feature::DevStudio, vm, Val::Absent, applied, false));
        }
        records.extend(other_xml_records(
            &dir.join("options").join("other.xml"),
            backend,
        ));
    }
    records
}

fn other_xml_records(path: &Path, backend: &dyn Backend) -> Vec<Record> {
    let sibling = |suffix: &str| path.with_file_name(format!("other.xml{suffix}"));
    let created = sibling(".vpn-created").is_file();
    let backup = sibling(".vpn-backup");
    if !created && !backup.is_file() {
        return Vec::new(); // no provenance: somebody else's proxy settings
    }
    StudioOption::ALL
        .into_iter()
        .filter_map(|option| {
            let target = Target::StudioOpt {
                path: path.to_path_buf(),
                option,
            };
            let applied @ Val::Text(_) = backend.read(&target).ok()? else {
                return None;
            };
            let baseline = if created {
                Val::Absent
            } else {
                studio::read_option(&backup, option).ok()?
            };
            Some(record(
                Feature::DevStudio,
                target,
                baseline,
                applied,
                created,
            ))
        })
        .collect()
}

fn record(feature: Feature, target: Target, baseline: Val, applied: Val, created: bool) -> Record {
    Record {
        feature,
        target,
        baseline,
        applied,
        previous_owned: None,
        created,
    }
}

#[cfg(test)]
mod tests;
