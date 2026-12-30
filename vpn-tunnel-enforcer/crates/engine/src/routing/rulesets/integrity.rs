//! Evidence from the files a new connection would use. The download hashes
//! detect local damage; they are not signatures from the upstream publishers.
use std::io::Read;
use std::os::windows::fs::MetadataExt;

use vpnte_core::paths::open_plain_input;
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use super::*;
use crate::pin;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedState {
    Disabled,
    Absent,
    Damaged,
    Verified,
}

/// Disk evidence, not a claim about a running tunnel (it may use a different set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetHealth {
    pub source: Option<ActiveSource>,
    pub managed: ManagedState,
    pub bundled_ok: bool,
    pub last_error: Option<RefreshFault>,
}

impl RuleSetHealth {
    /// A download cannot repair the installation or the reference files used
    /// to validate a download.
    pub fn needs_refresh(&self) -> bool {
        self.bundled_ok
            && self.managed != ManagedState::Disabled
            && (self.managed != ManagedState::Verified || self.last_error.is_some())
    }
}

impl RuleSetService {
    /// Read the manifest and files again, without modifying or warming any of them.
    pub fn inspect(&self, managed: bool) -> RuleSetHealth {
        let managed = managed && !vpnte_winnet::elevation::is_elevated();
        let doc = self.store.snapshot();
        let source = managed.then(|| self.managed_source(&doc)).flatten();
        let state = if !managed {
            ManagedState::Disabled
        } else if source.is_some() {
            ManagedState::Verified
        } else if doc.current.is_none() {
            ManagedState::Absent
        } else {
            ManagedState::Damaged
        };
        let bundled_ok = pin::inspect_rule_sets(&self.bundled).is_ok();
        RuleSetHealth {
            source: source.or_else(|| bundled_ok.then_some(ActiveSource::Bundled)),
            managed: state,
            bundled_ok,
            last_error: doc.last_error.filter(|_| managed),
        }
    }

    pub(super) fn managed_source(&self, doc: &RuleSetsDoc) -> Option<ActiveSource> {
        if doc.checks != CHECKS {
            return None;
        }
        let generation = doc.current.as_ref()?;
        let since = gen_ms(generation)?;
        self.generation_matches(doc).then(|| ActiveSource::Managed {
            generation: generation.clone(),
            since,
        })
    }

    /// Older generations must also match their recorded bytes *before* revalidation.
    pub(super) fn generation_matches(&self, doc: &RuleSetsDoc) -> bool {
        doc.current.as_ref().is_some_and(|name| {
            gen_ms(name).is_some()
                && self.store.matches_disk(doc)
                && plain_dir(&self.root)
                && files_match(&self.root.join(name), &doc.files)
        })
    }
}

/// Accept only names this publisher creates. A manifest value is not a path.
pub(super) fn gen_ms(name: &str) -> Option<UnixMs> {
    let digits = name.strip_prefix(GEN_PREFIX)?;
    let ms = digits.parse::<UnixMs>().ok()?;
    (ms > 0 && digits == ms.to_string()).then_some(ms)
}

pub(super) fn plain_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
}

pub(super) fn files_match(dir: &Path, files: &BTreeMap<String, FileInfo>) -> bool {
    files.len() == RULE_SETS.len()
        && plain_dir(dir)
        && RULE_SETS.iter().all(|(_, name, _)| {
            files
                .get(*name)
                .is_some_and(|info| matches_file(&dir.join(name), info))
        })
}

fn matches_file(path: &Path, info: &FileInfo) -> bool {
    if !(1..=MAX_FILE_BYTES as u64).contains(&info.size) {
        return false;
    }
    let Ok(file) = open_plain_input(path) else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.len() == info.size) {
        return false;
    }
    let mut bytes = Vec::with_capacity(info.size as usize);
    file.take(info.size + 1).read_to_end(&mut bytes).is_ok()
        && bytes.len() as u64 == info.size
        && bytes.starts_with(b"SRS")
        && info.sha256 == hex::encode(Sha256::digest(&bytes))
}
