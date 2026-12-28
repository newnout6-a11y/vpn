//! Evidence for the one-time browser migration. Only named exports inside
//! the backup folder are read. Profile files are *never* followed or edited.
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vpnte_core::store::{Document, Store};

use super::{
    HardeningDoc, MAX_FILE, Target, Val, WEBRTC_POLICY, canonical_key, exported, reg_text,
    root_name, section_values, split_hive,
};
use crate::hardening::admit;
use crate::tweaks::journal::{CheckedJournal, Feature, LOCK_FILE, TweakDoc};

/// Only hashes and a requirement to consult the journal. Never user
/// preferences, registry values or absolute backup paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BrowserProof {
    manifest: [u8; 32],
    exports: [u8; 32],
    pub(super) journal: bool,
}

pub(super) struct BrowserInputs {
    pub records: Vec<(Target, Option<Val>)>,
    pub files: bool,
    pub proof: Option<BrowserProof>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserManifest {
    #[serde(default)]
    schema_version: u32,
    created_at: u64,
    registry_backups: Vec<Backup>,
    file_backups: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    key: String,
    backup_path: Value,
    safe_to_modify: Option<bool>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Never accept an absent child as evidence of absence below a link,
/// inaccessible parent, or non-directory. Reject redirected components
/// before descending. This is not a lock against concurrent path renames.
fn plain_path(path: &Path) -> io::Result<Option<fs::Metadata>> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    let mut at = PathBuf::new();
    let mut components = path.components().peekable();
    while let Some(part) = components.next() {
        at.push(part.as_os_str());
        match part {
            Component::Prefix(prefix) => {
                if !matches!(
                    prefix.kind(),
                    std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
                ) {
                    return Err(invalid());
                }
                continue;
            }
            Component::RootDir => continue,
            Component::Normal(name)
                if !name.as_encoded_bytes().contains(&b':')
                    && !matches!(name.as_encoded_bytes().last(), Some(b'.' | b' ')) => {}
            _ => return Err(invalid()),
        }
        let meta = match fs::symlink_metadata(&at) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                return Err(invalid());
            }
        }
        if meta.file_type().is_symlink() {
            return Err(invalid());
        }
        if components.peek().is_none() {
            return meta.is_file().then_some(Some(meta)).ok_or_else(invalid);
        }
        if !meta.is_dir() {
            return Err(invalid());
        }
    }
    Err(invalid())
}

pub(super) fn small_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let Some(meta) = plain_path(path)? else {
        return Ok(None);
    };
    if meta.len() > MAX_FILE {
        return Err(invalid());
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid());
    }
    Ok(Some(bytes))
}

/// Return exact bytes, not a path to be reopened after validation.
pub(super) fn export(path: &str, manifest: &Path) -> Option<Vec<u8>> {
    let file = Path::new(path);
    let rel = file.strip_prefix(manifest.parent()?).ok()?;
    if !file.is_absolute()
        || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        || !file.extension()?.eq_ignore_ascii_case("reg")
    {
        return None;
    }
    small_file(file).ok().flatten()
}

pub(super) fn browser_inputs(path: &Path, bytes: &[u8]) -> io::Result<BrowserInputs> {
    let json = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    // A serde struct can also decode a positional sequence; Electron only
    // produced object rows. Then decode the original bytes with duplicate
    // field checks rather than retaining the last value of a JSON key.
    let object_rows = serde_json::from_slice::<Value>(json)?
        .get("registryBackups")
        .and_then(Value::as_array)
        .is_some_and(|rows| rows.iter().all(Value::is_object));
    if !object_rows {
        return Err(invalid());
    }
    let doc: BrowserManifest = serde_json::from_slice(json)?;
    if doc.schema_version != 0 || doc.created_at == 0 {
        return Err(invalid());
    }
    let mut complete = doc.file_backups.is_empty();
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    let mut exports = Sha256::new();
    for backup in doc.registry_backups {
        let Some((hive, key)) =
            split_hive(&backup.key).and_then(|(hive, key)| Some((hive, canonical_key(key)?)))
        else {
            // No authority to follow its path, even if a future version knows it.
            complete = false;
            continue;
        };
        if !seen.insert((hive, key)) {
            return Err(invalid());
        }
        if backup.safe_to_modify == Some(false) {
            // The previous app did not set this policy.
            complete &= backup.backup_path.is_null();
            continue;
        }
        let baseline = match backup.backup_path {
            // The old code queried the *value*, not the whole key. Never
            // claim ownership of the key (or its parents) on this basis.
            Value::Null if backup.safe_to_modify == Some(true) => Some(Val::Absent),
            Value::String(name) => export(&name, path).and_then(|bytes| {
                exports.update(Sha256::digest(&bytes));
                let text = reg_text(&bytes)?;
                let values = section_values(&text, &format!(r"{}\{key}", root_name(hive)))?;
                exported(&values, WEBRTC_POLICY.0, false)
            }),
            _ => None,
        };
        complete &= baseline.is_some();
        let target = Target::Reg {
            hive,
            key: key.to_owned(),
            name: WEBRTC_POLICY.0.to_owned(),
        };
        records.push((target, baseline));
    }
    let proof = complete.then(|| BrowserProof {
        manifest: Sha256::digest(bytes).into(),
        exports: exports.finalize().into(),
        journal: false,
    });
    Ok(BrowserInputs {
        records,
        files: !doc.file_backups.is_empty(),
        proof,
    })
}

/// A pre-existing marker cannot be silently repaired or treated as missing.
/// Unversioned evidence from a future/invalid write cannot authorize cleanup.
pub(super) fn marker(root: &Path) -> io::Result<Option<Store<HardeningDoc>>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Receipt {
        schema_version: u32,
        legacy_imported: bool,
        browser_proof: Option<BrowserProof>,
    }
    if plain_path(&root.join(HardeningDoc::FILE))?.is_none() {
        return Ok(None);
    }
    Store::<HardeningDoc>::open_checked(root, |bytes, doc| {
        serde_json::from_slice::<Receipt>(bytes).is_ok_and(|r| {
            r.schema_version == HardeningDoc::VERSION
                && r.legacy_imported == doc.legacy_imported
                && r.browser_proof == doc.browser_proof
        })
    })?
    .map(Some)
    .ok_or_else(invalid)
}

pub(super) fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("browser-hardening")
        .join("latest-browser-hardening.json")
}

/// Read-only preflight for a separately confirmed removal of the old
/// Electron directory. Unrelated machine location backups are outside it.
pub fn can_retire_browser(root: &Path, legacy_dir: &Path) -> bool {
    let path = manifest_path(legacy_dir);
    let bytes = match small_file(&path) {
        Ok(None) => return true,
        Ok(Some(bytes)) => bytes,
        Err(_) => return false,
    };
    let Ok(Some(marker)) = marker(root) else {
        return false;
    };
    let Some(proof) = marker.read(|doc| doc.browser_proof.clone().filter(|_| doc.legacy_imported))
    else {
        return false;
    };
    // A changed manifest is not permission to follow a new list of paths.
    if proof.manifest != <[u8; 32]>::from(Sha256::digest(&bytes)) {
        return false;
    }
    let Ok(inputs) = browser_inputs(&path, &bytes) else {
        return false;
    };
    if inputs.proof.is_none_or(|now| now.exports != proof.exports) {
        return false;
    }
    match plain_path(&root.join(TweakDoc::FILE)) {
        Ok(None) => return !proof.journal,
        Ok(Some(_)) => {}
        Err(_) => return false,
    }
    // Existing journals have a lock. A preflight must not create one to
    // "repair" evidence; the app already serializes confirmed retirement.
    if !matches!(plain_path(&root.join(LOCK_FILE)), Ok(Some(_))) {
        return false;
    }
    matches!(CheckedJournal::open(root, admit), Ok(Some(journal)) if !journal.holds(&[Feature::BrowserWebRtc]))
}
