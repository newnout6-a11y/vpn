//! A completion marker records what was read and what could not be copied. The old
//! data is still the user's: deletion requires a separate, explicit confirmation.
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_core::legacy::LegacyDir;
use vpnte_core::settings::{ProxyOverride, Settings};
use vpnte_core::store::{Document, write_atomic};
use vpnte_servers::model::{GroupKind, ServersDoc};

use super::ImportReport;

pub(crate) const MARKER: &str = "migration.json";
const MAX_MARKER_BYTES: u64 = 64 * 1024;
pub(super) type Inputs = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Source {
    Electron,
    None,
}

/// Version 1 recorded counts only. Version 2 also records unresolved conflicts and a
/// digest of each supported source document, *before* opening any secret envelopes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Marker {
    schema_version: u32,
    imported_at: UnixMs,
    source: Source,
    imported: BTreeMap<String, usize>,
    pub(crate) locked: usize,
    #[serde(default)]
    pub(crate) unresolved_tweaks: usize,
    dropped: usize,
    #[serde(default)]
    skipped: Option<usize>,
    #[serde(default)]
    inputs: Option<Inputs>,
}

impl Marker {
    pub(super) fn empty(report: &ImportReport) -> Self {
        Self {
            source: Source::None,
            ..Self::electron(report, 0, Inputs::new())
        }
    }

    pub(super) fn electron(report: &ImportReport, skipped: usize, inputs: Inputs) -> Self {
        Self {
            schema_version: 2,
            imported_at: now_ms(),
            source: Source::Electron,
            imported: report.imported.iter().cloned().collect(),
            locked: report.locked,
            unresolved_tweaks: report.unresolved_tweaks,
            dropped: report.dropped,
            skipped: Some(skipped),
            inputs: Some(inputs),
        }
    }

    /// Reading a malformed, future or inaccessible file never means "zero pending".
    pub(crate) fn read(root: &Path) -> Option<Self> {
        let path = root.join(MARKER);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MAX_MARKER_BYTES {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_MARKER_BYTES {
            return None;
        }
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return None;
        }
        let marker: Self = serde_json::from_slice(&bytes).ok()?;
        let shape = match marker.schema_version {
            1 => marker.skipped.is_none() && marker.inputs.is_none(),
            2 => marker.skipped.is_some() && marker.inputs.is_some(),
            _ => false,
        };
        if marker.imported_at <= 0 || !shape {
            return None;
        }
        Some(marker)
    }

    /// Only called on a confirmed deletion, not on the UI refresh path. Re-open fixed,
    /// registered store names, never a path taken from a receipt. A changed, added or
    /// unreadable source, including a newer schema, needs review rather than deletion.
    pub(crate) fn covers(&self, legacy: &LegacyDir, root: &Path) -> bool {
        if self.source != Source::Electron
            || self.locked != 0
            || self.dropped != 0
            || self.imported_at > now_ms().saturating_add(5 * 60 * 1000)
            || self.imported.is_empty()
            || !self
                .imported
                .iter()
                .all(|(target, rows)| still_present(root, target, *rows))
        {
            return false;
        }
        let Ok(present) = legacy.stores_present() else {
            return false;
        };
        let mut current = Inputs::new();
        for store in present {
            // Generated caches and obsolete leases are intentionally not migrated.
            if matches!(
                store,
                "adaptive-bypass" | "smart-route-rule-sets" | "external-proxy-leases"
            ) {
                continue;
            }
            let Ok(Some((_, stamp))) = legacy.read_stamped(store) else {
                return false;
            };
            current.insert(format!("{store}.json"), stamp);
        }
        if !current.contains_key("live-server-checks.json") {
            match legacy.read_backup_stamped("live-server-checks") {
                Ok(Some((_, stamp))) => {
                    current.insert("live-server-checks.json.bak".into(), stamp);
                }
                Ok(None) => {}
                Err(_) => return false,
            }
        }
        if current.is_empty() {
            return false;
        }
        match self.schema_version {
            2 => self.skipped == Some(0) && self.inputs.as_ref() == Some(&current),
            // An old build did not bind counts to source bytes. Never upgrade a v1 receipt
            // automatically: to honor an existing completed import, require a recorded
            // destination for every input and reject source files modified since import.
            1 if self.inputs.is_none() && self.skipped.is_none() => current.keys().all(|file| {
                let target = match file.as_str() {
                    "settings.json" | "i18n.json" | "notification-prefs.json" => "settings.json",
                    "granular-kill-switch.json" => "protection.json",
                    "themes.json" => "themes.json",
                    "server-picker.json" | "server-groups.json" => "profiles.json",
                    "domain-routing.json" | "dns-profiles.json" | "split-tunnel.json" => {
                        "rules.json"
                    }
                    "scheduler.json" => "schedules.json",
                    "profile-rotation.json" => "rotation.json",
                    "connection-history.json" => "history/connections.json",
                    "speed-test.json" => "history/speed-tests.json",
                    "url-availability.json" => "history/url-checks.json",
                    "live-server-checks.json" | "live-server-checks.json.bak" => {
                        "history/live-checks.json"
                    }
                    "traffic-domains.json" => "history/traffic-domains.json",
                    "domain-intelligence.json" => "cache/domain-info.json",
                    _ => return false,
                };
                let modified = std::fs::metadata(legacy.path().join(file))
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
                    .and_then(|d| UnixMs::try_from(d.as_millis()).ok());
                self.imported.get(target).is_some_and(|n| *n > 0)
                    && modified.is_some_and(|t| t <= self.imported_at)
            }),
            _ => false,
        }
    }
}

/// A count in a receipt alone cannot establish that the destination still
/// exists. Read only known, ordinary document files, never a path from JSON.
/// The settings may have legitimately changed since import, so do not insist
/// on identical bytes. A malformed or inaccessible target requires review.
fn still_present(root: &Path, target: &str, rows: usize) -> bool {
    match target {
        // Old system receipts are outside the old data dir, with separate
        // typed obligations and an independent rollback/recheck.
        "tweaks.json" => return true,
        "settings.json"
        | "protection.json"
        | "themes.json"
        | "profiles.json"
        | "rules.json"
        | "schedules.json"
        | "rotation.json"
        | "history/connections.json"
        | "history/speed-tests.json"
        | "history/url-checks.json"
        | "history/live-checks.json"
        | "history/traffic-domains.json"
        | "cache/domain-info.json" => {}
        _ => return false,
    }
    const MAX_TARGET: u64 = 64 << 20;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Envelope {
        schema_version: u32,
    }
    let path = root.join(target);
    if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_TARGET) {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(MAX_TARGET + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_TARGET
    {
        return false;
    }
    let data = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let latest = if target == Settings::FILE {
        Settings::VERSION
    } else {
        1
    };
    if data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
        || !serde_json::from_slice::<Envelope>(data)
            .is_ok_and(|d| (1..=latest).contains(&d.schema_version))
    {
        return false;
    }
    // A restore under another Windows account can leave syntactically valid
    // JSON but no readable keys. Do not equate that with a usable copy.
    match target {
        Settings::FILE => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct SettingsSecrets {
                proxy_override: Option<ProxyOverride>,
            }
            serde_json::from_slice::<SettingsSecrets>(data).is_ok_and(|settings| {
                settings
                    .proxy_override
                    .and_then(|proxy| proxy.credentials)
                    .is_none_or(|key| !key.is_locked())
            })
        }
        ServersDoc::FILE => {
            serde_json::from_slice::<ServersDoc>(data).is_ok_and(|doc| {
                (if rows > 0 { !doc.profiles.is_empty() } else { !doc.groups.is_empty() })
                && doc.profiles.iter().all(|row| row.profile().is_ok())
                && doc.groups.iter().all(|group| {
                    !matches!(&group.kind, GroupKind::Subscription { url, .. } if url.is_locked())
                        && group.headers.as_ref().is_none_or(|key| !key.is_locked())
                        && group.fallback.as_ref().is_none_or(|key| !key.is_locked())
                })
            })
        }
        _ => true,
    }
}

pub(super) fn write_marker(path: &Path, marker: &Marker) -> bool {
    let written = serde_json::to_vec_pretty(marker)
        .map_err(std::io::Error::other)
        .and_then(|mut bytes| {
            bytes.push(b'\n');
            write_atomic(path, &bytes)
        });
    if let Err(err) = written {
        tracing::warn!(%err, "import marker not written; the import runs again next start");
        return false;
    }
    true
}
