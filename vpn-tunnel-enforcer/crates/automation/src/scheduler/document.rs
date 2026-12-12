//! The `schedules.json` document, the edit draft and the legacy import.
use std::collections::HashMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vpnte_base::types::UnixMs;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::store::Document;

use crate::schedule::{Capture, HhMm, ScheduleEntry, ScheduleMode, Upstream};

/// The `schedules.json` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Schedules {
    #[serde(default, deserialize_with = "lenient_entries")]
    pub schedules: Vec<ScheduleEntry>,
    /// An instant inside the run the user stopped or took over by hand; that run is left alone,
    /// also after an app restart (fix S8). Cleared once the run is over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_at: Option<UnixMs>,
}

impl Document for Schedules {
    const FILE: &'static str = "schedules.json";
    const VERSION: u32 = 1;
}

/// One bad entry (a hand edit) must not make the whole file unreadable: it is skipped and logged.
fn lenient_entries<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ScheduleEntry>, D::Error> {
    let mut entries: Vec<ScheduleEntry> = crate::lenient::list(d)?;
    entries.iter_mut().for_each(|e| normalize_days(&mut e.days));
    repair_ids(&mut entries);
    Ok(entries)
}

/// Reserve every existing ID first, including those of later rows. Collisions and
/// missing IDs are repaired deterministically, so a failed import can be retried
/// without changing identities or making edits/deletes affect multiple schedules.
fn repair_ids(entries: &mut [ScheduleEntry]) {
    let mut first = HashMap::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        first.entry(entry.id.clone()).or_insert(i);
    }
    for (i, entry) in entries.iter_mut().enumerate() {
        if !entry.id.trim().is_empty() && first.get(&entry.id) == Some(&i) {
            continue;
        }
        // Only plain serializable fields; position also distinguishes identical rows.
        let seed = Sha256::new()
            .chain_update(b"vpnte.schedule.row.v1")
            .chain_update((i as u64).to_be_bytes())
            .chain_update(serde_json::to_vec(&entry).unwrap_or_default());
        let mut nonce = 0u64;
        loop {
            let digest = seed.clone().chain_update(nonce.to_be_bytes()).finalize();
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&digest[..16]);
            let id = uuid::Builder::from_custom_bytes(bytes)
                .into_uuid()
                .to_string();
            if let std::collections::hash_map::Entry::Vacant(slot) = first.entry(id.clone()) {
                slot.insert(i);
                entry.id = id;
                break;
            }
            nonce += 1;
        }
    }
}

fn normalize_days(days: &mut Vec<u8>) {
    days.retain(|d| *d <= 6);
    days.sort_unstable();
    days.dedup();
}

const MAX_NAME_CHARS: usize = 200;

/// What the UI submits to create or edit a schedule (times are parsed with `HhMm::from_str`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleDraft {
    pub name: String,
    pub enabled: bool,
    /// 0 = Sunday … 6 = Saturday; stored sorted without duplicates. Empty = never active.
    pub days: Vec<u8>,
    pub start_time: HhMm,
    pub end_time: HhMm,
    /// Required with `Upstream::Server`, ignored with a local proxy (kept so the form can switch
    /// back).
    pub profile_id: String,
    pub capture: Capture,
    pub upstream: Upstream,
}

impl ScheduleDraft {
    pub(crate) fn into_entry(self, id: String) -> AppResult<ScheduleEntry> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
            return Err(AppError::validation(Msg::new(
                "automation.scheduler.invalidName",
            )));
        }
        if self.days.iter().any(|d| *d > 6) {
            return Err(AppError::validation(Msg::new(
                "automation.scheduler.invalidDays",
            )));
        }
        let profile_id = self.profile_id.trim();
        if self.upstream == Upstream::Server && profile_id.is_empty() {
            return Err(AppError::validation(Msg::new(
                "automation.scheduler.profileRequired",
            )));
        }
        if self.enabled && self.start_time == self.end_time {
            tracing::info!("schedule start == end: a 24-hour window");
        }
        let mut days = self.days;
        normalize_days(&mut days);
        Ok(ScheduleEntry {
            id,
            name: name.to_owned(),
            enabled: self.enabled,
            days,
            start_time: self.start_time,
            end_time: self.end_time,
            profile_id: profile_id.to_owned(),
            capture: self.capture,
            upstream: self.upstream,
        })
    }
}

impl From<ScheduleEntry> for ScheduleDraft {
    fn from(e: ScheduleEntry) -> Self {
        ScheduleDraft {
            name: e.name,
            enabled: e.enabled,
            days: e.days,
            start_time: e.start_time,
            end_time: e.end_time,
            profile_id: e.profile_id,
            capture: e.capture,
            upstream: e.upstream,
        }
    }
}

impl Schedules {
    /// One-time import of the old `scheduler.json` (`{"schedules": [...]}`): ids kept, times read
    /// with the old lenient rules and stored as `HH:MM`, unusable entries skipped with a warning.
    pub fn from_legacy(legacy: &Value) -> (Schedules, Vec<Msg>) {
        let mut doc = Schedules::default();
        let mut warnings = Vec::new();
        let items = match legacy.get("schedules") {
            Some(Value::Array(rows)) => rows,
            None if legacy.is_object() => return (doc, warnings),
            _ => {
                return (
                    doc,
                    vec![Msg::new("automation.scheduler.importInvalidList")],
                );
            }
        };
        for (i, item) in items.iter().enumerate() {
            match legacy_entry(item) {
                Some(mut entry) => {
                    // Electron's scheduleWindows returned [] for equal boundaries.
                    // Keep the editable row, never silently turn it into a 24h job.
                    if entry.enabled && entry.start_time == entry.end_time {
                        entry.enabled = false;
                        warnings.push(
                            Msg::new("automation.scheduler.importDisabledDay")
                                .arg("name", entry.name.clone()),
                        );
                    }
                    doc.schedules.push(entry);
                }
                None => {
                    let label = item
                        .get("name")
                        .and_then(Value::as_str)
                        .map_or_else(|| format!("#{}", i + 1), |name| name.trim().to_owned());
                    tracing::warn!(index = i, "legacy schedule skipped");
                    warnings
                        .push(Msg::new("automation.scheduler.importSkipped").arg("name", label));
                }
            }
        }
        repair_ids(&mut doc.schedules);
        (doc, warnings)
    }
}

fn legacy_entry(v: &Value) -> Option<ScheduleEntry> {
    let text = |key: &str| v.get(key).and_then(Value::as_str);
    let name = text("name")?.trim();
    let (capture, upstream) = match text("mode")? {
        "hard" => ScheduleMode::Hard,
        "soft" => ScheduleMode::Soft,
        "direct" => ScheduleMode::Direct,
        _ => return None,
    }
    .split();
    let mut days: Vec<u8> = (v.get("days")?.as_array()?.iter())
        .filter_map(|d| d.as_u64().and_then(|d| u8::try_from(d).ok()))
        .collect();
    normalize_days(&mut days);
    let id = text("id").map(str::trim).filter(|id| !id.is_empty());
    let entry = ScheduleEntry {
        id: id.unwrap_or_default().to_owned(),
        name: name.to_owned(),
        // Unknown means off: an import must never switch protection on by itself.
        enabled: v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        days,
        start_time: HhMm::parse_lenient(text("startTime")?)?,
        end_time: HhMm::parse_lenient(text("endTime")?)?,
        profile_id: text("profileId").unwrap_or_default().trim().to_owned(),
        capture,
        upstream,
    };
    (!entry.name.is_empty()).then_some(entry)
}
