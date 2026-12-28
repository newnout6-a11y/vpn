//! The `rotation.json` document, its limits, the UI patch and the legacy import.
use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use vpnte_base::types::UnixMs;
use vpnte_core::store::Document;

/// Interval limits in minutes (old `MIN/MAX_INTERVAL_MINUTES`).
pub const INTERVAL_MINUTES: (u32, u32) = (5, 1440);
const DEFAULT_INTERVAL_MINUTES: u32 = 30;

/// Order in which the list is walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationOrder {
    #[default]
    Sequential,
    Random,
}

/// The `rotation.json` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "Stored")]
pub struct RotationConfig {
    pub enabled: bool,
    pub interval_minutes: u32,
    pub order: RotationOrder,
    /// Rotation list in order, without duplicates (fix R7).
    pub profile_ids: Vec<String>,
    /// Position of the profile rotation last moved to; changes only on success.
    pub current_index: usize,
    /// When the timer fires next; a future value survives restarts (fix R6).
    pub next_rotation_at: Option<UnixMs>,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_minutes: DEFAULT_INTERVAL_MINUTES,
            order: RotationOrder::Sequential,
            profile_ids: Vec::new(),
            current_index: 0,
            next_rotation_at: None,
        }
    }
}

impl Document for RotationConfig {
    const FILE: &'static str = "rotation.json";
    const VERSION: u32 = 1;
}

fn lenient_interval<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let value = Value::deserialize(d)?;
    Ok(value
        .as_f64()
        .map_or(DEFAULT_INTERVAL_MINUTES, clamp_interval))
}

/// Decode the index against the original list, before removing duplicate
/// or empty rows. Otherwise the cursor can silently move to a different profile.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Stored {
    enabled: bool,
    #[serde(default = "default_interval", deserialize_with = "lenient_interval")]
    interval_minutes: u32,
    order: RotationOrder,
    profile_ids: Vec<String>,
    current_index: usize,
    next_rotation_at: Option<UnixMs>,
}

fn default_interval() -> u32 {
    DEFAULT_INTERVAL_MINUTES
}

impl From<Stored> for RotationConfig {
    fn from(doc: Stored) -> Self {
        let current = doc.profile_ids.get(doc.current_index).cloned();
        let profile_ids = dedup(doc.profile_ids);
        Self {
            enabled: doc.enabled,
            interval_minutes: doc.interval_minutes,
            order: doc.order,
            current_index: position(&profile_ids, current.as_deref()),
            profile_ids,
            next_rotation_at: doc.next_rotation_at,
        }
    }
}

pub(super) fn position(ids: &[String], current: Option<&str>) -> usize {
    current
        .and_then(|id| ids.iter().position(|p| p == id))
        .unwrap_or(0)
}

/// Order-preserving dedup; empty ids dropped.
pub(super) fn dedup(mut ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::with_capacity(ids.len());
    ids.retain(|id| !id.is_empty() && seen.insert(id.clone()));
    ids
}

/// `[5, 1440]` minutes, rounded; a non-finite value becomes 5 (old `clampInterval`).
pub fn clamp_interval(minutes: f64) -> u32 {
    let (min, max) = INTERVAL_MINUTES;
    if !minutes.is_finite() || minutes < f64::from(min) {
        return min;
    }
    if minutes > f64::from(max) {
        return max;
    }
    // In range after the checks above, so the cast cannot truncate.
    minutes.round() as u32
}

impl RotationConfig {
    /// One-time import of the old `profile-rotation.json` (`{"rotation": {...}}`): interval
    /// clamped, ids deduplicated, `nextRotationAt` dropped (the countdown restarts).
    pub fn from_legacy(legacy: &Value) -> RotationConfig {
        let v = legacy.get("rotation").unwrap_or(legacy);
        let ids = v.get("profileIds").and_then(Value::as_array);
        let current = v
            .get("currentIndex")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|index| ids?.get(index)?.as_str());
        let profile_ids = dedup(
            ids.into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        );
        RotationConfig {
            enabled: v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            interval_minutes: v
                .get("intervalMinutes")
                .and_then(Value::as_f64)
                .map_or(DEFAULT_INTERVAL_MINUTES, clamp_interval),
            order: match v.get("order").and_then(Value::as_str) {
                Some("random") => RotationOrder::Random,
                _ => RotationOrder::Sequential,
            },
            current_index: position(&profile_ids, current),
            profile_ids,
            next_rotation_at: None,
        }
    }

    pub(super) fn interval_ms(&self) -> i64 {
        i64::from(clamp_interval(f64::from(self.interval_minutes))) * 60_000
    }
}

/// What the UI may change (fix R7: never the index or the next instant).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RotationPatch {
    pub enabled: Option<bool>,
    pub interval_minutes: Option<f64>,
    pub order: Option<RotationOrder>,
    pub profile_ids: Option<Vec<String>>,
}
