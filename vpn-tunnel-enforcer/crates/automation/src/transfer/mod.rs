//! Pure v2 configuration transfer, separate from the one-time, local legacy migration.
//! No files, timers, proxy addresses, hooks or paths. The app validates the envelope,
//! supplies the profile IDs available after import, and commits the prepared documents.
use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::{Value, json};
use vpnte_base::{AppError, AppResult, Msg};

use crate::rotation::{RotationConfig, RotationOrder, clamp_interval};
use crate::schedule::{Capture, ScheduleEntry, Upstream};
use crate::scheduler::{ScheduleDraft, Schedules};

#[cfg(test)]
mod tests;

fn invalid() -> AppError {
    // Never attach the value or a serde error: a malformed field may be a secret.
    AppError::validation(Msg::new("core.transfer.format"))
}

/// These are application IDs, not endpoints, file names or customer credentials.
fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && !s.to_ascii_lowercase().contains("redacted")
}

fn profiles(ids: &[String]) -> HashSet<&str> {
    ids.iter()
        .map(String::as_str)
        .filter(|s| valid_id(s))
        .collect()
}

/// The fourth combination (server through a proxy capture) did not exist in
/// Electron. Keep its capture in the old, always disabled projection and carry
/// both choices explicitly for Rust. Never turn it into a TUN connection.
fn legacy_mode(entry: &ScheduleEntry) -> &'static str {
    match (entry.capture, entry.upstream) {
        (Capture::Tun, Upstream::LocalProxy) => "hard",
        (Capture::Tun, Upstream::Server) => "direct",
        (Capture::Proxy, _) => "soft",
    }
}

fn exported_row(
    row: &ScheduleEntry,
    alias: String,
    keys: &HashSet<&str>,
    with_secrets: bool,
) -> Value {
    let linked = keys.contains(row.profile_id.as_str());
    if !with_secrets || !valid_id(&row.id) || (row.upstream == Upstream::Server && !linked) {
        // Do not expose the original ID, name, target or weekly routine, even
        // indirectly via references to an omitted profile.
        return json!({
            "id": alias, "name": "REDACTED",
            "enabled": false, "days": [], "startTime": "00:00", "endTime": "00:00",
            "profileId": "", "mode": "soft", "redacted": true,
        });
    }
    json!({
        "id": row.id, "name": row.name, "enabled": false, "days": row.days,
        "startTime": row.start_time, "endTime": row.end_time,
        "profileId": if linked { row.profile_id.as_str() } else { "" },
        "mode": legacy_mode(row), "capture": row.capture, "upstream": row.upstream,
    })
}

/// Export just the two v2 sections. Also disable them on the wire: the original
/// Electron reader can reschedule directly on import. Never export a countdown,
/// the manual-stop receipt, or IDs absent from the shareable profile set.
pub fn export(
    schedules: &Schedules,
    rotation: &RotationConfig,
    with_secrets: bool,
    valid_profiles: &[String],
) -> (Value, Value) {
    let keys = profiles(valid_profiles);
    // A redacted inventory depends only on length. In a mixed full export
    // the generated aliases must not shadow an actual schedule ID.
    let reserved: HashSet<&str> = if with_secrets {
        schedules
            .schedules
            .iter()
            .map(|row| row.id.as_str())
            .collect()
    } else {
        HashSet::new()
    };
    let aliases = (1usize..)
        .map(|ordinal| format!("schedule-{ordinal}"))
        .filter(|id| !reserved.contains(id.as_str()));
    let rows = aliases
        .zip(&schedules.schedules)
        .map(|(alias, row)| exported_row(row, alias, &keys, with_secrets))
        .collect();
    let ids: Vec<&str> = rotation
        .profile_ids
        .iter()
        .map(String::as_str)
        .filter(|id| with_secrets && keys.contains(id))
        .collect();
    let current = rotation
        .profile_ids
        .get(rotation.current_index)
        .and_then(|id| ids.iter().position(|p| *p == id))
        .unwrap_or_default();
    let hidden = !with_secrets || (!rotation.profile_ids.is_empty() && ids.is_empty());
    let mut cfg = if hidden {
        json!({"enabled": false, "intervalMinutes": RotationConfig::default().interval_minutes,
            "order":"sequential", "profileIds":[], "currentIndex":0, "nextRotationAt":null,
            "redacted":true})
    } else {
        json!({"enabled": false, "intervalMinutes": rotation.interval_minutes,
            "order":rotation.order, "profileIds":ids, "currentIndex": current, "nextRotationAt":null})
    };
    if !hidden && ids.len() != rotation.profile_ids.len() {
        cfg["partial"] = Value::Bool(true);
    }
    (Value::Array(rows), cfg)
}

fn flag(value: &Value, key: &str) -> AppResult<bool> {
    match value.get(key) {
        None => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => Err(invalid()),
    }
}

fn read_row(value: &Value, keys: &HashSet<&str>) -> Option<ScheduleEntry> {
    let mut row = ScheduleEntry::deserialize(value).ok()?;
    if !valid_id(&row.id) || row.name.chars().any(char::is_control) {
        return None;
    }
    // The stored reader accepts old parseInt prefixes. For a transferable file
    // allow the legacy single-digit components, never silently strip garbage.
    for key in ["startTime", "endTime"] {
        let (h, m) = value.get(key)?.as_str()?.split_once(':')?;
        if [h, m]
            .iter()
            .any(|s| !(1..=2).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
    }
    // Reject conflicting or half-present representations, including JSON nulls.
    match (value.get("capture"), value.get("upstream")) {
        (None, None) | (Some(Value::String(_)), Some(Value::String(_))) => {}
        _ => return None,
    }
    if value
        .get("mode")
        .is_some_and(|v| v.as_str() != Some(legacy_mode(&row)))
    {
        return None;
    }
    if !keys.contains(row.profile_id.as_str()) {
        if row.upstream == Upstream::Server {
            return None;
        }
        // Unused remembered profile of a local schedule, not a new target.
        row.profile_id.clear();
    }
    row.enabled = false;
    let id = std::mem::take(&mut row.id);
    ScheduleDraft::from(row).into_entry(id).ok()
}

/// Returns a candidate and a skip count, never mutates the original. Merge is
/// by ID (last valid incoming wins), except a live local schedule is not
/// repointed or turned off by an import. Replace is all-or-nothing for malformed
/// data. An explicit empty array is distinct from an unusable array.
pub fn schedules(
    before: &Schedules,
    entries: &[Value],
    merge: bool,
    valid_profiles: &[String],
) -> AppResult<(Schedules, u32)> {
    let keys = profiles(valid_profiles);
    let mut result = if merge {
        before.clone()
    } else {
        Schedules::default()
    };
    let mut positions: HashMap<String, usize> = result
        .schedules
        .iter()
        .enumerate()
        .map(|(i, row)| (row.id.clone(), i))
        .collect();
    let mut skipped = 0_u32;
    for value in entries {
        let hidden = flag(value, "redacted")?;
        let Some(mut row) = (!hidden).then(|| read_row(value, &keys)).flatten() else {
            if !merge && (!hidden || !before.schedules.is_empty()) {
                return Err(invalid());
            }
            skipped = skipped.saturating_add(1);
            continue;
        };
        if let Some(&i) = positions.get(&row.id) {
            if !merge {
                return Err(invalid());
            }
            if result.schedules[i].enabled {
                // Compare content without treating the forced-off bit as a change.
                row.enabled = true;
                if row != result.schedules[i] {
                    skipped = skipped.saturating_add(1);
                }
            } else {
                result.schedules[i] = row;
            }
        } else {
            positions.insert(row.id.clone(), result.schedules.len());
            result.schedules.push(row);
        }
    }
    Ok((result, skipped))
}

/// Read the required v2 fields, not the lenient defaults of rotation.json.
/// Keep the cursor by ID across filtering/deduplication; never resume its timer.
/// A live rotation is left entirely alone on Merge, including its countdown.
pub fn rotation(
    before: &RotationConfig,
    entry: &Value,
    valid_profiles: &[String],
    merge: bool,
) -> AppResult<(RotationConfig, u32)> {
    if flag(entry, "redacted")? {
        return Ok((before.clone(), 1));
    }
    let partial = flag(entry, "partial")?;
    let field = |key: &str| entry.get(key).ok_or_else(invalid);
    field("enabled")?.as_bool().ok_or_else(invalid)?;
    let minutes = field("intervalMinutes")?.as_f64().ok_or_else(invalid)?;
    let order = RotationOrder::deserialize(field("order")?).map_err(|_| invalid())?;
    let ids = field("profileIds")?.as_array().ok_or_else(invalid)?;
    let index = field("currentIndex")?
        .as_u64()
        .and_then(|i| usize::try_from(i).ok())
        .ok_or_else(invalid)?;
    let deadline = field("nextRotationAt")?;
    if !deadline.is_null() && !deadline.as_f64().is_some_and(|t| t >= 0.0) {
        return Err(invalid());
    }
    let replacing = !merge && (before.enabled || !before.profile_ids.is_empty());
    if partial && replacing {
        return Err(invalid());
    }

    let keys = profiles(valid_profiles);
    let current = ids.get(index).and_then(Value::as_str);
    let mut seen = HashSet::new();
    let mut profile_ids = Vec::new();
    let mut skipped = u32::from(partial);
    for item in ids {
        let id = item.as_str().ok_or_else(invalid)?;
        if !keys.contains(id) {
            if !merge {
                return Err(invalid());
            }
            skipped = skipped.saturating_add(1);
        } else if !seen.insert(id) {
            skipped = skipped.saturating_add(1);
        } else {
            profile_ids.push(id.to_owned());
        }
    }
    if (!ids.is_empty() || partial) && profile_ids.is_empty() {
        return Ok((before.clone(), skipped));
    }
    let next = RotationConfig {
        enabled: false,
        interval_minutes: clamp_interval(minutes),
        order,
        current_index: current
            .and_then(|id| profile_ids.iter().position(|p| p == id))
            .unwrap_or_default(),
        profile_ids,
        next_rotation_at: None,
    };
    if merge && before.enabled {
        let changed = next.interval_minutes != before.interval_minutes
            || next.order != before.order
            || next.profile_ids != before.profile_ids
            || next.current_index != before.current_index;
        return Ok((before.clone(), skipped.saturating_add(u32::from(changed))));
    }
    Ok((next, skipped))
}
