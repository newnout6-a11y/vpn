//! Config v2 transfer. This is a file interchange, NOT a replica of profiles.json.
//!
//! No transfer creates a subscription, selects a server, opens a socket or copies
//! a device ID. Existing subscriptions (also keys placed inside one), archived,
//! provider-hidden and locked rows are outside the replacement set. A redacted
//! file is an inventory, never a source of credentials.
use std::collections::{HashMap, HashSet};

use serde_json::Value;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, Msg};

use crate::model::{GroupId, Origin, ProfileId, ServerGroup, ServerRow, ServersDoc};
use crate::store::Servers;

mod wire;

#[cfg(test)]
mod tests;

pub use wire::export;

/// A cryptographic key identifies an account, *not* a row. Rotation and
/// schedules refer to application IDs. If a file repeats an ID, neither
/// candidate gets to overwrite a working row.
fn unique(entries: &[Value]) -> impl Iterator<Item = (&str, &Value)> {
    let mut seen = HashSet::new();
    let mut ambiguous = HashSet::new();
    for id in entries.iter().filter_map(wire::id) {
        if !seen.insert(id) {
            ambiguous.insert(id);
        }
    }
    entries.iter().filter_map(move |value| {
        let id = wire::id(value)?;
        (!ambiguous.contains(id)).then_some((id, value))
    })
}

fn editable(row: &ServerRow, manual: Option<&GroupId>) -> bool {
    Some(&row.group_id) == manual
        && row.origin == Origin::Manual
        && row.archived.is_none()
        && !row.hidden
        && !row.is_locked()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn check_size(profiles: usize, groups: usize) -> AppResult<()> {
    if profiles > crate::parse::MAX_PROFILES || groups > crate::parse::MAX_PROFILES {
        return Err(AppError::validation(
            Msg::new("servers.transfer.tooMany").arg("count", crate::parse::MAX_PROFILES),
        ));
    }
    Ok(())
}

/// Do not guess which policy or row a duplicate ID in the *live* document
/// means. In particular, a later duplicate must never override hide-settings.
fn check_owners(doc: &ServersDoc) -> AppResult<()> {
    let mut ids = HashSet::new();
    let mut groups = HashSet::new();
    if doc.profiles.iter().any(|r| !ids.insert(&r.id))
        || doc.groups.iter().any(|g| !groups.insert(&g.id))
        || doc.groups.iter().filter(|g| g.is_manual()).count() > 1
    {
        return Err(AppError::conflict(Msg::new("servers.transfer.ambiguous")));
    }
    Ok(())
}

/// Build a detached plan; the caller owns the selected-section and consent UI.
/// None never clears or renames a section. Profiles do require a manual group:
/// when no such group exists, adding the first key also creates that parent.
/// Each unapplied entry contributes to the returned skip count. Partial input
/// can add or update valid rows, but cannot delete the rows it omitted.
pub fn plan(
    before: &ServersDoc,
    profiles: Option<&[Value]>,
    groups: Option<&[Value]>,
    merge: bool,
    redacted: bool,
) -> AppResult<(ServersDoc, u32)> {
    let profiles = profiles.unwrap_or_default();
    let groups = groups.unwrap_or_default();
    let total = profiles.len().saturating_add(groups.len());
    if redacted || total == 0 {
        return Ok((before.clone(), count(total)));
    }
    // Same row budget as the paste/import path. Never treat a clipped list as
    // an authoritative replacement. The file owner separately bounds raw bytes.
    check_size(profiles.len(), groups.len())?;
    check_owners(before)?;

    let now = now_ms();
    let mut after = before.clone();
    let old_manual = before.manual_group().map(|g| &g.id);
    // A stale selection must not acquire a key just because its ID appears
    // in a file. The actual selection can also be an implicit fallback.
    let selected = before.active_profile_id.as_ref().map(ProfileId::as_str);
    let effective = crate::store::resolve_active(before).map(|(r, _)| r.id.as_str());
    let positions: HashMap<_, _> = before
        .profiles
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();
    let mut incoming = Vec::new();
    for (id, value) in unique(profiles) {
        let pos = positions.get(id).copied();
        let existing = pos.map(|index| &before.profiles[index]);
        if existing.is_some_and(|row| !editable(row, old_manual)) {
            continue;
        }
        let Some((profile, device)) = wire::profile(value) else {
            continue;
        };
        // The definitive manual parent is resolved below, once completeness is
        // known. Decrypt/readback is local; a sealing error aborts the whole plan.
        let mut row = ServerRow::new(&profile, "".into(), Origin::Manual, device, now)?;
        row.id = ProfileId::from(id);
        if let Some(old) = existing
            && old.device == row.device
            && old
                .profile()
                .ok()
                .is_some_and(|p| wire::equivalent(&p, profile))
        {
            row = old.clone();
        } else if selected == Some(id) || effective == Some(id) {
            // The account identity deliberately omits some operational
            // settings, e.g. TLS verification. Permit an equivalent replay
            // above, but never redirect or reconfigure a selected row by ID.
            continue;
        } else {
            row.profile
                .verify()
                .map_err(|_| AppError::validation(Msg::new("servers.legacy.sealFailed")))?;
        }
        incoming.push((pos, row));
    }

    let complete = !merge && !incoming.is_empty() && incoming.len() == profiles.len();
    let group_applied = apply_group(&mut after, groups, complete, now);
    let skipped = total.saturating_sub(incoming.len() + usize::from(group_applied));
    if incoming.is_empty() {
        return Ok((after, count(skipped)));
    }
    let group_id = after.ensure_manual_group(now);
    // Preserve positions for retained IDs, including protected rows. Removing
    // and re-appending every manual key would silently change a fallback to
    // the first subscription row even on a repeat of the same backup.
    let mut omitted = HashSet::new();
    if complete && skipped == 0 {
        omitted.extend(
            before
                .profiles
                .iter()
                .filter(|r| editable(r, old_manual))
                .map(|r| &r.id),
        );
    }
    for (pos, mut row) in incoming {
        row.group_id = group_id.clone();
        omitted.remove(&row.id);
        match pos {
            Some(index) => after.profiles[index] = row,
            None => after.profiles.push(row),
        }
    }
    after.profiles.retain(|r| !omitted.contains(&r.id));
    // No new selection or import-driven connection. Only forget a selection
    // that an explicitly complete Replace actually removed.
    if before
        .active_profile_id
        .as_ref()
        .is_some_and(|id| omitted.contains(id))
    {
        after.active_profile_id = None;
    }
    Ok((after, count(skipped)))
}

/// The product has exactly one manual group. A subscription is never demoted
/// in place, even if the file uses its ID for a manual group. Changing the
/// manual group's ID is safe only on a complete replacement of all its rows.
fn apply_group(doc: &mut ServersDoc, groups: &[Value], complete: bool, now: UnixMs) -> bool {
    let existing = doc.groups.iter().position(ServerGroup::is_manual);
    let current = existing.map(|i| &doc.groups[i].id);
    let mut manual = unique(groups).filter_map(|(id, value)| wire::manual(id, value, now));
    let Some(candidate) =
        manual.find(|g| current.is_none_or(|id| id == &g.id) || (groups.len() == 1 && complete))
    else {
        return false;
    };
    if let Some(index) = existing
        && current == Some(&candidate.id)
    {
        doc.groups[index].name = candidate.name;
        return true;
    }
    if doc.group(&candidate.id).is_some()
        || doc.linked.contains(&candidate.id)
        || doc.device_ids.contains_key(&candidate.id)
        || doc.fetch_notes.contains_key(&candidate.id)
    {
        return false;
    }
    if let Some(index) = existing {
        if doc
            .profiles
            .iter()
            .any(|r| Some(&r.group_id) == current && !editable(r, current))
        {
            return false;
        }
        doc.groups[index] = candidate;
    } else {
        doc.groups.push(candidate);
    }
    true
}

impl Servers {
    /// Compare and commit under the same writer lock used by refresh, probes
    /// and edits. A stale preview must never roll back a concurrent change.
    pub fn replace_if_current(&self, expected: &ServersDoc, new: &ServersDoc) -> AppResult<()> {
        self.update(|current| {
            if current != expected {
                return Err(AppError::conflict(Msg::new("servers.transfer.changed")));
            }
            current.clone_from(new);
            Ok(())
        })
    }
}
