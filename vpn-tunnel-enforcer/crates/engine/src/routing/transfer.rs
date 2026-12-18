//! Version 2 file conversion. No system queries, DNS resolution, file probes,
//! eager activation, or access to hit counters outside the caller's copy.
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vpnte_base::{AppError, AppResult, Msg};

use super::dns::{
    BUILTIN_PREFIX, DnsAddr, DnsProfile, MAX_NAME_LEN, builtin_profiles, find_profile,
};
use super::doc::RulesDoc;
use super::domain::{DomainAction, DomainPattern, DomainRule, MAX_RULES};
use super::process::{AppPath, AppRule, ProcessName, SplitApp, SplitTarget};

fn malformed() -> AppError {
    AppError::validation(Msg::new("core.transfer.format"))
}

/// Transfer only explicitly selected sections. The active DNS key belongs
/// to DNS and cannot be applied by itself.
#[derive(Default)]
pub struct Selection<'a> {
    pub split: Option<&'a [Value]>,
    pub dns: Option<&'a [Value]>,
    pub active_dns: Option<&'a Value>,
    pub domains: Option<&'a [Value]>,
}

/// Do not put paths, resolver credentials/tokens or visited/user domains in a
/// shareable document. Omission, unlike [], never asks older clients to clear.
pub fn export(doc: &RulesDoc, with_secrets: bool) -> Value {
    if !with_secrets {
        return json!({});
    }
    let apps: Vec<_> = doc
        .split_tunnel
        .apps
        .iter()
        .map(|a| {
            let (kind, path) = match &a.target {
                SplitTarget::App(path) => ("app", path.as_str()),
                SplitTarget::Command(name) => ("process", name.as_str()),
            };
            json!({"id":a.id,"name":a.name,"kind":kind,"path":path,"rule":a.rule})
        })
        .collect();
    let domains:Vec<_> = doc.domain_rules.iter().enumerate().map(|(priority,row)| {
        json!({"id":row.id,"pattern":row.pattern,"action":row.action,"priority":priority})
    }).collect();

    // Electron resolves the active id against this list *before* it
    // strips its own built-ins. An id alone loses the selection on Replace.
    let dns: Vec<_> = builtin_profiles()
        .iter()
        .chain(&doc.dns.custom)
        .map(export_dns)
        .collect();
    json!({"splitTunnel":apps, "domainRouting":domains, "dns":dns,
        "activeDnsProfileId":doc.active_dns().map(|p|p.id)})
}

/// Convert on a copy; replace never silently drops a malformed list and then
/// erases the existing one. Merge keeps unrelated entries at their positions.
pub fn plan(before: &RulesDoc, selected: Selection<'_>, merge: bool) -> AppResult<(RulesDoc, u32)> {
    let mut doc = before.clone();
    let mut skipped = 0;
    let mut ignored_active = 0;
    if let Some(list) = selected.dns {
        let builtins = builtin_profiles();
        let mut rows = Vec::new();
        let mut rejected_active = false;
        for row in list {
            match dns_profile(row, &builtins) {
                // Catalogues are descriptive, never copied into custom or
                // installed over the compiled resolver definitions.
                Some(profile) if profile.is_builtin() => {}
                Some(profile) => rows.push(profile),
                None => {
                    skipped += 1;
                    rejected_active |= selected
                        .active_dns
                        .is_some_and(|id| id.is_string() && row.get("id") == Some(id));
                }
            }
        }
        // An explicit [] still clears on Replace. A legacy catalogue
        // alone can select a preset or automatic, not erase local rows.
        if list.is_empty() || !rows.is_empty() {
            combine(
                &mut doc.dns.custom,
                rows,
                |p| p.id.clone(),
                |p| p.id.clone(),
                merge,
                &mut skipped,
            )?;
        }
        let requested = match selected.active_dns {
            // An invalid entry cannot select a different local resolver
            // under its rejected id in Merge. Count that row only once.
            _ if rejected_active => doc.dns.active_id.clone(),
            None => doc.dns.active_id.clone(),
            Some(Value::Null) => None,
            Some(Value::String(id)) if find_profile(&doc.dns.custom, id).is_some() => {
                Some(id.clone())
            }
            Some(_) => {
                ignored_active = 1;
                doc.dns.active_id.clone()
            }
        };
        doc.dns.active_id = requested.filter(|id| find_profile(&doc.dns.custom, id).is_some());
    }
    if let Some(list) = selected.split {
        let rows = parsed(list, split_app, &mut skipped);
        let split = &mut doc.split_tunnel;
        combine(
            &mut split.apps,
            rows,
            |p| p.id,
            split_key,
            merge,
            &mut skipped,
        )?;
        if !merge {
            for a in &before.split_tunnel.apps {
                if let SplitTarget::App(path) = &a.target {
                    split.removed_paths.insert(path.as_str().to_lowercase());
                }
            }
        }
        for a in &split.apps {
            if let SplitTarget::App(path) = &a.target {
                split.removed_paths.remove(&path.as_str().to_lowercase());
            }
        }
    }
    if let Some(list) = selected.domains {
        let mut rows = parsed(list, domain_rule, &mut skipped);
        rows.sort_by_key(|(priority, _)| *priority);
        let rules = rows.into_iter().map(|(_, r)| r).collect();
        combine(
            &mut doc.domain_rules,
            rules,
            |r| r.id,
            |r| r.pattern.clone(),
            merge,
            &mut skipped,
        )?;
        // An imported rule must not inherit another pattern's history under
        // a reused identifier. Unrelated historical counters are preserved.
        let old: HashMap<_, _> = before
            .domain_rules
            .iter()
            .map(|r| (r.id, &r.pattern))
            .collect();
        for r in &doc.domain_rules {
            if old.get(&r.id).copied() != Some(&r.pattern) {
                doc.rule_hits.remove(&r.id);
            }
        }
    }
    if !merge && skipped > 0 {
        return Err(malformed());
    }
    Ok((doc, skipped + ignored_active))
}

fn parsed<T>(rows: &[Value], decode: fn(&Value) -> Option<T>, skipped: &mut u32) -> Vec<T> {
    let out: Vec<_> = rows.iter().filter_map(decode).collect();
    *skipped = skipped.saturating_add((rows.len() - out.len()).try_into().unwrap_or(u32::MAX));
    out
}

/// O(existing + incoming). Removing an old target when its id is updated
/// must not let two rows acquire the same path or normalized domain.
fn combine<T, K: Eq + Hash, V: Eq + Hash>(
    dest: &mut Vec<T>,
    incoming: Vec<T>,
    key: impl Fn(&T) -> K,
    target: impl Fn(&T) -> V,
    merge: bool,
    skipped: &mut u32,
) -> AppResult<()> {
    if !merge {
        dest.clear();
    }
    let mut positions = HashMap::new();
    let mut targets = HashSet::new();
    for (i, row) in dest.iter().enumerate() {
        if positions.insert(key(row), i).is_some() || !targets.insert(target(row)) {
            return Err(malformed());
        }
    }
    let mut incoming_ids = HashSet::new();
    for row in incoming {
        let id = key(&row);
        if !incoming_ids.insert(key(&row)) {
            *skipped += 1;
            continue;
        }
        let value = target(&row);
        if let Some(&index) = positions.get(&id) {
            let previous = target(&dest[index]);
            if previous != value {
                if !targets.insert(value) {
                    *skipped += 1;
                    continue;
                }
                targets.remove(&previous);
            }
            dest[index] = row;
        } else if dest.len() < MAX_RULES && targets.insert(value) {
            positions.insert(id, dest.len());
            dest.push(row);
        } else {
            *skipped += 1;
        }
    }
    Ok(())
}

fn clean(value: &str) -> bool {
    !value.trim().is_empty() && value.trim() != "REDACTED" && !value.chars().any(char::is_control)
}
fn identifier(row: &Value) -> Option<&str> {
    let s = row.get("id")?.as_str()?;
    (row.get("redacted").is_none_or(|v| v == false) && clean(s) && s.len() <= 200 && s.trim() == s)
        .then_some(s)
}

/// Older Electron rows also use text IDs. One mapping per family keeps
/// idempotence across previews and repeated merge without persisting a map.
fn row_id(row: &Value, family: &str) -> Option<Uuid> {
    let raw = identifier(row)?;
    if let Ok(id) = Uuid::parse_str(raw) {
        return (!id.is_nil()).then_some(id);
    }
    let hash = Sha256::new()
        .chain_update(b"vpnte:v2:")
        .chain_update(family)
        .chain_update([0])
        .chain_update(raw.as_bytes())
        .finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Some(Uuid::from_bytes(bytes))
}

fn dns_kind(addr: &DnsAddr) -> &'static str {
    match addr {
        DnsAddr::Plain(_) => "plain",
        DnsAddr::Doh { .. } => "doh",
        DnsAddr::Dot { .. } => "dot",
    }
}

fn export_dns(p: &DnsProfile) -> Value {
    let kind = dns_kind(&p.primary);
    let mut row = json!({
        "id":p.id, "name":p.name, "primary":p.primary,
        "secondary":p.secondary.as_ref().map(ToString::to_string).unwrap_or_default(),
        "type":kind, "isBuiltin":p.is_builtin()
    });
    // The Electron reader uses the primary type as the default for
    // *both* addresses. A mixed pair needs two independent type tags.
    if !p.is_builtin() {
        row["primaryType"] = Value::from(kind);
        if let Some(address) = &p.secondary {
            row["secondaryType"] = Value::from(dns_kind(address));
        }
    }
    row
}

fn dns_profile(row: &Value, builtins: &[DnsProfile]) -> Option<DnsProfile> {
    let id = identifier(row)?;
    let name = row.get("name")?.as_str()?.trim();
    let builtin = row
        .get("isBuiltin")
        .map(Value::as_bool)
        .unwrap_or(Some(false))?;
    if builtin != id.starts_with(BUILTIN_PREFIX)
        || !clean(name)
        || name.chars().count() > MAX_NAME_LEN
    {
        return None;
    }
    let primary = row.get("primary")?.as_str()?.parse::<DnsAddr>().ok()?;
    let secondary = match row.get("secondary") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.trim().is_empty() => None,
        Some(value) => Some(value.as_str()?.parse::<DnsAddr>().ok()?),
    };
    // Rust's first v2 files had no type hints. If present they must
    // describe the parsed endpoints, not override the actual transport.
    if ["type", "primaryType"].iter().any(|k| {
        row.get(*k)
            .is_some_and(|v| v.as_str() != Some(dns_kind(&primary)))
    }) || row.get("secondaryType").is_some_and(|v| match &secondary {
        Some(address) => v.as_str() != Some(dns_kind(address)),
        None => !v.is_null(),
    }) {
        return None;
    }
    if builtin {
        let known = builtins.iter().find(|p| p.id == id)?;
        if primary != known.primary || secondary != known.secondary {
            return None;
        }
    }
    Some(DnsProfile {
        id: id.to_owned(),
        name: name.to_owned(),
        primary,
        secondary,
    })
}

fn split_key(a: &SplitApp) -> (bool, String) {
    match &a.target {
        SplitTarget::App(p) => (false, p.as_str().to_lowercase()),
        SplitTarget::Command(p) => (true, p.as_str().to_lowercase()),
    }
}

fn split_app(row: &Value) -> Option<SplitApp> {
    let id = row_id(row, "split")?;
    let raw = row.get("path")?.as_str()?;
    if !clean(raw) {
        return None;
    }
    let name = row
        .get("name")
        .map(Value::as_str)
        .unwrap_or(Some(""))?
        .trim();
    if name.len() > 512 || name.chars().any(char::is_control) {
        return None;
    }
    let (target, name) = match row.get("kind").map(Value::as_str).unwrap_or(Some("app"))? {
        "process" if !raw.contains(['\\', '/']) => {
            let cmd = ProcessName::parse(raw).ok()?;
            let label = if name.is_empty() {
                cmd.to_string()
            } else {
                name.to_owned()
            };
            (SplitTarget::Command(cmd), label)
        }
        "app" => {
            let app = AppPath::parse(raw).ok()?;
            let path = app.as_str();
            // Never turn a selected backup into an implicit UNC file probe.
            if path.starts_with('\\') || path.get(2..)?.contains(':') {
                return None;
            }
            let label = crate::apps::sanitize_name(name, path);
            (SplitTarget::App(app), label)
        }
        _ => return None,
    };
    let rule = match row.get("rule") {
        None | Some(Value::Null) => AppRule::None,
        Some(v) => serde_json::from_value(v.clone()).ok()?,
    };
    Some(SplitApp {
        id,
        name,
        target,
        rule,
    })
}

fn domain_rule(row: &Value) -> Option<(u64, DomainRule)> {
    let id = row_id(row, "domain")?;
    let raw = row.get("pattern")?.as_str()?;
    if !clean(raw) || raw.len() > 4096 {
        return None;
    }
    let pattern = DomainPattern::parse_legacy(raw).ok()?;
    let action = serde_json::from_value::<DomainAction>(row.get("action")?.clone()).ok()?;
    let priority = match row.get("priority") {
        Some(Value::String(s)) => s.trim().parse::<u64>().ok()?,
        None | Some(Value::Null) => u64::MAX,
        Some(p) => p.as_u64()?,
    };
    Some((
        priority,
        DomainRule {
            id,
            pattern,
            action,
        },
    ))
}

#[cfg(test)]
mod tests;
