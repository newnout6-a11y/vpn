//! Allowlisted v2 wire shape. Never serialize a ServersDoc or deserialize a
//! Profile from a file: use the usual static key parsers and policy checks.
use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};
use vpnte_base::AppResult;
use vpnte_base::types::{ClientDevice, UnixMs};
use vpnte_profiles::emit_singbox::{EmitPolicy, SingBoxFragment, emit_singbox};
use vpnte_profiles::export::{Shared, export_share};
use vpnte_profiles::model::{Host, Profile, Source};
use vpnte_profiles::{legacy, uri, wg_ini};

use crate::common::is_http_url;
use crate::model::{ServerGroup, ServerRow, ServersDoc, clean_group_name};

const MASK: &str = "REDACTED";

/// Old v2 files may contain masked nested fields without a top-level marker.
/// Also check the decoded profile so that a marker encoded inside a link is
/// never accepted as a replacement credential.
fn masked(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.contains_key("__vpnteLocked") || m.values().any(masked),
        Value::Array(a) => a.iter().any(masked),
        Value::String(s) => {
            let lower = s.trim().to_ascii_lowercase();
            lower.contains("dpapi:")
                || lower.contains("redacted")
                || matches!(lower.as_str(), "<hidden>" | "<secret>" | "<locked>" | "***")
        }
        _ => false,
    }
}

fn reference(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !matches!(s, "." | "..")
        && !s.to_ascii_lowercase().contains("redacted")
}

pub(super) fn id(value: &Value) -> Option<&str> {
    value.get("id")?.as_str().filter(|s| reference(s))
}

fn usable(v: &Value) -> bool {
    v.get("redacted").is_none_or(|r| r == false) && !masked(v)
}

pub(super) fn manual(id: &str, value: &Value, now: UnixMs) -> Option<ServerGroup> {
    if value.get("source")? != "manual"
        || !usable(value)
        || value.get("sourceUrl").is_some_and(|url| !url.is_null())
    {
        return None;
    }
    let mut group = ServerGroup::manual(id.into(), now);
    group.name = clean_group_name(value.get("name")?.as_str()?);
    Some(group)
}

// A surrogate must not accidentally shadow a real application ID in a
// mixed full export. No original reference influences a redacted inventory.
fn ordinals<'a>(
    prefix: &'static str,
    ids: impl Iterator<Item = &'a str>,
    with_secrets: bool,
) -> impl Iterator<Item = String> {
    let reserved: HashSet<_> = if with_secrets {
        ids.collect()
    } else {
        HashSet::new()
    };
    (1usize..)
        .map(move |i| format!("{prefix}-{i}"))
        .filter(move |id| !reserved.contains(id.as_str()))
}

/// Return the two arrays expected by ConfigManager v2. Default output is a
/// non-importable inventory with local ordinal references, not free-form
/// names, addresses, opaque IDs or a recursively redacted credential graph.
/// The caller must obtain separate consent before requesting static keys.
/// Unexportable rows and subscription groups have redacted:true even then.
pub fn export(doc: &ServersDoc, with_secrets: bool) -> AppResult<(Value, Value)> {
    super::check_size(doc.profiles.len(), doc.groups.len())?;
    if with_secrets {
        super::check_owners(doc)?;
    }
    let mut group_refs = HashMap::new();
    let mut groups = Vec::with_capacity(doc.groups.len());
    let aliases = ordinals(
        "group",
        doc.groups.iter().map(|g| g.id.as_str()),
        with_secrets,
    );
    for (alias, group) in aliases.zip(&doc.groups) {
        let full = with_secrets
            && group.is_manual()
            && reference(group.id.as_str())
            && !masked(&Value::String(group.name.clone()));
        let id = if full { group.id.0.clone() } else { alias };
        let mut value = json!({
            "id": id, "name": if full { &group.name } else { MASK },
            "source": if group.is_manual() { "manual" } else { "subscription" },
            "status": "unknown", "importedAt": if full { group.imported_at } else { 0 }
        });
        if !full {
            value["redacted"] = true.into();
        }
        group_refs.insert(&group.id, (id, group.hides_settings()));
        groups.push(value);
    }
    let mut rows = Vec::with_capacity(doc.profiles.len());
    let aliases = ordinals(
        "profile",
        doc.profiles.iter().map(|r| r.id.as_str()),
        with_secrets,
    );
    for (alias, row) in aliases.zip(&doc.profiles) {
        let parent = group_refs.get(&row.group_id);
        let full = with_secrets
            && parent.is_some_and(|(_, hidden)| !*hidden)
            && !row.hidden
            && row.archived.is_none()
            && !row.is_placeholder()
            && !row.is_locked()
            && reference(row.id.as_str());
        let mut value = full.then(|| pack(row)).flatten().unwrap_or_else(|| {
            json!({
                "id": alias, "name": MASK, "protocol": MASK,
                "server": MASK, "port": 1, "status": "unknown",
                "enabled": false, "redacted": true
            })
        });
        if let Some((id, _)) = parent {
            value["groupId"] = Value::String(id.clone());
        }
        rows.push(value);
    }
    Ok((Value::Array(rows), Value::Array(groups)))
}

/// Rebuild a canonical share from typed values, not the original source line
/// (which can carry unrelated provider query tokens). Use Electron's single
/// outbound where possible. Only graphs, endpoints and .conf need a document.
fn pack(row: &ServerRow) -> Option<Value> {
    let mut p = row.profile().ok()?;
    p.source = Source::Legacy;
    let mut value = json!({
        "id": row.id, "name": p.name, "protocol": p.kind.label(),
        "server": p.server.to_string(), "port": p.port, "clientDevice": row.device,
        "status": "unknown", "vpnteKey": 1
    });
    match export_share(&p)? {
        Shared::Uri(line) => {
            value["sourceUri"] = line.into();
            if let Ok(SingBoxFragment::Outbound(out)) =
                emit_singbox(&p, "proxy", &EmitPolicy::default())
            {
                value["outbound"] = out;
            }
        }
        Shared::Json(mut doc) => match doc.get_mut("outbounds").and_then(Value::as_array_mut) {
            Some(out) if out.len() == 1 && p.native_xray.is_none() => {
                value["outbound"] = out.pop()?;
            }
            _ => value["vpnteDocument"] = doc,
        },
        Shared::Conf(conf) => value["vpnteDocument"] = conf.into(),
    }
    // A failed/partial conversion is a visible omission, never a weaker key.
    let (back, _) = profile(&value)?;
    equivalent(&p, back).then_some(value)
}

/// Re-encoding a key can legitimately change the spelling of a link, its
/// origin and diagnostic notes, not its endpoint or operational settings.
/// Reimporting it on the same machine must not reset the row's preferences.
pub(super) fn equivalent(original: &Profile, mut back: Profile) -> bool {
    back.source.clone_from(&original.source);
    back.notes.clone_from(&original.notes);
    if back.description.is_none() {
        back.description.clone_from(&original.description);
    }
    &back == original
}

fn one_json(input: &Value) -> Option<Profile> {
    let mut report = vpnte_profiles::json::parse_json(input);
    if !report.skipped.is_empty() || report.profiles.len() != 1 {
        return None;
    }
    report.profiles.pop()
}

/// Rust v2 extension. The source is always a static key; no deep link,
/// arbitrary typed object, serialized Secret or subscription is accepted.
fn read_key(value: &Value) -> Option<Profile> {
    match (
        value.get("sourceUri"),
        value.get("outbound"),
        value.get("vpnteDocument"),
    ) {
        (Some(Value::String(link)), out, None) if !is_http_url(link.trim()) => {
            let p = uri::parse_uri(link).ok()?;
            if let Some(out) = out {
                let emitted = emit_singbox(&p, "proxy", &EmitPolicy::default()).ok()?;
                if !matches!(emitted, SingBoxFragment::Outbound(v) if &v == out) {
                    return None;
                }
            }
            Some(p)
        }
        (None, Some(out @ Value::Object(_)), None) => one_json(out),
        (None, None, Some(Value::String(conf))) => wg_ini::parse_wg_ini(conf)?.ok(),
        (None, None, Some(doc @ Value::Object(_))) => one_json(doc),
        _ => None,
    }
}

fn read_legacy(value: &Value, name: &str, protocol: &str) -> Option<Profile> {
    let outbound = value.get("outbound").filter(|v| v.is_object())?;
    let link = match value.get("sourceUri") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_http_url(s.trim()) || s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.as_str()),
        _ => return None,
    };
    // An old provider's HTTP(S) URL was provenance, not a key. It is ignored;
    // only the already-present credential graph is parsed, never fetched.
    let from_outbound = legacy::from_legacy(name, protocol, outbound, None).ok()?;
    if let Some(link) = link
        && from_outbound.native_xray.is_none()
    {
        let from_link = uri::parse_uri(link).ok()?;
        // Electron kept two representations. Never let a damaged second
        // copy silently swap a credential, endpoint or transport.
        if from_link.identity() != from_outbound.identity() {
            return None;
        }
        return Some(from_link);
    }
    Some(from_outbound)
}

pub(super) fn profile(value: &Value) -> Option<(Profile, ClientDevice)> {
    if !usable(value)
        || !matches!(
            value.get("status")?.as_str()?,
            "online" | "offline" | "unknown"
        )
        || value.get("enabled").is_some_and(|v| v != true)
        || value.get("hidden").is_some_and(|v| v != false)
        || value
            .get("removedFromSubscriptionAt")
            .is_some_and(|v| !v.is_null())
        || value
            .get("groupId")
            .is_some_and(|v| !v.is_null() && !v.as_str().is_some_and(reference))
    {
        return None;
    }
    let name = value.get("name")?.as_str()?;
    let protocol = value.get("protocol")?.as_str()?;
    let server = value.get("server")?.as_str()?.trim();
    let port = value.get("port")?.as_f64()?;
    let device = match value.get("clientDevice") {
        None | Some(Value::Null) => ClientDevice::Pc,
        Some(v) => serde_json::from_value(v.clone()).ok()?,
    };
    let mut p = match value.get("vpnteKey") {
        Some(marker) if marker == 1 => read_key(value)?,
        None if value.get("vpnteDocument").is_none() => read_legacy(value, name, protocol)?,
        _ => return None,
    };
    let host = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    if matches!(&p.server, Host::Ip(ip) if ip.is_unspecified())
        || p.port == 0
        || !host.eq_ignore_ascii_case(&p.server.to_string())
        || port != f64::from(p.port)
        || !protocol_matches(protocol, p.kind.label())
        || masked(&serde_json::to_value(&p).ok()?)
    {
        return None;
    }
    if !name.trim().is_empty() {
        p.name = name
            .trim()
            .chars()
            .take(256)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
    }
    Some((p, device))
}

fn protocol_matches(label: &str, actual: &str) -> bool {
    let label = label.trim().to_ascii_lowercase();
    label == actual
        || matches!(
            (label.as_str(), actual),
            ("sing-box" | "xray", _)
                | ("ss", "shadowsocks")
                | ("hy2", "hysteria2")
                | ("wg", "wireguard")
                | ("socks5" | "socks5h", "socks")
                | ("https", "http")
        )
}
