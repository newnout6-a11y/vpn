//! A provider Xray document stays one profile. Otherwise claim each direct outbound once,
//! preserving the order of its siblings (including strings and wrapped documents).
use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::scan::Origin;
use super::singbox::{self, Input, SUPPORTED};
use super::values::text;
use super::xray::{self, Doc};
use super::{EXCERPT_CHARS, Out};
use crate::common::fields::{clean_name, display_name};
use crate::model::SkipReason;

/// Tags that say nothing about the server; the document's remarks name the profile instead.
const GENERIC_TAGS: &[&str] = &[
    "proxy",
    "proxy-out",
    "node",
    "server",
    "default",
    "sing-box",
];

/// `ctx` is the original document for graph resolution. Only lists get an `item_depth`:
/// a single unclaimed object must return to the ordinary wrapper search, not recurse.
pub(super) fn candidates<'a>(
    cands: impl Iterator<Item = &'a Value> + Clone,
    remarks: Option<&str>,
    ctx: Option<&Value>,
    item_depth: Option<usize>,
    out: &mut Out,
) -> bool {
    let before = out.len();
    if let Some(doc) = ctx
        && provider_document(doc, remarks, out)
    {
        return true;
    }
    // Index sibling layers once. Preserve the previous first-match tie break, and defer
    // orphan reports until all inner profiles (including earlier ones) have had a turn.
    let mut layers = HashMap::new();
    let mut pending = Vec::new();
    for o in cands.clone().filter_map(Value::as_object) {
        if singbox_type(o) == Some("shadowtls") {
            if let Some(tag) = text(o, &["tag"]) {
                layers.entry(tag).or_insert(o);
            }
            pending.push(o);
        }
    }
    let mut used = HashSet::new();
    for item in cands {
        if let Some(o) = item.as_object() {
            if let Some(kind) = singbox_type(o) {
                if kind != "shadowtls" {
                    let layer = text(o, &["detour"]).and_then(|tag| {
                        let layer = layers.get(tag)?;
                        used.insert(tag);
                        Some(*layer)
                    });
                    singbox_item(o, kind, layer, remarks, out);
                }
                continue;
            }
            if xray_item(o, remarks, ctx, out) {
                continue;
            }
            // Routing helpers, listeners and incomplete typed entries are not wrappers.
            // Never mine their tags, annotations or client lists for link-shaped text.
            if o.contains_key("listen")
                || o.get("users").is_some_and(Value::is_array)
                || ((o.contains_key("type") || o.contains_key("protocol"))
                    && !super::PREFERRED
                        .iter()
                        .any(|key| *key != "server" && o.contains_key(*key)))
            {
                continue;
            }
        }
        if let Some(depth) = item_depth {
            super::walk(item, depth, remarks, out);
        }
    }
    for o in pending {
        if !text(o, &["tag"]).is_some_and(|tag| used.contains(tag)) {
            out.push(Err(SkipReason::ShadowTlsNeedsInner), || excerpt(o));
        }
    }
    out.len() > before
}

fn xray_item(
    o: &Map<String, Value>,
    remarks: Option<&str>,
    ctx: Option<&Value>,
    out: &mut Out,
) -> bool {
    if !o.get("settings").is_some_and(Value::is_object) {
        return false;
    }
    if xray::protocol(o).is_none() {
        if let Some(name) = xray::unknown_proxy(o) {
            out.push(Err(SkipReason::UnknownScheme(name)), || excerpt(o));
            return true;
        }
        return false;
    }
    let name = xray_name(o, remarks);
    for result in xray::profiles(
        o,
        &name,
        Doc {
            value: ctx,
            entry: None,
        },
    ) {
        out.push(result, || excerpt(o));
    }
    true
}

/// The supported sing-box type of `o`, if it looks like a client outbound (inbounds carry
/// `listen` / `users`; objects without an address are header or rule fragments).
fn singbox_type(o: &Map<String, Value>) -> Option<&'static str> {
    let kind = text(o, &["type"])?.trim().to_ascii_lowercase();
    let kind = *SUPPORTED.iter().find(|s| **s == kind)?;
    let inbound = o.contains_key("listen") || o.get("users").is_some_and(Value::is_array);
    let addressed = o.contains_key("server") || (kind == "wireguard" && o.contains_key("peers"));
    let chained_ss = kind == "shadowsocks" && o.contains_key("detour");
    (!inbound && (addressed || chained_ss)).then_some(kind)
}

fn singbox_item(
    o: &Map<String, Value>,
    kind: &'static str,
    layer: Option<&Map<String, Value>>,
    remarks: Option<&str>,
    out: &mut Out,
) {
    if layer.is_some() && kind != "shadowsocks" {
        let reason = SkipReason::Invalid {
            scheme: kind.to_owned(),
            detail: "only Shadowsocks can run over ShadowTLS".into(),
        };
        out.push(Err(reason), || excerpt(o));
        return;
    }
    let input = Input {
        obj: o,
        kind,
        name: outbound_name(o, kind, remarks, layer),
        origin: Origin::Json,
        shadowtls: layer,
    };
    out.push(singbox::import(input), || excerpt(o));
}

/// `remarks|ps|name`, else the tag unless it is generic, else the document remarks, else the
/// protocol's display name.
fn outbound_name(
    o: &Map<String, Value>,
    kind: &str,
    remarks: Option<&str>,
    layer: Option<&Map<String, Value>>,
) -> String {
    let tag = text(o, &["tag"]).or_else(|| layer.and_then(|l| text(l, &["tag"])));
    let own = text(o, &["remarks", "ps", "name"]);
    let chosen = own.or_else(|| {
        if is_generic(tag, o, kind) {
            remarks.or(tag)
        } else {
            tag.or(remarks)
        }
    });
    chosen
        .map(clean_name)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| display_name(kind).to_owned())
}

fn xray_name(o: &Map<String, Value>, remarks: Option<&str>) -> String {
    outbound_name(o, xray::protocol(o).unwrap_or("vless"), remarks, None)
}

/// A tag that says nothing about the server: empty, a stock name, or the protocol itself (as
/// written, e.g. Xray `ss`, or normalised).
fn is_generic(tag: Option<&str>, o: &Map<String, Value>, kind: &str) -> bool {
    let Some(tag) = tag.map(|t| t.trim().to_ascii_lowercase()) else {
        return true;
    };
    let written = text(o, &["type", "protocol"]).map(|p| p.trim().to_ascii_lowercase());
    tag.is_empty()
        || GENERIC_TAGS.contains(&tag.as_str())
        || tag == kind
        || written.as_deref() == Some(tag.as_str())
}

/// `type tag @ host` of an outbound: enough to find it, never a credential.
fn excerpt(o: &Map<String, Value>) -> String {
    let settings = o.get("settings");
    let first = |key: &str| {
        settings?
            .get(key)?
            .as_array()?
            .first()?
            .get("address")?
            .as_str()
    };
    let address = text(o, &["server"])
        .or_else(|| first("vnext"))
        .or_else(|| first("servers"))
        .or_else(|| settings?.get("address")?.as_str())
        .or_else(|| settings?.pointer("/peers/0/endpoint")?.as_str());
    let mut s = text(o, &["type", "protocol"])
        .unwrap_or("outbound")
        .to_owned();
    if let Some(tag) = text(o, &["tag"]) {
        s.push(' ');
        s.push_str(tag);
    }
    if let Some(address) = address {
        s.push_str(" @ ");
        s.push_str(address);
    }
    clean_name(&s).chars().take(EXCERPT_CHARS).collect()
}

/// A provider Xray document (its last routing rule sends everything to one outbound or balancer)
/// is ONE profile carrying the whole reachable graph (profiles spec K4). A rejected graph skips
/// this document only.
fn provider_document(doc: &Value, remarks: Option<&str>, out: &mut Out) -> bool {
    let Some(entry) = crate::xray_native::document_entry(doc) else {
        return false;
    };
    let Some(selected) =
        crate::xray_native::document_selected(doc, &entry).and_then(Value::as_object)
    else {
        return false;
    };
    let name = remarks
        .map(clean_name)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| xray_name(selected, None));
    let doc = Doc {
        value: Some(doc),
        entry: Some(&entry),
    };
    match xray::profiles(selected, &name, doc).into_iter().next() {
        Some(first) => {
            out.push(first, || excerpt(selected));
            true
        }
        None => false,
    }
}
