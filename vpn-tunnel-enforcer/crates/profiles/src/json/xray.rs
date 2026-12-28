//! Xray outbound objects (`protocol` + `settings` + `streamSettings`) -> typed profiles, one per
//! server node and user. VLESS / VMess / Trojan / Shadowsocks keep their Xray graph (`native_xray`)
//! when it carries something the model cannot (a balancer, a chain, an Xray-only option), so those
//! provider details still reach Xray; a plain outbound is typed, so either engine runs it.
use serde_json::{Map, Value};

use super::values::{number, port, text, text_or_number};
use super::xray_hysteria::hysteria2;
use super::xray_plain::untyped;
use super::xray_proxy;
use super::xray_stream::{self, sub};
use crate::common::fields::parse_host;
use crate::model::{
    DialPrefs, Host, Kind, NativeEntry, NativeXray, Note, Profile, SkipReason, Source, Tls,
    Transport,
};
use crate::xray_native::{self, NativeError};

/// Lower-case model protocol of an Xray `protocol` value (`hysteria` is Xray's Hysteria2).
pub(crate) fn protocol(raw: &Map<String, Value>) -> Option<&'static str> {
    let p = text(raw, &["protocol"])?.trim().to_ascii_lowercase();
    Some(match p.as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "shadowsocks" | "ss" => "shadowsocks",
        "hysteria2" | "hy2" | "hysteria" => "hysteria2",
        "naive" => "naive",
        "anytls" => "anytls",
        "shadowtls" => "shadowtls",
        "tuic" => "tuic",
        "socks" => "socks",
        "http" => "http",
        "wireguard" => "wireguard",
        _ => return None,
    })
}

pub(super) fn routing_helper(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "freedom" | "blackhole" | "dns" | "loopback"
    )
}

/// The protocol name of an outbound that points at a server but speaks a protocol this app does
/// not import (it gets a skip reason instead of vanishing); `None` for the routing helpers
/// (`freedom`, `blackhole`, `dns`, `loopback`) and for inbounds.
pub(crate) fn unknown_proxy(raw: &Map<String, Value>) -> Option<String> {
    let p = text(raw, &["protocol"])?.trim().to_ascii_lowercase();
    let settings = sub(raw, "settings");
    let server = ["vnext", "servers", "address", "peers"]
        .iter()
        .any(|k| settings.contains_key(*k));
    (server && !routing_helper(&p) && !inbound(raw)).then_some(p)
}

/// An Xray inbound (a server config's listener) that sits outside `inbounds`: outbounds have no
/// top-level `port` / `listen` and no `clients`.
pub(super) fn inbound(raw: &Map<String, Value>) -> bool {
    raw.contains_key("port")
        || raw.contains_key("listen")
        || sub(raw, "settings").contains_key("clients")
}

/// Where the provider document routes traffic (when it is one), and the document itself.
#[derive(Clone, Copy)]
pub(crate) struct Doc<'a> {
    pub(crate) value: Option<&'a Value>,
    pub(crate) entry: Option<&'a NativeEntry>,
}

/// Profiles of one outbound, named from `name` (already resolved by the caller). With a
/// document entry only the first node/user is built: one provider document is one profile.
pub(super) fn import(
    raw: &Map<String, Value>,
    name: &str,
    doc: Doc<'_>,
    out: &mut super::Out<'_>,
    excerpt: impl Fn() -> String,
) -> bool {
    let Some(proto) = protocol(raw) else {
        return false;
    };
    if inbound(raw) {
        return false;
    }
    let settings = sub(raw, "settings");
    // WireGuard names its server per peer; the interface address is not a server.
    if proto == "wireguard" {
        let built = unchained(proto, &Value::Object(raw.clone()))
            .and_then(|()| xray_proxy::wireguard(settings, name.to_owned()));
        out.push(built, excerpt);
        return true;
    }
    let before = out.len();
    let invalid = |detail: &str| SkipReason::Invalid {
        scheme: proto.to_owned(),
        detail: detail.to_owned(),
    };
    visit_nodes(settings, |entry| {
        let result = entry
            .map_err(invalid)
            .and_then(|(index, count, list, node, user)| {
                let name = if count > 1 {
                    format!("{name} #{}", index + 1)
                } else {
                    name.to_owned()
                };
                let selected = match doc.entry {
                    Some(_) => Value::Object(raw.clone()),
                    None => narrowed(raw, settings, list, node, user),
                };
                build(proto, raw, node, user, &selected, name, doc)
            });
        out.push(result, &excerpt);
        doc.entry.is_none() && !out.stopped
    });
    if out.len() == before {
        out.push(Err(invalid("no server address")), excerpt);
    }
    true
}

/// Typed profiles of protocols without a native graph cannot follow a `dialerProxy` /
/// `proxySettings` chain: the key would quietly dial its server directly.
fn unchained(proto: &str, selected: &Value) -> Result<(), SkipReason> {
    match xray_native::dials_through(selected) {
        true => Err(SkipReason::Invalid {
            scheme: proto.to_owned(),
            detail: "dials through another outbound, which only VLESS, VMess, Trojan and Shadowsocks graphs can".into(),
        }),
        false => Ok(()),
    }
}

/// Short transport name for a skip reason.
fn transport_name(t: &Transport) -> &'static str {
    match t {
        Transport::Ws { .. } => "ws",
        Transport::Grpc { .. } => "grpc",
        Transport::Http { .. } => "http",
        Transport::HttpUpgrade { .. } => "httpupgrade",
        Transport::Quic => "quic",
        Transport::Xhttp { .. } => "xhttp",
        Transport::TcpHttpHeader { .. } => "tcp header=http",
    }
}

/// `(user index, users in node, settings list key, node, user)`. The list key is empty for the
/// Xray 26 flat `settings`; the user is the node itself where nodes carry no `users` list.
type Node<'a> = (
    usize,
    usize,
    &'static str,
    &'a Map<String, Value>,
    &'a Map<String, Value>,
);

/// Stream the original slots rather than allocating a second list of all users. A bad
/// sibling must explicitly count as a skip, not vanish from an otherwise complete refresh.
fn visit_nodes<'a>(
    settings: &'a Map<String, Value>,
    mut visit: impl FnMut(Result<Node<'a>, &'static str>) -> bool,
) {
    static NO_USER: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    let list = ["vnext", "servers"]
        .into_iter()
        .find_map(|key| settings.get(key)?.as_array().map(|items| (key, items)));
    let Some((key, items)) = list else {
        if settings.contains_key("address") {
            visit(Ok((0, 1, "", settings, settings)));
        }
        return;
    };
    for item in items {
        let Some(node) = item.as_object().filter(|n| n.contains_key("address")) else {
            if !visit(Err("no server address")) {
                return;
            }
            continue;
        };
        match node.get("users") {
            Some(Value::Array(users)) if !users.is_empty() => {
                for (i, user) in users.iter().enumerate() {
                    let entry = user
                        .as_object()
                        .map(|user| (i, users.len(), key, node, user))
                        .ok_or("invalid user");
                    if !visit(entry) {
                        return;
                    }
                }
            }
            // Trojan / Shadowsocks servers carry credentials in the node itself.
            None | Some(Value::Null | Value::Array(_)) => {
                let user = if key == "vnext" { &*NO_USER } else { node };
                if !visit(Ok((0, 1, key, node, user))) {
                    return;
                }
            }
            Some(_) => {
                if !visit(Err("invalid users list")) {
                    return;
                }
            }
        }
    }
}

/// `raw` narrowed to one node and one user, so a graph never carries other credentials. Built
/// key by key: copying the whole list once per user would be quadratic in a hostile outbound.
fn narrowed(
    raw: &Map<String, Value>,
    settings: &Map<String, Value>,
    list: &str,
    node: &Map<String, Value>,
    user: &Map<String, Value>,
) -> Value {
    if list.is_empty() {
        return Value::Object(raw.clone());
    }
    let item = match node.contains_key("users") {
        true => replaced(
            node,
            "users",
            Value::Array(vec![Value::Object(user.clone())]),
        ),
        false => node.clone(),
    };
    let settings = replaced(settings, list, Value::Array(vec![Value::Object(item)]));
    Value::Object(replaced(raw, "settings", Value::Object(settings)))
}

/// `m` with the value under `key` replaced (the old value is not copied; key order is kept).
fn replaced(m: &Map<String, Value>, key: &str, value: Value) -> Map<String, Value> {
    let mut out: Map<String, Value> = m
        .iter()
        .map(|(k, v)| (k.clone(), if k == key { Value::Null } else { v.clone() }))
        .collect();
    out.insert(key.to_owned(), value);
    out
}

fn build(
    proto: &'static str,
    raw: &Map<String, Value>,
    node: &Map<String, Value>,
    user: &Map<String, Value>,
    selected: &Value,
    name: String,
    doc: Doc<'_>,
) -> Result<Profile, SkipReason> {
    let invalid = |detail: &str| SkipReason::Invalid {
        scheme: proto.to_owned(),
        detail: detail.to_owned(),
    };
    let server: Host = text(node, &["address"])
        .and_then(|h| parse_host(h.trim()))
        .ok_or_else(|| invalid("invalid server address"))?;
    let stream = sub(raw, "streamSettings");
    let mut notes = Vec::new();
    let mut extra = Map::new();
    let password = || text_or_number(node, &["password"]).ok_or(SkipReason::MissingCredential);
    let mut hop_first_port = None;
    let kind = match proto {
        "vless" => Kind::Vless {
            uuid: text_or_number(user, &["id", "uuid"]).ok_or(SkipReason::MissingCredential)?,
            flow: text(user, &["flow"]).map(str::to_owned),
            packet_encoding: None,
            encryption: text(user, &["encryption"])
                .filter(|e| !e.eq_ignore_ascii_case("none"))
                .map(str::to_owned),
        },
        "vmess" => {
            let alter_id = user
                .get("alterId")
                .or_else(|| user.get("alter_id"))
                .and_then(number)
                .unwrap_or(0.0);
            if alter_id != 0.0 {
                notes.push(Note::AlterIdNormalized(
                    alter_id.clamp(0.0, f64::from(u32::MAX)) as u32,
                ));
            }
            Kind::Vmess {
                uuid: text_or_number(user, &["id", "uuid"]).ok_or(SkipReason::MissingCredential)?,
                security: text(user, &["security"]).unwrap_or("auto").to_owned(),
                global_padding: false,
                authenticated_length: false,
            }
        }
        "trojan" => Kind::Trojan {
            password: password()?,
        },
        "shadowsocks" => {
            let method =
                text(node, &["method", "cipher"]).ok_or_else(|| invalid("missing method"))?;
            let password = text_or_number(node, &["password"]).unwrap_or_default();
            if password.is_empty() && method != "none" {
                return Err(SkipReason::MissingCredential);
            }
            let uot = super::values::flag(node, "uot").then(|| {
                node.get("UoTVersion")
                    .and_then(port)
                    .and_then(|v| u8::try_from(v).ok())
                    .unwrap_or(2)
            });
            Kind::Shadowsocks {
                method: method.to_owned(),
                password,
                plugin: None,
                shadowtls: None,
                uot,
            }
        }
        "hysteria2" => {
            let (kind, first) = hysteria2(raw, node, stream, &mut extra, &mut notes)?;
            hop_first_port = first;
            kind
        }
        "naive" => Kind::Naive {
            username: text_or_number(node, &["username", "user"]).unwrap_or_default(),
            password: text_or_number(node, &["password"]).unwrap_or_default(),
            quic: false,
            extra_headers: Vec::new(),
            insecure_concurrency: None,
        },
        "anytls" => Kind::Anytls {
            password: password()?,
            idle_check_s: None,
            idle_timeout_s: None,
            min_idle: None,
        },
        "tuic" => Kind::Tuic {
            uuid: text_or_number(node, &["uuid", "id"]).ok_or(SkipReason::MissingCredential)?,
            password: password()?,
            congestion: text(node, &["congestion_control", "congestionControl"]).map(str::to_owned),
            udp_relay_mode: text(node, &["udp_relay_mode", "udpRelayMode"]).map(str::to_owned),
            zero_rtt: false,
            heartbeat_s: None,
        },
        "shadowtls" => return Err(SkipReason::ShadowTlsNeedsInner),
        "socks" | "http" => xray_proxy::proxy_kind(proto, user),
        _ => return Err(SkipReason::UnknownScheme(proto.to_owned())),
    };
    let port = node
        .get("port")
        .and_then(port)
        .or(hop_first_port)
        .ok_or_else(|| invalid("missing or invalid port"))?;
    let tls = xray_stream::tls(stream).map_err(invalid)?;
    notes.extend(Note::for_tls(tls.as_ref()));
    let typed = xray_stream::transport(stream);
    let native_xray = match proto {
        "vless" | "vmess" | "trojan" | "shadowsocks" => {
            native_graph(selected, doc, typed.is_ok(), tls.as_ref(), &mut notes)?
        }
        _ => None,
    };
    let transport = match typed {
        // mKCP and other streams the model lacks travel inside the graph.
        Err(SkipReason::UnsupportedTransport(_)) if native_xray.is_some() => None,
        other => other?,
    };
    if matches!(kind, Kind::Socks { .. } | Kind::Http { .. }) {
        unchained(proto, selected)?;
        if let Some(t) = &transport {
            return Err(SkipReason::UnsupportedTransport(transport_name(t).into()));
        }
        // sing-box has no SOCKS over TLS (Clash skips it the same way).
        if proto == "socks" && tls.is_some() {
            return Err(invalid("SOCKS over TLS is not supported"));
        }
        if tls.is_none() {
            notes.push(Note::Unencrypted);
        }
        if node.contains_key("headers") {
            notes.push(Note::UnsupportedField("settings.headers".into()));
        }
    }
    // Xray enforces its own pin; anything that runs on sing-box 1.14 cannot (profiles spec P-03).
    if native_xray.is_none() && tls.as_ref().is_some_and(|t| t.cert_pin_sha256.is_some()) {
        notes.push(Note::CertPinNotEnforced);
    }
    Ok(Profile {
        name,
        description: None,
        server,
        port,
        kind,
        tls,
        transport,
        mux: None,
        dial: DialPrefs::default(),
        native_xray,
        singbox_extra: extra,
        source: Source::Json,
        notes,
    })
}

/// The provider graph to keep for this outbound, or `None` when the typed profile carries it
/// all: a lone outbound with nothing Xray-only (both engines run it), or a stream Xray 26
/// removed (HTTP/2, QUIC: the graph could never start, sing-box runs the typed key). `selected`
/// is the outbound narrowed to this node and user (walking it stays linear in many users);
/// `typed`: the model can express the stream's transport.
fn native_graph(
    selected: &Value,
    doc: Doc<'_>,
    typed: bool,
    tls: Option<&Tls>,
    notes: &mut Vec<Note>,
) -> Result<Option<NativeXray>, SkipReason> {
    let rejected = |e: NativeError| SkipReason::NativeGraphRejected(e.to_string());
    let left_over = || selected.as_object().map(untyped).unwrap_or_default();
    if xray_native::removed_network(selected).is_some() {
        // Without its chain the typed key would quietly dial the server directly.
        if xray_native::dials_through(selected) {
            return Err(rejected(NativeError::RemovedTransport));
        }
        if typed {
            notes.push(Note::Other(Note::XRAY_TRANSPORT_REMOVED.into()));
            notes.extend(left_over().into_iter().map(Note::UnsupportedField));
        }
        return Ok(None);
    }
    let graph = xray_native::preserve(selected, doc.value, doc.entry.cloned()).map_err(rejected)?;
    let lone = graph.outbounds.len() == 1
        && graph.entry.outbound_tag.as_deref() == Some(graph.selected_tag.as_str())
        && graph
            .routing
            .as_ref()
            .is_none_or(|r| r.rules.is_empty() && r.balancers.is_empty());
    // With the CA check off only Xray verifies the pin (sing-box refuses such a key), so the
    // graph that already runs on Xray stays.
    let pinned_insecure = tls.is_some_and(|t| t.insecure && t.cert_pin_sha256.is_some());
    let plain = typed && lone && !pinned_insecure && left_over().is_empty();
    Ok((!plain).then_some(graph))
}
