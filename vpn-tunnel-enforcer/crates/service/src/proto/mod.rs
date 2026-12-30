//! The pipe protocol between the app and the service (the app uses this module too).
//!
//! Framing: a 4-byte little-endian length, then that many bytes of JSON ([`frame`]). The client
//! sends [`ClientFrame`]s (a request with an id), the service answers each with a
//! [`ServerFrame::Reply`] or [`ServerFrame::Failed`] carrying the same id and pushes
//! [`ServerFrame::Event`]s to the controlling client at any time.
//!
//! Versions: the first request is [`Request::Hello`]; both sides then speak
//! `min(client, service)`, accepted while the two differ by at most one ([`negotiate`]).
//! Evolution rule: a version may only add requests, replies, events and optional fields
//! (`#[serde(default)]`); the newer side never sends what the negotiated version lacks. Structs
//! refuse unknown fields, so a field the service does not know is an error, never ignored; the
//! status the app reads is the one exception (`StatusWire`), and the steps ride in it only for a
//! client that asked (`Request::Steps`, no new protocol number).
//!
//! The client is untrusted: requests carry typed inputs only — no file path, command line or
//! engine JSON (the service builds every engine config itself, see `crate::validate`).
use serde::{Deserialize, Serialize};
use vpnte_base::Msg;
use vpnte_base::error::ErrorKind;
use vpnte_base::types::{AdaptiveMode, ClientDevice, EnginePref, KillSwitchLevel, ProxyKind};
use vpnte_engine::routing::dns::DnsAddr;
use vpnte_engine::routing::domain::DomainRule;
use vpnte_engine::routing::rulesets::handover::RuleSetFiles;
use vpnte_profiles::model::Profile;
use vpnte_tunnel::api::{MAX_HINT_ADDRS, MAX_HINT_NAMES, NameHint, Origin, ServerFacts};
use vpnte_winnet::wfp::ProtectionSettings;

mod back;
pub mod frame;
mod wire;

#[cfg(test)]
mod tests;

pub use wire::{
    EngineRunWire, ExitWire, KillSwitchStateWire, ProtectionWire, RULE_SETS_PROTOCOL,
    RUN_FACTS_PROTOCOL, RuleSetSource, RuleSetsWire, SessionWire, StartReceiptWire, StatusKindWire,
    StatusWire, StopReceiptWire, SwitchFailureWire, SwitchReceiptWire, TunnelEventWire,
};
pub use wire::{ServiceUpdateWire, UpdateAsk, UpdatePhase};

/// The protocol version this build speaks. 2 (p-svc-recheck): `StatusWire::self_test`, the
/// service's leak self-test. 3 (p-smart-lists): `RoutingInputs::rule_sets` (`Request::speak`
/// strips it for a version-2 service). 4 (p-app-split): `RoutingInputs::only_listed` (stripped
/// for a version-3 service, which then routes every app). 5 (p-wire5): a server's one-request
/// facts `ServerUpstream::fresh` / `hints` and the run's `StatusWire::listed_only` /
/// `proven_exit`, each stripped for a version-4 peer, which then works as before (the app's own
/// fallbacks). A peer two versions apart is refused (`negotiate`).
pub const PROTOCOL: u32 = 5;

/// The first protocol whose service routes by the apps page's scope
/// (`RoutingInputs::only_listed`): an older one runs every app through the tunnel.
pub const SCOPE_PROTOCOL: u32 = 4;

/// The first protocol whose service takes a server's one-request facts
/// (`ServerUpstream::fresh` / `hints`, speed3 H2); `Request::speak` strips them below it.
pub const HINTS_PROTOCOL: u32 = 5;

/// The version both sides speak, or `None` when they are more than one version apart.
pub fn negotiate(client: u32, service: u32) -> Option<u32> {
    (client.abs_diff(service) <= 1 && client.min(service) >= 1).then(|| client.min(service))
}

/// One request of the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientFrame {
    /// Chosen by the client; echoed in the answer.
    pub id: u64,
    pub request: Request,
}

/// What the client asks for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum Request {
    /// First request on a connection: versions; makes the caller the controlling client.
    Hello(Hello),
    /// Starts a TUN session (`Conflict` while one runs).
    Start(Box<TunnelStart>),
    /// Ends the session.
    Stop(StopTunnel),
    /// Protected restart into `next` (old session kept until the new one runs).
    Restart(Box<TunnelStart>),
    /// Restart of the last start with the current inputs; `None` reply = nothing to restart.
    RestartWithLast { reason: String },
    /// Restart in another adaptive mode, optionally on another server.
    RestartAdaptive(Box<AdaptiveRestart>),
    /// Upstream switch in place; `None` reply = not possible in place (use `Restart`).
    Switch(Box<TunnelStart>),
    /// Replaces the routing inputs a crash restart or `RestartWithLast` reads.
    Inputs(Box<RoutingInputs>),
    /// Current tunnel and protection state.
    Status,
    /// Applies the kill-switch settings (level, toggles, app / IP exceptions).
    KillSwitch(Box<ProtectionSettings>),
    /// Removes protection leftovers (refused while a session runs).
    Cleanup,
    /// After Hello: automatic maintenance only, never turn off protection.
    /// Older services can refuse it; the client must not retry with `Cleanup`.
    RepairIdleFilters { expected: KillSwitchLevel },
    /// After Hello only. Inspect fixed machine locations; no paths, no writes.
    LegacyInventory,
    /// The caller's Windows user no longer uses the service (per-user uninstall); the last one
    /// leaving removes the service.
    ForgetMe,
    /// The service's own update (p-svc-update): its state, or take a release before its
    /// installer runs. A first frame like `ForgetMe`; an older service answers `badRequest`.
    Update(UpdateAsk),
    /// The service's own log as the caller's Windows user may read it (p-logs): the service-wide
    /// lines and those of his own sessions. A first frame like `Update` (or after `Hello`); an
    /// older service answers `badRequest`.
    ServiceLog,
    /// One engine log of the caller's own Tunnel session (p-owner-logs O-4: the folder is
    /// SYSTEM and Administrators only). A first frame like `ServiceLog`; an older service
    /// answers `badRequest`.
    EngineLog(EngineLog),
    /// After `Hello`: this client reads the operation steps in the status from now on
    /// (`StatusWire::steps`, p-connect-live), answered `Done`. Without the protocol number: an
    /// app before it refuses the field at protocol 5 too, and an older service answers
    /// `badRequest` (the app then shows no steps).
    Steps,
    /// Opt in to the proof of the active domain rules, independently of Steps.
    /// No identifiers, rule text or observations are sent by the client.
    RuleProof,
}

/// The engine logs a client may ask for: the service's own names, never a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineLog {
    SingBox,
    XrayA,
    XrayB,
}

impl EngineLog {
    /// The file stem the engines write (`sing-box.log`, `xray-a.log`, `xray-b.log`).
    pub fn stem(self) -> &'static str {
        match self {
            EngineLog::SingBox => "sing-box",
            EngineLog::XrayA => "xray-a",
            EngineLog::XrayB => "xray-b",
        }
    }
}

/// Versions of the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hello {
    /// Highest protocol version the client speaks.
    pub protocol: u32,
    /// The app's version, for the service log.
    pub app_version: String,
}

/// Where the session's traffic goes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Upstream {
    /// A proxy another program runs on this machine (loopback address only).
    LocalProxy {
        addr: std::net::SocketAddr,
        kind: ProxyKind,
    },
    /// A server of the user's list, as the typed profile model.
    Server(Box<ServerUpstream>),
}

/// A server profile and how to run it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerUpstream {
    /// The app's id of the server (history, failover); opaque to the service.
    pub id: String,
    pub profile: Profile,
    #[serde(default)]
    pub device: Option<ClientDevice>,
    /// The server's own engine choice.
    #[serde(default)]
    pub engine: EnginePref,
    /// Protocol 5 (speed3 H2): what the app knows about this server for this one request
    /// (`vpnte_tunnel::api::ServerFacts`); an older service never receives them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<NameHint>,
}

impl ServerUpstream {
    /// The facts this request carries, bounded ([`MAX_HINT_NAMES`], [`MAX_HINT_ADDRS`], a DNS
    /// name's length): `None` refuses the request.
    pub fn facts(&self) -> Option<ServerFacts> {
        let bounded = self.hints.len() <= MAX_HINT_NAMES
            && self
                .hints
                .iter()
                .all(|h| (1..=253).contains(&h.name.len()) && h.addrs.len() <= MAX_HINT_ADDRS);
        bounded.then(|| ServerFacts {
            fresh: self.fresh,
            hints: self.hints.clone(),
        })
    }

    /// The request as a service before [`HINTS_PROTOCOL`] reads it, and as the service keeps it
    /// (its resume memory): without the one-request facts.
    pub fn without_facts(&mut self) {
        self.fresh = false;
        self.hints.clear();
    }
}

/// Everything one start needs, typed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelStart {
    pub upstream: Upstream,
    pub routing: RoutingInputs,
    /// Kill-switch settings applied before the start (the level guards the session).
    pub protection: ProtectionSettings,
    #[serde(default)]
    pub adaptive: AdaptiveMode,
    /// The user's engine preference (`Auto`: the server's own choice).
    #[serde(default)]
    pub engine: EnginePref,
    pub origin: Origin,
}

/// The routing inputs of the user's stores (no file paths: Smart RU's lists travel as bytes;
/// split-tunnel entries are already-resolved `process_path_regex` values).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RoutingInputs {
    pub smart_ru: bool,
    pub smart_ru_maps_direct: bool,
    pub domain_rules: Vec<DomainRule>,
    pub split_direct: Vec<String>,
    pub split_vpn: Vec<String>,
    pub dns: Option<DnsAddr>,
    pub public_wifi: bool,
    pub stealth: bool,
    pub auto_restart_on_crash: bool,
    /// Protocol 3: the app's active Smart RU rule sets (a fresher managed copy, or its bundled
    /// files). The service checks them again before use and otherwise keeps its own pinned
    /// ones; `None` = use those.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_sets: Option<RuleSetFiles>,
    /// Protocol 4: «VPN только для выбранных приложений». `Some(own)` = only the split's VPN apps
    /// and `own` (the app's exe as `process_path_regex` values) take the tunnel; `None` = every
    /// app. Checked like the split lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_listed: Option<Vec<String>>,
}

impl Request {
    /// This request as a service of version `protocol` reads it: an older one refuses a newer
    /// field as unknown, so it is left out there. Version 2 keeps its pinned Smart RU files;
    /// version 3 routes every app (the apps page says so).
    pub fn speak(mut self, protocol: u32) -> Self {
        if protocol < HINTS_PROTOCOL
            && let Some(server) = self.server_mut()
        {
            server.without_facts();
        }
        if let Some(routing) = self.routing_mut() {
            if protocol < 3 {
                routing.rule_sets = None;
            }
            if protocol < SCOPE_PROTOCOL {
                routing.only_listed = None;
            }
        }
        self
    }

    /// The server upstream this request carries.
    fn server_mut(&mut self) -> Option<&mut ServerUpstream> {
        match self {
            Request::Start(s) | Request::Restart(s) | Request::Switch(s) => match &mut s.upstream {
                Upstream::Server(server) => Some(server),
                Upstream::LocalProxy { .. } => None,
            },
            Request::RestartAdaptive(a) => a.server.as_mut(),
            _ => None,
        }
    }

    /// The routing inputs this request carries.
    fn routing_mut(&mut self) -> Option<&mut RoutingInputs> {
        match self {
            Request::Start(s) | Request::Restart(s) | Request::Switch(s) => Some(&mut s.routing),
            Request::Inputs(r) => Some(r),
            _ => None,
        }
    }
}

/// How a stop ends the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct StopTunnel {
    /// Keep the kill switch blocking after the engines stopped.
    pub preserve_protection: bool,
    /// Keep the start for a later `RestartWithLast`.
    pub preserve_last: bool,
}

/// A restart in another adaptive mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdaptiveRestart {
    pub mode: AdaptiveMode,
    pub reason: String,
    /// Another server; `None` = the running one.
    #[serde(default)]
    pub server: Option<ServerUpstream>,
}

/// What the service sends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ServerFrame {
    /// The answer to request `id`.
    Reply { id: u64, reply: Box<Reply> },
    /// Request `id` failed.
    Failed { id: u64, error: WireError },
    /// A pushed event (controlling client only).
    Event { event: Box<Event> },
}

/// Successful answers, one shape per request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum Reply {
    /// To `Hello`: the negotiated version and the service's own version.
    Welcome {
        protocol: u32,
        service_version: String,
    },
    /// To `Start`, `Restart`, `RestartWithLast` (`None`: idle), `RestartAdaptive`.
    Started(Option<StartReceiptWire>),
    /// To `Stop`.
    Stopped(StopReceiptWire),
    /// To `Switch` (`None`: not possible in place).
    Switched(Option<SwitchReceiptWire>),
    /// To `Status`.
    Status(Box<StatusReply>),
    /// To `Inputs`, `KillSwitch`, `ForgetMe` (`removing`: this was the last user).
    Done { removing: bool },
    /// To `Cleanup`: protection objects removed.
    Cleaned {
        filters: usize,
        sublayer: bool,
        provider: bool,
    },
    /// Only a completed read returns a bit. Unknown ownership is a failed request.
    LegacyInventory { leftovers: bool },
    /// To `Update`: the service's version and update state.
    Update(ServiceUpdateWire),
    /// To `ServiceLog`: the caller's lines of the service log.
    ServiceLog(ServiceLogWire),
    /// To `EngineLog`: the engine's lines of the caller's session (none of another user's).
    EngineLog(ServiceLogWire),
}

impl Reply {
    /// The reply as a client of `protocol` reads it: a status loses what an older version does
    /// not know (`StatusWire::speak`).
    pub fn speak(self, protocol: u32) -> Self {
        match self {
            Reply::Status(mut status) => {
                status.tunnel = status.tunnel.speak(protocol);
                Reply::Status(status)
            }
            other => other,
        }
    }

    /// The reply for a client that did not ask for the steps (`Request::Steps`).
    pub fn without_steps(self) -> Self {
        match self {
            Reply::Status(mut status) => {
                status.tunnel = status.tunnel.without_steps();
                Reply::Status(status)
            }
            other => other,
        }
    }
}

/// The tunnel and the kill switch right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusReply {
    pub tunnel: StatusWire,
    #[serde(default)]
    pub last_exit: Option<ExitWire>,
    #[serde(default)]
    pub recent_fault: Option<vpnte_base::types::OutboundFault>,
    pub protection: ProtectionWire,
    /// The session the service kept running for this user after his app's connection dropped
    /// without a stop (owner question 23); `None` for anyone else and while nothing runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<KeptSession>,
}

/// A running session as its own user's app takes it over at its next start.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeptSession {
    /// The run as a start receipt: the current native generation, pid, start time, engine.
    pub receipt: StartReceiptWire,
    /// The server list id of the upstream (`None`: a local proxy).
    #[serde(default)]
    pub server_id: Option<String>,
    /// The local proxy upstream (`None`: a server).
    #[serde(default)]
    pub local_proxy: Option<std::net::SocketAddr>,
}

/// Pushed to the controlling client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum Event {
    /// The runtime's status changed (sent before the matching `Tunnel(Status(..))`).
    Status(Box<StatusWire>),
    /// A runtime event, in order.
    Tunnel(TunnelEventWire),
    /// A kill-switch notice (traffic blocked, exception skipped, protection unverified).
    Notice(vpnte_base::types::Notice),
}

/// The message of a [`ErrorCode::Version`] refusal.
const VERSION_KEY: &str = "service.pipe.version";
/// The arg of that message naming the service's protocol ([`WireError::version`]).
const PROTOCOL_ARG: &str = "protocol";

/// Why a request failed: the user-facing message plus a machine code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireError {
    pub code: ErrorCode,
    pub kind: ErrorKind,
    pub msg: Msg,
    #[serde(default)]
    pub warnings: Vec<Msg>,
}

/// Failures the client handles differently from a plain error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    /// Another client controls the service.
    Busy,
    /// The versions are more than one apart.
    Version,
    /// The first request was not `Hello`.
    HelloFirst,
    /// A request this version does not know, or one that does not decode.
    BadRequest,
    /// A typed input the service refuses (path, raw JSON, size, value).
    Refused,
    /// The operation itself failed (`kind` / `msg` say why).
    Failed,
}

impl WireError {
    /// An error with `code`, `kind` and the message key `key`.
    pub fn new(code: ErrorCode, kind: ErrorKind, key: &'static str) -> Self {
        Self {
            code,
            kind,
            msg: Msg::new(key),
            warnings: Vec::new(),
        }
    }

    /// The Hello refusal of a service that speaks `protocol` (more than one version apart). The
    /// number rides in the message's args (p-fix-review8): every client reads those without
    /// complaint (structs refuse unknown fields, a message's args are free), so an older app
    /// learns that it is the old side and says «Обновите приложение» instead of offering to
    /// reinstall its own older service.
    pub fn version(protocol: u32) -> Self {
        let mut refusal = Self::new(ErrorCode::Version, ErrorKind::Validation, VERSION_KEY);
        refusal.msg = refusal.msg.arg(PROTOCOL_ARG, protocol);
        refusal
    }

    /// The protocol a [`ErrorCode::Version`] refusal names (`None`: another error, or a service
    /// before p-fix-review8, which names none).
    pub fn service_protocol(&self) -> Option<u32> {
        if self.code != ErrorCode::Version {
            return None;
        }
        let (_, value) = self
            .msg
            .args
            .iter()
            .find(|(name, _)| name == PROTOCOL_ARG)?;
        value.parse().ok()
    }

    /// The operation failed with `err`.
    pub fn failed(err: &vpnte_base::AppError) -> Self {
        Self {
            code: ErrorCode::Failed,
            kind: err.kind,
            msg: err.user_msg(),
            warnings: Vec::new(),
        }
    }
}

/// The service log as one Windows user may read it (p-logs): redacted app-log JSON lines,
/// oldest first, without the user tag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceLogWire {
    pub lines: Vec<ServiceLogLine>,
    /// Older lines were left out.
    pub truncated: bool,
}

/// One line of the service log and its byte offset in the file (the viewer's row key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceLogLine {
    pub offset: u64,
    pub text: String,
}
