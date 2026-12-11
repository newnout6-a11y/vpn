//! The steps of an operation as they happen (p-connect-live, owner 15.11.2026: «каждое действие
//! сделать полностью прозрачным»): what a connect, a server switch or a crash recovery really
//! does, when each step began, how long it took and how it ended. The status carries the last
//! operation's steps until the next operation begins.
//!
//! Wire rule: these types cross the helper service's pipe inside the status. They tolerate
//! fields and values they do not know (no `deny_unknown_fields`, `#[serde(other)]` on every enum),
//! so a newer service never breaks this app's decoding of a step.
use serde::{Deserialize, Serialize};
use vpnte_base::Msg;
use vpnte_base::types::UnixMs;

/// One operation and its steps, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpSteps {
    pub kind: OpKind,
    /// Counts the operations of one runtime: a new number is a new operation.
    pub seq: u64,
    pub started_at: UnixMs,
    #[serde(default)]
    pub steps: Vec<Step>,
    /// `None` while the operation runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<OpEnd>,
}

/// What the operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OpKind {
    /// A start: the user's connect, a protected restart, a restart with new settings.
    Connect,
    /// A server switch behind the running tunnel.
    Switch,
    /// A crash recovery: the wait before the restart, then the restart's own steps.
    Recovery,
    /// A kind this build does not know (a newer service).
    #[serde(other)]
    Other,
}

/// How the operation ended and how long it took in all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpEnd {
    pub outcome: OpOutcome,
    pub ms: u64,
    /// A failure no step owns (a refusal before the first step): why, in the user's words; on a
    /// done operation, what it left behind (a switch's old slot still running).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Msg>,
}

/// The end of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OpOutcome {
    Ok,
    Failed,
    Cancelled,
    /// An outcome this build does not know (a newer service): shown without a verdict.
    #[serde(other)]
    Other,
}

/// One step of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub kind: StepKind,
    pub state: StepState,
    /// Wall clock, so another process (the app) can tick a running step.
    pub started_at: UnixMs,
    /// How long it took (monotonic), once it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    /// A waiting step: when the wait ends (wall clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<UnixMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<StepNote>,
    /// A failed step: why, in the user's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Msg>,
}

/// What a step does; only steps the runtime really takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StepKind {
    /// The server's address: known ahead (the app's hints, this process's memory) or looked up.
    Address,
    /// An Xray slot runs and accepts connections (note: the slot).
    Xray,
    /// The exit proof waits for the server name's handshake slot (the RU handshake budget).
    HandshakeSlot,
    /// The routing inputs are not in yet when the config needs them (the helper service checks
    /// a handed-over Smart RU set); a step only when it holds the start up.
    Routing,
    /// sing-box runs and its API answers.
    SingBox,
    /// Tunnel mode: the TUN is up and passes packets.
    Tun,
    /// Proxy mode: the session's local proxy inbound takes connections.
    Inbound,
    /// Traffic went through the server (the exit proof).
    Proof,
    /// A switch: the candidate server answers through its own slot before it takes traffic.
    Candidate,
    /// A switch: the tunnel's traffic moves to the candidate.
    HandOver,
    /// A failed switch: the traffic goes back to the server that ran before.
    Restore,
    /// A crash recovery waits before its restart.
    Backoff,
    /// A crash recovery waits until the crashed run's TUN adapter is gone.
    TunGone,
    /// Proxy mode: the system proxy points at the session (the app's own step).
    SystemProxy,
    /// A kind this build does not know (a newer service).
    #[serde(other)]
    Other,
}

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StepState {
    Running,
    /// Waits for a moment (`Step::until`).
    Waiting,
    Done,
    Failed,
    /// Cut short: the operation was cancelled or ended otherwise while it ran.
    Stopped,
    /// A state this build does not know (a newer service): shown as cut short, no claim.
    #[serde(other)]
    Other,
}

/// What a step found, where it matters to the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StepNote {
    /// The address was known ahead: no lookup.
    Ahead,
    /// The address was looked up.
    LookedUp,
    /// The lookup found nothing: the engine looks the name up itself (sing-box over DoH).
    EngineLookup,
    SlotA,
    SlotB,
    /// Proven by an echo request through the server.
    Echo,
    /// Proven by the session's own traffic coming back through the server.
    Traffic,
    /// A note this build does not know (a newer service).
    #[serde(other)]
    Other,
}

impl OpSteps {
    /// The step that is running or waiting now.
    pub fn current(&self) -> Option<&Step> {
        self.steps.iter().rev().find(|s| s.state.is_open())
    }
}

impl StepState {
    /// Running or waiting.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Running | Self::Waiting)
    }
}
