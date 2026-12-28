//! View-model of the Speed test page.
use std::net::IpAddr;

use vpnte_base::Msg;
use vpnte_base::types::UnixMs;

/// Pushed page state (one snapshot; the page mirrors it into a signal).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SpeedTestState {
    /// Which way the next run goes: the session now (no session = the line itself).
    pub path: SpeedPath,
    /// The VPN server of the session, when one runs.
    pub profile: Option<String>,
    /// Why no run starts now (the VPN is between states, or the kill switch keeps the internet
    /// closed): the Start button is off and this line says why.
    pub hold: Option<Msg>,
    /// Saved results in the backend's order (newest first, at most 50).
    pub history: Vec<SpeedResult>,
    /// The saved history could not be read: shown instead of "no tests yet" (U-06).
    pub history_error: Option<Msg>,
}

/// Which way a run's traffic goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SpeedPath {
    /// Bound to the tunnel (Tunnel mode).
    Tunnel,
    /// Through the app's local proxy to the VPN server (Proxy mode).
    Proxy,
    /// The line itself: no VPN session.
    #[default]
    Direct,
    /// No session of ours, and another VPN on this PC carried the traffic.
    OtherVpn,
}

impl SpeedPath {
    /// The run went through our VPN: its exit was compared with the session's.
    pub fn ours(self) -> bool {
        matches!(self, SpeedPath::Tunnel | SpeedPath::Proxy)
    }
}

/// One finished speed test.
#[derive(Debug, Clone, PartialEq)]
pub struct SpeedResult {
    pub id: String,
    pub timestamp: UnixMs,
    /// The steady rate of the download.
    pub download_mbps: f64,
    /// `None`: the upload could not be measured (the download and latency still count).
    pub upload_mbps: Option<f64>,
    /// Median round trip on a warm connection.
    pub latency_ms: u32,
    /// `None` with a single timed request (nothing to compare), and for old results.
    pub jitter_ms: Option<u32>,
    /// Timed requests behind the latency (`None` for old results).
    pub latency_samples: Option<u8>,
    /// The download server (Cloudflare, OVH, Tele2).
    pub server_name: String,
    /// The upload server; `None` when the upload failed or for old results.
    pub upload_server: Option<String>,
    /// The VPN server the test ran through (`None`: unknown, or a direct run).
    pub profile_used: Option<String>,
    pub path: SpeedPath,
    /// Parallel streams at the end of each round (`None` for old results).
    pub download_streams: Option<u8>,
    pub upload_streams: Option<u8>,
    /// The byte cap ended the round before its rate settled: a short estimate.
    pub download_estimate: bool,
    pub upload_estimate: bool,
    /// Bytes the run moved, failed attempts included (`None` for old results).
    pub data_bytes: Option<u64>,
    /// New connections the run opened (`None` for old results).
    pub connections: Option<u32>,
    /// The exit IP seen during the test compared with the tunnel's exit.
    pub egress: Egress,
    /// The download was measured over plain HTTP because no HTTPS server answered.
    pub plain_http: bool,
}

/// What the exit-IP check during the test showed (owner §10.5: a warning only, the figures
/// are kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Egress {
    /// The test left through the tunnel's exit.
    Match,
    /// The test saw another exit IP than the app reports.
    Changed { seen: Option<IpAddr> },
    /// The test left from the user's real address: it bypassed the tunnel.
    Direct { seen: IpAddr },
    /// The exit IP could not be checked.
    #[default]
    NotChecked,
}

/// Live progress of a run (sent by the backend through the run's own channel).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SpeedProgress {
    /// 0..=100: latency 0, download 5..50, upload 50..100, complete 100.
    pub percent: u8,
    pub phase: SpeedPhase,
    pub path: SpeedPath,
    /// The server answering the current phase (latency host, download or upload server).
    pub server: Option<String>,
    /// Latency so far: median, jitter and the number of timed requests.
    pub latency: Option<LiveLatency>,
    /// The running transfer (`None` outside the download and upload).
    pub live: Option<LiveTransfer>,
    /// The download figure once its round ended (shown while the upload runs).
    pub download_mbps: Option<f64>,
    /// The next connection to the VPN server waits for the app's pacing until then (counted
    /// down on the page).
    pub slot_at: Option<UnixMs>,
}

/// Latency figures while they are measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LiveLatency {
    pub ms: u32,
    /// `None` until a second request answered.
    pub jitter_ms: Option<u32>,
    pub samples: u8,
}

/// The transfer in flight.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LiveTransfer {
    /// Rate over the last second.
    pub mbps: f64,
    /// Bytes the round moved so far.
    pub bytes: u64,
    pub streams: u8,
    /// Since the round's first byte.
    pub elapsed_ms: u32,
}

/// Stage of a running test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SpeedPhase {
    #[default]
    Latency,
    Download,
    Upload,
    Complete,
}
