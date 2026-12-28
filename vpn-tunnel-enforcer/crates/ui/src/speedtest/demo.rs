//! A fake [`SpeedTestApi`] with realistic figures (documentation IPs, no network): used by
//! `demo_tools` and the page tests. A run walks through the phases with live figures (latency
//! samples, a climbing rate, more streams, bytes, time), then saves a result over the state's
//! path (no session: a direct run).
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};

use super::SpeedTestApi;
use super::model::{
    Egress, LiveLatency, LiveTransfer, SpeedPath, SpeedPhase, SpeedProgress, SpeedResult,
    SpeedTestState,
};

const HOUR: UnixMs = 3_600_000;
const FRAME_DELAY: Duration = Duration::from_millis(160);

/// How the next demo run ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DemoOutcome {
    /// A normal result through the tunnel.
    #[default]
    Normal,
    /// A result whose exit IP differs from the app's.
    Mismatch,
    /// A network failure during the download.
    Fail,
}

/// The fake backend of the Speed test page.
pub struct DemoSpeedTest {
    state: watch::Sender<SpeedTestState>,
    outcome: DemoOutcome,
    next_id: Cell<u32>,
}

impl DemoSpeedTest {
    /// A session on `path` (Netherlands · Amsterdam unless direct), with five saved results.
    pub fn new(path: SpeedPath) -> Self {
        let now = now_ms();
        let row = |id: &str, ago: UnixMs, down: f64, up: f64, ms: u32, profile: &str| SpeedResult {
            id: id.to_owned(),
            timestamp: now - ago,
            download_mbps: down,
            upload_mbps: Some(up),
            latency_ms: ms,
            jitter_ms: Some(ms / 20 + 1),
            latency_samples: Some(10),
            server_name: "Cloudflare".to_owned(),
            upload_server: Some("Cloudflare".to_owned()),
            profile_used: Some(profile.to_owned()),
            path: SpeedPath::Tunnel,
            download_streams: Some(8),
            upload_streams: Some(4),
            download_estimate: false,
            upload_estimate: false,
            data_bytes: Some(((down + up) * 1.4e6) as u64),
            connections: Some(1),
            egress: Egress::Match,
            plain_http: false,
        };
        let mut history = vec![
            row(
                "st-5",
                25 * 60_000,
                87.4,
                41.2,
                38,
                "Netherlands · Amsterdam",
            ),
            row("st-4", 3 * HOUR, 92.13, 44.8, 31, "Germany · Frankfurt"),
            row("st-3", 26 * HOUR, 54.6, 22.3, 54, "Finland · Helsinki"),
            row("st-2", 50 * HOUR, 12.8, 6.1, 142, "USA · New York"),
            row("st-1", 98 * HOUR, 76.0, 35.5, 47, "Poland · Warsaw"),
        ];
        history[2].egress = Egress::Changed {
            seen: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))),
        };
        history[3].server_name = "OVH".to_owned();
        history[3].plain_http = true;
        history[1].download_estimate = true;
        history[4].path = SpeedPath::Direct;
        history[4].profile_used = None;
        history[4].egress = Egress::NotChecked;
        Self::with_state(SpeedTestState {
            path,
            profile: path.ours().then(|| "Netherlands · Amsterdam".to_owned()),
            hold: None,
            history,
            history_error: None,
        })
    }

    /// Exactly this state.
    pub fn with_state(state: SpeedTestState) -> Self {
        Self {
            state: watch::Sender::new(state),
            outcome: DemoOutcome::Normal,
            next_id: Cell::new(6),
        }
    }

    /// The page's state says why no run starts now (a held VPN, a closed kill switch).
    #[must_use]
    pub fn with_hold(self, hold: Msg) -> Self {
        self.state.send_modify(|state| state.hold = Some(hold));
        self
    }

    /// How the following runs end.
    #[must_use]
    pub fn with_outcome(mut self, outcome: DemoOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Sends `frame` and waits one step (or the cancellation).
    async fn report(
        progress: &watch::Sender<SpeedProgress>,
        cancel: &CancellationToken,
        frame: SpeedProgress,
    ) -> AppResult<()> {
        progress.send_replace(frame);
        tokio::select! {
            () = cancel.cancelled() => Err(AppError::cancelled()),
            () = tokio::time::sleep(FRAME_DELAY) => Ok(()),
        }
    }
}

/// A transfer frame `i` of 10: the rate climbs and settles, streams join, bytes add up.
fn transfer(
    base: &SpeedProgress,
    phase: SpeedPhase,
    server: &str,
    peak: f64,
    i: u32,
) -> SpeedProgress {
    let t = f64::from(i + 1) / 10.0;
    let mbps = peak * (1.0 - (-4.0 * t).exp());
    let (from, span) = if phase == SpeedPhase::Download {
        (5.0, 45.0)
    } else {
        (50.0, 50.0)
    };
    SpeedProgress {
        percent: (from + span * t).round() as u8,
        phase,
        server: Some(server.to_owned()),
        live: Some(LiveTransfer {
            mbps,
            bytes: (peak * 1e6 / 8.0 * 8.0 * t * t) as u64,
            streams: if i < 3 { 4 } else { 8 },
            elapsed_ms: (i + 1) * 800,
        }),
        ..base.clone()
    }
}

#[async_trait::async_trait(?Send)]
impl SpeedTestApi for DemoSpeedTest {
    fn state(&self) -> watch::Receiver<SpeedTestState> {
        self.state.subscribe()
    }

    async fn run(
        &self,
        progress: watch::Sender<SpeedProgress>,
        cancel: CancellationToken,
    ) -> AppResult<SpeedResult> {
        let (path, profile) = {
            let state = self.state.borrow();
            (state.path, state.profile.clone())
        };
        let mut frame = SpeedProgress {
            path,
            server: Some("speed.cloudflare.com".to_owned()),
            ..SpeedProgress::default()
        };
        Self::report(&progress, &cancel, frame.clone()).await?;
        let mut samples = Vec::new();
        for ms in [41, 38, 44, 39, 40] {
            samples.push(ms);
            let mut sorted = samples.clone();
            sorted.sort_unstable();
            frame.latency = Some(LiveLatency {
                ms: sorted[sorted.len() / 2],
                jitter_ms: (samples.len() > 1).then_some(3),
                samples: samples.len() as u8,
            });
            Self::report(&progress, &cancel, frame.clone()).await?;
        }
        let down = f64::from(fastrand::u32(6000..12_000)) / 100.0;
        for i in 0..10 {
            let next = transfer(&frame, SpeedPhase::Download, "Cloudflare", down, i);
            Self::report(&progress, &cancel, next).await?;
            if self.outcome == DemoOutcome::Fail && i == 5 {
                return Err(AppError::new(ErrorKind::Network));
            }
        }
        frame.download_mbps = Some(down);
        let up = f64::from(fastrand::u32(2500..6000)) / 100.0;
        for i in 0..10 {
            let next = transfer(&frame, SpeedPhase::Upload, "Cloudflare", up, i);
            Self::report(&progress, &cancel, next).await?;
        }
        frame.phase = SpeedPhase::Complete;
        frame.percent = 100;
        Self::report(&progress, &cancel, frame).await?;
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        let egress = match self.outcome {
            DemoOutcome::Mismatch => Egress::Changed {
                seen: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))),
            },
            _ => Egress::Match,
        };
        let result = SpeedResult {
            id: format!("st-{id}"),
            timestamp: now_ms(),
            download_mbps: (down * 100.0).round() / 100.0,
            upload_mbps: Some((up * 100.0).round() / 100.0),
            latency_ms: 40,
            jitter_ms: Some(3),
            latency_samples: Some(5),
            server_name: "Cloudflare".to_owned(),
            upload_server: Some("Cloudflare".to_owned()),
            profile_used: profile,
            path,
            download_streams: Some(8),
            upload_streams: Some(8),
            download_estimate: false,
            upload_estimate: false,
            data_bytes: Some(((down + up) * 1e6) as u64),
            connections: Some(if path.ours() { 3 } else { 1 }),
            egress: if path.ours() {
                egress
            } else {
                Egress::NotChecked
            },
            plain_http: false,
        };
        self.state.send_modify(|state| {
            state.history.insert(0, result.clone());
            state.history.truncate(50);
        });
        Ok(result)
    }
}

#[tokio::test(start_paused = true)]
async fn only_completed_runs_record_a_result_and_only_our_path_checks_egress() {
    for (path, outcome) in [
        (SpeedPath::Tunnel, DemoOutcome::Fail),
        (SpeedPath::Tunnel, DemoOutcome::Mismatch),
        (SpeedPath::Direct, DemoOutcome::Mismatch),
    ] {
        let demo = DemoSpeedTest::with_state(SpeedTestState {
            path,
            ..SpeedTestState::default()
        })
        .with_outcome(outcome);
        let state = demo.state();
        let (tx, progress) = watch::channel(SpeedProgress::default());
        let run = demo.run(tx, CancellationToken::new()).await;
        if outcome == DemoOutcome::Fail {
            assert_eq!(run.unwrap_err().kind, ErrorKind::Network);
            assert!(state.borrow().history.is_empty());
            assert_eq!(progress.borrow().phase, SpeedPhase::Download);
            continue;
        }
        let result = run.unwrap();
        assert_eq!(progress.borrow().phase, SpeedPhase::Complete);
        assert_eq!(state.borrow().history, std::slice::from_ref(&result));
        if path == SpeedPath::Tunnel {
            assert!(matches!(result.egress, Egress::Changed { .. }));
        } else {
            assert_eq!(result.egress, Egress::NotChecked);
        }
    }
}
