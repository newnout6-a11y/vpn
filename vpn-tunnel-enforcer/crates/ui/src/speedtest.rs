//! Speed test page («Тест скорости»): latency, download and upload through the session's path
//! (the tunnel, the app's proxy, or the line itself without a VPN), live figures while it runs
//! (rate, streams, bytes, time, the answering server), the result with its context and exit-IP
//! warning, and the saved history (ui-pages §3.13, monitoring §3.11).
//!
//! The page talks to the backend only through [`SpeedTestApi`], handed down as
//! `Rc<dyn SpeedTestApi>` in context; [`demo::DemoSpeedTest`] is the fake used by `demo_tools`
//! and the tests.
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::AppResult;

mod ctl;
pub mod demo;
mod format;
mod model;
mod page;

pub use format::{egress_look, fmt_mbps, format_date_time, phase_key};
pub use model::{
    Egress, LiveLatency, LiveTransfer, SpeedPath, SpeedPhase, SpeedProgress, SpeedResult,
    SpeedTestState,
};
pub use page::SpeedTestPage;

/// What the Speed test page needs from the backend (implemented by the app over the probes).
#[async_trait::async_trait(?Send)]
pub trait SpeedTestApi: 'static {
    /// The path of the next run and the saved history, pushed on every change.
    fn state(&self) -> watch::Receiver<SpeedTestState>;
    /// Runs one test over the session's path (no session: the line itself), reporting through
    /// `progress` (a channel of this run only, so a late event of an older run cannot reach the
    /// page). The backend saves the result to the history before returning; a session that
    /// changes mid-run is `ErrorKind::Conflict`; cancelling `cancel` drops every stream and ends
    /// the run with `ErrorKind::Cancelled`.
    async fn run(
        &self,
        progress: watch::Sender<SpeedProgress>,
        cancel: CancellationToken,
    ) -> AppResult<SpeedResult>;
}
