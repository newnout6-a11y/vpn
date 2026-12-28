//! Capture readiness and evidence that the selected upstream actually carried traffic.
use std::net::IpAddr;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_engine::clash_api::ClashEndpoint;
use vpnte_engine::singbox_config::Listeners;
use vpnte_engine::slot::{Slot, SlotEndpoint};
use vpnte_profiles::model::Profile;

use super::ms_since;
use crate::api::{EngineRun, Origin, StepKind, StepNote, VpnProfile};
use crate::runtime::actor::Actor;
use crate::runtime::capture::{self, PROBE_BOUND, Passing};
use crate::runtime::engines::{EchoFailure, echo_failure};
use crate::runtime::{slot_wait, steps};

impl Actor {
    /// Lab live-11 L11-1: sing-box passes a fresh TUN's packets only 0.6-1.0 s after its started
    /// line, so the capture is ready once a probe through it is answered (the proxy capture has
    /// no probe). `false`: no answer within the bound. The start goes on (the probe never fails
    /// a start) and its receipt says so calmly (review tunready-b2: seen, so not hidden in the log).
    pub(super) async fn passes(&self, op: &CancellationToken) -> AppResult<bool> {
        let capture = self.capture.clone();
        Ok(match capture::wait_passing(|| capture.probe(), op).await? {
            Passing::NoProbe => true,
            Passing::Answered(waited) => {
                tracing::info!(ms = waited.as_millis(), "tun passes packets");
                true
            }
            Passing::Silent => {
                let ms = PROBE_BOUND.as_millis();
                tracing::warn!(ms, "tun passed no probe in time: going on");
                false
            }
        })
    }

    /// Lab F-4 (p-live2): a native start is published only after traffic went through its
    /// server: an echo through the engine's probe inbound (`live-check-in`, always to the
    /// upstream whatever the user's rules say; loopback, so neither the TUN's routes nor the kill
    /// switch's filters stand in the way). A placeholder or a dead server fails the start here,
    /// it never reads as connected. Returns the exit it saw (`None`: answers without an address).
    pub(super) async fn prove_native(
        &self,
        server: &Profile,
        listeners: &Listeners,
        engine: EngineRun,
        op: &CancellationToken,
    ) -> AppResult<Option<IpAddr>> {
        let probe = listeners.probe.as_ref();
        let Some((port, creds)) = probe.and_then(|p| Some((p.port, p.creds.as_ref()?))) else {
            // The config of a direct start always has it: without it nothing proves the exit.
            return Err(AppError::internal(std::io::Error::other(
                "no probe inbound to prove the exit",
            )));
        };
        self.proving(engine);
        let step = Instant::now();
        let mark = steps::begin(&self.status, StepKind::Proof);
        let proof = self
            .deps
            .engines
            .egress_via(server, port, creds, None, op)
            .await;
        tracing::info!(ms = ms_since(step), ok = proof.is_ok(), "native exit proof");
        let proof = match proof {
            Ok(ip) => Ok(Some(ip)),
            // Answers came back through the server: the traffic is proven, only the address
            // is unknown (the start page's exit check reads it later).
            Err(e) if echo_failure(&e) == Some(EchoFailure::NoAddress) => Ok(None),
            Err(e) => Err(exit_unproven(e)),
        };
        steps::end(&self.status, mark, &proof, Some(StepNote::Echo));
        proof
    }

    /// The exit of the start in progress is being proven: its engine runs, the session is not
    /// published yet (the start page says «Проверяем выход…»).
    pub(super) fn proving(&self, engine: EngineRun) {
        self.publish(|s| s.engine = Some(engine));
    }

    /// The exit proof of slot A (`a`): traffic through its server before the session counts.
    async fn prove_slot_a(
        &self,
        profile: &VpnProfile,
        a: &SlotEndpoint,
        settle: Option<Duration>,
        origin: Origin,
        op: &CancellationToken,
    ) -> AppResult<std::net::IpAddr> {
        // Which start the echo's «handshake slot» wait belongs to (lab L10-2).
        tracing::info!(start = ?origin, "slot A exit proof begins");
        let step = Instant::now();
        let engines = &self.deps.engines;
        let wait = engines.handshake_wait(&profile.profile);
        // Converted inside: the proof step carries the reason the start reports.
        let echo = async {
            let echo = engines.egress_via(&profile.profile, a.port(), a.creds(), settle, op);
            echo.await.map_err(exit_unproven)
        };
        let ip = slot_wait::shown(self.status_sender(), wait, echo).await?;
        // Lab L12-4: a balancer that has not judged its members yet hands the echo any of them,
        // so the proven exit may be another member's than the session's later reads.
        let balanced = settle.is_some();
        let before_settle = settle.is_some_and(|at| step.elapsed() < at);
        tracing::info!(
            ms = ms_since(step),
            balanced,
            before_settle,
            "slot A exit proven"
        );
        Ok(ip)
    }

    /// Slot A's exit proof; `core` (a start whose programs reach the new core:
    /// [`super::proves_by_traffic`]) brings the new core's Clash API, and bytes back through slot A
    /// prove the exit as well. When the server name's handshake budget has no slot at once, the
    /// traffic gets [`OWN_TRAFFIC`] first and the echo waits for its slot only after it. `None`
    /// = proven by the traffic.
    pub(super) async fn prove_exit_a(
        &self,
        profile: &VpnProfile,
        a: &SlotEndpoint,
        settle: Option<Duration>,
        origin: Origin,
        core: Option<oneshot::Receiver<ClashEndpoint>>,
        op: &CancellationToken,
    ) -> AppResult<Option<IpAddr>> {
        let Some(core) = core else {
            return self
                .prove_slot_a(profile, a, settle, origin, op)
                .await
                .map(Some);
        };
        let step = Instant::now();
        // One proof step for the traffic and the echo, whichever proves it (`steps::proven`).
        let _ = steps::begin(&self.status, StepKind::Proof);
        let free = self.deps.engines.handshake_wait(&profile.profile).is_zero();
        let echo = async {
            if !free {
                tracing::info!(start = ?origin, "no handshake slot free now, the session's traffic proves it first");
                // A balanced graph's members carry traffic once its observatory judged them.
                let first = settle.unwrap_or_default() + OWN_TRAFFIC;
                tokio::select! {
                    () = op.cancelled() => return Err(AppError::cancelled()),
                    () = tokio::time::sleep(first) => {}
                }
            }
            self.prove_slot_a(profile, a, settle, origin, op).await
        };
        let traffic = async {
            match core.await {
                Ok(clash) => self.carried(&clash).await,
                // No core came up: the echo alone decides (the start fails anyway).
                Err(_) => std::future::pending().await,
            }
        };
        tokio::select! {
            ip = echo => ip.map(Some),
            () = traffic => {
                tracing::info!(ms = ms_since(step), "slot A proven by its traffic");
                steps::proven(&self.status, StepNote::Traffic, ms_since(step));
                Ok(None)
            }
        }
    }

    /// Returns once a connection through slot A of the core behind `clash` brought bytes back:
    /// the far side answered through the server (the switch's `confirm_by_traffic` rule).
    async fn carried(&self, clash: &ClashEndpoint) {
        loop {
            let seen = self.deps.engines.slot_downloads(clash, Slot::A).await;
            if seen.is_ok_and(|c| c.iter().any(|(_, down)| *down > 0)) {
                return;
            }
            tokio::time::sleep(TRAFFIC_POLL).await;
        }
    }
}

/// How long a start's own traffic ([`super::proves_by_traffic`]) may take to prove its server before the
/// echo waits for a handshake slot (L10-2; the switch's proof by traffic gets the same).
const OWN_TRAFFIC: Duration = Duration::from_secs(3);
/// How often the Clash API is read for that traffic (loopback; a fresh core holds few
/// connections).
const TRAFFIC_POLL: Duration = Duration::from_millis(100);

/// A start's exit proof that got nothing back says what it means for the user: the server
/// carried no traffic (lab F-4: «через туннель» was wrong in Proxy mode, and the address was
/// never the point). Any other failure (a deferred handshake, a cancel) stays as it is.
fn exit_unproven(err: AppError) -> AppError {
    match echo_failure(&err) {
        Some(EchoFailure::NoReply) => {
            AppError::msg(ErrorKind::Network, Msg::new("tunnel.runtime.exitSilent"))
                .with_source(EchoFailure::NoReply)
        }
        _ => err,
    }
}
