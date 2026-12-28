use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use vpnte_base::types::{Creds, EnginePref};
use vpnte_core::net::HostPort;
use vpnte_engine::clash_api::ClashEndpoint;
use vpnte_engine::xray_config::ResolveFault;
use vpnte_profiles::model::Profile;

use super::super::engines::{EchoFailure, Engines, Slots, echo_failed};
use super::super::tests::{FakeEngines, NATIVE_KEY, World, XRAY_KEY, deps, drain, vpn_req};
use super::*;
use crate::api::{Runtime, TunStatusKind};
use crate::runtime::TunnelHandle;

/// The test engines with the exit proof's answer set: `None` = the fake's address; `noisy`:
/// the Xray slots' log reads as an unreachable server (what the core's death leaves there).
struct Probed {
    inner: FakeEngines,
    answer: Option<EchoFailure>,
    noisy: bool,
}

/// Slots whose log says "unreachable" (the burst of closed connections a dead core leaves).
struct NoisySlots(Box<dyn Slots>);

#[async_trait]
impl Slots for NoisySlots {
    async fn start(
        &mut self,
        slot: Slot,
        ep: SlotEndpoint,
        launch: SlotLaunch,
        cancel: &CancellationToken,
    ) -> Result<(), vpnte_engine::xray_process::XrayError> {
        self.0.start(slot, ep, launch, cancel).await
    }
    async fn restart(
        &mut self,
        slot: Slot,
        cancel: &CancellationToken,
    ) -> Result<(), vpnte_engine::xray_process::XrayError> {
        self.0.restart(slot, cancel).await
    }
    async fn stop(&mut self, slot: Slot) -> Result<(), vpnte_engine::xray_process::XrayError> {
        self.0.stop(slot).await
    }
    async fn stop_all(&mut self) -> Result<(), vpnte_engine::xray_process::XrayError> {
        self.0.stop_all().await
    }
    fn activate(&mut self, slot: Slot) -> Result<(), vpnte_engine::xray_process::XrayError> {
        self.0.activate(slot)
    }
    fn running(&self, slot: Slot) -> bool {
        self.0.running(slot)
    }
    fn recent_fault(&self, _slot: Slot) -> Option<vpnte_base::types::OutboundFault> {
        Some(vpnte_base::types::OutboundFault::UpstreamUnreachable)
    }
}

#[async_trait]
impl Engines for Probed {
    fn spawn_core(&self, config: &[u8]) -> std::io::Result<Arc<dyn CoreProc>> {
        self.inner.spawn_core(config)
    }
    fn slots(&self, events: mpsc::Sender<XrayEvent>) -> Box<dyn Slots> {
        let slots = self.inner.slots(events);
        if self.noisy {
            return Box::new(NoisySlots(slots));
        }
        slots
    }
    fn singbox_exe(&self) -> PathBuf {
        self.inner.singbox_exe()
    }
    fn xray_exe(&self) -> PathBuf {
        self.inner.xray_exe()
    }
    fn log_files(&self, slots: bool) -> Vec<PathBuf> {
        self.inner.log_files(slots)
    }
    async fn select(&self, clash: &ClashEndpoint, slot: Slot) -> AppResult<()> {
        self.inner.select(clash, slot).await
    }
    async fn upstream_downloads(&self, c: &ClashEndpoint) -> AppResult<Vec<(String, u64)>> {
        self.inner.upstream_downloads(c).await
    }
    async fn slot_downloads(&self, c: &ClashEndpoint, slot: Slot) -> AppResult<Vec<(String, u64)>> {
        self.inner.slot_downloads(c, slot).await
    }
    fn handshake_wait(&self, server: &Profile) -> Duration {
        self.inner.handshake_wait(server)
    }
    async fn resolve(
        &self,
        hosts: &[String],
        path: ResolvePath,
        cancel: &CancellationToken,
    ) -> Result<Resolved, ResolveFault> {
        self.inner.resolve(hosts, path, cancel).await
    }
    async fn egress_via(
        &self,
        server: &Profile,
        port: u16,
        creds: &Creds,
        settle: Option<Duration>,
        cancel: &CancellationToken,
    ) -> AppResult<IpAddr> {
        let ip = self
            .inner
            .egress_via(server, port, creds, settle, cancel)
            .await;
        match self.answer {
            Some(failure) => Err(echo_failed(failure)),
            None => ip,
        }
    }
    async fn egress(
        &self,
        via: Option<u16>,
        t: Duration,
        c: &CancellationToken,
    ) -> AppResult<IpAddr> {
        self.inner.egress(via, t, c).await
    }
    async fn local_proxy(&self, a: &HostPort, l: Duration) -> AppResult<Option<PathBuf>> {
        self.inner.local_proxy(a, l).await
    }
    async fn physical_dns(&self) -> Vec<Ipv4Addr> {
        self.inner.physical_dns().await
    }
    #[cfg(feature = "lab")]
    async fn start_mihomo(
        &self,
        config: &vpnte_engine::mihomo_config::Compiled,
        socks: SlotEndpoint,
        controller: ClashEndpoint,
        cancel: &CancellationToken,
    ) -> AppResult<Arc<dyn CoreProc>> {
        self.inner
            .start_mihomo(config, socks, controller, cancel)
            .await
    }
}

fn runtime(world: &Arc<World>, answer: Option<EchoFailure>) -> TunnelHandle {
    let mut d = deps(world);
    d.engines = Arc::new(Probed {
        inner: FakeEngines(world.clone()),
        answer,
        noisy: false,
    });
    TunnelHandle::spawn(d)
}

/// Lab F-11 (p-live2): killed engines of a slot session come back after the plain backoff.
/// The dead core leaves Xray's log reading "unreachable"; that is no frozen server, so no
/// freeze window delays the restart.
#[tokio::test]
async fn a_dead_core_of_a_slot_session_restarts_at_the_backoff() {
    let w = World::new();
    let mut d = deps(&w);
    d.timings.freeze = Duration::from_secs(30);
    d.engines = Arc::new(Probed {
        inner: FakeEngines(w.clone()),
        answer: None,
        noisy: true,
    });
    let h = TunnelHandle::spawn(d);
    let mut events = h.subscribe();
    h.start(
        vpn_req(XRAY_KEY, EnginePref::Xray),
        CancellationToken::new(),
    )
    .await
    .expect("start");
    drain(&mut events);
    w.core(0).crash();
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(TunnelEvent::StartFinished { generation: 2, ok }) => return ok,
                Ok(_) => {}
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await
    .expect("restarted well inside the 30 s freeze window");
    assert!(back, "the recovery start succeeded");
}

/// Lab F-4 (p-live2): a native start proves its exit through the probe inbound after the
/// capture is up and before anything is published as running.
#[tokio::test]
async fn a_native_start_is_running_only_after_its_exit_proof() {
    let w = World::new();
    let h = runtime(&w, None);
    h.start(
        vpn_req(NATIVE_KEY, EnginePref::Auto),
        CancellationToken::new(),
    )
    .await
    .expect("start");
    assert!(
        w.at("ready") < w.at("egress-via:203.0.113.12"),
        "{:?}",
        w.log()
    );
    assert!(h.status().borrow().running);
}

/// A dead server (a provider's placeholder, a server that carries nothing) fails the start
/// with a calm, mode-neutral line; nothing is published as running.
#[tokio::test]
async fn a_silent_server_fails_the_start() {
    for key in [NATIVE_KEY, XRAY_KEY] {
        let w = World::new();
        let h = runtime(&w, Some(EchoFailure::NoReply));
        let mut events = h.subscribe();
        let err = h
            .start(vpn_req(key, EnginePref::Auto), CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.user_msg().key, "tunnel.runtime.exitSilent", "{key}");
        let status = h.status().borrow().clone();
        assert!(!status.running && status.engine.is_none(), "{key}");
        let seen = drain(&mut events);
        assert!(!seen.contains(&TunnelEvent::Status(TunStatusKind::Running)));
    }
}

/// Answers without an address came through the server: a native start counts that as
/// traffic.
#[tokio::test]
async fn answers_without_an_address_prove_a_native_exit() {
    let w = World::new();
    let h = runtime(&w, Some(EchoFailure::NoAddress));
    h.start(
        vpn_req(NATIVE_KEY, EnginePref::Auto),
        CancellationToken::new(),
    )
    .await
    .expect("traffic came back");
    assert!(h.status().borrow().running);
}

/// The fake inputs with «Только выбранные приложения» on.
struct Listed(Arc<World>, vpnte_engine::routing::domain::DomainRule);

#[async_trait]
impl super::super::InputsSource for Listed {
    async fn snapshot(&self) -> AppResult<UserInputs> {
        let inputs = super::super::tests::FakeInputs(self.0.clone())
            .snapshot()
            .await?;
        Ok(UserInputs {
            only_listed: Some(Vec::new()),
            domain_rules: vec![self.1.clone()],
            ..inputs
        })
    }
}

/// live2-a3 and lab L10-7 (p-wire5): a run's status carries the scope its inputs had and
/// the address its exit proof saw, for both engines; answers without an address prove the
/// traffic but name no exit.
#[tokio::test]
async fn a_run_reports_its_scope_and_its_proven_exit() {
    let slot_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    for (key, engine) in [(NATIVE_KEY, EnginePref::Auto), (XRAY_KEY, EnginePref::Xray)] {
        let w = World::new();
        let h = runtime(&w, None);
        h.start(vpn_req(key, engine), CancellationToken::new())
            .await
            .expect("start");
        let status = h.status().borrow().clone();
        let seen = (status.listed_only, status.proven_exit);
        assert_eq!(seen, (Some(false), Some(slot_a)), "{key}");
    }
    let w = World::new();
    let mut d = deps(&w);
    use vpnte_engine::routing::domain::{DomainAction, DomainPattern, DomainRule};
    let rule = DomainRule::new(
        DomainPattern::parse("test.example").unwrap(),
        DomainAction::Vpn,
    );
    let expected =
        vpnte_engine::routing::hits::rule_set_digest(std::slice::from_ref(&rule)).unwrap();
    d.inputs = Arc::new(Listed(w.clone(), rule));
    d.engines = Arc::new(Probed {
        inner: FakeEngines(w.clone()),
        answer: Some(EchoFailure::NoAddress),
        noisy: false,
    });
    let h = TunnelHandle::spawn(d);
    h.start(
        vpn_req(NATIVE_KEY, EnginePref::Auto),
        CancellationToken::new(),
    )
    .await
    .expect("start");
    let status = h.status().borrow().clone();
    assert_eq!((status.listed_only, status.proven_exit), (Some(true), None));
    assert_eq!(
        status.domain_rules,
        Some(crate::api::RuleSetProof(expected))
    );
}
