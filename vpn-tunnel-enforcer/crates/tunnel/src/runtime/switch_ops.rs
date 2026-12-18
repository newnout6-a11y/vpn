//! In-place upstream switch (tunnel-core §3.8): admission (`None` = "use the protected
//! restart") and the runtime's [`SwitchOps`] over the two Xray slots. The coordinator itself
//! is `crate::switch`.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{Engine, Loopback};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_engine::clash_api::ClashEndpoint;
use vpnte_engine::singbox_config::{UdpPolicy, Upstream, select_mtu};
use vpnte_engine::slot::Slot as EngineSlot;
use vpnte_engine::xray_config::{self, ResolvePath, Resolved};
use vpnte_engine::xray_process::SlotLaunch;
use vpnte_winnet::adapters::{TUN_V4, TUN_V6};

use super::actor::{Actor, Phase, SlotSession};
use super::capture::{Capture, CaptureProof, EngineParts};
use super::engines::{CoreProc, EchoFailure, Engines, core_budget, echo_failed, echo_failure};
use super::{Timings, config, steps};
use crate::api::{
    Mode, NameHint, OpKind, OpOutcome, Origin, OwnerCheck, Slot, StartRequest, StepKind, StepNote,
    SwitchFailure, SwitchOutcome, SwitchPhase, SwitchReceipt, TunStatus, TunnelEvent, VpnProfile,
};
use crate::switch::{SwitchOps, run_protected_switch};

pub(super) fn engine_slot(slot: Slot) -> EngineSlot {
    match slot {
        Slot::A => EngineSlot::A,
        Slot::B => EngineSlot::B,
    }
}

pub(super) fn api_slot(slot: EngineSlot) -> Slot {
    match slot {
        EngineSlot::A => Slot::A,
        EngineSlot::B => Slot::B,
    }
}

fn unconfirmed(what: &'static str) -> AppError {
    AppError::msg(
        ErrorKind::Network,
        Msg::new("tunnel.runtime.switchUnconfirmed"),
    )
    .with_source(std::io::Error::other(what))
}

/// The runtime's effects for one protected switch.
struct RuntimeSwitch<'a> {
    engines: &'a dyn Engines,
    capture: &'a dyn Capture,
    slots: &'a mut SlotSession,
    clash: &'a ClashEndpoint,
    proof: &'a CaptureProof,
    core: &'a Arc<dyn CoreProc>,
    next: &'a VpnProfile,
    previous: EngineSlot,
    cancel: &'a CancellationToken,
    is_owner: &'a OwnerCheck,
    /// The handle's stop counter and its value when the switch was requested.
    stops: &'a AtomicU64,
    stops_at: u64,
    timings: &'a Timings,
    /// When the staged graph's balancer has judged its members (`None`: no balancer).
    settle: Option<Duration>,
    /// The candidate's proof waits for the traffic it carries after the select (the handshake
    /// budget of its server name is spent for now: speed audit F4).
    by_traffic: bool,
    /// speed3 S3-07 (owner default 1): a user's switch to a server with fresh evidence selects
    /// first and proves once after it ([`RuntimeSwitch::confirm_fresh`]); every other switch
    /// keeps its probe, and so does a candidate whose balancer has not judged its members yet
    /// (speed3-b2: `probe` clears this).
    fresh: bool,
    /// speed3 S3-10 (b): the app's addresses for the candidate's names (this switch only).
    hints: Vec<NameHint>,
    /// The core's probe inbound (`live-check-in`): every proof after the select goes through it
    /// (lab L11-3, speed3-b1).
    check: &'a Loopback,
    /// When the candidate's slot accepted: its balancer's observatory runs from about then.
    staged_at: Option<tokio::time::Instant>,
    /// The candidate's names answered from this process's memory (lab L11-4).
    recalled: Vec<String>,
    /// The status watch: the switch's steps (p-connect-live).
    status: &'a watch::Sender<TunStatus>,
    /// How the candidate's proof after the select was made (its step's note).
    proved_by: Option<StepNote>,
}

/// The switch failed where its candidate was dialled (staged, probed, confirmed): an address it
/// dialled from memory or from the app's hint may be what failed, so it goes (S3-09 (e); the app
/// drops its hints by the same rule, speed3-a1).
pub fn dial_failed(receipt: &SwitchReceipt) -> bool {
    let dialled = |f: &SwitchFailure| {
        matches!(
            f.phase,
            SwitchPhase::Stage | SwitchPhase::Probe | SwitchPhase::Confirm
        )
    };
    receipt.outcome == SwitchOutcome::Failed && receipt.failures.iter().any(dialled)
}

/// The note of a proof after the select: an echo's address, or `None` = proven by traffic.
fn proof_note(echoed: Option<&IpAddr>) -> StepNote {
    match echoed {
        Some(_) => StepNote::Echo,
        None => StepNote::Traffic,
    }
}

/// The Xray slot's step note.
fn slot_note(slot: EngineSlot) -> StepNote {
    match slot {
        EngineSlot::A => StepNote::SlotA,
        EngineSlot::B => StepNote::SlotB,
    }
}

/// How long a candidate proven by its own traffic may take to show it.
const TRAFFIC_PROOF: Duration = Duration::from_secs(3);
const TRAFFIC_POLL: Duration = Duration::from_millis(250);

/// A counter read may itself take longer than the entire proof window.
/// Keep the read and polling delay inside the same stop/deadline race.
async fn proves_by_download<F: std::future::Future<Output = bool>>(
    cancel: &CancellationToken,
    carries: impl Fn() -> F,
) -> AppResult<bool> {
    let traffic = async {
        while !carries().await {
            tokio::time::sleep(TRAFFIC_POLL).await;
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(AppError::cancelled()),
        () = tokio::time::sleep(TRAFFIC_PROOF) => Ok(false),
        () = traffic => Ok(true),
    }
}

/// How often a fresh candidate's own downloads are read during its one proof (loopback reads).
const FRESH_POLL: Duration = Duration::from_millis(50);

/// The pause between two reads of a candidate's downloads, `waited` into its proof: every
/// [`FRESH_POLL`] for the first `budget`, every [`TRAFFIC_POLL`] after it.
fn poll(waited: Duration, budget: Duration) -> Duration {
    if waited < budget {
        FRESH_POLL
    } else {
        TRAFFIC_POLL
    }
}

impl RuntimeSwitch<'_> {
    /// Answers came back through `slot` (its own connections downloaded something).
    async fn carries(&self, slot: EngineSlot) -> bool {
        let carried = self.engines.slot_downloads(self.clash, slot).await;
        carried.is_ok_and(|c| c.iter().any(|(_, down)| *down > 0))
    }

    /// What is left until the candidate's balancer has judged its members (`None`: no balancer,
    /// or judged already).
    fn settle_left(&self) -> Option<Duration> {
        let left = self.settle?.saturating_sub(self.staged_at?.elapsed());
        (!left.is_zero()).then_some(left)
    }

    /// The echo through the running core to the slot its selector points at, in both captures
    /// through the core's probe inbound (`live-check-in`: authenticated, routed to the selector
    /// ahead of every rule of the user's). Never the capture's own way in: speed3-b1, the proxy
    /// capture's mixed inbound follows the user's «Не через прокси» and direct domain rules, so
    /// an echo service they name answered with the PC's own address for a dead server; lab
    /// L11-3, through the TUN the echo looked its service's name up on the core's DoH
    /// connection, which the select had just cut.
    async fn echo(
        &self,
        limit: Duration,
        settle: Option<Duration>,
        token: &CancellationToken,
    ) -> AppResult<IpAddr> {
        let (port, creds) = (self.check.port, self.check.creds.as_ref());
        (self.engines.egress_core(port, creds, limit, settle, token)).await
    }

    /// Data came back through the candidate `slot` after the select, within `within`: its own
    /// downloads (the user's traffic, read on loopback) or the echo through the core, whichever
    /// first; an echo that got nothing back leaves the traffic the rest of the time. `Ok(None)`:
    /// proven by its traffic; the echo's address or failure is the caller's to judge.
    async fn data_back(
        &self,
        slot: EngineSlot,
        limit: Duration,
        settle: Option<Duration>,
        within: Duration,
    ) -> AppResult<Option<IpAddr>> {
        if let Some(at) = settle {
            // Lab L11-3: one silent member of an unjudged balancer is no dead server.
            let ms = u64::try_from(at.as_millis()).unwrap_or(u64::MAX);
            tracing::info!(ms, "switch: the candidate's balancer settles first");
        }
        let echo_token = self.cancel.child_token();
        let echo = self.echo(limit, settle, &echo_token);
        tokio::pin!(echo);
        let deadline = tokio::time::sleep(within);
        tokio::pin!(deadline);
        let mut silent: Option<AppError> = None;
        let started = tokio::time::Instant::now();
        let back = loop {
            // Review tunready-a5: the read (a Clash snapshot, up to 4 s) races the deadline and
            // the cancel too, so an unproven candidate never holds the traffic past `within`.
            // A balanced candidate's longer wait reads the connections less often.
            let wait = poll(started.elapsed(), self.timings.confirm_candidate);
            let read = async {
                let carries = self.carries(slot).await;
                if !carries {
                    tokio::time::sleep(wait).await;
                }
                carries
            };
            tokio::select! {
                // Nothing came back, whichever deadline came first: the echo's own verdict.
                () = &mut deadline => {
                    break Err(silent.unwrap_or_else(|| echo_failed(EchoFailure::NoReply)));
                }
                () = self.cancel.cancelled() => break Err(AppError::cancelled()),
                seen = &mut echo, if silent.is_none() => match seen {
                    Ok(ip) => break Ok(Some(ip)),
                    // Its own traffic may still prove it until the deadline.
                    Err(e) if echo_failure(&e) == Some(EchoFailure::NoReply) => {
                        if self.fresh {
                            tracing::info!(error = %e, "switch: the fresh candidate's echo failed");
                        } else {
                            tracing::info!(error = %e, "switch: the candidate's echo got nothing back");
                        }
                        silent = Some(e);
                    }
                    Err(e) => break Err(e),
                },
                // `false` comes after the poll's wait: the next turn reads again.
                carries = read => if carries {
                    if self.fresh {
                        tracing::info!(?slot, "switch: the fresh candidate carries traffic");
                    } else {
                        tracing::info!(?slot, "switch: the candidate carries traffic");
                    }
                    break Ok(None);
                },
            }
        };
        echo_token.cancel();
        back
    }

    /// speed3 S3-07, the one proof of a fresh candidate selected without a probe: the selector
    /// read `slot` back at the select; data must now come back through it within
    /// `confirm_candidate` (2 s, never longer: a balancer that has not judged its members was
    /// probed first instead, speed3-b2), with no hedge: its own downloads (the user's traffic)
    /// count first, else the one echo through the core's probe inbound. Any exit counts: no probe
    /// named one, servers of one provider share exits, and the echo went through the selector.
    async fn confirm_fresh(&mut self, slot: EngineSlot) -> AppResult<()> {
        let budget = self.timings.confirm_candidate;
        // The echo's own hedge would start after twice the budget: never reached.
        let limit = budget.saturating_mul(2);
        match self.data_back(slot, limit, None, budget).await {
            Ok(ip) => {
                self.proved_by = Some(proof_note(ip.as_ref()));
                self.slots.egress[slot.index()] = ip;
                Ok(())
            }
            Err(e) if echo_failure(&e) == Some(EchoFailure::NoAddress) => {
                self.proved_by = Some(StepNote::Echo);
                Ok(())
            }
            Err(e) if echo_failure(&e) == Some(EchoFailure::NoReply) => {
                Err(unconfirmed("no answer through the fresh candidate"))
            }
            Err(e) => Err(e),
        }
    }

    /// The candidate selected without a probe of its own: answers coming back through it within
    /// [`TRAFFIC_PROOF`] prove it; none (an idle session) and it gets the probe it skipped,
    /// behind the budget as before.
    async fn confirm_by_traffic(&mut self, slot: EngineSlot) -> AppResult<()> {
        if proves_by_download(self.cancel, || self.carries(slot)).await? {
            tracing::info!(?slot, "switch: the new slot carries traffic");
            self.proved_by = Some(StepNote::Traffic);
            return Ok(());
        }
        let ep = self.slots.endpoints[slot.index()].clone();
        let creds = ep.creds();
        let profile = &self.next.profile;
        let engines = self.engines;
        let ip = engines
            .egress_via(profile, ep.port(), creds, self.settle, self.cancel)
            .await?;
        self.proved_by = Some(StepNote::Echo);
        self.slots.egress[slot.index()] = Some(ip);
        Ok(())
    }
}

/// The tunnel's echo `seen` proves it leaves through the slot whose own probe saw `expected`.
/// Lab live-8 L8-1: a balancer's connections leave from its members, so its probe and the
/// tunnel's echo may name two exits; the selector was read back, so for a `balanced` slot an
/// answer through the tunnel is the proof (answers without an address too).
fn tunnel_exit_matches(
    seen: AppResult<std::net::IpAddr>,
    expected: std::net::IpAddr,
    balanced: bool,
) -> AppResult<()> {
    match seen {
        Err(e) if balanced && echo_failure(&e) == Some(EchoFailure::NoAddress) => Ok(()),
        Err(e) => Err(e),
        Ok(seen) if !balanced && seen.to_canonical() != expected.to_canonical() => {
            Err(unconfirmed("tunnel egress differs from the slot's"))
        }
        Ok(_) => Ok(()),
    }
}

/// How long a switch's stage waits for a lookup ahead of the click already in flight (lab L11-4:
/// 107-336 ms each) before it asks the bootstrap itself.
const JOIN_LIMIT: Duration = Duration::from_millis(1_000);

/// The address of an answer learned elsewhere that a lookup could have given (S3-09's rules:
/// `may_be_server`, never our TUN's networks), IPv4 first.
fn first_usable(addrs: &[IpAddr]) -> Option<IpAddr> {
    let usable = |ip: &&IpAddr| {
        let ours = match ip {
            IpAddr::V4(v4) => TUN_V4.contains(v4),
            IpAddr::V6(v6) => TUN_V6.contains(v6),
        };
        vpnte_core::resolve::may_be_server(**ip) && !ours
    };
    addrs
        .iter()
        .filter(usable)
        .min_by_key(|ip| ip.is_ipv6())
        .copied()
}

/// The app's hints for `hosts` (S3-09's rules, as the start takes them): per hinted name its
/// [`first_usable`] address; the other names are asked. A hint names its host: it never stands
/// in for another.
fn hinted(hosts: &[String], hints: &[NameHint]) -> (HashMap<String, IpAddr>, Vec<String>) {
    let (mut found, mut ask) = (HashMap::new(), Vec::new());
    for host in hosts {
        let hint = hints.iter().find(|h| h.name.eq_ignore_ascii_case(host));
        match hint.and_then(|h| first_usable(&h.addrs)) {
            Some(ip) => {
                found.insert(host.clone(), ip);
            }
            None => ask.push(host.clone()),
        }
    }
    (found, ask)
}

/// Lab L11-4: the names of `hosts` this process answers without asking anyone
/// ([`vpnte_core::resolve::recall`]: the user's lookups ahead of the click, a recent session's
/// names; one in flight joined for up to [`JOIN_LIMIT`]), filtered as a hint is; the rest to ask.
async fn recalled(
    hosts: Vec<String>,
    cancel: &CancellationToken,
) -> (HashMap<String, IpAddr>, Vec<String>) {
    let (mut found, mut ask) = (HashMap::new(), Vec::new());
    for host in hosts {
        let recall = tokio::time::timeout(JOIN_LIMIT, vpnte_core::resolve::recall(&host));
        let addrs = tokio::select! {
            () = cancel.cancelled() => None,
            got = recall => got.ok().flatten(),
        };
        match addrs.as_deref().and_then(first_usable) {
            Some(ip) => {
                found.insert(host, ip);
            }
            None => ask.push(host),
        }
    }
    (found, ask)
}

/// The slot runs and the routes still go through the capture.
async fn proven(running: bool, capture: &dyn Capture, proof: &CaptureProof) -> bool {
    running && capture.routes_ok(proof).await
}

impl SwitchOps for RuntimeSwitch<'_> {
    async fn stage(&mut self, slot: Slot, cancel: &CancellationToken) -> AppResult<()> {
        let slot = engine_slot(slot);
        let device = self.next.device.unwrap_or_default();
        let mut graph = xray_config::proxy_graph(&self.next.profile, device)?;
        // The TUN is up: names resolve through sing-box's bootstrap inbound, never by Xray.
        let dns = SocketAddr::from((Ipv4Addr::LOCALHOST, self.slots.dns_bootstrap));
        let step = std::time::Instant::now();
        let hosts = graph.hosts();
        let mark = (!hosts.is_empty()).then(|| steps::begin(self.status, StepKind::Address));
        // speed3 S3-10 (b): a name the app's hint answers skips the bootstrap's cold direct DoH,
        // and so does one this process already holds (lab L11-4).
        let (hinted, ask) = hinted(&hosts, &self.hints);
        let (recalled, ask) = recalled(ask, cancel).await;
        self.recalled = recalled.keys().cloned().collect();
        let mut resolved = Resolved::default();
        if !ask.is_empty() {
            let path = ResolvePath::ViaSingBox(dns);
            let looked: AppResult<Resolved> = self
                .engines
                .resolve(&ask, path, cancel)
                .await
                .map_err(Into::into);
            if let Some(mark) = mark {
                steps::end(self.status, mark, &looked, Some(StepNote::LookedUp));
            }
            resolved = looked?;
        } else if let Some(mark) = mark {
            steps::done(self.status, mark, Some(StepNote::Ahead));
        }
        resolved.addrs.extend(hinted);
        resolved.addrs.extend(recalled);
        // speed3 S3-10 step lines (lab L-3: ~240 ms before «xray-b spawned» had no line).
        let (ms, asked) = (step.elapsed().as_millis(), ask.len());
        tracing::info!(ms, asked, "candidate resolved");
        let step = std::time::Instant::now();
        graph.substitute(&resolved.addrs);
        self.settle = super::start::settle_of(&graph);
        self.slots.balanced[slot.index()] = self.settle.is_some();
        let ep = self.slots.endpoints[slot.index()].clone();
        let launch = SlotLaunch {
            config: xray_config::build_config(&graph, &ep)
                .to_string()
                .into_bytes(),
            dial_target: resolved
                .addrs
                .values()
                .next()
                .map(|ip| SocketAddr::new(*ip, self.next.profile.port)),
        };
        tracing::info!(ms = step.elapsed().as_millis(), "candidate config built");
        // A staged slot has no proven exit yet: an address of its last server must never be
        // published for this one when its traffic proves it.
        self.slots.egress[slot.index()] = None;
        let mark = steps::begin(self.status, StepKind::Xray);
        let started: AppResult<()> = self
            .slots
            .slots
            .start(slot, ep, launch, cancel)
            .await
            .map_err(Into::into);
        steps::end(self.status, mark, &started, Some(slot_note(slot)));
        started?;
        self.staged_at = Some(tokio::time::Instant::now());
        Ok(())
    }

    async fn probe(&mut self, slot: Slot, cancel: &CancellationToken) -> AppResult<()> {
        let i = engine_slot(slot).index();
        let ep = self.slots.endpoints[i].clone();
        if !self.engines.handshake_wait(&self.next.profile).is_zero() {
            // Lab live-7 F4: the name's budget (3 handshakes a minute, shared by servers with
            // one REALITY name) held the switch for 30 s. The proof needs no handshake of its
            // own: the select comes first and the traffic the new slot carries proves it.
            tracing::info!("switch: the handshake budget is spent for now: proof by traffic");
            self.by_traffic = true;
            return Ok(());
        }
        if self.fresh && self.settle_left().is_some() {
            // speed3-b2 (S3-07 Sec: a candidate frozen since its check holds the user's traffic
            // for 2 s at most): an unjudged balancer is proven only after its settle point, so
            // its probe runs through the slot itself, before any select.
            tracing::info!("switch: the fresh candidate's balancer has not settled: probe first");
            self.fresh = false;
        }
        if self.fresh {
            tracing::info!("switch: fresh evidence: select first, one proof after");
            return Ok(());
        }
        let mark = steps::begin(self.status, StepKind::Candidate);
        let ip = self
            .engines
            .egress_via(
                &self.next.profile,
                ep.port(),
                ep.creds(),
                self.settle,
                cancel,
            )
            .await;
        steps::end(self.status, mark, &ip, Some(StepNote::Echo));
        self.slots.egress[i] = Some(ip?);
        Ok(())
    }

    async fn select(&mut self, slot: Slot) -> AppResult<()> {
        let slot = engine_slot(slot);
        let back = slot == self.previous;
        let mark = if back {
            steps::begin_once(self.status, StepKind::Restore)
        } else {
            steps::begin(self.status, StepKind::HandOver)
        };
        let selected = self.engines.select(self.clash, slot).await;
        // A restore ends with its proof (`confirm`), unless its select failed.
        if !back || selected.is_err() {
            steps::end(self.status, mark, &selected, None);
        }
        selected
    }

    async fn confirm(&mut self, slot: Slot) -> AppResult<()> {
        let slot = engine_slot(slot);
        let back = slot == self.previous;
        let kind = if back {
            StepKind::Restore
        } else {
            StepKind::Proof
        };
        let mark = steps::begin_once(self.status, kind);
        self.proved_by = None;
        let confirmed = self.confirmed(slot).await;
        let note = if back { None } else { self.proved_by };
        steps::end(self.status, mark, &confirmed, note);
        confirmed
    }

    fn alive(&self, slot: Slot) -> bool {
        self.slots.slots.running(engine_slot(slot))
    }

    async fn stop(&mut self, slot: Slot) -> AppResult<()> {
        self.slots.slots.stop(engine_slot(slot)).await?;
        Ok(())
    }

    fn commit(&mut self, slot: Slot) -> AppResult<()> {
        if !self.is_owner() {
            return Err(unconfirmed("switch superseded"));
        }
        let slot = engine_slot(slot);
        self.slots.slots.activate(slot)?;
        self.slots.active = slot;
        Ok(())
    }

    /// Old `owner()`: the caller's check, no stop requested since, the same core still alive.
    /// A stop request ends ownership at once, so the drain neither re-selects nor re-proves
    /// the previous upstream (§7.17 "native stop mid-switch").
    fn is_owner(&self) -> bool {
        (self.is_owner)()
            && self.stops.load(Ordering::SeqCst) == self.stops_at
            && self.core.exit_watch().borrow().is_none()
    }
}

impl RuntimeSwitch<'_> {
    /// Fresh proof that the tunnel egresses through `slot` (`SwitchOps::confirm`).
    async fn confirmed(&mut self, slot: EngineSlot) -> AppResult<()> {
        let running = self.slots.slots.running(slot);
        if !proven(running, self.capture, self.proof).await {
            return Err(unconfirmed("slot or routes not proven"));
        }
        if self.by_traffic && slot != self.previous {
            return self.confirm_by_traffic(slot).await;
        }
        if self.fresh && slot != self.previous {
            return self.confirm_fresh(slot).await;
        }
        // A slot proven by its traffic named no exit (a switch by traffic, a recovery proven by
        // traffic: Lane A's L10-2): the selector was read back, so any answer proves it, as for a
        // balanced slot.
        let expected = self.slots.egress[slot.index()];
        let balanced = self.slots.balanced[slot.index()] || expected.is_none();
        let expected = expected.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        if slot == self.previous {
            // The retained upstream gets its own short, fresh proof the caller cannot cancel.
            let (budget, token) = (self.timings.confirm_previous, CancellationToken::new());
            let seen = self.echo(budget, None, &token).await;
            tunnel_exit_matches(seen, expected, balanced)?;
        } else {
            // Lab L11-3: its own traffic proves it too (any exit: the selector was read back),
            // and a balanced candidate not settled yet is asked again at its settle point.
            let (limit, settle) = (self.timings.confirm_candidate, self.settle_left());
            let within = core_budget(limit, settle).1.total;
            let seen = self.data_back(slot, limit, settle, within).await;
            self.proved_by = match &seen {
                Ok(ip) => Some(proof_note(ip.as_ref())),
                Err(_) => None,
            };
            if let Some(seen) = seen.transpose() {
                tunnel_exit_matches(seen, expected, balanced)?;
            }
        }
        let running = self.slots.slots.running(slot);
        if !proven(running, self.capture, self.proof).await {
            return Err(unconfirmed("slot or routes lost during the proof"));
        }
        Ok(())
    }
}

/// How a switch's steps end (reviews connectlive-a6/b5/b6): a committed switch stands (an old
/// slot left running is its note), a failure names its reason (a failed step's own wins in
/// `end_op_as`), and a cancel the core's crash caused names the crash, not the user; `None`
/// (not in place after all) gives way to a restart.
fn switch_end(receipt: Option<&SwitchReceipt>, crashed: bool) -> (OpOutcome, Option<Msg>) {
    let Some(r) = receipt else {
        return (OpOutcome::Cancelled, None);
    };
    let first = r.failures.first().map(|f| f.phase);
    let key = match r.outcome {
        SwitchOutcome::Success if r.previous_stopped => return (OpOutcome::Ok, None),
        SwitchOutcome::Success => {
            let note = Msg::new("tunnel.runtime.switch.previousLeft");
            return (OpOutcome::Ok, Some(note));
        }
        SwitchOutcome::Cancelled if !crashed => return (OpOutcome::Cancelled, None),
        SwitchOutcome::Cancelled => "tunnel.runtime.switch.coreExited",
        // Admitted only while the active slot runs: before the stage, the candidate's is taken.
        SwitchOutcome::Failed if !r.committed && first == Some(SwitchPhase::Ownership) => {
            "tunnel.runtime.switch.slotBusy"
        }
        // No step failed: a fence found a slot stopped, or the committed one died.
        SwitchOutcome::Failed => "tunnel.runtime.switch.slotStopped",
    };
    (OpOutcome::Failed, Some(Msg::new(key)))
}

impl Actor {
    /// Swaps the upstream behind the running tunnel, or `None` when that is not possible in
    /// place (anything but a compatible Xray-slot session). `stops` = the stop counter when the
    /// switch was requested.
    pub(super) async fn cmd_switch(
        &mut self,
        next: StartRequest,
        cancel: CancellationToken,
        is_owner: OwnerCheck,
        stops: u64,
    ) -> Option<SwitchReceipt> {
        let step = std::time::Instant::now();
        let Some(admitted) = self
            .before_stop(self.switch_admitted(&next))
            .await
            .filter(|_| self.shared.stops.load(Ordering::SeqCst) == stops)
        else {
            // None would invite the caller to restart the session the user stopped.
            return Some(SwitchReceipt {
                outcome: SwitchOutcome::Cancelled,
                ownership_lost: true,
                ..SwitchReceipt::default()
            });
        };
        tracing::info!(admitted, ms = step.elapsed().as_millis(), "switch admitted");
        if !admitted {
            return None;
        }
        self.begin_op(OpKind::Switch);
        self.switches += 1;
        let generation = self.switches;
        self.emit(TunnelEvent::SwitchBegan { generation });
        let op = cancel.child_token();
        self.guard_op(&op);
        let receipt = self.run_switch(&next, &op, &is_owner, stops).await;
        self.clear_op();
        let crashed = matches!(&self.phase,
            Phase::Running(s) if s.core.exit_watch().borrow().is_some());
        let (outcome, reason) = switch_end(receipt.as_ref(), crashed);
        self.end_op_as(outcome, reason);
        if let Some(receipt) = &receipt {
            self.emit(TunnelEvent::SwitchFinished {
                generation,
                verified: receipt.verified(),
            });
        }
        receipt
    }

    /// speed3 S3-07: the app's own evidence (in-process) that the server works now.
    fn app_evidence(&self, profile_id: &str) -> bool {
        (self.deps.failover.as_ref()).is_some_and(|f| f.fresh(profile_id))
    }

    /// The running config can serve `next` as it is: Xray slots both, same config key with
    /// the current settings (split / domain rules, DNS, MTU, UDP policy), active slot alive.
    async fn switch_admitted(&self, next: &StartRequest) -> bool {
        let Phase::Running(s) = &self.phase else {
            return false;
        };
        if next.capture != s.req.capture {
            return false;
        }
        let (Mode::DirectVpn { .. }, Mode::DirectVpn { profile }) = (&s.req.mode, &next.mode)
        else {
            return false;
        };
        // Every proof after the select goes through the core's probe inbound (every direct-VPN
        // run has one).
        let (Some(slots), Some(_)) = (&s.slots, &s.listeners.probe) else {
            return false;
        };
        let run = super::start::choose(profile, next.engine).map(|r| r.kind);
        if slots.suspect || run.ok() != Some(Engine::Xray) || !slots.slots.running(slots.active) {
            return false;
        }
        let Ok(user) = self.deps.inputs.snapshot().await else {
            return false;
        };
        let phys_dns = self.deps.engines.physical_dns().await;
        let hostname = config::endpoint_is_hostname(&profile.profile);
        // The start's engine rules exactly, or the compat key never matches.
        let engines = super::start::direct_engines(
            &*self.deps.engines,
            next.capture,
            vec![self.deps.engines.xray_exe()],
        );
        let (routing, _) = config::routing(&user, &engines, false, &phys_dns, hostname);
        let mut plan = s.plan.clone();
        plan.mtu = select_mtu(next.stealth, next.adaptive, next.public_wifi);
        let parts = EngineParts {
            upstream: Upstream::XraySlots {
                slots: slots.endpoints.clone(),
                active: slots.active,
                udp: UdpPolicy::of(&profile.profile),
            },
            listeners: s.listeners.clone(),
            routing,
            phys_dns,
        };
        // The key alone: rendering the whole config only to compare it cost every switch.
        self.capture
            .compat(&plan, &parts)
            .is_ok_and(|key| key == s.compat)
    }

    /// Runs the coordinator, racing the core's exit (a crash cancels the switch and waits for
    /// its compensation), then publishes a commit.
    async fn run_switch(
        &mut self,
        next: &StartRequest,
        op: &CancellationToken,
        is_owner: &OwnerCheck,
        stops_at: u64,
    ) -> Option<SwitchReceipt> {
        let Mode::DirectVpn { profile } = &next.mode else {
            return None;
        };
        // Xray gets the app's default TLS tricks resolved into the profile (item 18).
        let run = VpnProfile {
            profile: Arc::new(super::start::xray_profile(&profile.profile, next)),
            ..profile.clone()
        };
        // What the client sent with this request about the server: read once (handed out once).
        let facts = self.deps.inputs.server_facts(&profile.id);
        let fresh = next.origin == Origin::User && (facts.fresh || self.app_evidence(&profile.id));
        let deps = &self.deps;
        let capture = &*self.capture;
        let stops = &self.shared.stops;
        let status = &self.status;
        let Phase::Running(s) = &mut self.phase else {
            return None;
        };
        let slots = s.slots.as_mut()?;
        let check = s.listeners.probe.as_ref()?;
        let previous = slots.active;
        let mut exit = s.core.exit_watch();
        let mut ops = RuntimeSwitch {
            engines: &*deps.engines,
            capture,
            slots,
            clash: &s.clash,
            proof: &s.proof,
            core: &s.core,
            next: &run,
            previous,
            cancel: op,
            is_owner,
            stops,
            stops_at,
            timings: &deps.timings,
            settle: None,
            by_traffic: false,
            fresh,
            hints: facts.hints,
            check,
            staged_at: None,
            recalled: Vec::new(),
            status,
            proved_by: None,
        };
        let candidate = previous.other();
        let mut receipt = {
            let run = run_protected_switch(api_slot(previous), api_slot(candidate), &mut ops, op);
            tokio::pin!(run);
            tokio::select! {
                receipt = &mut run => receipt,
                () = async { let _ = exit.wait_for(Option::is_some).await; } => {
                    // A crash cancels the switch; its compensation still runs to the end.
                    op.cancel();
                    run.await
                }
            }
        };
        receipt.ownership_lost = !ops.is_owner();
        let stage_failed = receipt
            .failures
            .iter()
            .any(|f| f.phase == SwitchPhase::Stage);
        if receipt.previous_preserved && receipt.candidate_stopped && stage_failed {
            // Another listener may have claimed the standby port: reallocate next time.
            ops.slots.suspect = true;
        }
        if !receipt.committed && !receipt.candidate_stopped {
            // Review connectlive-a6: the candidate's slot may still run (its exit unconfirmed,
            // or taken before the stage); the next switch takes a protected restart instead of
            // failing on it.
            ops.slots.suspect = true;
        }
        if receipt.committed
            && receipt.outcome == SwitchOutcome::Failed
            && receipt.active_slot.is_some()
        {
            // Review connectlive-b6: the traffic left through the proven candidate and is never
            // rolled back; only the old slot's exit went unconfirmed. The switch stands, and the
            // next one takes a protected restart: the leftover may still hold its slot.
            tracing::warn!("previous upstream slot left running after the switch");
            receipt.outcome = SwitchOutcome::Success;
            ops.slots.suspect = true;
        }
        if dial_failed(&receipt) && !ops.recalled.is_empty() {
            // S3-09 (e): an answer from memory that did not carry the candidate goes; the next
            // try asks the resolvers.
            vpnte_core::resolve::drop_names(&ops.recalled);
        }
        if receipt.committed {
            s.req = next.clone();
            // The new slot's own proof (`None`: proven by its traffic, no address read).
            s.exit = ops.slots.egress[ops.slots.active.index()];
            // Admitted only for an Xray run, so the choice is known; its reason may differ.
            if let Ok(run) = super::start::choose(profile, next.engine) {
                s.engine = run;
                receipt.engine = Some(run);
            }
            receipt.warnings = super::start::xray_warnings(&run.profile, next);
        }
        tracing::info!(outcome = ?receipt.outcome, committed = receipt.committed,
            verified = receipt.verified(), "upstream switch finished");
        debug_assert!(receipt.outcome != SwitchOutcome::Success || receipt.committed);
        if receipt.committed {
            self.last = Some(next.clone());
            let name = profile.profile.name.clone();
            let protocol = profile.profile.kind.label().to_owned();
            let engine = receipt.engine;
            let exit = match &self.phase {
                Phase::Running(s) => s.exit,
                _ => None,
            };
            let committed_switch = self.switches;
            self.publish(|st| {
                if let Some(session) = &mut st.native_session {
                    session.switch = committed_switch;
                }
                st.profile_name = Some(name);
                st.protocol = Some(protocol);
                st.engine = engine.or(st.engine);
                st.proven_exit = exit;
                st.proxy_reachable = true;
                st.warning = None;
            });
            // History observers close the old server's session; they cannot undo the commit.
            self.emit(TunnelEvent::ProtectedRestart {
                reason: "server switch".into(),
            });
        }
        Some(receipt)
    }
}

#[cfg(test)]
mod confirm_tests {
    use std::net::IpAddr;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_only_proof_bounds_a_stalled_counter_read() {
        let start = tokio::time::Instant::now();
        let token = CancellationToken::new();
        let delayed = || async {
            tokio::time::sleep(Duration::from_secs(4)).await;
            true
        };
        assert!(!proves_by_download(&token, delayed).await.unwrap());
        assert_eq!(start.elapsed(), TRAFFIC_PROOF);
        let pending = proves_by_download(&token, std::future::pending::<bool>);
        let stop = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel();
        };
        let stopped = tokio::time::Instant::now();
        let (proof, ()) = tokio::join!(pending, stop);
        assert_eq!(proof.unwrap_err().kind, ErrorKind::Cancelled);
        assert!(stopped.elapsed() < TRAFFIC_POLL);
        // Even a ready response must not win when a stop is already pending.
        let result = proves_by_download(&token, || std::future::ready(true)).await;
        assert_eq!(result.unwrap_err().kind, ErrorKind::Cancelled);
    }

    /// A dual-stack echo may spell the same endpoint as IPv4-mapped IPv6.
    /// This is not a switch failure. Another host remains a mismatch.
    #[test]
    fn switch_proof_compares_the_canonical_address() {
        let v4 = ip("198.51.100.1");
        let mapped = ip("::ffff:198.51.100.1");
        assert!(tunnel_exit_matches(Ok(mapped), v4, false).is_ok());
        assert!(tunnel_exit_matches(Ok(v4), mapped, false).is_ok());
        assert!(tunnel_exit_matches(Ok(ip("::ffff:198.51.100.2")), v4, false).is_err());
        assert!(tunnel_exit_matches(Ok(ip("2001:db8::1")), v4, false).is_err());
    }

    /// Lab live-8 L8-1: a plain slot's tunnel exit must be the slot's own; a balanced slot's
    /// may be any member's (or an answer without an address), a silent tunnel never passes.
    #[test]
    fn a_balanced_slot_confirms_by_any_answer() {
        let (slot, other) = (ip("198.51.100.1"), ip("198.51.100.2"));
        assert!(tunnel_exit_matches(Ok(slot), slot, false).is_ok());
        assert!(tunnel_exit_matches(Ok(other), slot, false).is_err());
        assert!(tunnel_exit_matches(Ok(other), slot, true).is_ok());
        let no_address = || Err(echo_failed(EchoFailure::NoAddress));
        assert!(tunnel_exit_matches(no_address(), slot, true).is_ok());
        assert!(tunnel_exit_matches(no_address(), slot, false).is_err());
        let silent = Err(echo_failed(EchoFailure::NoReply));
        assert!(tunnel_exit_matches(silent, slot, true).is_err());
    }
}

#[cfg(test)]
mod exit_tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use tokio_util::sync::CancellationToken;
    use vpnte_base::types::EnginePref;

    use super::super::tests::{World, XRAY_KEY, XRAY_KEY_2, deps, vpn_req};
    use crate::api::{OwnerCheck, Runtime};
    use crate::runtime::TunnelHandle;

    /// Lab L10-7 (p-wire5): a committed switch publishes the exit its new slot's proof saw; the
    /// start's address does not stay behind.
    #[tokio::test]
    async fn a_committed_switch_reports_the_new_slots_exit() {
        let w = World::new();
        let h = TunnelHandle::spawn(deps(&w));
        h.start(
            vpn_req(XRAY_KEY, EnginePref::Xray),
            CancellationToken::new(),
        )
        .await
        .expect("start");
        let start = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        assert_eq!(h.status().borrow().proven_exit, Some(start));
        let before = h.status().borrow().native_session.expect("local start");
        assert_eq!(before.switch, 0);
        let owner: OwnerCheck = Arc::new(|| true);
        let next = vpn_req(XRAY_KEY_2, EnginePref::Xray);
        let sw = h
            .switch_upstream(next, CancellationToken::new(), owner)
            .await
            .expect("in place");
        assert!(sw.committed, "{sw:?}");
        let exit = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 43));
        assert_eq!(h.status().borrow().proven_exit, Some(exit));
        let after = h.status().borrow().native_session.expect("still running");
        assert_eq!(before.start, after.start);
        assert_ne!(before.switch, after.switch);
    }
}
