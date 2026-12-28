//! Start: admission, bring-up in the decided order (tunnel-core §3.2) and the one compensation
//! function (§3.4). Nothing is published as running before the capture proof and, for the Xray
//! slots, the confirmed selector.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{Engine, KillSwitchLevel, ProxyKind, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::net::HostPort;
use vpnte_engine::singbox_config::Upstream;
use vpnte_engine::slot::{Slot, SlotEndpoint};
use vpnte_engine::tags::DNS_DIRECT;
use vpnte_engine::xray_config::{self, ProxyGraph, ResolvePath, Resolved};
use vpnte_engine::xray_process::{SlotLaunch, XrayEvent};
use vpnte_profiles::emit_singbox::EmitPolicy;
use vpnte_winnet::adapters::{TUN_V4, TUN_V6};

use super::actor::{Actor, Phase, Retained, Session, SlotSession};
use super::capture::{Capture, CapturePlan};
use super::engines::{CoreProc, WARM_NAME};
use super::pin::pin_native;
use super::selection::{direct_engines, run_of, tls_compat, xray_profile, xray_warnings};
use super::spawn::Parts;
use super::{UserInputs, config, steps};
use crate::api::{
    CaptureKind, Mode, NameHint, OpKind, Origin, StartReceipt, StartRequest, StepKind, StepNote,
    TunError, TunStatusKind, TunnelEvent, VpnProfile,
};

mod proof;

/// Effects of a start in progress: exactly what the compensation must undo.
#[derive(Default)]
pub(super) struct Work {
    /// Protection held before this start (preserved stop, crash): a failed start keeps it.
    pub prior: Option<CapturePlan>,
    pub plan: Option<CapturePlan>,
    /// `Capture::begin` ran: this start engaged the protection.
    pub began: bool,
    pub core: Option<Arc<dyn CoreProc>>,
    pub slots: Option<SlotSession>,
    pub events: Option<mpsc::Receiver<XrayEvent>>,
    pub warnings: Vec<Msg>,
    /// The server names this start looked up itself, with their answers: kept for the session
    /// once it runs, dropped from the resolver's memory when the start fails (speed3 S3-09).
    pub names: Vec<(String, Vec<IpAddr>)>,
}

/// The upstream decided before any effect.
pub(super) enum Planned {
    Local {
        addr: HostPort,
        kind: ProxyKind,
        owner: Option<PathBuf>,
    },
    Native(Upstream),
    Xray {
        graph: ProxyGraph,
        resolved: Resolved,
        profile: VpnProfile,
    },
    /// WP-12 lab: AmneziaWG on mihomo, chained behind sing-box.
    #[cfg(feature = "lab")]
    Mihomo(Box<super::mihomo::MihomoPlan>),
}

pub(super) fn cancelled_if(op: &CancellationToken) -> AppResult<()> {
    if op.is_cancelled() {
        return Err(AppError::cancelled());
    }
    Ok(())
}

impl Actor {
    /// A start from the lane: admission, then the start.
    pub(super) async fn cmd_start(
        &mut self,
        req: StartRequest,
        cancel: CancellationToken,
        stops: u64,
    ) -> Result<StartReceipt, TunError> {
        // A stop issued after this start was requested wins, even if it was queued first.
        if self.shared.stops.load(Ordering::SeqCst) != stops || cancel.is_cancelled() {
            return Err(AppError::cancelled().into());
        }
        if matches!(self.phase, Phase::Running(_)) {
            let msg = Msg::new("tunnel.runtime.alreadyRunning");
            return Err(TunError::new(ErrorKind::Conflict, msg));
        }
        let op = cancel.child_token();
        self.guard_op(&op);
        // A stop could have passed the first check before the token was registered.
        if self.shared.stops.load(Ordering::SeqCst) != stops || op.is_cancelled() {
            self.clear_op();
            return Err(AppError::cancelled().into());
        }
        // connectlive-a7: a recovery start from outside (the app's failover to a sibling while
        // the helper service waits to restart) continues the crash's recovery operation.
        let recovery = req.origin == Origin::Recovery;
        let result = self.start_run(req, &op, &[], recovery).await;
        self.clear_op();
        result
    }

    /// Leaves a crashed or faulted state before anything new exists. A retained run whose exit
    /// still cannot be proven refuses the start.
    pub(super) async fn retire(&mut self) -> Result<(), TunError> {
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Crashed(c) => {
                self.restart_due = None;
                // A recovery start allocates fresh slots, ports and credentials.
                if let Some(mut slots) = c.slots
                    && let Err(e) = slots.slots.stop_all().await
                {
                    tracing::warn!(error = %e, "crashed run's Xray did not stop");
                    let warning = Msg::new("tunnel.runtime.cleanup.xray");
                    self.phase = Phase::Faulted(Box::new(Retained {
                        core: None,
                        slots: Some(slots),
                        plan: Some(c.plan),
                    }));
                    self.publish(|s| s.warning = Some(warning.clone()));
                    self.announce(TunStatusKind::Error { warning });
                    return Err(previous_not_stopped());
                }
                self.phase = Phase::Adapting(c.plan);
                Ok(())
            }
            Phase::Faulted(mut r) => {
                if let Some(core) = r.core.take()
                    && let Err(e) = core.terminate(self.deps.timings.exit).await
                {
                    tracing::warn!(error = %e, "retained sing-box still not proven gone");
                    r.core = Some(core);
                    self.phase = Phase::Faulted(r);
                    return Err(previous_not_stopped());
                }
                if let Some(mut slots) = r.slots.take()
                    && let Err(e) = slots.slots.stop_all().await
                {
                    tracing::warn!(error = %e, "retained Xray still not proven gone");
                    r.slots = Some(slots);
                    self.phase = Phase::Faulted(r);
                    return Err(previous_not_stopped());
                }
                self.phase = match r.plan {
                    Some(plan) => Phase::Adapting(plan),
                    None => {
                        // Held with no plan to continue it: the next full stop releases it.
                        self.protection_dirty = true;
                        Phase::Idle
                    }
                };
                Ok(())
            }
            other => {
                self.phase = other;
                Ok(())
            }
        }
    }
}

fn previous_not_stopped() -> TunError {
    TunError::new(
        ErrorKind::Conflict,
        Msg::new("tunnel.runtime.previousNotStopped"),
    )
}

impl Actor {
    /// The capture of `kind`; a strategy the host did not supply (TUN without elevation)
    /// answers `Permission`, before anything runs.
    fn supplied(&self, kind: CaptureKind) -> Result<Arc<dyn Capture>, TunError> {
        match kind {
            CaptureKind::Tun => self.deps.tun.clone().ok_or_else(|| {
                let msg = Msg::new("tunnel.runtime.tunUnavailable");
                TunError::new(ErrorKind::Permission, msg)
            }),
            CaptureKind::Proxy => Ok(self.deps.proxy.clone()),
        }
    }

    /// Makes `next` (of `kind`) the strategy of the next session. Protection the previous
    /// strategy still holds (preserved stop, blocking crash outcome, failed release) is released
    /// first: two strategies never share a session; a failed release refuses the start.
    async fn adopt_strategy(
        &mut self,
        kind: CaptureKind,
        next: Arc<dyn Capture>,
    ) -> Result<(), TunError> {
        if kind == self.strategy {
            return Ok(());
        }
        if matches!(self.phase, Phase::Adapting(_)) || self.protection_dirty {
            if let Err(e) = self.capture.release().await {
                tracing::error!(error = %e, "previous strategy's protection not released");
                self.protection_dirty = true;
                let msg = Msg::new("tunnel.runtime.cleanup.protection");
                return Err(TunError::new(e.kind, msg));
            }
            self.protection_dirty = false;
            self.phase = Phase::Idle;
        }
        tracing::info!(strategy = ?kind, "capture strategy changed");
        self.capture = next;
        self.strategy = kind;
        Ok(())
    }
}

impl Actor {
    /// One start under `op` as an operation of its own (p-connect-live): a connect, or the
    /// restart of the crash recovery in flight (its wait was the recovery's first step). The
    /// operation ends with the start, refusals before the first step included. `recovery`: the
    /// caller's start recovers a crash (the lane's or the app's failover).
    pub(super) async fn start_run(
        &mut self,
        req: StartRequest,
        op: &CancellationToken,
        avoid: &[String],
        recovery: bool,
    ) -> Result<StartReceipt, TunError> {
        // A crash recovery's own start or its failover (a restart from `last` after a recovery
        // inherits its origin but is a connect: speed3-a4).
        let recovery = recovery || self.recovering || self.failing_over.is_some();
        let kind = match (recovery, steps::open_op(&self.status)) {
            (true, Some(OpKind::Recovery)) => {
                // Its wait is over: this start is the restart it waited for.
                steps::done_open(&self.status, StepKind::Backoff);
                None
            }
            (true, _) => Some(OpKind::Recovery),
            (false, _) => Some(OpKind::Connect),
        };
        if let Some(kind) = kind {
            self.begin_op(kind);
        }
        let result = self.start_once(req, op, avoid).await;
        self.end_op(result.as_ref().map(|_| ()).map_err(|e| &e.error));
        result
    }

    /// One start under `op`: a new native generation, `StartBegan` / `StartFinished` exactly
    /// once, compensation of every effect on failure. `avoid` = capture identities not to reuse.
    async fn start_once(
        &mut self,
        req: StartRequest,
        op: &CancellationToken,
        avoid: &[String],
    ) -> Result<StartReceipt, TunError> {
        let capture = self.supplied(req.capture)?;
        self.retire().await?;
        self.adopt_strategy(req.capture, capture).await?;
        if req.origin != Origin::Recovery {
            // Every start but a crash recovery (protected restarts included) reopens the
            // auto-restart window (§3.5 (d)).
            self.restart_due = None;
            self.attempt = 0;
            self.failover_tried = false;
            self.slow = 0;
        }
        let prior = match &self.phase {
            Phase::Adapting(plan) => Some(plan.clone()),
            _ => None,
        };
        self.generation += 1;
        let generation = self.generation;
        self.emit(TunnelEvent::StartBegan { generation });
        let mut work = Work {
            prior,
            ..Work::default()
        };
        let result = self.bring_up(&req, op, avoid, &mut work).await;
        match result {
            Ok(session) => {
                let receipt = StartReceipt {
                    generation,
                    pid: session.core.pid(),
                    started_at: session.started_at,
                    engine: session.engine,
                    warnings: std::mem::take(&mut work.warnings),
                };
                for w in &receipt.warnings {
                    self.warn(crate::api::TunWarning::from_msg(w.clone()));
                }
                let started_at = session.started_at;
                self.enter_running(session, work.events.take());
                // After the status shows the session: whoever ends sessions by it never takes
                // these names for the end of a session that did not run yet.
                vpnte_core::resolve::keep_resolved(started_at, &work.names);
                if let Some((profile_id, cause)) = self.failing_over.take() {
                    // Before the finish: whoever judges the run must know which server it is.
                    self.emit(TunnelEvent::FailedOver {
                        generation,
                        profile_id,
                        cause,
                    });
                }
                self.emit(TunnelEvent::StartFinished {
                    generation,
                    ok: true,
                });
                Ok(receipt)
            }
            Err(cause) => {
                self.failing_over = None;
                tracing::warn!(error = %cause, generation, "tunnel start failed");
                if cause.kind != ErrorKind::Cancelled {
                    // S3-09 (e): a remembered answer may be what failed; the next start asks.
                    let names: Vec<String> = work.names.iter().map(|(n, _)| n.clone()).collect();
                    vpnte_core::resolve::drop_names(&names);
                }
                let err = self.compensate(work, cause).await;
                self.emit(TunnelEvent::StartFinished {
                    generation,
                    ok: false,
                });
                Err(err)
            }
        }
    }

    /// The upstream as far as it can be decided without effects. Server names are resolved here
    /// (Xray's always, a native profile's to pin its address), before the protection blocks
    /// the system resolver.
    async fn plan_upstream(
        &self,
        req: &StartRequest,
        engine: Engine,
        op: &CancellationToken,
        work: &mut Work,
    ) -> AppResult<Planned> {
        match &req.mode {
            Mode::LocalProxy { addr, kind } => {
                let addr = config::proxy_addr(addr)?;
                let owner = self
                    .deps
                    .engines
                    .local_proxy(&addr, self.deps.timings.proxy_listen)
                    .await?;
                Ok(Planned::Local {
                    addr,
                    kind: *kind,
                    owner,
                })
            }
            Mode::DirectVpn { profile } => {
                #[cfg(feature = "lab")]
                if engine == Engine::Mihomo {
                    let engines = &*self.deps.engines;
                    let held = work.plan.as_ref().map(|p| self.capture.ports(p));
                    let held = held.unwrap_or_default();
                    let (plan, warnings) = super::mihomo::plan(engines, profile, &held, op).await?;
                    work.warnings.extend(warnings);
                    return Ok(Planned::Mihomo(Box::new(plan)));
                }
                if engine == Engine::SingBox {
                    let policy = EmitPolicy {
                        device: profile.device,
                        tls_compat: tls_compat(req),
                        ..EmitPolicy::default()
                    };
                    let mut upstream =
                        Upstream::native(&profile.profile, &policy).map_err(|e| {
                            AppError::validation(Msg::new("tunnel.runtime.profileUnusable"))
                                .with_source(e)
                        })?;
                    if let Upstream::Native { fragment, .. } = &mut upstream {
                        // Audit item 18: a TLS spoof needs an elevated sing-box; never start a
                        // config that needs rights this process does not have.
                        let elevated = vpnte_winnet::elevation::is_elevated();
                        if vpnte_engine::singbox_config::gate_spoof(fragment, elevated) {
                            let name = profile.profile.name.as_str();
                            let msg = Msg::new("tunnel.runtime.spoofDropped").arg("name", name);
                            work.warnings.push(msg);
                        }
                        let engines = &*self.deps.engines;
                        let named = matches!(
                            profile.profile.server,
                            vpnte_profiles::model::Host::Domain(_)
                        );
                        let mark = named.then(|| steps::begin(&self.status, StepKind::Address));
                        let pinned = pin_native(engines, fragment, op).await;
                        if let Some(mark) = mark {
                            // connectlive-a4: a lookup that found nothing left the name to
                            // sing-box; the step says so, never «найден через DNS».
                            let note = match &pinned {
                                Ok(p) if !p.ahead => StepNote::EngineLookup,
                                _ => StepNote::LookedUp,
                            };
                            steps::end(&self.status, mark, &pinned, Some(note));
                        }
                        work.warnings.extend(pinned?.warnings);
                    }
                    if let vpnte_profiles::model::Host::Domain(name) = &profile.profile.server {
                        // Its pin looked the name up (S3-09 (e): dropped if the start fails).
                        work.names = vec![(name.to_string(), Vec::new())];
                    }
                    return Ok(Planned::Native(upstream));
                }
                let device = profile.device.unwrap_or_default();
                let run = xray_profile(&profile.profile, req);
                let mut graph = xray_config::proxy_graph(&run, device)?;
                work.warnings.extend(xray_warnings(&run, req));
                // S3-09 (b): the app's own answers for this start only (read once).
                let facts = self.deps.inputs.server_facts(&profile.id);
                let (hinted, ask) = hinted(&graph.hosts(), &facts.hints);
                let mut resolved = Resolved {
                    addrs: HashMap::new(),
                    warning: None,
                };
                let named = !hinted.is_empty() || !ask.is_empty();
                let mark = named.then(|| steps::begin(&self.status, StepKind::Address));
                if !ask.is_empty() {
                    let path = ResolvePath::Direct;
                    let looked: AppResult<Resolved> = self
                        .deps
                        .engines
                        .resolve(&ask, path, op)
                        .await
                        .map_err(Into::into);
                    if let Some(mark) = mark {
                        let note = Some(StepNote::LookedUp);
                        steps::end(&self.status, mark, &looked, note);
                    }
                    resolved = looked?;
                } else if let Some(mark) = mark {
                    steps::done(&self.status, mark, Some(StepNote::Ahead));
                }
                work.names = (ask.iter())
                    .map(|n| {
                        (
                            n.clone(),
                            resolved.addrs.get(n).copied().into_iter().collect(),
                        )
                    })
                    .collect();
                if !hinted.is_empty() {
                    tracing::info!(names = hinted.len(), "server names from the app's hints");
                }
                resolved.addrs.extend(hinted);
                work.warnings.extend(resolved.warning.clone());
                graph.substitute(&resolved.addrs);
                Ok(Planned::Xray {
                    graph,
                    resolved,
                    profile: profile.clone(),
                })
            }
        }
    }
}

impl Actor {
    /// Every step of a start; each effect is recorded in `work` before the next await.
    async fn bring_up(
        &mut self,
        req: &StartRequest,
        op: &CancellationToken,
        avoid: &[String],
        work: &mut Work,
    ) -> AppResult<Box<Session>> {
        // Lab live-9 L9-2: the helper service checks a handed-over Smart RU set inside this
        // snapshot (4.7 s of a first connect); only the sing-box config needs it, so it is read
        // beside the capture, the upstream plan and slot A, and awaited at the config.
        let inputs = self.deps.inputs.clone();
        let mut user = Snapshot(tokio::spawn(async move { inputs.snapshot().await }));
        // Decided once, before any effect: the run, the receipt and the status show this engine.
        let engine = run_of(req)?;
        #[cfg(feature = "lab")]
        super::mihomo::admit(&engine, req)?;
        let step = Instant::now();
        let plan = self.capture.prepare(req, avoid).await?;
        tracing::info!(ms = ms_since(step), "capture prepared");
        work.warnings.extend(plan.warnings.iter().cloned());
        work.plan = Some(plan.clone());
        cancelled_if(op)?;
        let step = Instant::now();
        // The adapter list is read-only. A pending stop need not wait for an OS
        // read, and a late answer cannot be used to configure a new process.
        let phys_dns = tokio::select! {
            biased;
            () = op.cancelled() => return Err(AppError::cancelled()),
            dns = self.deps.engines.physical_dns() => dns,
        };
        // S3-09 (d): its own line inside «upstream planned» (ms only, never the resolvers).
        tracing::info!(ms = ms_since(step), "physical dns read");
        let planned = self.plan_upstream(req, engine.kind, op, work).await?;
        tracing::info!(ms = ms_since(step), "upstream planned");
        cancelled_if(op)?;
        let (programs, own): (Vec<PathBuf>, Vec<PathBuf>) = match &planned {
            Planned::Local { owner, .. } => (
                owner.iter().cloned().collect(),
                owner.iter().cloned().collect(),
            ),
            Planned::Native(_) => (Vec::new(), Vec::new()),
            Planned::Xray { .. } => (Vec::new(), vec![self.deps.engines.xray_exe()]),
            // sing-box dials loopback only; mihomo's own traffic is the Proxy-mode case (no TUN).
            #[cfg(feature = "lab")]
            Planned::Mihomo(_) => (Vec::new(), Vec::new()),
        };
        let engine_paths = direct_engines(&*self.deps.engines, req.capture, own);
        let hostname = match &req.mode {
            Mode::DirectVpn { profile } => config::endpoint_is_hostname(&profile.profile),
            Mode::LocalProxy { .. } => false,
        };
        // The app resolved mihomo's peer names itself: sing-box dials only loopback.
        #[cfg(feature = "lab")]
        let hostname = hostname && !matches!(planned, Planned::Mihomo(_));
        let step = Instant::now();
        self.capture.begin(&plan, &programs).await?;
        tracing::info!(ms = ms_since(step), "capture began");
        work.began = true;
        cancelled_if(op)?;
        let slot_a = match &planned {
            Planned::Xray {
                graph,
                resolved,
                profile,
            } => {
                let held = self.capture.ports(&plan);
                let settle = self
                    .start_slot_a(graph, resolved, profile, &held, op, work)
                    .await?;
                let a = work
                    .slots
                    .as_ref()
                    .map(|s| s.endpoints[Slot::A.index()].clone());
                a.map(|a| (profile, a, settle))
            }
            _ => None,
        };
        let guard = self.capture.guard(&plan);
        let beside = runs_beside(
            req,
            self.recovering,
            self.failing_over.is_some(),
            work.prior.is_some(),
            guard,
        );
        let own_traffic = proves_by_traffic(req, self.recovering, work.prior.is_some(), beside);
        let (core_up, core_seen) = oneshot::channel();
        let mut core_seen = own_traffic.then_some(core_seen);
        let mut proving = None;
        if let Some((profile, a, settle)) = &slot_a {
            self.proving(engine);
            let proof = self.prove_exit_a(profile, a, *settle, req.origin, core_seen.take(), op);
            if beside {
                proving = Some(proof);
            } else {
                let ip = proof.await?;
                record_exit_a(work, ip);
            }
        }
        #[cfg(feature = "lab")]
        if let Planned::Mihomo(plan) = &planned {
            self.start_mihomo(plan, op, work).await?;
        }
        let local = matches!(planned, Planned::Local { .. });
        // speed3 S3-03 (feasibility review): the inputs and the routing are part of the core's
        // way up, so a proof beside it runs from the moment slot A accepts, not after them.
        let up = async {
            let step = Instant::now();
            let held =
                (!user.0.is_finished()).then(|| steps::begin(&self.status, StepKind::Routing));
            // Stop need not wait for a pending routing snapshot. Dropping
            // Snapshot aborts the task; normal compensation still owns
            // the capture and any children that already started.
            let user = tokio::select! {
                biased;
                () = op.cancelled() => Err(AppError::cancelled()),
                result = &mut user.0 => result.map_err(AppError::internal).and_then(|u| u),
            };
            if let Some(mark) = held {
                steps::end(&self.status, mark, &user, None);
            }
            let user = user?;
            tracing::info!(ms = ms_since(step), "routing inputs ready");
            let listed_only = user.only_listed.is_some();
            let domain_rules = vpnte_engine::routing::hits::rule_set_digest(&user.domain_rules)
                .map(crate::api::RuleSetProof);
            let (routing, warnings) =
                config::routing(&user, &engine_paths, local, &phys_dns, hostname);
            work.warnings.extend(warnings);
            let warm = req.capture == CaptureKind::Tun && warms_through_tunnel(&routing.dns_rules);
            let parts = Parts {
                plan: &plan,
                planned: &planned,
                routing,
                phys_dns,
                direct_vpn: !local,
            };
            let step = Instant::now();
            let mark = steps::begin(&self.status, StepKind::SingBox);
            let ready = self.spawn_ready(&parts, op, work).await;
            steps::end(&self.status, mark, &ready, None);
            let ready = ready?;
            tracing::info!(ms = ms_since(step), "sing-box ready");
            // From here the traffic of a recovery can be read (L10-2).
            let _ = core_up.send(ready.1.clone());
            let step = Instant::now();
            let timeout = self.deps.timings.capture_ready;
            let kind = match req.capture {
                CaptureKind::Tun => StepKind::Tun,
                CaptureKind::Proxy => StepKind::Inbound,
            };
            let mark = steps::begin(&self.status, kind);
            let captured = async {
                let proof = self.capture.ready(&plan, timeout, op).await?;
                Ok((proof, self.passes(op).await?))
            }
            .await;
            steps::end(&self.status, mark, &captured, None);
            let (proof, passing) = captured?;
            if !passing {
                work.warnings.push(Msg::new("tunnel.runtime.tunSlow"));
            }
            tracing::info!(ms = ms_since(step), "capture ready");
            if warm {
                // S3-05: one per TUN start; option W off (owner default 5): «Подключено» never
                // waits for it, and a dropped request would cancel the dial inside sing-box.
                // After the TUN passes (L11-1): Xray's dial for it no longer waits out the window.
                let (engines, clash) = (self.deps.engines.clone(), ready.1.clone());
                tokio::spawn(async move { engines.warm_dns(&clash).await });
            }
            AppResult::Ok((ready, proof, listed_only, domain_rules))
        };
        let ((core, clash, listeners, compat), proof, listed_only, domain_rules) = match proving {
            Some(proving) => {
                let (exit, up) = tokio::join!(proving, up);
                // The proof's failure is the cause; the core it started meanwhile is compensated.
                let ip = exit?;
                let up = up?;
                record_exit_a(work, ip);
                up
            }
            None => up.await?,
        };
        if let Some(slots) = work.slots.as_mut() {
            // A config default is not read-back proof: select explicitly and read it back.
            self.deps.engines.select(&clash, Slot::A).await?;
            slots.slots.activate(Slot::A)?;
            slots.dns_bootstrap = listeners.dns_bootstrap.unwrap_or_default();
        }
        let native_exit = match (&planned, &req.mode) {
            (Planned::Native(_), Mode::DirectVpn { profile }) => {
                self.prove_native(&profile.profile, &listeners, engine, op)
                    .await?
            }
            _ => None,
        };
        cancelled_if(op)?;
        let logs = self.deps.engines.log_files(work.slots.is_some());
        let endpoints = config::endpoints(&clash, &listeners, &proof, logs);
        let slots = work.slots.take();
        let exit = slots
            .as_ref()
            .map_or(native_exit, |s| s.egress[Slot::A.index()]);
        Ok(Box::new(Session {
            generation: self.generation,
            req: req.clone(),
            plan,
            proof,
            core,
            slots,
            clash,
            listeners,
            compat,
            engine,
            started_at: now_ms(),
            endpoints,
            watch: CancellationToken::new(),
            competing: None,
            carried: Arc::default(),
            listed_only,
            domain_rules,
            exit,
        }))
    }

    /// Slot A of a cold start up to its own SOCKS readiness; its exit proof is
    /// [`Actor::prove_exit_a`]. Returns the proof's settle point ([`settle_of`]).
    async fn start_slot_a(
        &self,
        graph: &ProxyGraph,
        resolved: &Resolved,
        profile: &VpnProfile,
        held: &[u16],
        op: &CancellationToken,
        work: &mut Work,
    ) -> AppResult<Option<Duration>> {
        // `held`: the capture's own listener (L9-1), never handed to a slot.
        let a = SlotEndpoint::allocate(held)?;
        let b = SlotEndpoint::allocate(&[held, &[a.port()]].concat())?;
        let settle = settle_of(graph);
        let (tx, rx) = mpsc::channel(8);
        work.events = Some(rx);
        let launch = SlotLaunch {
            config: xray_config::build_config(graph, &a)
                .to_string()
                .into_bytes(),
            dial_target: resolved
                .addrs
                .values()
                .next()
                .map(|ip| SocketAddr::new(*ip, profile.profile.port)),
        };
        let mut session = SlotSession {
            slots: self.deps.engines.slots(tx),
            endpoints: [a.clone(), b],
            active: Slot::A,
            egress: [None, None],
            balanced: [settle.is_some(), false],
            dns_bootstrap: 0,
            suspect: false,
            restarts: Vec::new(),
        };
        let step = Instant::now();
        let mark = steps::begin(&self.status, StepKind::Xray);
        let started = session.slots.start(Slot::A, a.clone(), launch, op).await;
        work.slots = Some(session);
        let started: AppResult<()> = started.map_err(Into::into);
        steps::end(&self.status, mark, &started, Some(StepNote::SlotA));
        started?;
        tracing::info!(ms = ms_since(step), "slot A accepts");
        Ok(settle)
    }
}

/// The programs reach the new core while slot A is proven, so their bytes back through the slot
/// prove its server as well as an echo does (the switch's `confirm_by_traffic` rule). A crash
/// recovery's programs reconnect through it (L10-2: the system proxy and the TUN's routes stay);
/// so do a user's after a preserved stop, the capture held from before (lab live-13 L13-2: a
/// user's connect is no background check, it does not wait out the name's handshake budget
/// behind them). A fresh start keeps the gated echo: nobody is routed into its server before it
/// returns (the system proxy is written after it; a TUN's routes and filters are new).
fn proves_by_traffic(req: &StartRequest, recovering: bool, prior: bool, beside: bool) -> bool {
    beside && (recovering || (req.origin == Origin::User && prior))
}

/// The core and its capture start beside slot A's exit proof (speed3 S3-03, S3-08). Under a kill
/// switch that holds the block (a recovery, a protected restart) traffic waits either way
/// (conn5). A Proxy start reaches nobody before its system proxy is written after the start; a
/// crash recovery's server carried this user's traffic until the crash; under «Строгий» the
/// block holds everything without a session, so a TUN start changes nothing for the user but
/// its speed (S3-08, first commit: «Стандартный» and «Выкл» wait for the owner, question 32).
/// A failover's sibling never carried this user's traffic: with the kill switch Off it keeps
/// the order, nobody is routed into an unproven server. Neither does a restart built from the
/// last start after a recovery (an adaptive move to a sibling, a config change): it inherits
/// the recovery's origin but is no crash recovery (`recovering`: `retry`'s own start).
fn runs_beside(
    req: &StartRequest,
    recovering: bool,
    failing_over: bool,
    prior: bool,
    guard: KillSwitchLevel,
) -> bool {
    let strict_tun = req.capture == CaptureKind::Tun && guard == KillSwitchLevel::Strict;
    let own = req.capture == CaptureKind::Proxy || recovering || strict_tun;
    (!failing_over && own) || (prior && guard != KillSwitchLevel::Off)
}

/// The session's DNS rules leave [`WARM_NAME`] on `dns-remote`, the DoH through the tunnel: no
/// rule sends it to the local network's resolver (S3-05, security review condition 1). A rule
/// this cannot read (a regex) counts as one that might.
pub(super) fn warms_through_tunnel(dns_rules: &[Value]) -> bool {
    let names_it = |rule: &Value| {
        let list = |key: &str| {
            let values = rule
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            values
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
        };
        let suffix = |s: String| {
            let s = s.trim_start_matches('.');
            WARM_NAME == s || WARM_NAME.ends_with(&format!(".{s}"))
        };
        list("domain").any(|d| d == WARM_NAME)
            || list("domain_suffix").any(suffix)
            || list("domain_keyword").any(|k| WARM_NAME.contains(k.as_str()))
            || rule.get("domain_regex").is_some()
    };
    let direct = |rule: &&Value| rule.get("server").and_then(Value::as_str) == Some(DNS_DIRECT);
    !dns_rules.iter().filter(direct).any(names_it)
}

/// The app's hints for `hosts` (S3-09 (b), this start only): per hinted name the address a
/// lookup here could have answered (`may_be_server`, never our TUN's own networks), IPv4
/// first; the other names are asked. A hint names its host: it never stands in for another.
fn hinted(hosts: &[String], hints: &[NameHint]) -> (HashMap<String, IpAddr>, Vec<String>) {
    let usable = |ip: &&IpAddr| {
        let ours = match ip {
            IpAddr::V4(v4) => TUN_V4.contains(v4),
            IpAddr::V6(v6) => TUN_V6.contains(v6),
        };
        vpnte_core::resolve::may_be_server(**ip) && !ours
    };
    let mut found = HashMap::new();
    let mut ask = Vec::new();
    for host in hosts {
        let hint = hints.iter().find(|h| h.name.eq_ignore_ascii_case(host));
        let ip = hint.and_then(|h| h.addrs.iter().filter(usable).min_by_key(|ip| ip.is_ipv6()));
        match ip {
            Some(ip) => {
                found.insert(host.clone(), *ip);
            }
            None => ask.push(host.clone()),
        }
    }
    (found, ask)
}

/// Slot A's proven exit, kept for the switch's comparison (`None`: proven by its traffic, no
/// address read).
fn record_exit_a(work: &mut Work, ip: Option<IpAddr>) {
    if let Some(s) = work.slots.as_mut() {
        s.egress[Slot::A.index()] = ip;
    }
}

/// The inputs snapshot a start reads beside its first steps (lab live-9 L9-2). Review
/// speed2-b5: only the start that consumes the snapshot lets it finish. A start that returns
/// before (a failed plan, a cancel) aborts it, so a snapshot left running never writes its
/// rule-set report over a later start's: the helper service writes that report at the end.
struct Snapshot(tokio::task::JoinHandle<AppResult<UserInputs>>);

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Milliseconds since `at`, for the per-step timing lines (speed audit conn1: one lab run shows
/// where the seconds of a start go).
pub(super) fn ms_since(at: Instant) -> u64 {
    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Xray's burst observatory ping timeout when the provider sets none.
const OBSERVATORY_TIMEOUT: Duration = Duration::from_secs(5);
/// A provider's longer timeout still leaves the proof room for one request after it.
const SETTLE_CAP: Duration = Duration::from_secs(10);
/// The proof starts a little after Xray and its observatory's first round.
const SETTLE_MARGIN: Duration = Duration::from_millis(500);

/// When the balancer of a provider graph has judged its members, counted from the proof's start;
/// `None` when no balancer picks the route. Xray's observatory pings every member at start and a
/// member is "best" until its ping has failed (after the ping timeout), so a dead member may take
/// the first connections (lab live-7 F1: both echo requests went to a member that never
/// answered, and the start failed on a working server).
pub(super) fn settle_of(graph: &ProxyGraph) -> Option<Duration> {
    let ProxyGraph::Native(g) = graph else {
        return None;
    };
    g.entry.get("balancerTag")?;
    let timeout = g
        .burst_observatory
        .as_ref()
        .and_then(|o| o.pointer("/pingConfig/timeout"))
        .and_then(serde_json::Value::as_str)
        .and_then(go_duration)
        .unwrap_or(OBSERVATORY_TIMEOUT);
    Some(timeout.min(SETTLE_CAP) + SETTLE_MARGIN)
}

/// A Go duration as Xray configs write them (`5s`, `1m30s`, `500ms`); `None` when malformed.
fn go_duration(text: &str) -> Option<Duration> {
    let mut rest = text.trim();
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let value: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit] {
            "ms" => value / 1000.0,
            "s" => value,
            "m" => value * 60.0,
            "h" => value * 3600.0,
            _ => return None,
        };
        // A provider can supply several individually representable terms whose
        // sum overflows before settle_of gets a chance to cap it.
        total = total.checked_add(Duration::try_from_secs_f64(seconds).ok()?)?;
        rest = &rest[unit..];
    }
    Some(total).filter(|d| !d.is_zero())
}

#[cfg(test)]
mod proof_tests;
#[cfg(test)]
mod settle_tests;
