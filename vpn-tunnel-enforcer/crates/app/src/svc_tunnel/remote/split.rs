//! One runtime for the lifecycle over two hosts: Tunnel mode in the helper service ([`Remote`],
//! while it is installed), proxy mode — and an elevated app's own Tunnel mode — in this process.
//! The lifecycle's contract holds across both: one status and one event stream from the host it
//! drives now, generations that keep increasing when the host changes, the status before its
//! event, and every event of an operation out before the call returns (a flush through the
//! forwarder after each call).
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{AdaptiveMode, KillSwitchLevel, OutboundFault};
use vpnte_tunnel::api::{
    CaptureKind, ExitInfo, Mode, Origin, OwnerCheck, RestartOptions, Runtime, StartReceipt,
    StartRequest, StopOptions, StopReceipt, SwitchOutcome, SwitchReceipt, TunError, TunStatus,
    TunnelEvent, VpnProfile,
};
use vpnte_tunnel::runtime::Failover;

use super::failover::{Attempt, Confirmed, Control, ServiceFailover};
use super::gens::Gens;
use super::{Link, Remote};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Host {
    Local,
    Service,
}

/// How a foreground command that still owns its turn affects recovery.
enum Update<'a> {
    Started(&'a StartRequest),
    Restarted,
    Stopped { forget: bool },
    Unchanged,
}

/// The lifecycle's runtime.
#[derive(Clone)]
pub(in crate::svc_tunnel) struct Split(Arc<Inner>);

struct Inner {
    local: Arc<dyn Runtime>,
    remote: Remote,
    /// The host the lifecycle drives now and the generations handed out so far.
    active: Mutex<(Host, Gens)>,
    status: watch::Sender<TunStatus>,
    events: broadcast::Sender<TunnelEvent>,
    flush: mpsc::Sender<oneshot::Sender<()>>,
    /// The server list's live siblings, for Tunnel mode's failover ([`ServiceFailover`]).
    failover: OnceLock<Arc<dyn Failover>>,
    /// The last start the service runs (a failover starts a sibling with its settings).
    last: Mutex<Option<StartRequest>>,
    service_failover: Mutex<ServiceFailover>,
}

impl Split {
    /// The forwarder lives as long as the hosts do, not until the app's shutdown token: the
    /// quit cancels that before the tunnel's last stop, whose status must still reach the
    /// lifecycle (owner logs O-1).
    pub(in crate::svc_tunnel) fn spawn(local: Arc<dyn Runtime>, remote: Remote) -> Self {
        let (flush, flushes) = mpsc::channel(8);
        let status = watch::channel(local.status().borrow().clone()).0;
        let inner = Arc::new(Inner {
            local,
            remote,
            active: Mutex::new((Host::Local, Gens::default())),
            status,
            events: broadcast::channel(256).0,
            flush,
            failover: OnceLock::new(),
            last: Mutex::new(None),
            service_failover: Mutex::default(),
        });
        // Subscribed here, before any call can run: nothing a host sends is missed.
        let sources = [
            (Host::Local, inner.local.subscribe(), inner.local.status()),
            (
                Host::Service,
                inner.remote.subscribe(),
                inner.remote.status(),
            ),
        ];
        tokio::spawn(forward(inner.clone(), sources, flushes));
        Self(inner)
    }

    pub(in crate::svc_tunnel) fn remote(&self) -> &Remote {
        &self.0.remote
    }

    /// The lifecycle drives the helper service: its engines and their logs are there.
    pub(in crate::svc_tunnel) fn in_service(&self) -> bool {
        self.0.active.lock().0 == Host::Service
    }

    /// Tunnel mode fails over through `policy` (speed audit conn2; set once at start-up).
    pub(in crate::svc_tunnel) fn set_failover(&self, policy: Arc<dyn Failover>) {
        let _ = self.0.failover.set(policy);
    }

    /// Called before the first await, even for preserved stops and host changes.
    fn intervene(&self) -> Control {
        self.0.service_failover.lock().intervene()
    }

    fn finish(&self, host: Host, control: Control, update: Update<'_>) {
        if host != Host::Service {
            return;
        }
        let mut recovery = self.0.service_failover.lock();
        let started = matches!(update, Update::Started(_) | Update::Restarted);
        let stopping = matches!(update, Update::Stopped { .. });
        if recovery.finish(control, started, stopping) {
            match update {
                Update::Started(req) => *self.0.last.lock() = Some(req.clone()),
                Update::Stopped { forget: true } => *self.0.last.lock() = None,
                _ => {}
            }
        }
    }

    /// The lifecycle drives the helper service from now on: its stop of a session the service
    /// kept must reach the service, also when the connect that failed never got there.
    pub(in crate::svc_tunnel) fn drive_service(&self) {
        self.intervene();
        self.activate(Host::Service);
        // At once, not through the forwarder: the lifecycle's next stop reads it.
        let now = self.0.remote.status().borrow().clone();
        self.0.status.send_replace(now);
    }

    /// Where a start of `capture` runs: Tunnel mode in the service while it is installed.
    fn host_for(&self, capture: CaptureKind) -> Host {
        match capture {
            CaptureKind::Tun if self.0.remote.installed() => Host::Service,
            _ => Host::Local,
        }
    }

    fn runtime(&self, host: Host) -> &dyn Runtime {
        match host {
            Host::Local => self.0.local.as_ref(),
            Host::Service => &self.0.remote,
        }
    }

    fn active(&self) -> &dyn Runtime {
        self.runtime(self.0.active.lock().0)
    }

    /// The lifecycle drives `host` from now on.
    fn activate(&self, host: Host) -> &dyn Runtime {
        let mut active = self.0.active.lock();
        if active.0 != host {
            tracing::info!(?host, "tunnel host changed");
            active.0 = host;
            active.1.relink();
            self.0
                .status
                .send_replace(self.runtime(host).status().borrow().clone());
        }
        self.runtime(host)
    }

    /// Returns once the forwarder passed on every event the hosts sent so far.
    async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.0.flush.send(tx).await.is_ok() {
            let _ = rx.await;
        }
    }

    fn receipt(&self, mut receipt: StartReceipt) -> StartReceipt {
        receipt.generation = self.0.active.lock().1.native(receipt.generation);
        receipt
    }
}

/// Mirrors the active host's status and events into the split's own.
/// A host's event stream and status watch, as the forwarder follows them.
type Source = (
    Host,
    broadcast::Receiver<TunnelEvent>,
    watch::Receiver<TunStatus>,
);

async fn forward(
    inner: Arc<Inner>,
    mut events: [Source; 2],
    mut flushes: mpsc::Receiver<oneshot::Sender<()>>,
) {
    loop {
        let [(_, local, local_status), (_, remote, remote_status)] = &mut events;
        tokio::select! {
            biased;
            // A host whose stream closed is gone (its actor ended): nothing more to mirror.
            e = local.recv() => if !inner.pass(Host::Local, e, local_status).await { return },
            e = remote.recv() => if !inner.pass(Host::Service, e, remote_status).await { return },
            Ok(()) = local_status.changed() => inner.mirror(Host::Local, local_status),
            Ok(()) = remote_status.changed() => inner.mirror(Host::Service, remote_status),
            Some(ack) = flushes.recv() => {
                // Everything sent before the flush was asked for is queued here: pass it first.
                for (host, rx, status) in &mut events {
                    loop {
                        let e = match rx.try_recv() {
                            Ok(e) => Ok(e),
                            Err(TryRecvError::Lagged(n)) => Err(RecvError::Lagged(n)),
                            Err(_) => break,
                        };
                        inner.pass(*host, e, status).await;
                    }
                }
                let _ = ack.send(());
            }
        }
    }
}

/// Tunnel mode's failover: the next live sibling through the service; a sibling that does not
/// start hands the outage back to the service's own schedule for the first server.
async fn fail_over(inner: Arc<Inner>, attempt: Attempt, link: Link) {
    // A provider may ignore its cancellation argument. Drop the whole lookup,
    // input read, start or retry independently of the provider in that case.
    tokio::select! {
        biased;
        () = link.gone.cancelled() => {},
        () = inner.remote.0.shutdown.cancelled() => {},
        _ = attempt.run(try_sibling(&inner, &attempt, &link)) => return,
    }
    let mut recovery = inner.service_failover.lock();
    if recovery.current(&attempt) {
        recovery.interrupt();
    }
}

async fn try_sibling(inner: &Inner, attempt: &Attempt, link: &Link) {
    let policy = inner.failover.get().cloned();
    let last = inner.last.lock().clone();
    let (Some(policy), Some(last)) = (policy, last) else {
        return;
    };
    let cancel = attempt.cancel();
    let Some(sibling) = policy.next_live_sibling(cancel).await else {
        tracing::info!("tunnel failover: no live sibling; the service keeps its schedule");
        return;
    };
    let (id, name) = (sibling.id.clone(), sibling.profile.name.clone());
    let req = StartRequest {
        mode: Mode::DirectVpn { profile: sibling },
        origin: Origin::Recovery,
        ..last
    };
    let start = async {
        let prepared = inner.remote.tunnel_start(&req, cancel).await?;
        let Some(tx) = inner.service_failover.lock().begin(attempt, id, name) else {
            return Ok::<_, TunError>(());
        };
        tracing::info!("tunnel failover: the server keeps quiet; a sibling starts");
        let receipt = inner.remote.start_sibling(link, prepared, cancel).await?;
        let mut active = inner.active.lock();
        let recovery = inner.service_failover.lock();
        if active.0 == Host::Service && link.live() && recovery.current(attempt) {
            *inner.last.lock() = Some(req);
            let _ = tx.send(active.1.native(receipt.generation));
        }
        Ok(())
    };
    if let Err(e) = start.await {
        if !inner.service_failover.lock().abandon(attempt) {
            return;
        }
        tracing::warn!(error = %e, "tunnel failover: the sibling did not start");
        inner.remote.retry_sibling(link, cancel).await;
    }
}

impl Inner {
    fn is_active(&self, host: Host) -> bool {
        self.active.lock().0 == host
    }

    fn mirror(&self, host: Host, status: &mut watch::Receiver<TunStatus>) {
        let now = status.borrow_and_update().clone();
        if self.is_active(host) {
            self.status.send_replace(now);
        }
    }

    /// Passes one event of `host` on when it is the active one; `false` when its stream closed.
    async fn pass(
        self: &Arc<Self>,
        host: Host,
        event: Result<TunnelEvent, RecvError>,
        status: &mut watch::Receiver<TunStatus>,
    ) -> bool {
        if matches!(event, Err(RecvError::Closed)) {
            return false;
        }
        if !self.is_active(host) {
            return true;
        }
        // The status first: the host changed it before this event.
        if status.has_changed().unwrap_or(false) {
            self.mirror(host, status);
        }
        match event {
            Ok(e) => {
                let e = {
                    let mut active = self.active.lock();
                    if active.0 != host {
                        return true;
                    }
                    active.1.event(e)
                };
                if host == Host::Service {
                    // Only a matched successful finish needs a receipt. The
                    // independent reader answers; neither it nor Stop waits
                    // on this forwarder's flush to deliver the answer.
                    let proof = self.service_failover.lock().proof(&e);
                    let confirmed = match proof {
                        Some(proof) => proof.confirmed().await,
                        None => None,
                    };
                    if self.is_active(host) {
                        self.follow_service(e, confirmed);
                    }
                } else {
                    let _ = self.events.send(e);
                }
            }
            // Lost events mean no generation proof. Keep normal resync.
            Err(_) => {
                if host == Host::Service {
                    self.service_failover.lock().interrupt();
                }
                self.mirror(host, status);
            }
        }
        true
    }

    /// Emit failover evidence immediately before the matching finish, as
    /// required by the lifecycle. The normal event is always delivered.
    fn follow_service(self: &Arc<Self>, event: TunnelEvent, confirmed: Option<Confirmed>) {
        let mut recovery = self.service_failover.lock();
        let link = if matches!(event, TunnelEvent::RestartScheduled { .. }) {
            self.remote
                .0
                .link
                .try_lock()
                .ok()
                .and_then(|slot| slot.as_ref().filter(|l| l.live()).cloned())
        } else {
            None
        };
        let direct = link.is_some()
            && self.failover.get().is_some()
            && self
                .last
                .lock()
                .as_ref()
                .is_some_and(|last| matches!(last.mode, Mode::DirectVpn { .. }));
        let step = recovery.on_event(&event, direct, confirmed);
        if let Some(before) = step.before {
            let _ = self.events.send(before);
        }
        let _ = self.events.send(event);
        for then in step.then {
            let _ = self.events.send(then);
        }
        if let (Some(id), Some(policy)) = (step.commit, self.failover.get()) {
            policy.commit(&id);
        }
        if step.start
            && let (Some(attempt), Some(link)) = (recovery.attempt(), link)
        {
            tokio::spawn(fail_over(self.clone(), attempt, link));
        }
    }
}

#[async_trait]
impl Runtime for Split {
    async fn start(
        &self,
        req: StartRequest,
        cancel: CancellationToken,
    ) -> Result<StartReceipt, TunError> {
        let control = self.intervene();
        let host = self.host_for(req.capture);
        let started = self.activate(host).start(req.clone(), cancel).await;
        self.flush().await;
        self.finish(
            host,
            control,
            if started.is_ok() {
                Update::Started(&req)
            } else {
                Update::Unchanged
            },
        );
        started.map(|r| self.receipt(r))
    }

    async fn stop(&self, opts: StopOptions) -> StopReceipt {
        let control = self.intervene();
        let (host, keep) = (self.0.active.lock().0, opts.preserve_last);
        let receipt = self.runtime(host).stop(opts).await;
        self.flush().await;
        self.finish(
            host,
            control,
            Update::Stopped {
                forget: receipt.runtime_stopped && !keep,
            },
        );
        receipt
    }

    async fn restart_protected(
        &self,
        reason: String,
        next: StartRequest,
        opts: RestartOptions,
    ) -> Result<StartReceipt, TunError> {
        let control = self.intervene();
        let host = self.host_for(next.capture);
        let started = self
            .activate(host)
            .restart_protected(reason, next.clone(), opts)
            .await;
        self.flush().await;
        self.finish(
            host,
            control,
            if started.is_ok() {
                Update::Started(&next)
            } else {
                Update::Unchanged
            },
        );
        started.map(|r| self.receipt(r))
    }

    async fn restart_with_last(&self, reason: String) -> Result<Option<StartReceipt>, TunError> {
        let control = self.intervene();
        let host = self.0.active.lock().0;
        let started = self.runtime(host).restart_with_last(reason).await;
        self.flush().await;
        self.finish(
            host,
            control,
            if matches!(&started, Ok(Some(_))) {
                Update::Restarted
            } else {
                Update::Unchanged
            },
        );
        started.map(|r| r.map(|r| self.receipt(r)))
    }

    async fn restart_adaptive(
        &self,
        mode: AdaptiveMode,
        reason: String,
        profile: Option<VpnProfile>,
    ) -> Result<StartReceipt, TunError> {
        let control = self.intervene();
        let host = self.0.active.lock().0;
        let started = self
            .runtime(host)
            .restart_adaptive(mode, reason, profile)
            .await;
        self.flush().await;
        self.finish(
            host,
            control,
            if started.is_ok() {
                Update::Restarted
            } else {
                Update::Unchanged
            },
        );
        started.map(|r| self.receipt(r))
    }

    async fn switch_upstream(
        &self,
        next: StartRequest,
        cancel: CancellationToken,
        is_owner: OwnerCheck,
    ) -> Option<SwitchReceipt> {
        let control = self.intervene();
        let host = self.0.active.lock().0;
        let switched = self
            .runtime(host)
            .switch_upstream(next.clone(), cancel, is_owner)
            .await;
        self.flush().await;
        let committed = switched.as_ref().is_some_and(|r| {
            r.committed && !r.ownership_lost && r.outcome == SwitchOutcome::Success
        });
        self.finish(
            host,
            control,
            if committed {
                Update::Started(&next)
            } else {
                Update::Unchanged
            },
        );
        switched
    }

    async fn retry_now(&self) -> bool {
        let control = self.intervene();
        let host = self.0.active.lock().0;
        let retried = self.runtime(host).retry_now().await;
        self.flush().await;
        self.finish(
            host,
            control,
            if retried {
                Update::Restarted
            } else {
                Update::Unchanged
            },
        );
        retried
    }

    async fn set_kill_switch(&self, level: KillSwitchLevel) {
        self.active().set_kill_switch(level).await;
    }

    fn status(&self) -> watch::Receiver<TunStatus> {
        self.0.status.subscribe()
    }

    fn subscribe(&self) -> broadcast::Receiver<TunnelEvent> {
        self.0.events.subscribe()
    }

    fn last_exit(&self) -> Option<ExitInfo> {
        self.active().last_exit()
    }

    fn recent_fault(&self) -> Option<OutboundFault> {
        self.active().recent_fault()
    }
}
