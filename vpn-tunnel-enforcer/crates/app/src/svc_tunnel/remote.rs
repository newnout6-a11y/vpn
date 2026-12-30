//! Tunnel mode through the helper service (owner decision 12.11.2026). [`Remote`] is the tunnel
//! runtime over the service's pipe — the same `Runtime` the lifecycle, the automation and the UI
//! already drive, so none of them changes — and [`Split`] puts it next to this process's own
//! runtime: Tunnel-mode starts go to the service, proxy-mode starts stay here.
//!
//! The pipe's server must run the installed service exe (research `service.md` §3: a pipe someone
//! else created is refused before anything is sent). A session the service kept after this app's
//! window crashed (owner question 23) is parked at connect: it is not shown as running until the
//! lifecycle's own connect of the same upstream takes it over (`start`), so nothing stops it on
//! the way; Quit and Disconnect send a stop as before. A link lost without the app asking (the
//! service restarted and resumes its session) is shown as ended, then re-attached the same way
//! (`reattach`, p-follow); a drop the kill switch held stays paused meanwhile, and the resumed
//! run joins that pause as its recovery (`adopt`, fix-follow).
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{Notice, OutboundFault};
use vpnte_base::{AppError, ErrorKind, Msg};
use vpnte_core::store::Store;
use vpnte_probes::leak::SelfTestResult;
use vpnte_service::pipe::client::{CallError, Client, Frames, Incoming, Requests, ServerCheck};
use vpnte_service::proto::{
    ErrorCode, Event, KeptSession, KillSwitchStateWire, PROTOCOL, Reply, Request, RuleSetsWire,
    StatusReply, StatusWire, TunnelEventWire, WireError,
};
use vpnte_tunnel::api::{
    CaptureKind, ExitInfo, TunError, TunStatus, TunStatusKind, TunWarning, TunnelEvent,
};
use vpnte_tunnel::runtime::InputsSource;

use crate::boot::service::Presence;
use crate::svc_core::docs::ProtectionDoc;

mod calls;
#[cfg(test)]
mod elevated;
mod failover;
mod gens;
pub(super) mod guard;
#[cfg(test)]
mod presence_tests;
mod runtime;
mod split;
mod start;
#[cfg(test)]
mod tests;

pub(super) use split::Split;

/// How long a connect waits for a busy pipe.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one call waits for a service the SCM reports as starting or running but whose pipe
/// is not there yet: after a Windows restart the app's autostart runs at sign-in, in parallel
/// with the automatic services (p-live-fix). The pauses double from the first to the last.
const START_WAIT: Duration = Duration::from_secs(45);
const START_PAUSES: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(4));
/// A service the SCM did not know is looked for again at most this often (it may have been out
/// of reach, or installed meanwhile): "missing" is never kept for the whole run.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// Start-up connects to the service (`attach`), and the pause between them.
const ATTACH_TRIES: u32 = 5;
const ATTACH_PAUSE: Duration = Duration::from_secs(2);
/// Connects after a lost link (`reattach`): Windows restarts a crashed service after 5 s, then
/// 10 s; a third crash (60 s) is left to the next connect, which parks the session as well.
const REATTACH_TRIES: u32 = 12;
/// Status reads after the re-link while the restarted service may still be starting the session
/// it resumes (it is offered for a take-over once its engine runs).
const RESUME_TRIES: u32 = 5;
/// While no link is up the SCM is asked this often ([`Remote::keep_linked`]).
const RELINK_POLL: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(10)
};

/// The tunnel runtime in the helper service.
#[derive(Clone)]
pub(crate) struct Remote(Arc<Inner>);

struct Inner {
    /// The service is installed (read at start and after an install from Settings).
    installed: AtomicBool,
    /// The SCM says it is coming up and its pipe is not answering yet (p-live-fix).
    starting: AtomicBool,
    /// A re-attach after a loss runs: it links and takes over by itself.
    reattaching: AtomicBool,
    /// When the SCM was last asked while the service was not installed.
    looked: Mutex<Option<std::time::Instant>>,
    /// What the SCM "says" about a private test pipe's service (`None`: stopped).
    #[cfg(test)]
    test_presence: Mutex<Option<Presence>>,
    /// The protocol the last link speaks (0: no link yet); the apps page says when an older
    /// service cannot carry its scope (p-app-split).
    protocol: AtomicU32,
    /// The last link's Hello was refused for its version: the service is too old to speak to
    /// (review wire5-a1).
    outdated: AtomicBool,
    /// A private test pipe served by anyone; `None` = the service's pipe, served by its exe.
    test_pipe: Option<String>,
    inputs: Arc<dyn InputsSource>,
    protection: Arc<Store<ProtectionDoc>>,
    status: watch::Sender<TunStatus>,
    events: broadcast::Sender<TunnelEvent>,
    /// Kill-switch notices of the service (blocked traffic, skipped exceptions).
    notices: broadcast::Sender<Notice>,
    /// The service's latest leak self-test of the shown session (protocol 2, p-svc-recheck).
    self_test: watch::Sender<Option<SelfTestResult>>,
    /// Counts links lost without the app asking (the service restarted): each one re-attaches.
    losses: watch::Sender<u64>,
    link: tokio::sync::Mutex<Option<Link>>,
    state: Mutex<State>,
    shutdown: CancellationToken,
    /// The selected server's names resolved before the click (S3-09 (b)): a start's hints.
    ahead: std::sync::OnceLock<Arc<super::warm::Ahead>>,
    /// The server list, whose key checks tell a user's switch it may select first (S3-07).
    servers: std::sync::OnceLock<Arc<vpnte_servers::store::Servers>>,
}

type Replies = calls::Calls<Result<Reply, WireError>>;

/// A live connection and its own request namespace. Do not pass the requests
/// half alone to a delayed task: a new link starts numbering from scratch.
#[derive(Clone)]
struct Link {
    requests: Requests,
    calls: Arc<Replies>,
    /// Cancelled if the owner drops the in-progress handshake.
    aborted: CancellationToken,
    /// Cancelled only after this reader has finished all state changes.
    gone: CancellationToken,
}

impl Link {
    fn live(&self) -> bool {
        !self.aborted.is_cancelled() && !self.calls.closed()
    }
}

#[derive(Default)]
struct State {
    last_exit: Option<ExitInfo>,
    recent_fault: Option<OutboundFault>,
    /// A session the service kept for this user, not taken over yet; its status waits here.
    kept: Option<KeptSession>,
    parked: Option<Snapshot>,
    /// A new connection whose first view is not in yet: nothing is shown meanwhile.
    attaching: bool,
    /// Re-attached after a lost link: what the restarted service starts by itself (the session
    /// it resumes) waits for the take-over; any operation of the app ends the wait.
    waiting: bool,
    gens: gens::Gens,
    /// The Smart RU lists the service's last start ran (protocol 4, psmart-b2).
    rule_sets: Option<RuleSetsWire>,
}

impl State {
    /// A reply and the pushes following it have already been applied in
    /// receive order. Only the still confirmed run may be parked for adoption.
    fn park_confirmed(&mut self) -> bool {
        let Some(kept) = self.parked.as_ref().and_then(|s| s.confirmed.clone()) else {
            return false;
        };
        self.kept = Some(kept);
        self.waiting = false;
        true
    }
}

/// The sample is evidence for this status, not a cache across sessions.
struct Snapshot {
    status: TunStatus,
    sample: Option<SelfTestResult>,
    /// Only a solicited Status reply can confirm a kept session. A later
    /// push can refresh its evidence, but cannot create or revive a receipt.
    confirmed: Option<KeptSession>,
}

impl From<StatusWire> for Snapshot {
    fn from(mut wire: StatusWire) -> Self {
        let sample = if wire.running && wire.capture == Some(CaptureKind::Tun) {
            wire.self_test.take()
        } else {
            None
        };
        Self {
            status: wire.into(),
            sample,
            confirmed: None,
        }
    }
}

impl Snapshot {
    fn follow(&mut self, previous: Option<Self>) {
        if let Some(old) = previous
            && self.status.running
            && self.status.pid.is_some()
            && old.status.pid == self.status.pid
            && old.status.started_at == self.status.started_at
            && old.status.capture == self.status.capture
            && old.status.session == self.status.session
            && old.status.engine == self.status.engine
        {
            self.confirmed = old.confirmed;
        }
    }

    fn show(self, inner: &Inner) {
        // Frequent pushes of unchanged status must not wake the dashboard.
        inner.status.send_if_modified(|shown| {
            if *shown == self.status {
                return false;
            }
            *shown = self.status;
            true
        });
        inner.show_test(self.sample);
    }
}

impl Inner {
    fn show_test(&self, sample: Option<SelfTestResult>) {
        self.self_test.send_if_modified(|shown| {
            if *shown == sample {
                return false;
            }
            *shown = sample;
            true
        });
    }
}

fn lost() -> CallError {
    CallError::Pipe(AppError::msg(
        ErrorKind::Network,
        Msg::new("service.pipe.lost"),
    ))
}

/// The pipe client's "nobody serves the pipe" (no service, or one not up yet).
const PIPE_ABSENT: &str = "service.pipe.unavailable";

/// A failed connect as one true, calm line (p-live-fix): the pipe that is not there says why
/// from the SCM's state, a refused server says another program answers; anything else (busy,
/// denied) keeps the pipe client's own sentence.
fn truthful(err: AppError, presence: Presence) -> AppError {
    let key = match err.msg.as_ref().map(|m| m.key.as_ref()) {
        Some(PIPE_ABSENT) => match presence {
            Presence::Missing => "app.service.missing",
            Presence::Starting | Presence::Running => "app.service.starting",
            Presence::Stopped | Presence::Stopping => "app.service.stopped",
        },
        Some("service.pipe.notOurs") => "app.service.refused",
        _ => return err,
    };
    AppError {
        msg: Some(Msg::new(key)),
        ..err
    }
}

/// The service refused the Hello for its version and is the old side (review wire5-a1): its
/// refusal names a protocol below this app's, or none (a service before p-fix-review8; then only
/// this app's own installer or update can have put it on the PC, so it is the older one). A
/// newer service (another Windows user's newer app updated it) names a higher protocol: this app
/// is the old side, and the service's own message says «Обновите приложение».
fn too_old<T>(hello: &Result<T, CallError>) -> bool {
    matches!(hello, Err(CallError::Service(w)) if old_service(w))
}

fn old_service(refusal: &WireError) -> bool {
    refusal.code == ErrorCode::Version
        && refusal
            .service_protocol()
            .is_none_or(|theirs| theirs < PROTOCOL)
}

/// A Hello refused by an older service says what helps: the service's update (its own message
/// says to update the app, which is the newer side then).
fn outdated(err: CallError) -> CallError {
    match err {
        CallError::Service(w) if old_service(&w) => CallError::Pipe(AppError::msg(
            ErrorKind::Validation,
            Msg::new("app.service.outdated"),
        )),
        other => other,
    }
}

/// A failed call as the runtime's error: the service's own message, or the pipe's.
fn tun_error(err: CallError) -> TunError {
    match err {
        CallError::Service(wire) => TunError {
            error: AppError::msg(wire.kind, wire.msg),
            warnings: wire.warnings,
        },
        CallError::Pipe(err) => TunError::from(err),
    }
}

fn unexpected(reply: &Reply) -> CallError {
    tracing::warn!(?reply, "unexpected service reply");
    CallError::Pipe(AppError::msg(
        ErrorKind::Internal,
        Msg::new("service.pipe.badReply"),
    ))
}

impl Remote {
    pub(super) fn new(
        inputs: Arc<dyn InputsSource>,
        protection: Arc<Store<ProtectionDoc>>,
        shutdown: CancellationToken,
    ) -> Self {
        let remote = Self::build(None, inputs, protection, shutdown);
        remote.recheck();
        remote
    }

    /// A remote runtime over a private test pipe, taken as installed.
    #[cfg(test)]
    fn on_pipe(
        name: &str,
        inputs: Arc<dyn InputsSource>,
        protection: Arc<Store<ProtectionDoc>>,
    ) -> Self {
        let remote = Self::build(
            Some(name.into()),
            inputs,
            protection,
            CancellationToken::new(),
        );
        remote.0.installed.store(true, Ordering::Relaxed);
        remote
    }

    /// No service: the guard and the split keep everything in this process (tests).
    #[cfg(test)]
    pub(super) fn absent(protection: Arc<Store<ProtectionDoc>>) -> Self {
        let inputs = Arc::new(tests::NoInputs);
        Self::build(None, inputs, protection, CancellationToken::new())
    }

    fn build(
        test_pipe: Option<String>,
        inputs: Arc<dyn InputsSource>,
        protection: Arc<Store<ProtectionDoc>>,
        shutdown: CancellationToken,
    ) -> Self {
        Self(Arc::new(Inner {
            installed: AtomicBool::new(false),
            starting: AtomicBool::new(false),
            reattaching: AtomicBool::new(false),
            looked: Mutex::new(None),
            #[cfg(test)]
            test_presence: Mutex::new(None),
            protocol: AtomicU32::new(0),
            outdated: AtomicBool::new(false),
            test_pipe,
            inputs,
            protection,
            status: watch::channel(TunStatus::default()).0,
            events: broadcast::channel(256).0,
            notices: broadcast::channel(16).0,
            self_test: watch::channel(None).0,
            losses: watch::channel(0).0,
            link: tokio::sync::Mutex::new(None),
            state: Mutex::new(State::default()),
            shutdown,
            ahead: std::sync::OnceLock::new(),
            servers: std::sync::OnceLock::new(),
        }))
    }

    /// Where a start's hints come from (set once while the tunnel is built).
    pub(crate) fn resolve_ahead_with(&self, ahead: Arc<super::warm::Ahead>) {
        let _ = self.0.ahead.set(ahead);
    }

    /// Where a user's switch reads its fresh evidence (set once while the tunnel is built).
    pub(crate) fn fresh_from(&self, servers: Arc<vpnte_servers::store::Servers>) {
        let _ = self.0.servers.set(servers);
    }

    /// The protocol the service's last link speaks; `None` before the first link.
    pub(crate) fn protocol(&self) -> Option<u32> {
        Some(self.0.protocol.load(Ordering::Relaxed)).filter(|p| *p > 0)
    }

    /// The service refused this app's version at the last link: too old to speak to.
    pub(crate) fn outdated(&self) -> bool {
        self.0.outdated.load(Ordering::Relaxed)
    }

    /// The app just installed its own service over the old one: what refused this app's version
    /// is gone, so the page offers no update until a link says otherwise.
    pub(crate) fn reinstalled(&self) {
        self.0.outdated.store(false, Ordering::Relaxed);
    }

    /// The service is installed: Tunnel mode and the kill switch go through it. A service the
    /// SCM did not know at the last look is looked for again every [`LOOK_AGAIN`].
    pub(crate) fn installed(&self) -> bool {
        if self.0.installed.load(Ordering::Relaxed) {
            return true;
        }
        if self.0.test_pipe.is_some() {
            return false;
        }
        let due = {
            let mut looked = self.0.looked.lock();
            let due = looked.is_none_or(|at| at.elapsed() >= LOOK_AGAIN);
            if due {
                *looked = Some(std::time::Instant::now());
            }
            due
        };
        due && self.recheck()
    }

    /// Reads the SCM again (start, and after an install from Settings); the new answer.
    pub(crate) fn recheck(&self) -> bool {
        let installed = crate::boot::service::installed();
        self.0.installed.store(installed, Ordering::Relaxed);
        *self.0.looked.lock() = Some(std::time::Instant::now());
        installed
    }

    /// The SCM reports the service coming up while its pipe does not answer yet (after a Windows
    /// restart): the page says «Служба-помощник запускается…», not "not installed".
    pub(crate) fn starting(&self) -> bool {
        self.0.starting.load(Ordering::Relaxed)
    }

    /// The service's state now (the SCM; a private test pipe has none: what the test set, else
    /// stopped, so nothing waits for it). Keeps `installed` and `starting` in step.
    fn observe(&self) -> Presence {
        if self.0.test_pipe.is_some() {
            #[cfg(test)]
            let presence = self.0.test_presence.lock().unwrap_or(Presence::Stopped);
            #[cfg(not(test))]
            let presence = Presence::Stopped;
            self.0.starting.store(presence.coming(), Ordering::Relaxed);
            return presence;
        }
        let presence = crate::boot::service::presence();
        self.0
            .installed
            .store(presence != Presence::Missing, Ordering::Relaxed);
        self.0.starting.store(presence.coming(), Ordering::Relaxed);
        *self.0.looked.lock() = Some(std::time::Instant::now());
        presence
    }

    pub(super) fn notices(&self) -> broadcast::Receiver<Notice> {
        self.0.notices.subscribe()
    }

    /// The service's leak self-tests of the shown TUN session, as they arrive.
    pub(super) fn self_tests(&self) -> watch::Receiver<Option<SelfTestResult>> {
        self.0.self_test.subscribe()
    }

    /// Changes once per link lost without the app asking (the service restarted).
    pub(super) fn losses(&self) -> watch::Receiver<u64> {
        self.0.losses.subscribe()
    }

    /// The current connection, or a new one (the pipe's server checked first). A service the
    /// SCM reports as starting or running gets [`START_WAIT`] to open its pipe; a failure says
    /// what is true: not installed, still starting, stopped, or another program on its pipe.
    async fn link(&self) -> Result<Link, CallError> {
        let mut slot = self.0.link.lock().await;
        if let Some(link) = slot.as_ref() {
            if link.live() {
                return Ok(link.clone());
            }
            // Never let an old reader publish a loss into a new session. The
            // dispatcher finishes without acquiring the link mutex.
            link.gone.cancelled().await;
            *slot = None;
        }
        let deadline = tokio::time::Instant::now() + START_WAIT;
        let mut pause = START_PAUSES.0;
        let mut client = loop {
            let err = match self.open().await {
                Ok(client) => break client,
                Err(err) => err,
            };
            let presence = self.observe();
            let absent = err.msg.as_ref().is_some_and(|m| m.key == PIPE_ABSENT);
            let wait = absent
                && presence.coming()
                && tokio::time::Instant::now() + pause < deadline
                && self.pause_for(pause).await;
            if !wait {
                return Err(CallError::Pipe(truthful(err, presence)));
            }
            tracing::debug!(
                ?presence,
                "helper service starting: its pipe is not there yet"
            );
            pause = (pause * 2).min(START_PAUSES.1);
        };
        self.0.starting.store(false, Ordering::Relaxed);
        let hello = client.hello(env!("CARGO_PKG_VERSION")).await;
        self.0.outdated.store(too_old(&hello), Ordering::Relaxed);
        let (protocol, _) = hello.map_err(outdated)?;
        self.0.protocol.store(protocol, Ordering::Relaxed);
        let (requests, frames) = client.split().await?;
        let link = Link {
            requests,
            calls: Arc::new(Replies::default()),
            aborted: CancellationToken::new(),
            gone: CancellationToken::new(),
        };
        // Hold the slot across setup, but keep the reader reachable even if
        // the caller is cancelled midway through Steps / RuleProof / Status.
        let setup = link.aborted.clone().drop_guard();
        *slot = Some(link.clone());
        {
            let mut st = self.0.state.lock();
            st.gens.relink();
            // Nothing is shown until the service's view is in (`settle`).
            st.attaching = true;
        }
        tokio::spawn(dispatch(
            self.0.clone(),
            frames,
            link.calls.clone(),
            link.aborted.clone(),
            link.gone.clone(),
        ));
        // p-connect-live: the status carries the operation steps from now on (before the first
        // view, so it has them). An older service answers `badRequest`: the start page then
        // shows its caption and ruler as before.
        // Independent, id-matched calls. An older service can refuse either
        // capability; that never blocks the connection or changes routing.
        let (steps, rules) = tokio::join!(
            self.send(&link, Request::Steps),
            self.send(&link, Request::RuleProof),
        );
        if let Err(err) = rules {
            tracing::debug!(error = ?err, "the service sends no rule snapshot proof");
        }
        if let Err(err) = steps {
            tracing::debug!(error = ?err, "the service sends no operation steps");
        }
        let view = self.send(&link, Request::Status).await;
        self.settle(view, &link)?;
        let _ = setup.disarm();
        // The Hello made this connection the controller: the user's own lists go now.
        self.hand_over(link.clone());
        Ok(link)
    }

    /// The first view of a new connection: a session the service kept for this user (his app's
    /// window crashed) is parked for a take-over instead of shown — the lifecycle's connect would
    /// stop a running one first; otherwise what arrived meanwhile is shown.
    fn settle(&self, view: Result<Reply, CallError>, link: &Link) -> Result<(), CallError> {
        let mut st = self.0.state.lock();
        if !link.live() {
            return Err(lost());
        }
        st.attaching = false;
        if matches!(view, Ok(Reply::Status(_))) && st.park_confirmed() {
            tracing::info!("the service kept a session for this user: waiting for the take-over");
            self.0.show_test(None);
            return Ok(());
        }
        if !st.waiting
            && let Some(status) = st.parked.take()
        {
            status.show(&self.0);
        }
        Ok(())
    }

    /// speed3 S3-06 (b): the user's routing inputs (his Smart RU lists among them) handed to the
    /// service while it is idle: right after this connection became the controller and after
    /// every list update, so the service checks the lists before the click, not inside the first
    /// start (lab live-10 L10-3: 4.6-4.8 s). The service stores and checks them; it restarts
    /// nothing, and a start still carries its own inputs.
    fn hand_over(&self, link: Link) {
        let this = self.clone();
        tokio::spawn(async move {
            let inputs = tokio::select! {
                biased;
                () = link.gone.cancelled() => return,
                result = this.0.inputs.snapshot() => result,
            };
            let Ok(inputs) = inputs else {
                return;
            };
            let routing = Box::new(start::routing(&inputs));
            if let Err(err) = this.send(&link, Request::Inputs(routing)).await {
                tracing::debug!(error = %err, "routing inputs not handed over");
            }
        });
    }

    /// Hands the lists over again after every Smart RU list update while a connection is up
    /// (none is opened for it), until `cancel`.
    pub(crate) fn hand_over_updates(
        &self,
        mut lists: watch::Receiver<u64>,
        cancel: CancellationToken,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    changed = lists.changed() => if changed.is_err() { return },
                }
                let link = this.0.link.lock().await;
                if let Some(live) = link.as_ref().filter(|l| l.live()) {
                    this.hand_over(live.clone());
                }
            }
        });
    }

    /// The authenticated helper reads the machine-wide inventory itself. Older
    /// helpers reject this request. Never retry it as a cleanup command.
    pub(super) async fn legacy_inventory(&self) -> Option<bool> {
        if !self.installed() {
            return None;
        }
        let read = self.call(Request::LegacyInventory);
        match tokio::time::timeout(Duration::from_secs(10), read).await {
            Ok(Ok(Reply::LegacyInventory { leftovers })) => Some(leftovers),
            _ => None,
        }
    }

    /// One request and its answer; the events it caused are published before it returns.
    async fn call(&self, request: Request) -> Result<Reply, CallError> {
        let link = self.link().await?;
        self.send(&link, request).await
    }

    async fn send(&self, link: &Link, request: Request) -> Result<Reply, CallError> {
        self.send_unless_cancelled(link, request, None).await
    }

    /// A superseded start or switch may be cancelled while acquiring a link or
    /// while waiting its turn to write. The last check is inside the writer.
    async fn call_unless_cancelled(
        &self,
        request: Request,
        cancel: &CancellationToken,
    ) -> Result<Reply, CallError> {
        let link = self.link().await?;
        self.send_unless_cancelled(&link, request, Some(cancel))
            .await
    }

    async fn send_unless_cancelled(
        &self,
        link: &Link,
        request: Request,
        cancel: Option<&CancellationToken>,
    ) -> Result<Reply, CallError> {
        let id = link.requests.id();
        let ticket = link
            .calls
            .register(id, matches!(request, Request::Status))
            .ok_or_else(lost)?;
        link.requests
            .send_unless_cancelled(id, request, cancel)
            .await?;
        match ticket.receive().await {
            Some(Ok(reply)) => Ok(reply),
            Some(Err(wire)) => Err(CallError::Service(wire)),
            None => Err(lost()),
        }
    }

    /// Status, last exit and fault from the service.
    async fn refresh(&self) -> Result<StatusReply, CallError> {
        self.refresh_link().await.map(|(_, reply)| reply)
    }

    /// Preserve the source when a caller will publish or park the reply.
    async fn refresh_link(&self) -> Result<(Link, StatusReply), CallError> {
        let link = self.link().await?;
        let reply = match self.send(&link, Request::Status).await? {
            Reply::Status(reply) => *reply,
            other => return Err(unexpected(&other)),
        };
        if !link.live() {
            return Err(lost());
        }
        Ok((link, reply))
    }

    /// Connects and learns a kept session; the session to take over, if any (start-up).
    /// A crashed window's last connection may still be closing (`busySelf`): a few tries, a few
    /// seconds apart, then the next connect parks it. A service Windows is still starting is
    /// waited for inside each try ([`START_WAIT`]) while the SCM says it is coming up.
    pub(super) async fn attach(&self) -> Option<KeptSession> {
        if !self.installed() {
            return None;
        }
        for attempt in 1..=ATTACH_TRIES {
            match self.link().await {
                Ok(_) => return self.0.state.lock().kept.clone(),
                Err(err) => {
                    tracing::info!(attempt, error = %err, "helper service not reached at start");
                }
            }
            if !self.pause().await {
                return None;
            }
        }
        None
    }

    /// After a lost link (the service restarted): connects again as at start-up, then gives the
    /// restarted service a few seconds to bring back the session it resumes (it is offered for a
    /// take-over once its engine runs; until then its own events are held back). The session to
    /// take over, if any.
    pub(super) async fn reattach(&self) -> Option<KeptSession> {
        if !self.installed() {
            return None;
        }
        self.0.reattaching.store(true, Ordering::Relaxed);
        self.0.state.lock().waiting = true;
        let kept = self.resumed_session().await;
        self.stop_waiting();
        self.0.reattaching.store(false, Ordering::Relaxed);
        kept
    }

    /// Keeps a link up whenever the installed service runs, so a stop while the app is idle is
    /// heard at once: its pipe closes, the loss is counted and the views read the SCM (lab F8).
    /// Links are otherwise made by an operation or a re-attach only, so a service that was
    /// stopped at start, or stayed down past the re-attach, was never linked again and its next
    /// stop went unnoticed. A session the new link finds kept for this user goes to the
    /// re-attach's take-over (through a counted loss). Runs until the app closes.
    pub(super) async fn keep_linked(self) {
        loop {
            if let Some(gone) = self.live_link().await {
                tokio::select! {
                    () = self.0.shutdown.cancelled() => return,
                    () = gone.cancelled() => {}
                }
            }
            if !self.pause_for(RELINK_POLL).await {
                return;
            }
            let idle = !self.0.reattaching.load(Ordering::Relaxed);
            if !idle || !self.installed() || self.observe() != Presence::Running {
                continue;
            }
            if self.live_link().await.is_some() {
                continue;
            }
            match self.link().await {
                Ok(_) if self.0.state.lock().kept.is_some() => {
                    self.0.losses.send_modify(|n| *n += 1);
                }
                Ok(_) => tracing::info!("helper service running again: linked"),
                Err(err) => tracing::debug!(error = %err, "helper service not linked yet"),
            }
        }
    }

    /// The token of the link that is up, if one is.
    async fn live_link(&self) -> Option<CancellationToken> {
        let slot = self.0.link.lock().await;
        slot.as_ref().filter(|l| l.live()).map(|l| l.gone.clone())
    }

    async fn resumed_session(&self) -> Option<KeptSession> {
        let mut tries = 1;
        while let Err(err) = self.link().await {
            tracing::debug!(tries, error = %err, "helper service not reached again yet");
            if tries == REATTACH_TRIES || !self.pause().await {
                return None;
            }
            tries += 1;
        }
        for _ in 0..RESUME_TRIES {
            {
                let st = self.0.state.lock();
                if st.kept.is_some() || !st.waiting {
                    return st.kept.clone();
                }
            }
            if !self.pause().await {
                return None;
            }
            let (link, _) = self.refresh_link().await.ok()?;
            let mut st = self.0.state.lock();
            if !link.live() {
                return None;
            }
            // Not after an operation of the app began: its own start's events must flow.
            if st.waiting && st.park_confirmed() {
                self.0.show_test(None);
            }
        }
        self.0.state.lock().kept.clone()
    }

    /// The wait after a re-link is over: unless a session waits for its take-over (or the app
    /// acted meanwhile), what arrived is shown.
    fn stop_waiting(&self) {
        let mut st = self.0.state.lock();
        if !std::mem::take(&mut st.waiting) || st.kept.is_some() {
            return;
        }
        if let Some(view) = st.parked.take() {
            view.show(&self.0);
        }
    }

    /// One pause between tries; `false` when the app is closing.
    async fn pause(&self) -> bool {
        self.pause_for(ATTACH_PAUSE).await
    }

    async fn pause_for(&self, pause: Duration) -> bool {
        tokio::select! {
            () = self.0.shutdown.cancelled() => false,
            () = tokio::time::sleep(pause) => true,
        }
    }

    /// Opens the pipe: the installed service's, served by the service itself, or the private
    /// test pipe. A service the SCM does not know is "absent" like a pipe that is not there.
    async fn open(&self) -> Result<Client, AppError> {
        let (pipe, check) = match &self.0.test_pipe {
            Some(name) => (name.as_str(), ServerCheck::Any),
            None => match crate::boot::service::installed_binary() {
                Ok(Some(exe)) => (vpnte_service::sddl::PIPE_NAME, ServerCheck::Image(exe)),
                _ => return Err(AppError::msg(ErrorKind::Network, Msg::new(PIPE_ABSENT))),
            },
        };
        Client::connect(pipe, &check, CONNECT_TIMEOUT).await
    }

    /// The parked session's status (local proxy kind, name) for the take-over's target.
    pub(super) fn parked(&self) -> Option<TunStatus> {
        self.0
            .state
            .lock()
            .parked
            .as_ref()
            .map(|v| v.status.clone())
    }

    /// The Smart RU lists the service's last start ran, as it reported them (protocol 4).
    pub(super) fn rule_sets(&self) -> Option<RuleSetsWire> {
        self.0.state.lock().rule_sets.clone()
    }

    /// Shows the parked session's status while it stays parked: a stop of the lifecycle then
    /// sees the run it ends (a take-over that could not run, fixfollow-a2).
    pub(super) fn reveal_parked(&self) {
        if let Some(view) = self.0.state.lock().parked.as_ref() {
            // Exposed solely to stop it, not adopted by the lifecycle.
            self.0.status.send_replace(view.status.clone());
            self.0.show_test(None);
        }
    }

    /// The parked session joins the lifecycle's paused one (a drop the kill switch held when
    /// the service restarted): the start events of a run the runtime brought back by itself, so
    /// the pause ends as after an engine restart. `false`: it ended meanwhile.
    pub(super) async fn adopt(&self) -> bool {
        self.take_over().await.is_ok()
    }

    /// The service still holds something of this app's session: a run, or the kill switch's
    /// block. Out of reach counts as nothing: no engine runs without the service, and a block
    /// that cannot be seen is not claimed.
    pub(super) async fn holds_run(&self) -> bool {
        match self.refresh().await {
            Ok(reply) => {
                reply.tunnel.running
                    || reply.protection.kill_switch == KillSwitchStateWire::Blocking
            }
            Err(err) => {
                tracing::info!(error = %err, "helper service not reached after the re-link");
                false
            }
        }
    }

    /// The run the lifecycle holds paused is over (fixfollow-a1): its end, as a stop reads.
    pub(super) fn announce_stopped(&self) {
        let _ = self
            .0
            .events
            .send(TunnelEvent::Status(TunStatusKind::Stopped));
    }

    /// Forgets a parked session (and ends a wait for one): what comes next replaces or stops it.
    fn unpark(&self) {
        let mut st = self.0.state.lock();
        st.kept = None;
        st.parked = None;
        st.waiting = false;
    }
}

/// The last exit and fault of a status reply (the service sends them to the session's user
/// only), and the lists report.
fn absorb(st: &mut State, reply: &StatusReply) {
    if let Some(exit) = &reply.last_exit {
        st.last_exit = Some(exit.clone().into());
    }
    st.recent_fault = reply.recent_fault;
    st.rule_sets = reply.tunnel.rule_sets.clone();
    if st.attaching || st.waiting || st.kept.is_some() {
        let mut view = Snapshot::from(reply.tunnel.clone());
        if view.status.running {
            view.confirmed = reply.kept.clone();
        }
        st.parked = Some(view);
    }
}

/// Reads the connection until it ends: events are published in order, each answer reaches its
/// caller after the events before it. Not stopped by the app's shutdown token: the quit cancels
/// it before the tunnel's last stop, which must still reach the service and hear its answer
/// (owner logs O-1: else Quit left the service's session running and read as a failed stop).
async fn dispatch(
    inner: Arc<Inner>,
    mut frames: Frames,
    calls: Arc<Replies>,
    aborted: CancellationToken,
    gone: CancellationToken,
) {
    loop {
        let frame = tokio::select! {
            biased;
            () = aborted.cancelled() => break,
            frame = frames.next() => frame,
        };
        match frame {
            // A oneshot wakes its caller, but the next buffered push can
            // be read first. Apply Status here; the caller must not replay it.
            Ok(Incoming::Answer { id, result }) => calls.resolve(id, result, |answer| {
                if let Ok(Reply::Status(reply)) = answer {
                    absorb(&mut inner.state.lock(), reply);
                }
            }),
            Ok(Incoming::Event(Event::Status(wire))) => on_status(&inner, *wire),
            Ok(Incoming::Event(Event::Tunnel(wire))) => on_tunnel(&inner, wire),
            Ok(Incoming::Event(Event::Notice(notice))) => {
                let _ = inner.notices.send(notice);
            }
            Err(err) => {
                tracing::warn!(error = %err, "helper service connection ended");
                break;
            }
        }
    }
    calls.close();
    on_lost(&inner);
    gone.cancel();
    if !aborted.is_cancelled() && !inner.shutdown.is_cancelled() {
        inner.losses.send_modify(|n| *n += 1);
    }
}

fn on_status(inner: &Inner, mut wire: StatusWire) {
    let mut st = inner.state.lock();
    if let Some(exit) = wire.last_exit.take() {
        st.last_exit = Some(exit.into());
    }
    st.recent_fault = wire.recent_fault.take();
    st.rule_sets = wire.rule_sets.take();
    let mut view = Snapshot::from(wire);
    if st.attaching || st.waiting || st.kept.is_some() {
        view.follow(st.parked.take());
        st.parked = Some(view);
        inner.show_test(None);
        return;
    }
    view.show(inner);
}

fn on_tunnel(inner: &Inner, wire: TunnelEventWire) {
    let mut st = inner.state.lock();
    let event = st.gens.event(TunnelEvent::from(wire));
    // A parked session's own events wait for its take-over (its status is kept meanwhile).
    if !st.attaching && !st.waiting && st.kept.is_none() {
        drop(st);
        let _ = inner.events.send(event);
    }
}

/// The connection is gone: callers still waiting hear so, and a session shown as running is
/// shown as ended (the service is out of reach; it never reads as running). Unless the app is
/// closing, the loss is counted: the tunnel re-attaches (`reattach`).
fn on_lost(inner: &Inner) {
    {
        let mut st = inner.state.lock();
        st.attaching = false;
        st.kept = None;
        st.parked = None;
        inner.show_test(None);
    }
    let running = inner.status.borrow().running;
    if running {
        let warning = Msg::new("service.pipe.lost");
        inner.status.send_replace(TunStatus {
            warning: Some(warning.clone()),
            ..TunStatus::default()
        });
        let _ = inner
            .events
            .send(TunnelEvent::Warning(TunWarning::Other(warning)));
        let _ = inner
            .events
            .send(TunnelEvent::Status(TunStatusKind::Stopped));
    } else {
        // connectlive-a1: an operation still open (a start's proof, a recovery's pause) would
        // tick on the page forever: its end can only come over the lost link. Its outcome is
        // unknown here, so it goes rather than being called failed; after a relink the
        // service's own record shows again.
        inner.status.send_if_modified(|s| {
            let open = s.steps.as_ref().is_some_and(|o| o.end.is_none());
            open && s.steps.take().is_some()
        });
    }
}
