//! «Тест скорости»: one run at a time as the registry's `speed-test` operation (the probes'
//! `run`: warm latency, adaptive download and upload rounds that report the steady rate, the
//! egress check), its progress copied into the page's own channel, the result committed to the
//! history before the answer. The run takes the session's path: bound to the TUN address in
//! Tunnel mode, through the engine's loopback inbound in Proxy mode, every new connection under
//! the VPN server's handshake budget; the line itself when no session runs (or another VPN's,
//! said so). A session the lifecycle still holds (a restart, the kill switch's pause), a connect
//! in flight, or a kill switch that keeps the internet closed is no "no session": the run waits
//! for the user, it never goes around the kill switch. A path that changes during the run
//! aborts it.
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use reqwest::Url;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::Loopback;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::ops::{RunOpts, Source};
use vpnte_probes::discipline::Endpoint;
use vpnte_probes::public_ip::{Family, IpReader, IpRoute, WAVE_BUDGET};
use vpnte_probes::speedtest::{
    self as probe, Connection, EgressRef, EgressSource, Hold, IpFamily, Plan, SpeedEnv, Via,
};
use vpnte_servers::model::ProfileId;
use vpnte_tunnel::fsm::{Transition, TunnelSnapshot, TunnelState};
use vpnte_tunnel::lifecycle::SessionView;
use vpnte_ui::speedtest::{SpeedPath, SpeedProgress, SpeedResult};
use vpnte_winnet::adapters::TUN_V4;

use super::{Session, Shared, project};
use crate::api_dashboard::pace::Pace;
use crate::services::TunnelOps;

/// Runs one test over the session's path (none: the line itself). A held state is refused with
/// its calm line; a session or path that changes during the run is `Conflict`
/// `probes.speed.serverChanged`.
pub(super) async fn run(
    shared: &Arc<Shared>,
    progress: watch::Sender<SpeedProgress>,
    cancel: CancellationToken,
) -> AppResult<SpeedResult> {
    let tunnel = shared.backend.tunnel()?.clone();
    shared.refresh_foreign().await;
    let (via, exit) = match next(&Facts::read(shared, tunnel.as_ref()))? {
        Next::Run { via, exit } => (via, exit),
        Next::Held(hold) => return Err(hold.error()),
    };
    let path = via.path();
    let through = !matches!(via, Via::Direct | Via::OtherVpn);
    let profile = (tunnel.runtime_status().borrow().profile_name.clone()).filter(|_| through);
    let server = through
        .then(|| running_server(shared, tunnel.as_ref()))
        .flatten();
    let egress = exit.map(|route| {
        Arc::new(ExitCheck {
            tunnel: tunnel.clone(),
            reader: shared.reader.clone(),
            route,
        }) as Arc<dyn EgressSource>
    });
    let env = SpeedEnv {
        connection: Connection {
            via,
            profile,
            server,
        },
        egress,
        plan: Plan::standard(),
    };
    let opts = RunOpts {
        source: Source::Ui,
        cancel: Some(cancel),
        ..RunOpts::default()
    };
    // The page names the path before the first frame of the probes arrives (a7).
    let (frames, seen) = watch::channel(probe::SpeedProgress {
        path,
        ..probe::SpeedProgress::default()
    });
    let switched = changed(shared, tunnel.as_ref(), path);
    let work = probe::run(
        &shared.backend.ops,
        shared.speed_tests.clone(),
        env,
        switched,
        frames,
        opts,
    );
    let result = forward(work, seen, &progress).await?;
    shared.publish();
    Ok(project::speed_result(&result))
}

/// What decides where a run goes, read at one moment.
#[derive(Debug, Clone)]
pub(super) struct Facts {
    pub session: Session,
    /// The lifecycle holds a session (it may be recovering its engine).
    pub open: bool,
    pub state: TunnelState,
    pub transition: Option<Transition>,
    /// Another VPN carries the default route (last adapter scan).
    pub other_vpn: bool,
}

impl Facts {
    pub fn read(shared: &Shared, tunnel: &dyn TunnelOps) -> Facts {
        let snapshot: TunnelSnapshot = tunnel.snapshot().borrow().clone();
        Facts {
            session: Session::of(&tunnel.runtime_status().borrow()),
            open: tunnel.session().borrow().is_some(),
            state: snapshot.state,
            transition: snapshot.transition,
            other_vpn: *shared.other_vpn.borrow(),
        }
    }
}

/// Where the next run goes, or why it does not start now.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Next {
    /// The run's route and the route its exit samples take (`None`: no exit to compare).
    Run {
        via: Via,
        exit: Option<IpRoute>,
    },
    Held(Hold),
}

/// The route of a run in the state `f` describes. A running session carries it (the TUN, or
/// the engine's mixed inbound). Without one, a session the lifecycle still holds, a connect or
/// reconnect in flight, and a kill switch that keeps the internet closed (or a state not proven
/// either way) hold the run: a direct run then would go around the kill switch (b1). Only then
/// the line itself, said as another VPN's when one carries the default route (b6).
pub(super) fn next(f: &Facts) -> AppResult<Next> {
    match &f.session {
        Session::Tun { .. } => {
            let v4 = TUN_V4.addr();
            return Ok(Next::Run {
                via: Via::Tun(v4),
                exit: Some(IpRoute::Tun { v4, v6: None }),
            });
        }
        Session::Proxy {
            proxy: Some(port), ..
        } => {
            let url =
                Url::parse(&format!("socks5h://127.0.0.1:{port}")).map_err(AppError::internal)?;
            let inbound = Loopback {
                port: *port,
                creds: None,
            };
            return Ok(Next::Run {
                via: Via::Proxy(url),
                exit: Some(IpRoute::Loopback(inbound)),
            });
        }
        // The engine runs, its inbound is not published yet: a start in progress.
        Session::Proxy { proxy: None, .. } => return Ok(Next::Held(Hold::Connecting)),
        Session::Off => {}
    }
    let hold = if f.open || f.transition == Some(Transition::Reconnecting) {
        Some(Hold::Reconnecting)
    } else if f.transition == Some(Transition::Connecting) {
        Some(Hold::Connecting)
    } else if matches!(f.state, TunnelState::Blocked | TunnelState::Unknown) {
        Some(Hold::Blocked)
    } else {
        None
    };
    Ok(match hold {
        Some(hold) => Next::Held(hold),
        None if f.other_vpn => Next::Run {
            via: Via::OtherVpn,
            exit: None,
        },
        None => Next::Run {
            via: Via::Direct,
            exit: None,
        },
    })
}

/// The path the next run takes, the VPN server it goes through and why it would not start, for
/// the page.
pub(super) fn next_path(shared: &Shared) -> (SpeedPath, Option<String>, Option<Msg>) {
    let Ok(tunnel) = shared.backend.tunnel() else {
        return (SpeedPath::Direct, None, None);
    };
    let (path, hold) = match next(&Facts::read(shared, tunnel.as_ref())) {
        Ok(Next::Run { via, .. }) => (project::speed_path(via.path()), None),
        Ok(Next::Held(hold)) => (SpeedPath::Direct, Some(hold.msg())),
        Err(_) => (SpeedPath::Direct, None),
    };
    let through = matches!(path, SpeedPath::Tunnel | SpeedPath::Proxy);
    let profile = (tunnel.runtime_status().borrow().profile_name.clone()).filter(|_| through);
    (path, profile, hold)
}

/// The handshake-budget key of the VPN server the session runs on: every new connection of a
/// run through the session is a handshake with it. `None` for a local proxy, a loopback server,
/// or a server gone from the list meanwhile.
fn running_server(shared: &Shared, tunnel: &dyn TunnelOps) -> Option<Endpoint> {
    let id = tunnel.session().borrow().as_ref()?.server_id()?.to_owned();
    let profile = shared
        .backend
        .servers
        .get(&ProfileId::from(id))?
        .profile()
        .ok()?;
    Endpoint::of(&profile)
}

/// Awaits `work` while copying its progress frames into the page's channel: the frame there at
/// the start at once (the run's path), then at most two a second, and the last one together
/// with the answer.
pub(super) async fn forward<T>(
    work: impl Future<Output = AppResult<T>>,
    mut frames: watch::Receiver<probe::SpeedProgress>,
    page: &watch::Sender<SpeedProgress>,
) -> AppResult<T> {
    let copy = |frame: &probe::SpeedProgress| {
        if let Some(next) = project::speed_progress(frame) {
            page.send_if_modified(|now| project::replace(now, next));
        }
    };
    copy(&frames.borrow_and_update());
    let mut work = std::pin::pin!(work);
    let mut pace = Pace::live();
    loop {
        tokio::select! {
            biased;
            done = &mut work => {
                // The last frame (Complete) may land together with the answer.
                copy(&frames.borrow());
                return done;
            }
            changed = async {
                frames.changed().await?;
                pace.ready().await;
                Ok::<(), watch::error::RecvError>(())
            } => match changed {
                Ok(()) => copy(&frames.borrow_and_update()),
                // Every sender is gone: only the answer is left.
                Err(_) => return work.await,
            },
        }
    }
}

/// Resolves when the run's figures would mix two paths: the session moves to another server
/// (B-ST-5), or the path the run started on no longer holds (b4: a session comes up under a
/// direct run, the session ends or recovers under a run through it, another VPN takes the
/// default route or leaves it).
pub(super) fn changed(
    shared: &Shared,
    tunnel: &dyn TunnelOps,
    path: probe::SpeedPath,
) -> impl Future<Output = ()> + Send + 'static {
    let server = server_switched(tunnel.session());
    let path = path_changed(shared, tunnel, path);
    async move {
        tokio::select! {
            () = server => {}
            () = path => {}
        }
    }
}

/// Resolves when the route a run would take now has another path than `path`, or holds.
fn path_changed(
    shared: &Shared,
    tunnel: &dyn TunnelOps,
    path: probe::SpeedPath,
) -> impl Future<Output = ()> + Send + 'static {
    let (mut status, mut snapshot, mut session) =
        (tunnel.runtime_status(), tunnel.snapshot(), tunnel.session());
    let mut other = shared.other_vpn.subscribe();
    async move {
        loop {
            let fired = tokio::select! {
                r = status.changed() => r,
                r = snapshot.changed() => r,
                r = session.changed() => r,
                r = other.changed() => r,
            };
            if fired.is_err() {
                // The tunnel is gone with the app: nothing changes any more.
                return std::future::pending().await;
            }
            let snap = snapshot.borrow_and_update().clone();
            let facts = Facts {
                session: Session::of(&status.borrow_and_update()),
                open: session.borrow_and_update().is_some(),
                state: snap.state,
                transition: snap.transition,
                other_vpn: *other.borrow_and_update(),
            };
            match next(&facts) {
                Ok(Next::Run { via, .. }) if via.path() == path => {}
                _ => return,
            }
        }
    }
}

/// Resolves when the session moves to another server while the test runs (B-ST-5: the figures
/// would mix two servers). An engine restart on the same server does not count here (the path
/// check sees the recovery); a closed channel never resolves.
pub(super) fn server_switched(
    mut session: watch::Receiver<Option<SessionView>>,
) -> impl Future<Output = ()> + Send + 'static {
    let start = server(&session.borrow_and_update());
    async move {
        while session.changed().await.is_ok() {
            let now = server(&session.borrow_and_update());
            if now.is_some() && now != start {
                return;
            }
        }
        std::future::pending().await
    }
}

fn server(session: &Option<SessionView>) -> Option<String> {
    session.as_ref().map(|s| s.profile_id.clone())
}

/// The exit-IP check of a run: the references come from the session's IP monitor, the samples
/// are reads over the run's own route (bound to the TUN address, or through the engine's
/// loopback inbound); the monitor's own state is not touched. The probes take each sample's
/// slot of the VPN server's handshake budget before asking.
struct ExitCheck {
    tunnel: Arc<dyn TunnelOps>,
    reader: Arc<IpReader>,
    route: IpRoute,
}

impl EgressSource for ExitCheck {
    fn reference(&self) -> EgressRef {
        let evidence = self.tunnel.ip_evidence();
        let evidence = evidence.borrow();
        EgressRef {
            baseline: evidence.baseline,
            real_ip: evidence.real_ip,
        }
    }

    fn sample(&self, family: IpFamily) -> BoxFuture<'_, Option<IpAddr>> {
        Box::pin(async move {
            let family = match family {
                IpFamily::V4 => Family::V4,
                IpFamily::V6 => Family::V6,
            };
            // The run bounds the read and drops it with itself; nothing else cancels it.
            let sample = self
                .reader
                .wave(&self.route, family, WAVE_BUDGET, &CancellationToken::new())
                .await?;
            Some(sample.ip)
        })
    }
}
