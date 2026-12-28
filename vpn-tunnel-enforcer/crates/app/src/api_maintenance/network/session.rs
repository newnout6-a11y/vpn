//! The running session's server name for the resolver (lab F11, p-follow3): resolved once per
//! session start over the direct chain and kept for the session (`resolve::keep_for_session`), so
//! the app's own lookups of it (pings, key checks, the server detail, a restart's pin in this
//! process) never leave the PC as clear-text DNS past the tunnel.
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::UnixMs;
use vpnte_core::resolve;
use vpnte_servers::model::ProfileId;
use vpnte_servers::store::Servers;
use vpnte_tunnel::api::{ModeKind, TunStatus};
use vpnte_tunnel::fsm::TunnelState;

use super::super::Shared;
use crate::svc_tunnel::scope::run_start;

/// Keep the resolver's in-session guard even while the row is unknown or inaccessible.
fn direct_start(status: &TunStatus) -> Option<UnixMs> {
    run_start(status).filter(|_| status.mode == Some(ModeKind::DirectVpn))
}

/// The selected row is a choice for the next start. A live session can run a fallback
/// instead; even that row can since have received a different key from its provider.
fn dialled_host(servers: &Servers, id: &ProfileId, key: [u8; 16]) -> Option<String> {
    let profile = servers.get(id)?.profile().ok()?;
    (profile.identity() == key).then(|| profile.server.to_string())
}

/// Keeps the resolver on the running session's server until the app closes.
pub(super) async fn follow(shared: Arc<Shared>, cancel: CancellationToken) {
    let Ok(tunnel) = shared.backend.tunnel().cloned() else {
        return;
    };
    let mut status = tunnel.runtime_status();
    let mut session = tunnel.session();
    let mut snapshot = tunnel.snapshot();
    let mut held = None;
    let mut lookup = None;
    loop {
        let started = direct_start(&status.borrow_and_update());
        let id = session
            .borrow_and_update()
            .as_ref()
            .and_then(|s| s.server_id())
            .map(ProfileId::from);
        let settled = {
            let snap = snapshot.borrow_and_update();
            snap.state == TunnelState::Connected
                && snap.transition.is_none()
                && snap.started_at == started
        };
        let server = id.filter(|_| settled).zip(tunnel.session_key());
        let next = started.map(|at| (at, server));
        if next != held {
            // Drop an unfinished lookup on a switch or stop. Unrelated status ticks
            // leave the same future running and do not repeatedly open the stored key.
            lookup = match &next {
                Some((at, server)) => {
                    let at = *at;
                    resolve::keep_resolved(at, &[]);
                    server
                        .as_ref()
                        .and_then(|(id, key)| dialled_host(&shared.backend.servers, id, *key))
                        .map(|host| {
                            Box::pin(async move {
                                resolve::keep_for_session(at, &[host]).await;
                            })
                        })
                }
                None => {
                    resolve::end_session();
                    None
                }
            };
            held = next;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            changed = status.changed() => if changed.is_err() { break },
            changed = session.changed() => if changed.is_err() { break },
            changed = snapshot.changed() => if changed.is_err() { break },
            () = async { if let Some(job) = &mut lookup { job.await; } },
                if lookup.is_some() => lookup = None,
        }
    }
    resolve::end_session();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lab F11: a running server session keeps the resolver in session from its start,
    /// even before the lifecycle publishes the dialled row.
    #[test]
    fn only_direct_sessions_keep_the_resolver_in_session() {
        let mut status = TunStatus {
            running: true,
            started_at: Some(1_000),
            mode: Some(ModeKind::DirectVpn),
            ..TunStatus::default()
        };
        assert_eq!(direct_start(&status), Some(1_000));
        status.mode = Some(ModeKind::LocalProxy);
        assert_eq!(direct_start(&status), None);
        status.mode = Some(ModeKind::DirectVpn);
        status.running = false;
        assert_eq!(direct_start(&status), None);
    }

    #[test]
    fn the_session_keeps_its_servers_name() {
        use crate::api_settings::test_support::TempDir;
        use vpnte_base::types::ClientDevice;
        use vpnte_profiles::uri::parse_uri;
        use vpnte_servers::store::AddTarget;

        let tmp = TempDir::new("dialled-host");
        let servers = Servers::open(&tmp.0);
        let selected = parse_uri("trojan://fake@selected.example:443#Selected").unwrap();
        let running = parse_uri("trojan://fake@running.example:443#Running").unwrap();
        let key = running.identity();
        let added = servers
            .add(
                vec![selected, running],
                AddTarget::Keys {
                    group: None,
                    device: ClientDevice::Pc,
                },
            )
            .unwrap()
            .added;
        assert_eq!(servers.active().unwrap().row.id, added[0]);
        assert_eq!(
            dialled_host(&servers, &added[1], key).as_deref(),
            Some("running.example")
        );
        // Same row id with a different key, or a deleted row: never pin a guessed host.
        assert_eq!(dialled_host(&servers, &added[0], key), None);
        assert_eq!(dialled_host(&servers, &ProfileId::from("gone"), key), None);
    }
}
