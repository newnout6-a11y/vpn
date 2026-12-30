//! «Проверка маршрутизации»: the exit seen through the protected path versus the real one, plus
//! the Smart RU echo, as a `routing-check` operation (one at a time). A TUN session takes the
//! probes' own echo clients (bound to the TUN address, and `mixed-direct-in`); a Soft session
//! asks the same echo services through the mixed inbound the system proxy points at, since its
//! OS route is not the tunnel. Without a session the probes answer "protection is off".
use std::net::IpAddr;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::{ProxyKind, now_ms};
use vpnte_base::{AppResult, Msg};
use vpnte_core::net::{self, HostPort, Route};
use vpnte_core::ops::{FeatureKind, RunOpts, Source};
use vpnte_core::settings::{AppScope, Settings};
use vpnte_probes::diagnostics::routing::{
    ECHO_TIMEOUT, EchoFn, EchoPath, HttpEcho, fetch, routing_test_with,
};
use vpnte_probes::diagnostics::{RoutingInputs, RoutingResult, RoutingVerdict, SmartRuCheck};
use vpnte_tunnel::api::TunStatus;
use vpnte_ui::availability::RoutingReport;
use vpnte_winnet::adapters::TUN_V4;

use super::{Session, Shared, project};

/// Runs the self-test for the session that runs now.
pub(super) async fn run(shared: &Shared, cancel: CancellationToken) -> AppResult<RoutingReport> {
    let tunnel = shared.backend.tunnel()?.clone();
    let config = shared.backend.settings.clone();
    let opts = RunOpts {
        source: Source::Ui,
        cancel: Some(cancel),
        ..RunOpts::default()
    };
    let result = shared
        .backend
        .ops
        .run(FeatureKind::RoutingCheck, opts, move |lease| async move {
            let token = lease.token().clone();
            let result = lease
                .wait(async move {
                    let job = async {
                        let status = tunnel.runtime_status().borrow().clone();
                        let settings = config.snapshot();
                        let listed = status
                            .listed_only
                            .unwrap_or(settings.app_scope == AppScope::OnlyListed);
                        measure(&status, &settings, listed, token.clone()).await
                    };
                    crate::api_maintenance::observe_session(
                        tunnel.as_ref(),
                        CancellationToken::new(),
                        &token,
                        job,
                    )
                    .await
                })
                .await??;
            lease.commit(|| Ok(result))
        })
        .await?;
    Ok(project::routing_report(&result))
}

/// The same live measurement for Availability, Maintenance and the full report.
/// Never compare a deliberately excluded curl process to the direct route.
pub(crate) async fn measure(
    status: &TunStatus,
    settings: &Settings,
    listed_only: bool,
    cancel: CancellationToken,
) -> AppResult<RoutingResult> {
    if cancel.is_cancelled() {
        return Err(vpnte_base::AppError::cancelled());
    }
    let session = Session::of(status);
    let unverified = |message| RoutingResult {
        ran_at: now_ms(),
        tunnel_active: true,
        vpn_ip: None,
        direct_ip: None,
        split_works: false,
        smart_ru: SmartRuCheck {
            enabled: settings.smart_ru_split,
            ..Default::default()
        },
        verdict: RoutingVerdict::Inconclusive,
        message,
    };
    if listed_only && matches!(session, Session::Tun { .. }) {
        return Ok(unverified(Msg::new("app.maintenance.route.listedOnly")));
    }
    if let Session::Proxy { proxy, .. } = &session
        && let Err(reason) = crate::svc_tunnel::check_proxy_binding(*proxy, status.pid).await
    {
        return Ok(unverified(reason));
    }
    let (direct, tun_source, soft_proxy) = match &session {
        Session::Off => (None, None, None),
        Session::Tun { direct, .. } => (direct.clone(), Some(IpAddr::V4(TUN_V4.addr())), None),
        Session::Proxy { proxy, direct } => (direct.clone(), None, Some(*proxy)),
    };
    let inputs = RoutingInputs {
        tunnel_active: session.running(),
        direct,
        tun_source,
        smart_ru: settings.smart_ru_split,
        disable_geo_lookup: settings.disable_geo_lookup,
        other_vpn: session.running() && crate::api_maintenance::other_vpn().await,
    };
    let echo = echo_for(&inputs, soft_proxy);
    let result = routing_test_with(&inputs, &echo, cancel).await?;
    if let Some(port) = soft_proxy
        && let Err(reason) = crate::svc_tunnel::check_proxy_binding(port, status.pid).await
    {
        return Ok(unverified(reason));
    }
    Ok(result)
}

/// The echo requests of one run. `soft_proxy`: `Some` for a Soft session, whose "VPN" reads go
/// through its mixed inbound (`None` inside: the session has no inbound, so the read fails and
/// the result is inconclusive); the direct reads stay the probes' own.
fn echo_for(inputs: &RoutingInputs, soft_proxy: Option<Option<u16>>) -> EchoFn {
    let own = HttpEcho::new(inputs).into_fn();
    let Some(port) = soft_proxy else {
        return own;
    };
    let through_proxy = port.and_then(|port| proxy_client(port).ok());
    Arc::new(move |path, url| match path {
        EchoPath::Tunnel => {
            let client = through_proxy.clone();
            Box::pin(async move { fetch(client?, url).await })
        }
        EchoPath::Direct => own(path, url),
    })
}

/// Use the HTTP side of the mixed inbound, just like WinINet. A working
/// SOCKS5 handshake is not evidence that an HTTP CONNECT will work.
fn proxy_client(port: u16) -> AppResult<reqwest::Client> {
    let addr = HostPort::new("127.0.0.1", port)?;
    net::builder_for(&Route::proxy(ProxyKind::Http, &addr, None), ECHO_TIMEOUT)?
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|err| vpnte_base::AppError::internal(err.without_url()))
}
