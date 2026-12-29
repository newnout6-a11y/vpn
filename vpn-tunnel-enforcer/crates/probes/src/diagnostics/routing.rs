//! Routing self-test, "is the split real?": the egress IP through the TUN must differ from the
//! real ISP IP seen through the engine's direct inbound (`mixed-direct-in`, hard-routed to
//! direct-out). With Smart RU on, a Russian echo reached through the normal TUN path must show
//! the real IP. Reusing the direct path for the RU check only proves that direct-out works and
//! once created false "smart RU ok" confidence, so without a reliable echo the RU part is unknown.
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use vpnte_base::http::probe_body::{self, ECHO_LIMIT};
use vpnte_base::types::{Loopback, UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::net::{self, HostPort, Route};

/// Echo services for the TUN path: HTTPS only, the body must be exactly an IP (B-RS-1).
pub const TUNNEL_ECHOES: [&str; 2] = ["https://api.ipify.org/", "https://ifconfig.me/ip"];
/// Echo services for the direct path. Disjoint from [`TUNNEL_ECHOES`], so one provider never
/// sees both the VPN exit and the real address of the same user seconds apart.
pub const DIRECT_ECHOES: [&str; 2] = [
    "https://1.1.1.1/cdn-cgi/trace",
    "https://ipv4.icanhazip.com/",
];
/// Russian echo reached through the TUN path (Yandex Internetometer machine endpoint; answers
/// a JSON string). Never `2ip.ru`.
pub const RU_ECHOES: [&str; 1] = ["https://ipv4-internet.yandex.net/api/v0/ip"];
/// Deadline of one echo request.
pub const ECHO_TIMEOUT: Duration = Duration::from_secs(8);

/// Verdict of the self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingVerdict {
    Ok,
    Partial,
    Leak,
    TunnelOff,
    Inconclusive,
}

/// The Smart-RU part of the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRuCheck {
    pub enabled: bool,
    pub ru_host_ip: Option<IpAddr>,
    pub ru_goes_direct: Option<bool>,
}

/// Result shown on the diagnostics page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingResult {
    pub ran_at: UnixMs,
    pub tunnel_active: bool,
    pub vpn_ip: Option<IpAddr>,
    /// The real ISP address (also what the IP monitor needs as `real_ip`).
    pub direct_ip: Option<IpAddr>,
    pub split_works: bool,
    pub smart_ru: SmartRuCheck,
    pub verdict: RoutingVerdict,
    pub message: Msg,
}

/// The verdict, its message, `split_works` and `ru_goes_direct` (texts of the old app).
/// `other_vpn`: another VPN's tunnel carries the default route, so the direct path leaves
/// through it and its own routing decides where a Russian host goes.
pub fn derive_routing_verdict(
    tunnel_active: bool,
    vpn: Option<IpAddr>,
    direct: Option<IpAddr>,
    smart_ru: bool,
    ru: Option<IpAddr>,
    other_vpn: bool,
) -> (RoutingVerdict, Msg, bool, Option<bool>) {
    use RoutingVerdict::*;
    if !tunnel_active {
        return (TunnelOff, Msg::new("probes.routing.tunnelOff"), false, None);
    }
    let (Some(vpn), Some(direct)) = (vpn, direct) else {
        return (
            Inconclusive,
            Msg::new("probes.routing.inconclusive"),
            false,
            None,
        );
    };
    // IPv4 and its mapped IPv6 spelling describe the same egress.
    let (vpn, direct, ru) = (net::unmap(vpn), net::unmap(direct), ru.map(net::unmap));
    if vpn == direct {
        return (
            Leak,
            Msg::new("probes.routing.leak").arg("vpn", vpn),
            false,
            None,
        );
    }
    let msg = |key: &'static str| Msg::new(key).arg("vpn", vpn).arg("direct", direct);
    match (smart_ru, ru) {
        (true, None) => (Partial, msg("probes.routing.smartUnverified"), true, None),
        (true, Some(ru)) if ru == direct => (Ok, msg("probes.routing.smartOk"), true, Some(true)),
        // A third exit is not evidence for either route. In particular, do not
        // claim that traffic used our VPN simply because it did not use the ISP.
        (true, Some(ru)) if ru != vpn => (
            Partial,
            msg(if other_vpn {
                "probes.routing.smartOtherVpn"
            } else {
                "probes.routing.thirdExit"
            })
            .arg("ru", ru),
            true,
            None,
        ),
        (true, Some(ru)) => (
            Partial,
            msg("probes.routing.ruViaVpn").arg("ru", ru),
            true,
            Some(false),
        ),
        (false, _) => (Ok, msg("probes.routing.ok"), true, None),
    }
}

/// Only a complete public IPv4 echo is comparable to both the v4 direct
/// reference and the v4 TUN. Never search arbitrary text for a dotted quad.
pub(super) fn parse_echo(body: &str) -> Option<IpAddr> {
    crate::ip_echo::public_echo(body).filter(IpAddr::is_ipv4)
}

/// Which way an echo request leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EchoPath {
    /// The capture path: bound TUN source, or the session's Soft-mode proxy.
    Tunnel,
    /// The engine's direct inbound.
    Direct,
}

/// Fetches one echo URL over a path; `None` on any failure. The real one is [`HttpEcho`].
pub type EchoFn =
    Arc<dyn Fn(EchoPath, &'static str) -> BoxFuture<'static, Option<String>> + Send + Sync>;

/// What the self-test needs from the running session.
#[derive(Debug, Clone, Default)]
pub struct RoutingInputs {
    pub tunnel_active: bool,
    /// `mixed-direct-in` with its per-session credentials; `None` = no direct measurement.
    pub direct: Option<Loopback>,
    /// Source address for TUN requests. Without it `HttpEcho` cannot prove this path.
    pub tun_source: Option<IpAddr>,
    pub smart_ru: bool,
    /// Geo lookups off: the Russian echo is not asked.
    pub disable_geo_lookup: bool,
    /// Another VPN's tunnel carries the default route (winnet `foreign_tun`, `Conflict`).
    pub other_vpn: bool,
}

/// Real TUN requests leave from the OS curl process, not the WFP-exempt app.
/// Only the authenticated direct reference uses an in-process client.
pub struct HttpEcho {
    tun_source: Option<IpAddr>,
    direct: Option<reqwest::Client>,
}

impl HttpEcho {
    /// Clients for both paths (a path whose client cannot be built answers `None`).
    pub fn new(inputs: &RoutingInputs) -> Self {
        let direct = inputs.direct.as_ref().and_then(|d| direct_client(d).ok());
        Self {
            tun_source: inputs.tun_source,
            direct,
        }
    }

    /// The echo function over these clients.
    pub fn into_fn(self) -> EchoFn {
        let this = Arc::new(self);
        Arc::new(move |path, url| {
            let source = this.tun_source;
            let direct = this.direct.clone();
            Box::pin(async move {
                match path {
                    EchoPath::Direct => fetch(direct?, url).await,
                    EchoPath::Tunnel => through_tun(source?, url).await,
                }
            })
        })
    }
}

async fn through_tun(source: IpAddr, url: &str) -> Option<String> {
    let mut args = crate::curl::request(ECHO_TIMEOUT.as_secs());
    args.extend([
        "-4".into(),
        "--interface".into(),
        source.to_string(),
        url.into(),
    ]);
    let out = crate::curl::run_curl(args, ECHO_TIMEOUT).await;
    let response = out.complete()?;
    (response.local == Some(source)).then(|| response.body.to_owned())
}

fn direct_client(direct: &Loopback) -> AppResult<reqwest::Client> {
    let hp = HostPort::new("127.0.0.1", direct.port).map_err(AppError::from)?;
    let route = Route::proxy(
        vpnte_base::types::ProxyKind::Socks5,
        &hp,
        direct.creds.as_ref(),
    );
    net::client_for(&route, ECHO_TIMEOUT)
}

/// Read a bounded, complete HTTP echo; also used by the system-proxy check.
pub async fn fetch(client: reqwest::Client, url: &str) -> Option<String> {
    let response = client.get(url).send().await.ok()?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .headers()
            .contains_key(reqwest::header::CONTENT_RANGE)
    {
        return None;
    }
    probe_body::text(response, ECHO_LIMIT).await.ok()
}

/// A missing witness is not a vote. Keep conflicts distinct from outages and
/// do not pick whichever provider happened to answer first.
#[derive(Debug, Default)]
struct Samples {
    ip: Option<IpAddr>,
    replies: usize,
    conflict: bool,
}

async fn measure(echo: &EchoFn, path: EchoPath, urls: &[&'static str]) -> Samples {
    let reads = urls.iter().map(|url| async move {
        let body = tokio::time::timeout(ECHO_TIMEOUT, echo(path, url))
            .await
            .ok()
            .flatten()?;
        parse_echo(&body)
    });
    let mut result = Samples::default();
    for ip in futures_util::future::join_all(reads)
        .await
        .into_iter()
        .flatten()
    {
        result.replies += 1;
        result.conflict |= result.ip.is_some_and(|seen| seen != ip);
        result.ip = Some(ip);
    }
    if result.conflict {
        result.ip = None;
    }
    result
}

/// The real ISP address through the engine's direct inbound (also used for the IP monitor's
/// `real_ip` after connect).
pub async fn direct_egress_ip(direct: &Loopback) -> Option<IpAddr> {
    let client = direct_client(direct).ok()?;
    for url in DIRECT_ECHOES {
        if let Some(ip) = fetch(client.clone(), url)
            .await
            .as_deref()
            .and_then(parse_echo)
        {
            return Some(ip);
        }
    }
    None
}

/// Runs the self-test over the real network.
pub async fn routing_test(
    inputs: RoutingInputs,
    cancel: CancellationToken,
) -> AppResult<RoutingResult> {
    let echo = HttpEcho::new(&inputs).into_fn();
    routing_test_with(&inputs, &echo, cancel).await
}

/// The self-test over a given echo function. The VPN and direct reads run in parallel; the RU
/// echo only with Smart RU on and geo lookups allowed. Cancellation wins at any point.
pub async fn routing_test_with(
    inputs: &RoutingInputs,
    echo: &EchoFn,
    cancel: CancellationToken,
) -> AppResult<RoutingResult> {
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }
    let enabled = inputs.tunnel_active;
    let ru_wanted = enabled && inputs.smart_ru && !inputs.disable_geo_lookup;
    let check = |needed, path, urls| async move {
        if needed {
            measure(echo, path, urls).await
        } else {
            Samples::default()
        }
    };
    let work = async {
        tokio::join!(
            check(enabled, EchoPath::Tunnel, TUNNEL_ECHOES.as_slice()),
            check(
                enabled && inputs.direct.is_some(),
                EchoPath::Direct,
                DIRECT_ECHOES.as_slice()
            ),
            check(ru_wanted, EchoPath::Tunnel, RU_ECHOES.as_slice()),
        )
    };
    let (vpn, direct, ru) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(AppError::cancelled()),
        r = work => r,
    };
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }
    let (verdict, message, split_works, ru_goes_direct) = if vpn.conflict || direct.conflict {
        (
            RoutingVerdict::Inconclusive,
            Msg::new("probes.routing.conflict"),
            false,
            None,
        )
    } else if enabled
        && vpn.ip.is_some()
        && direct.ip.is_some()
        && (vpn.replies < 2 || direct.replies < 2)
    {
        (
            RoutingVerdict::Inconclusive,
            Msg::new("probes.routing.insufficient")
                .arg("vpn", vpn.replies)
                .arg("direct", direct.replies),
            false,
            None,
        )
    } else {
        derive_routing_verdict(
            enabled,
            vpn.ip,
            direct.ip,
            inputs.smart_ru,
            ru.ip,
            inputs.other_vpn,
        )
    };
    tracing::info!(
        verdict = ?verdict, reason = %message.key, split_works,
        smart_ru = inputs.smart_ru, vpn_answers = vpn.replies, direct_answers = direct.replies,
        ru_answers = ru.replies, ru_echo_skipped = inputs.smart_ru && !ru_wanted,
        "routing self-test completed"
    );
    let (vpn, direct, ru) = (vpn.ip, direct.ip, ru.ip);
    Ok(RoutingResult {
        ran_at: now_ms(),
        tunnel_active: inputs.tunnel_active,
        vpn_ip: vpn,
        direct_ip: direct,
        split_works,
        smart_ru: SmartRuCheck {
            enabled: inputs.smart_ru,
            ru_host_ip: ru,
            ru_goes_direct,
        },
        verdict,
        message,
    })
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A valid trace line inside an oversized response is not a measurement.
    #[tokio::test]
    async fn routing_requires_a_complete_small_echo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let reply = tokio::spawn(async move {
            for n in [4096, 4097] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                let mut body = "ip=8.8.4.4\n".to_owned();
                body.push_str(&" ".repeat(n - body.len()));
                let response = format!(
                    "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{n:x}\r\n{body}\r\n0\r\n\r\n"
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = net::client_for(&Route::Direct, Duration::from_secs(3)).unwrap();
        let body = fetch(client.clone(), &url).await.unwrap();
        assert_eq!(parse_echo(&body), Some(IpAddr::from([8, 8, 4, 4])));
        assert!(fetch(client, &url).await.is_none());
        reply.await.unwrap();
    }
}
