//! Pre-resolution of server names before an engine dials them (xray-engine spec §3.4): Xray
//! must never resolve them itself (under the TUN its lookup would be hijacked and answered
//! through the very instance that waits for it). Lookups run in the app: while the TUN is down
//! with `vpnte_core::resolve::resolve_server` (the direct DoH / TCP chain that survives the
//! 2026 Russian DNS blocking, then the OS resolver, then the name's last known address), while
//! it is up as plain UDP DNS to sing-box's `dns-bootstrap-in` (the old upstream is often the
//! thing that died). At most 4 lookups in flight; any failure or a block-page answer fails the
//! whole plan, so the graph is substituted completely or not at all.
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures_util::stream::{self, StreamExt, TryStreamExt};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use vpnte_base::{AppError, ErrorKind, Msg};
use vpnte_core::resolve::{AddressQuery, AddressRecord, ResolveError, ServerAddrs, resolve_server};

/// Budget of one lookup at `dns-bootstrap-in` (`resolve_server` bounds itself).
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
/// Lookups in flight at once.
const PARALLEL: usize = 4;

/// Where the names are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvePath {
    /// TUN down: `resolve_server` (direct chain -> OS resolver -> last known address, the last
    /// reported to the user). Worst case about 11 s per name, typically under 1 s.
    Direct,
    /// TUN up: UDP DNS to sing-box's loopback `dns-bootstrap-in` (4 s per name).
    ViaSingBox(SocketAddr),
}

/// The addresses of every host, ready for [`super::ProxyGraph::substitute`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    pub addrs: HashMap<String, IpAddr>,
    /// What the user must be told: some name was unresolvable and the address it had last time
    /// stands in (`ServerAddrs::warning`, `core.net.resolveLastKnown`). Never silent.
    pub warning: Option<Msg>,
}

/// Why the plan failed (no host name in the error: diagnostics stay free of server names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResolveFault {
    #[error("a server name could not be resolved")]
    Failed,
    /// Only block-page addresses came back (unspecified, loopback, link-local, multicast,
    /// broadcast, `0.0.0.0/8`): dialing them would hit a local service.
    #[error("a server name resolved only to a blocked address")]
    Sinkhole,
    /// Every answer was forged (NXDOMAIN with AA, block-page addresses) and no trustworthy
    /// resolver was reachable.
    #[error("the DNS answers for a server name were forged")]
    Poisoned,
    #[error("server name resolution cancelled")]
    Cancelled,
}

impl From<ResolveFault> for AppError {
    fn from(err: ResolveFault) -> Self {
        let key = match err {
            ResolveFault::Cancelled => return AppError::cancelled(),
            ResolveFault::Failed => "engine.xray.resolve.failed",
            ResolveFault::Sinkhole => "engine.xray.resolve.sinkhole",
            ResolveFault::Poisoned => "engine.xray.resolve.poisoned",
        };
        AppError::msg(ErrorKind::Network, Msg::new(key)).with_source(err)
    }
}

/// One resolved host: its address and the warning that came with it.
type Found = (IpAddr, Option<Msg>);

/// An address a server may have. Private and CGNAT answers are fine (LAN / lab servers; Xray
/// exempts private addresses from its TLS rule too), block-page answers are not, also when
/// written as IPv4-mapped IPv6 (Windows dials `::ffff:127.0.0.1` as loopback).
pub(super) fn dialable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => dialable(IpAddr::V4(v4)),
            None => {
                let link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
                !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || link_local)
            }
        },
    }
}

/// Resolves every host to its first dialable address (IPv4 first). Hosts the caller already
/// knows (a fresh server-list address) are left out of `hosts` and merged by the caller.
pub async fn resolve_hosts(
    hosts: &[String],
    path: ResolvePath,
    cancel: &CancellationToken,
) -> Result<Resolved, ResolveFault> {
    match path {
        ResolvePath::Direct => {
            let lookup = |host: String| async move { first(resolve_server(&host, dialable).await) };
            resolve_all(hosts, lookup, cancel).await
        }
        ResolvePath::ViaSingBox(server) => {
            let lookup = move |host: String| async move {
                udp_lookup(server, &host).await.map(|ip| (ip, None))
            };
            resolve_all(hosts, lookup, cancel).await
        }
    }
}

/// The plan over any lookup: literals answered in place, at most [`PARALLEL`] lookups in
/// flight, the first failure (or `cancel`) ends it.
pub(super) async fn resolve_all<F, Fut>(
    hosts: &[String],
    lookup: F,
    cancel: &CancellationToken,
) -> Result<Resolved, ResolveFault>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Found, ResolveFault>>,
{
    let lookup = &lookup;
    let lookups = stream::iter(hosts.iter().cloned())
        .map(|host| async move {
            let found = match literal(&host) {
                Some(found) => found?,
                None => lookup(host.clone()).await?,
            };
            Ok::<_, ResolveFault>((host, found))
        })
        .buffer_unordered(PARALLEL)
        // The first failure drops the stream and with it every lookup still in flight.
        .try_fold(
            Resolved::default(),
            |mut acc, (host, (ip, warning))| async move {
                acc.addrs.insert(host, ip);
                acc.warning = acc.warning.or(warning);
                Ok(acc)
            },
        );
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(ResolveFault::Cancelled),
        result = lookups => result,
    }
}

/// An IP literal needs no lookup: dialable, or a sinkhole.
fn literal(host: &str) -> Option<Result<Found, ResolveFault>> {
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
    Some(if dialable(ip) {
        Ok((ip, None))
    } else {
        Err(ResolveFault::Sinkhole)
    })
}

/// The first address of a `resolve_server` answer, with its last-known warning.
pub(super) fn first(found: Result<ServerAddrs, ResolveError>) -> Result<Found, ResolveFault> {
    match found {
        Ok(found) => {
            let warning = found.warning();
            let ip = found.addrs.first().copied().ok_or(ResolveFault::Failed)?;
            Ok((ip, warning))
        }
        Err(ResolveError::Filtered) => Err(ResolveFault::Sinkhole),
        Err(ResolveError::Poisoned) => Err(ResolveFault::Poisoned),
        Err(ResolveError::InvalidName | ResolveError::NotFound | ResolveError::Failed) => {
            Err(ResolveFault::Failed)
        }
    }
}

/// A, then AAAA, at `server` over UDP, both within one [`LOOKUP_TIMEOUT`].
async fn udp_lookup(server: SocketAddr, host: &str) -> Result<IpAddr, ResolveFault> {
    let attempt = async {
        let mut blocked = false;
        for qtype in [AddressRecord::A, AddressRecord::Aaaa] {
            match exchange(server, host, qtype).await {
                Ok(addrs) => match addrs.iter().copied().find(|ip| dialable(*ip)) {
                    Some(ip) => return Ok(ip),
                    None => blocked |= !addrs.is_empty(),
                },
                Err(err) => tracing::debug!(%err, ?qtype, "UDP DNS query failed"),
            }
        }
        Err(if blocked {
            ResolveFault::Sinkhole
        } else {
            ResolveFault::Failed
        })
    };
    tokio::time::timeout(LOOKUP_TIMEOUT, attempt)
        .await
        .unwrap_or(Err(ResolveFault::Failed))
}

/// One question and its answer over a connected UDP socket.
async fn exchange(server: SocketAddr, name: &str, qtype: AddressRecord) -> io::Result<Vec<IpAddr>> {
    // Only a spoofing defence: the socket is connected to the resolver anyway.
    let id = getrandom::u32().map_or(0x5a5a, |r| r as u16);
    let q = AddressQuery::new(id, name, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a DNS name"))?;
    // `dns-bootstrap-in` is a loopback inbound and the socket binds loopback too: a wildcard
    // bind (0.0.0.0 / [::]) would make Windows Firewall ask the user about every build of the
    // app. A loopback socket cannot reach any other resolver, so anything else is a caller bug.
    if !server.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not the loopback bootstrap inbound",
        ));
    }
    let local = match server {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
    };
    let sock = UdpSocket::bind(local).await?;
    sock.connect(server).await?;
    sock.send(q.as_bytes()).await?;
    let mut buf = [0u8; 1500];
    loop {
        let n = sock.recv(&mut buf).await?;
        // The shared codec verifies the complete echoed question and rejects
        // truncated replies as well as unrelated IDs. A matching negative answer
        // is terminal for this record type: don't wait out the shared A/AAAA budget.
        if let Some(reply) = q.response(&buf[..n]) {
            return Ok(reply.unwrap_or_default());
        }
    }
}
