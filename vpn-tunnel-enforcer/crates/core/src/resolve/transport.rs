//! The real transport of the chain: DoH through reqwest (rustls; HTTP/2 when the server offers
//! it, which Quad9 requires) and DNS over TCP with the RFC 1035 §4.2.2 length prefix. Both go
//! direct by default or through the requested loopback; never use the system proxy (§3.9).
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::Context as _;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vpnte_base::types::{Loopback, ProxyKind};

use super::chain::{Transport, UPSTREAM_LIMIT, Upstream};
use crate::net::{HostPort, Route, builder_for};
use crate::socks5;

const MESSAGE: &str = "application/dns-message";
/// DoH bodies above this are refused instead of buffered (a DNS message never needs more).
pub(super) const BODY_CAP: usize = 64 * 1024;
const CONNECT_LIMIT: Duration = Duration::from_secs(2);
/// Pooled DoH connections are dropped soon: one opened before the TUN came up must not be
/// reused long after it.
const POOL_IDLE: Duration = Duration::from_secs(30);

/// DoH and TCP/53 over the network.
pub(super) struct Net {
    /// `None` if the requested route or TLS client cannot be built. Never try direct instead.
    client: Option<reqwest::Client>,
    /// Through this loopback SOCKS5 inbound instead of direct (the network-mode check while our
    /// TUN runs: the app's own sockets would otherwise enter the tunnel).
    via: Option<Loopback>,
}

impl Net {
    pub(super) fn new() -> Net {
        Net::build(None)
    }

    /// Every exchange through `proxy` (SOCKS5, names resolved by the proxy).
    pub(super) fn via(proxy: &Loopback) -> Net {
        Net::build(Some(proxy.clone()))
    }

    fn build(via: Option<Loopback>) -> Net {
        let client = doh_client(via.as_ref());
        if let Err(err) = &client {
            tracing::warn!(error = %err, "DoH client unavailable; only DNS over TCP is left");
        }
        Net {
            client: client.ok(),
            via,
        }
    }
}

/// Use the same userinfo encoding as other requests through this inbound.
/// A rejected loopback address is never permission to send the request direct.
fn doh_client(via: Option<&Loopback>) -> anyhow::Result<reqwest::Client> {
    let route = match via {
        None => Route::Direct,
        Some(proxy) => Route::proxy(
            ProxyKind::Socks5,
            &HostPort::new("127.0.0.1", proxy.port)?,
            proxy.creds.as_ref(),
        ),
    };
    Ok(builder_for(&route, UPSTREAM_LIMIT)?
        .connect_timeout(CONNECT_LIMIT)
        .pool_idle_timeout(POOL_IDLE)
        .build()
        .map_err(reqwest::Error::without_url)?)
}

impl Transport for Net {
    async fn exchange(&self, upstream: Upstream, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        match upstream {
            Upstream::Doh(url) => {
                let client = self.client.as_ref().context("no DoH client")?;
                doh(client, url, query).await
            }
            Upstream::Tcp(server) => Ok(tcp(server, self.via.as_ref(), query).await?),
        }
    }
}

/// One RFC 8484 POST.
pub(super) async fn doh(
    client: &reqwest::Client,
    url: &str,
    query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let response = client
        .post(url)
        .header(ACCEPT, MESSAGE)
        .header(CONTENT_TYPE, MESSAGE)
        .body(query.to_vec())
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    let status = response.status();
    anyhow::ensure!(status.is_success(), "DoH refused with HTTP {status}");
    read_capped(response, BODY_CAP).await
}

/// One question over a fresh TCP connection, direct or through `via` (SOCKS5 CONNECT).
pub(super) async fn tcp(
    server: SocketAddr,
    via: Option<&Loopback>,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut stream = match via {
        None => tokio::time::timeout(CONNECT_LIMIT, TcpStream::connect(server))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
        Some(proxy) => {
            let local = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
            let target = HostPort::new(&server.ip().to_string(), server.port())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            socks5::connect(local, proxy.creds.as_ref(), &target, CONNECT_LIMIT)
                .await
                .map_err(io::Error::other)?
        }
    };
    let len =
        u16::try_from(query.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

/// The body; refused when it exceeds `cap` bytes.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        anyhow::ensure!(body.len() + chunk.len() <= cap, "DoH body over {cap} bytes");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
