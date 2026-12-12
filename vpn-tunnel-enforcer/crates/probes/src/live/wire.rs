//! Sockets of the engine stage: SOCKS5 CONNECT through a loopback inbound (the target name goes
//! to the proxy, so DNS resolves at the exit), TLS with certificate verification, and a small
//! HTTP/1.1 response reader. Hand-written like `egress`: a few requests do not justify a client.
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use vpnte_base::types::Loopback;
use vpnte_core::net::HostPort;
use vpnte_core::socks5::{self, SocksError};

use crate::live_stages::ProbePath;
use crate::live_stages::http::Io;

/// A byte stream through the tunnel (TLS, or plain TCP in tests).
pub(crate) type Stream = Box<dyn Io>;

/// Where a connection starts.
#[derive(Clone, Copy)]
pub(crate) enum Dial<'a> {
    /// SOCKS5 CONNECT through a loopback inbound (the target name resolves at the exit).
    Socks(&'a Loopback),
    /// A plain TCP connection to `addr` along `path` (the network-mode check, no engine).
    Direct {
        addr: SocketAddr,
        path: &'a ProbePath,
    },
}

/// How the engine stage opens its connections.
#[derive(Clone)]
pub(crate) struct Wire {
    /// `None`: plain TCP after CONNECT (tests only: fake servers have no trusted certificate).
    tls: Option<TlsConnector>,
}

impl Wire {
    /// TLS verified against the Windows trust store (B-04 needs real servers on the far side:
    /// a censor's block page must not count as an answer), ALPN `http/1.1`.
    pub(crate) fn verified() -> Result<Self, rustls::Error> {
        let config = crate::tls_client::verified(&[b"http/1.1".as_slice()])?;
        Ok(Wire {
            tls: Some(TlsConnector::from(config)),
        })
    }

    #[cfg(test)]
    pub(crate) fn plain() -> Self {
        Wire { tls: None }
    }

    /// CONNECT `host:port` through `proxy`, then TLS with SNI `sni`. Returns the stream and the
    /// negotiated TLS version (`TLSv1.3`). One deadline is the caller's (B-35).
    pub(crate) async fn open(
        &self,
        proxy: &Loopback,
        host: &str,
        port: u16,
        sni: &str,
    ) -> Result<(Stream, Option<String>), WireError> {
        let raw = Arc::new(AtomicU64::new(0));
        self.open_counted(Dial::Socks(proxy), host, port, sni, &raw)
            .await
    }

    /// [`Wire::open`] that adds every byte the far side delivers (after the CONNECT reply, TLS
    /// records included) to `raw`, also while the TLS handshake is still running: the transfer
    /// check judges a freeze by what the server sent, not by what TLS decrypted.
    pub(crate) async fn open_counted(
        &self,
        dial: Dial<'_>,
        host: &str,
        port: u16,
        sni: &str,
        raw: &Arc<AtomicU64>,
    ) -> Result<(Stream, Option<String>), WireError> {
        let tcp = match dial {
            Dial::Socks(proxy) => {
                let target = HostPort::new(host, port)
                    .map_err(|_| WireError::Socks(SocksError::InvalidInput))?;
                let local = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
                // The caller's timeout bounds the whole step; this limit only has to be longer.
                socks5::connect(
                    local,
                    proxy.creds.as_ref(),
                    &target,
                    Duration::from_secs(60),
                )
                .await
                .map_err(WireError::Socks)?
            }
            Dial::Direct { addr, path } => {
                crate::live_stages::connect(addr, path, Duration::from_secs(60))
                    .await
                    .map_err(WireError::Direct)?
            }
        };
        let tcp = Counted {
            inner: tcp,
            read: raw.clone(),
        };
        let Some(connector) = &self.tls else {
            return Ok((Box::new(tcp), None));
        };
        let name =
            ServerName::try_from(sni.to_owned()).map_err(|e| WireError::Tls(e.to_string()))?;
        let tls = connector
            .connect(name, tcp)
            .await
            .map_err(|e| WireError::Tls(tls_text(&e)))?;
        let version = tls
            .get_ref()
            .1
            .protocol_version()
            .and_then(|v| v.as_str())
            .map(|v| v.replace('_', "."));
        Ok((Box::new(tls), version))
    }
}

/// A stream that counts the bytes read from it.
struct Counted<S> {
    inner: S,
    read: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            let n = buf.filled().len().saturating_sub(before);
            self.read.fetch_add(n as u64, Ordering::Relaxed);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Why opening a connection failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WireError {
    Socks(SocksError),
    /// A direct connect failed (Node-style code: `ECONNREFUSED`, `ETIMEDOUT`, …).
    Direct(String),
    Tls(String),
}

impl WireError {
    /// English text for rows and the failure classifier (`timeout`, `connection refused`, …).
    pub(crate) fn text(&self) -> String {
        match self {
            WireError::Socks(e) => socks_text(*e),
            WireError::Direct(code) => format!("connect: {code}"),
            WireError::Tls(e) => format!("tls: {e}"),
        }
    }

    /// The exit cannot reach the address family at all (SOCKS replies 3 / 4 / 8, B-17).
    pub(crate) fn unsupported_family(&self) -> bool {
        matches!(
            self,
            WireError::Socks(SocksError::UpstreamRejected(3 | 4 | 8))
        )
    }
}

/// SOCKS failure wording: reply codes by their RFC 1928 names (the classifier keys on them).
fn socks_text(e: SocksError) -> String {
    match e {
        SocksError::UpstreamRejected(code) => {
            let name = match code {
                1 => "general failure",
                2 => "connection not allowed",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "ttl expired",
                7 => "command not supported",
                8 => "address type not supported",
                _ => "unknown reply",
            };
            format!("socks reply {code}: {name}")
        }
        SocksError::Timeout => "timeout".into(),
        SocksError::Closed => "SOCKS transport closed".into(),
        SocksError::Cancelled => "Cancelled".into(),
        other => format!("socks: {other:?}"),
    }
}

/// Response head cap (old: 65536 bytes for media and throughput heads).
pub(crate) const HEAD_CAP: usize = 64 * 1024;

/// Why no usable response head arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeadError {
    /// The stream ended before the head was complete.
    Closed,
    /// `HEAD_CAP` bytes without the end of the head.
    TooLarge,
    Io(String),
    Malformed,
}

impl HeadError {
    pub(crate) fn text(&self) -> String {
        match self {
            HeadError::Closed => "probe destination closed without HTTP response".into(),
            HeadError::TooLarge => "response headers too large".into(),
            HeadError::Io(e) => e.clone(),
            HeadError::Malformed => "malformed HTTP response".into(),
        }
    }
}

/// A parsed response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Head {
    pub status: u16,
    pub content_length: Option<u64>,
    pub chunked: bool,
}

/// Writes `request` and reads the response head. Returns the head and the body bytes that
/// arrived with it.
pub(crate) async fn exchange_head(
    stream: &mut Stream,
    request: &str,
) -> Result<(Head, Vec<u8>), HeadError> {
    let io = |e: std::io::Error| {
        if closed(&e) {
            HeadError::Closed
        } else {
            HeadError::Io(io_text(&e))
        }
    };
    stream.write_all(request.as_bytes()).await.map_err(io)?;
    stream.flush().await.map_err(io)?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(n) => n,
            // A peer closing without TLS close_notify is an end of stream here.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(io(e)),
        };
        if n == 0 {
            return Err(HeadError::Closed);
        }
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = find(&buf[from..], b"\r\n\r\n").map(|i| from + i + 4) {
            let head = parse_head(&buf[..end])?;
            return Ok((head, buf.split_off(end)));
        }
        if buf.len() >= HEAD_CAP {
            return Err(HeadError::TooLarge);
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_head(bytes: &[u8]) -> Result<Head, HeadError> {
    // The final read can cross the limit and still contain the terminator.
    if bytes.len() > HEAD_CAP {
        return Err(HeadError::TooLarge);
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(HeadError::Malformed),
    }
    let status = response.code.ok_or(HeadError::Malformed)?;
    let mut head = Head {
        status,
        content_length: None,
        chunked: false,
    };
    for h in response.headers.iter() {
        let value = String::from_utf8_lossy(h.value);
        if h.name.eq_ignore_ascii_case("content-length") {
            // A repeated length is unambiguous only if every value agrees.
            for part in value.split(',').map(str::trim) {
                if !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HeadError::Malformed);
                }
                let len = part.parse::<u64>().map_err(|_| HeadError::Malformed)?;
                if head
                    .content_length
                    .replace(len)
                    .is_some_and(|old| old != len)
                {
                    return Err(HeadError::Malformed);
                }
            }
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if head.chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(HeadError::Malformed);
            }
            head.chunked = true;
        }
    }
    if head.chunked && head.content_length.is_some() {
        return Err(HeadError::Malformed);
    }
    Ok(head)
}

/// The rest of a small body (Content-Length, chunked or close-delimited), at most `cap` bytes.
pub(crate) async fn read_body(
    stream: &mut Stream,
    head: &Head,
    mut body: Vec<u8>,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let mut chunk = [0u8; 4096];
    loop {
        if body.len() > cap || head.content_length.is_some_and(|n| n > cap as u64) {
            return Err("response body too large".into());
        }
        if let Some(len) = head.content_length {
            if body.len() as u64 >= len {
                body.truncate(len as usize); // len <= cap
                return Ok(body);
            }
        } else if head.chunked
            && let Some(decoded) = dechunk(&body)?
        {
            return Ok(decoded);
        }
        // One byte beyond the cap distinguishes an exact close-delimited body from overflow.
        let limit = chunk.len().min((cap - body.len()).saturating_add(1));
        match stream.read(&mut chunk[..limit]).await {
            Ok(0) if head.content_length.is_none() && !head.chunked => return Ok(body),
            Ok(0) => return Err("incomplete response body".into()),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(io_text(&e)),
        }
    }
}

/// Decode bounded diagnostic replies. A zero anywhere in a payload is not an end marker:
/// a complete last-chunk and the blank line after any trailers must both arrive.
fn dechunk(mut rest: &[u8]) -> Result<Option<Vec<u8>>, String> {
    const INVALID: &str = "malformed chunked body";
    let mut out = Vec::new();
    while let Some(first) = rest.first() {
        if !first.is_ascii_hexdigit() {
            return Err(INVALID.into());
        }
        let httparse::Status::Complete((len, size)) =
            httparse::parse_chunk_size(rest).map_err(|_| INVALID)?
        else {
            return Ok(None);
        };
        rest = &rest[len..];
        if size == 0 {
            let mut trailers = [httparse::EMPTY_HEADER; 64];
            let parsed = httparse::parse_headers(rest, &mut trailers).map_err(|_| INVALID)?;
            return Ok(parsed.is_complete().then_some(out));
        }
        let size = usize::try_from(size).map_err(|_| INVALID)?;
        let Some((data, tail)) = rest.split_at_checked(size) else {
            return Ok(None);
        };
        if tail.len() < 2 {
            return Ok(None);
        }
        rest = tail.strip_prefix(b"\r\n").ok_or(INVALID)?;
        out.extend_from_slice(data);
    }
    Ok(None)
}

/// The peer went away: for the verdict that is "no response", whatever the socket said.
fn closed(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    matches!(
        e.kind(),
        K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof
    )
}

/// English text of an I/O error. Windows' own messages are localised; rows store the text
/// and the failure classifier matches English words.
pub(crate) fn io_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionReset => "connection reset".into(),
        K::ConnectionAborted => "connection aborted".into(),
        K::ConnectionRefused => "connection refused".into(),
        K::BrokenPipe => "broken pipe".into(),
        K::TimedOut => "timeout".into(),
        K::UnexpectedEof => "unexpected end of stream".into(),
        other => format!("io: {other:?}"),
    }
}

/// A TLS failure: rustls' own (English) text, or the socket's kind.
fn tls_text(e: &std::io::Error) -> String {
    if e.raw_os_error().is_some() {
        io_text(e)
    } else {
        e.to_string()
    }
}

#[cfg(test)]
mod body_tests {
    use super::*;

    // No remote resolver, connector or TLS settings: only the response reader runs.
    async fn reply(headers: &str, initial: &[u8], rest: &[u8]) -> Result<Vec<u8>, String> {
        let (mut peer, io) = tokio::io::duplex(128);
        peer.write_all(rest).await.unwrap();
        drop(peer);
        let mut stream: Stream = Box::new(io);
        let raw = format!("HTTP/1.1 200 OK\r\n{headers}\r\n");
        let head = parse_head(raw.as_bytes()).unwrap();
        read_body(&mut stream, &head, initial.to_vec(), 128).await
    }

    #[tokio::test]
    async fn a_short_echo_is_not_a_complete_body() {
        let ip = b"8.8.8.8";
        assert!(reply("Content-Length: 8\r\n", ip, b"").await.is_err());
        assert_eq!(
            reply("Content-Length: 8\r\n", ip, b"\n").await.unwrap(),
            b"8.8.8.8\n"
        );
        assert_eq!(reply("", b"", ip).await.unwrap(), ip);
    }

    #[tokio::test]
    async fn a_trace_requires_complete_chunks_and_trailers() {
        let h = "Transfer-Encoding: chunked\r\n";
        for bad in [
            b"8\r\n8.8.8.8".as_slice(),
            b"7\r\n8.8.8.8\r\n",
            b"7\r\n8.8.8.8xx0\r\n\r\n",
            b"7\r\n8.8.8.8\r\n0\r\nX-End: 1\r\n",
        ] {
            assert!(reply(h, b"", bad).await.is_err(), "{bad:?}");
        }
        let body = reply(
            h,
            b"3;x=y\r\n8.8\r\n4\r\n.8.8\r\n0\r\n",
            b"X-End: 1\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(body, b"8.8.8.8");
    }

    #[tokio::test]
    async fn terminal_chunk_text_inside_payload_is_data() {
        let body = reply(
            "Transfer-Encoding: chunked\r\n",
            b"7\r\nx0\r\n\r\n",
            b"y\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(body, b"x0\r\n\r\ny");
    }

    #[test]
    fn ambiguous_reply_framing_is_not_close_delimited() {
        for h in [
            "Content-Length: nope",
            "Content-Length: 2\r\nContent-Length: 3",
            "Content-Length: 7\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: notchunked",
        ] {
            assert_eq!(
                parse_head(format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\n").as_bytes()),
                Err(HeadError::Malformed)
            );
        }
        let mut large = b"HTTP/1.1 200 OK\r\nPadding: ".to_vec();
        large.resize(HEAD_CAP - 3, b'x');
        large.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_head(&large), Err(HeadError::TooLarge));
    }
}
