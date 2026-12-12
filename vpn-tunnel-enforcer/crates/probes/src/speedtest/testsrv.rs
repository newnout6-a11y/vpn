//! A tiny loopback HTTP/1.1 server for the transfer tests (no real Internet, no large
//! payloads): scripted replies, a request log, and an optional simulated line (keep-alive,
//! connection set-up cost, round trip, a shared bottleneck rate, a per-stream window that
//! doubles every round trip like TCP slow start).
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Notify;
use tokio::time::Instant;

/// What the server saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub method: String,
    /// Path with query.
    pub target: String,
    /// `content-length` of the request, when sent.
    pub content_length: Option<u64>,
}

/// How to answer.
pub(crate) enum Reply {
    /// Status, extra header lines, body.
    Full(u16, Vec<(&'static str, String)>, Vec<u8>),
    /// 200 with `len` bytes, written in 16 KiB pieces with `delay` between them.
    Stream { len: u64, delay: Option<Duration> },
    /// 200 with a chunked, unknown-size body in 16 KiB pieces.
    Chunked(u64),
    /// Never answer; `Server::closed` fires when the client goes away.
    Hang,
    /// Close the connection without a word.
    Close,
}

/// The simulated line (the default: plain loopback, one request per connection).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Line {
    /// Keep connections open for further requests (HTTP/1.1 keep-alive).
    pub keep_alive: bool,
    /// Delay before the first request of a connection is read (TCP and TLS set-up).
    pub setup: Duration,
    /// Delay before every answer, and after every send window of a body (one round trip).
    pub rtt: Duration,
    /// The bottleneck every connection shares, bytes per second (bodies in both directions).
    pub rate: Option<u64>,
    /// Largest send window of one stream (a receive-window limit: more streams fill the line).
    pub max_window: Option<u64>,
}

const PIECE: u64 = 16 * 1024;

/// The shared bottleneck: pieces pass one after another at `rate`.
struct Shaper {
    rate: Option<u64>,
    free_at: Mutex<Option<Instant>>,
}

impl Shaper {
    async fn take(&self, n: u64) {
        let Some(rate) = self.rate else {
            return;
        };
        let cost = Duration::from_secs_f64(n as f64 / rate as f64);
        let done = {
            let mut free = self.free_at.lock();
            let start = free.map_or_else(Instant::now, |f| f.max(Instant::now()));
            *free = Some(start + cost);
            start + cost
        };
        tokio::time::sleep_until(done).await;
    }
}

type Route = dyn Fn(&Request) -> Reply + Send + Sync;

/// A running server; dropped with the test runtime.
pub(crate) struct Server {
    pub addr: SocketAddr,
    pub log: Arc<Mutex<Vec<Request>>>,
    /// Fires (one permit) when a hung request's client closed the connection.
    pub closed: Arc<Notify>,
    /// Fires (one permit) when a request that will hang arrived.
    pub hanging: Arc<Notify>,
    /// Connections accepted so far.
    pub connections: Arc<AtomicUsize>,
}

/// What every connection task shares.
struct Shared {
    route: Box<Route>,
    log: Arc<Mutex<Vec<Request>>>,
    closed: Arc<Notify>,
    hanging: Arc<Notify>,
    line: Line,
    shaper: Shaper,
}

impl Server {
    /// A plain loopback server that keeps its connections, as real ones do (latency is timed
    /// on a warm connection only).
    pub(crate) async fn start(route: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Server {
        let line = Line {
            keep_alive: true,
            ..Line::default()
        };
        Server::start_on(line, route).await
    }

    /// A server behind the simulated `line`.
    pub(crate) async fn start_on(
        line: Line,
        route: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> Server {
        let socket = TcpSocket::new_v4().expect("socket");
        if line.rate.is_some() {
            // A real line drains a small socket buffer at its own rate; Windows' loopback would
            // otherwise take whole upload bodies at once, before the shaped reads.
            socket
                .set_recv_buffer_size(64 * 1024)
                .expect("receive buffer");
        }
        socket
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind loopback");
        let listener = socket.listen(64).expect("listen");
        let addr = listener.local_addr().expect("local addr");
        let shared = Arc::new(Shared {
            route: Box::new(route),
            log: Arc::default(),
            closed: Arc::default(),
            hanging: Arc::default(),
            line,
            shaper: Shaper {
                rate: line.rate,
                free_at: Mutex::new(None),
            },
        });
        let connections = Arc::new(AtomicUsize::new(0));
        let server = Server {
            addr,
            log: shared.log.clone(),
            closed: shared.closed.clone(),
            hanging: shared.hanging.clone(),
            connections: connections.clone(),
        };
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::Relaxed);
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, &shared).await;
                });
            }
        });
        server
    }

    /// `http://127.0.0.1:<port><path>`.
    pub(crate) fn url(&self, path: &str) -> url::Url {
        url::Url::parse(&format!("http://{}{path}", self.addr)).expect("test URL")
    }

    pub(crate) fn requests(&self) -> Vec<Request> {
        self.log.lock().clone()
    }
}

/// Reads one request head; `None` once the client closed the connection.
async fn read_head(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<Request>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    let mut content_length = None;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse::<u64>().ok();
        }
    }
    Ok(Some(Request {
        method,
        target,
        content_length,
    }))
}

/// Takes a request body through the line (an aborted upload ends here with an error).
async fn read_body<F: Future<Output = ()>>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    len: u64,
    mut take: impl FnMut(u64) -> F,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; PIECE as usize];
    let mut left = len;
    while left > 0 {
        let want = left.min(PIECE) as usize;
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        // A buffered header tail or a short TCP read need not fill the requested slice.
        // Reserve bandwidth for the bytes actually received, never the unread remainder.
        take(n as u64).await;
        left -= n as u64;
    }
    Ok(())
}

/// Writes a body through the line: with a round trip, in windows that double every round trip
/// up to `max_window` (slow start), else in one go.
async fn send_body(
    stream: &mut TcpStream,
    len: u64,
    delay: Option<Duration>,
    shared: &Shared,
) -> std::io::Result<()> {
    let line = shared.line;
    let piece = vec![0x5au8; PIECE as usize];
    let mut window = PIECE;
    let mut left = len;
    while left > 0 {
        let burst = if line.rtt.is_zero() {
            left
        } else {
            window.min(left)
        };
        let mut sent = 0;
        while sent < burst {
            let n = (burst - sent).min(PIECE);
            shared.shaper.take(n).await;
            stream.write_all(&piece[..n as usize]).await?;
            sent += n;
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
        }
        left -= burst;
        if !line.rtt.is_zero() && left > 0 {
            tokio::time::sleep(line.rtt).await;
            window = (window * 2).min(line.max_window.unwrap_or(u64::MAX));
        }
    }
    Ok(())
}

async fn serve(stream: TcpStream, shared: &Shared) -> std::io::Result<()> {
    let line = shared.line;
    tokio::time::sleep(line.setup).await;
    let mut reader = BufReader::new(stream);
    while let Some(request) = read_head(&mut reader).await? {
        shared.log.lock().push(request.clone());
        let reply = (shared.route)(&request);
        if let Some(len) = request.content_length {
            read_body(&mut reader, len, |n| shared.shaper.take(n)).await?;
        }
        tokio::time::sleep(line.rtt).await;
        let close = if line.keep_alive {
            ""
        } else {
            "connection: close\r\n"
        };
        match reply {
            Reply::Full(status, headers, body) => {
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{close}",
                    body.len()
                );
                for (name, value) in headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                let stream = reader.get_mut();
                stream.write_all(head.as_bytes()).await?;
                stream.write_all(&body).await?;
            }
            Reply::Stream { len, delay } => {
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n{close}\r\n");
                let stream = reader.get_mut();
                stream.write_all(head.as_bytes()).await?;
                send_body(stream, len, delay, shared).await?;
            }
            Reply::Chunked(mut left) => {
                let stream = reader.get_mut();
                let head = format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n{close}\r\n");
                stream.write_all(head.as_bytes()).await?;
                while left > 0 {
                    let piece = left.min(PIECE);
                    stream
                        .write_all(format!("{piece:x}\r\n").as_bytes())
                        .await?;
                    send_body(stream, piece, None, shared).await?;
                    stream.write_all(b"\r\n").await?;
                    left -= piece;
                }
                stream.write_all(b"0\r\n\r\n").await?;
            }
            Reply::Hang => {
                shared.hanging.notify_one();
                let mut buf = [0u8; 64];
                while reader.read(&mut buf).await.unwrap_or(0) > 0 {}
                shared.closed.notify_one();
                return Ok(());
            }
            Reply::Close => return Ok(()),
        }
        let stream = reader.get_mut();
        stream.flush().await?;
        if !line.keep_alive {
            let _ = stream.shutdown().await;
            return Ok(());
        }
    }
    Ok(())
}

/// The `bytes=<n>` query value of a target, if any.
pub(crate) fn bytes_param(target: &str) -> Option<u64> {
    target
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("bytes=")?.parse().ok())
}

#[tokio::test]
async fn upload_shaping_charges_only_the_actual_buffered_fragment() {
    let data = vec![0u8; PIECE as usize + 1];
    let mut reader = BufReader::with_capacity(4096, data.as_slice());
    // As after parsing a header: part of the body is already in the read buffer.
    assert_eq!(reader.fill_buf().await.unwrap().len(), 4096);
    let mut charges = Vec::new();
    read_body(&mut reader, PIECE, |n| {
        charges.push(n);
        std::future::ready(())
    })
    .await
    .unwrap();
    assert_eq!(charges, [4096, PIECE - 4096]);
    assert_eq!(
        reader.read_u8().await.unwrap(),
        0,
        "keep the following byte"
    );
}

#[tokio::test]
async fn an_aborted_upload_never_bills_an_unread_tail() {
    let mut reader = &b"abc"[..];
    let mut charges = Vec::new();
    let err = read_body(&mut reader, PIECE, |n| {
        charges.push(n);
        std::future::ready(())
    })
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(charges, [3]);
}
