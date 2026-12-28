//! A loopback HTTP/2 server for the multiplexing tests (prior knowledge, no TLS: the
//! multiplexing logic is the same as over ALPN): a 204 ping, sized downloads, an upload sink;
//! it counts its connections and its streams.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use h2::server::SendResponse;
use tokio::net::TcpListener;

use super::testsrv::bytes_param;

/// A running server; dropped with the test runtime.
pub(crate) struct H2Server {
    pub addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
}

impl H2Server {
    pub(crate) async fn start() -> H2Server {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (connections, streams) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let server = H2Server {
            addr,
            connections: connections.clone(),
            streams: streams.clone(),
        };
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::Relaxed);
                let streams = streams.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        streams.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(answer(req, respond));
                    }
                });
            }
        });
        server
    }

    /// `http://127.0.0.1:<port><path>`.
    pub(crate) fn url(&self, path: &str) -> url::Url {
        url::Url::parse(&format!("http://{}{path}", self.addr)).expect("test URL")
    }

    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    pub(crate) fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }
}

const PIECE: usize = 16 * 1024;

async fn answer(req: http::Request<h2::RecvStream>, mut respond: SendResponse<Bytes>) {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let mut body = req.into_body();
    // Take the request body (an upload) before answering, as Cloudflare's `__up` does.
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    let status = match path.as_str() {
        "/ping" => 204,
        "/down" | "/up" => 200,
        _ => 404,
    };
    let len = match path.as_str() {
        "/down" => bytes_param(&format!("?{query}")).unwrap_or(0),
        "/up" => 2,
        _ => 0,
    };
    let head = http::Response::builder()
        .status(status)
        .header("content-length", len)
        .body(())
        .expect("response head");
    let Ok(mut send) = respond.send_response(head, len == 0) else {
        return;
    };
    let mut left = usize::try_from(len).unwrap_or(0);
    while left > 0 {
        let n = left.min(PIECE);
        // h2 buffers what the window cannot take yet; a reset stream (the round ended) stops.
        if send
            .send_data(Bytes::from(vec![0x5a; n]), n == left)
            .is_err()
        {
            return;
        }
        left -= n;
        tokio::task::yield_now().await;
    }
}
