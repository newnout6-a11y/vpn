//! Black-box checks. The only inputs the client receives are a loopback
//! address and credentials. Neither the expected route nor sing-box's config
//! is available to the diagnostic. These tests never create adapters, change
//! system proxy settings, install filters, or start a user profile.
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{ProxyKind, Verdict};
use vpnte_core::net::{self, HostPort, Route};
use vpnte_engine::clash_api::{ClashApi, ClashEndpoint};
use vpnte_engine::ports;
use vpnte_engine::singbox_process::{READY_TIMEOUT, STOP_TIMEOUT, SingBoxProcess};

use crate::diagnostics::endpoints::ENDPOINTS;
use crate::diagnostics::routing::fetch;
use crate::leak::check::{Capture, Mode, probe_upstream};

struct Stand {
    process: SingBoxProcess,
    api: ClashApi,
    route: Route,
    port: u16,
}

impl Stand {
    async fn start(reject: bool, authenticated: bool) -> Self {
        let exe = crate::test_support::resources().join("sing-box.exe");
        let _pin = vpnte_engine::pin::inspect(vpnte_base::types::Engine::SingBox, &exe).unwrap();
        let port = ports::alloc_port(false, &[]).unwrap();
        let api = ClashEndpoint::allocate(&[port]).unwrap();
        let creds = authenticated.then(ports::creds);
        let users = creds
            .iter()
            .map(|c| json!({"username":c.user,"password":c.pass}))
            .collect::<Vec<_>>();
        let config = json!({
            "log": {"level":"info"},
            // Production sing-box uses the IPv4 resolver for the IPv4 probe.
            // Do not wait for unsupported AAAA queries in the control.
            "dns": {"strategy":"ipv4_only"},
            "inbounds": [{
                "type":"mixed","tag":"check-in","listen":"127.0.0.1","listen_port":port,
                "users":users
            }],
            "outbounds": [{"type":"direct","tag":"direct-out"}],
            "route": {"rules": [if reject {
                json!({"inbound":"check-in","action":"reject"})
            } else {
                json!({"inbound":"check-in","action":"route","outbound":"direct-out"})
            }]},
            "experimental":{"clash_api":{
                "external_controller": format!("127.0.0.1:{}",api.port), "secret":api.secret
            }}
        });
        let process =
            SingBoxProcess::spawn(&exe, &serde_json::to_vec(&config).unwrap(), None).unwrap();
        process
            .wait_ready(READY_TIMEOUT, &CancellationToken::new())
            .await
            .unwrap();
        let addr = HostPort::new("127.0.0.1", port).unwrap();
        Self {
            process,
            api: ClashApi::new(&api).unwrap(),
            route: Route::proxy(ProxyKind::Socks5, &addr, creds.as_ref()),
            port,
        }
    }

    async fn stop(self) {
        self.process.terminate(STOP_TIMEOUT).await.unwrap();
    }
}

/// Test the actual wire and the engine's live view, not the generated config.
/// Both servers have an open port, speak SOCKS and accept authentication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires release sing-box; loopback only"]
async fn evidence_real_engine_changes_payload_path_not_listener_health() {
    for reject in [false, true] {
        let stand = Stand::start(reject, true).await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token = format!("{:032x}", fastrand::u128(..));
        let url = format!("http://{}/{token}", target.local_addr().unwrap());
        let client = net::client_for(&stand.route, Duration::from_secs(4)).unwrap();
        let request = fetch(client, &url);
        if reject {
            assert!(request.await.is_none());
            assert!(
                tokio::time::timeout(Duration::from_millis(150), target.accept())
                    .await
                    .is_err()
            );
        } else {
            let answer = async {
                let (mut socket, _) = target.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
                    head.push(socket.read_u8().await.unwrap());
                }
                assert!(head.starts_with(format!("GET /{token} ").as_bytes()));
                let observed = stand.api.connections().await.unwrap();
                assert!(
                    observed
                        .connections
                        .iter()
                        .any(|c| c.chains.iter().any(|h| h == "direct-out")
                            && c.rule.ends_with("=> route(direct-out)")),
                    "unexpected live route"
                );
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{token}",
                    token.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
            };
            let (received, ()) = tokio::time::timeout(Duration::from_secs(6), async {
                tokio::join!(request, answer)
            })
            .await
            .unwrap();
            assert_eq!(received, Some(token));
        }
        stand.stop().await;
    }
}

/// Operational check of the full HTTPS probe through a real authenticated
/// proxy. The same working local protocol must not pass with a rejected route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires release sing-box and Internet access to the HTTPS echo"]
async fn evidence_real_proxy_needs_https_egress() {
    for reject in [false, true] {
        let stand = Stand::start(reject, true).await;
        let mode = Mode::LocalProxy {
            upstream: Some(stand.route.clone()),
        };
        let observed = probe_upstream(&mode).await;
        stand.stop().await;
        assert_eq!(observed, (!reject).then_some(true));
    }
}

/// AT-04-001: a real HTTP CONNECT through the same kind of mixed inbound as
/// Soft, with and without origin egress. No change to the machine proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires release sing-box and Internet access to the HTTPS echo"]
async fn evidence_real_http_capture_requires_the_origin_after_connect() {
    for reject in [false, true] {
        let stand = Stand::start(reject, false).await;
        let item = ENDPOINTS[0].check(Capture::Proxy(Some(stand.port))).await;
        stand.stop().await;
        eprintln!(
            "HTTP proxy reject={reject}: {:?} {}",
            item.verdict, item.value.key
        );
        assert_eq!(item.verdict == Some(Verdict::Ok), !reject, "{item:?}");
    }
}
