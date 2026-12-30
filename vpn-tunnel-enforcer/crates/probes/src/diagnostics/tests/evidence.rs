//! Behaviour at the actual process/socket boundary, without a VPN or public network.
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::Verdict;

use super::{echo, inputs};
use crate::diagnostics::{RoutingVerdict, endpoints, routing::routing_test_with};
use crate::leak::check::Capture;

mod engine;

/// AT-04-001: the origin always works. Only the proxy's policy changes.
/// A direct fallback would produce a false green on the second request.
#[tokio::test]
async fn soft_report_observes_the_session_http_proxy_not_the_bare_route() {
    use std::time::Duration;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let url = format!(
        "http://{}/probe-{:x}",
        origin.local_addr().unwrap(),
        fastrand::u64(..)
    );
    let endpoint = endpoints::Endpoint {
        url: &url,
        ..endpoints::ENDPOINTS[0]
    };
    for (code, expected) in [
        ("200 OK", Verdict::Ok),
        ("403 Forbidden", Verdict::NotChecked),
    ] {
        let serve = async {
            let (mut stream, _) = tokio::select! {
                socket = origin.accept() => panic!("bypassed proxy {port}: {:?}", socket.unwrap().1),
                socket = proxy.accept() => socket.unwrap(),
            };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(format!("GET {url} HTTP/").as_bytes()));
            let response =
                format!("HTTP/1.1 {code}\r\nContent-Length: 7\r\nConnection: close\r\n\r\n8.8.4.4");
            stream.write_all(response.as_bytes()).await.unwrap();
        };
        let (row, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(endpoint.check(Capture::Proxy(Some(port))), serve)
        })
        .await
        .unwrap();
        assert_eq!(row.verdict, Some(expected));
    }
    for path in [
        Capture::Proxy(None),
        Capture::Proxy(Some(0)),
        Capture::Unknown,
        Capture::ListedOnly,
    ] {
        let row = tokio::select! {
            _ = origin.accept() => panic!("fell back to the origin"),
            _ = proxy.accept() => panic!("used a previous proxy"),
            row = endpoint.check(path) => row,
        };
        assert_eq!(row.verdict, Some(Verdict::NotChecked));
    }
}

/// A server accepts TCP and even acknowledges CONNECT, then serves a login
/// page instead of the TLS stream. There is no upstream or external traffic.
#[tokio::test]
async fn evidence_open_port_is_not_a_working_proxy() {
    use crate::leak::check::{Mode, probe_upstream};
    use vpnte_base::types::ProxyKind;
    use vpnte_core::net::{HostPort, Route};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = HostPort::try_from(listener.local_addr().unwrap()).unwrap();
    let mode = Mode::LocalProxy {
        upstream: Some(Route::proxy(ProxyKind::Http, &addr, None)),
    };
    let serve = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"CONNECT "));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n<html>Please sign in</html>")
            .await
            .unwrap();
    };
    let (observed, ()) = tokio::time::timeout(std::time::Duration::from_secs(9), async {
        tokio::join!(probe_upstream(&mode), serve)
    })
    .await
    .unwrap();
    assert_eq!(observed, None);
}

#[test]
fn evidence_route_table_cannot_overrule_the_effective_path() {
    use crate::diagnostics::checks::{routes_item, tun_item};
    use vpnte_winnet::adapters::Route;
    let table = Ok(vec![Route {
        luid: 7,
        if_index: 9,
        destination: "0.0.0.0/1".parse().unwrap(),
        next_hop: None,
        metric: 1,
        protocol: 3,
    }]);
    let result = |proof| routes_item(&table, |_| "vpn".to_owned(), true, proof).verdict;
    assert_eq!(result(Some(true)), Some(Verdict::Ok));
    assert_eq!(result(Some(false)), Some(Verdict::Fail));
    assert_eq!(result(None), Some(Verdict::NotChecked));
    assert_eq!(tun_item(true, None).verdict, None);
    assert_eq!(
        routes_item(&table, |_| "vpn".to_owned(), false, None).verdict,
        None
    );
}

/// A one-byte difference in a real DLL must fail *before* the sibling executable starts.
#[tokio::test]
#[ignore = "requires the release engines and sidecars"]
async fn evidence_sidecar_integrity() {
    use crate::diagnostics::report::binaries;
    use std::fs;
    use vpnte_base::types::Engine;
    let resources = crate::test_support::resources();
    let dir = std::env::temp_dir().join(format!("vpnte-evidence-{}", fastrand::u128(..)));
    fs::create_dir(&dir).unwrap();
    for name in ["sing-box.exe", "libcronet.dll"] {
        fs::copy(resources.join(name), dir.join(name)).unwrap();
    }
    let dll = dir.join("wintun.dll");
    let mut bytes = fs::read(resources.join("wintun.dll")).unwrap();
    bytes[1024] ^= 1;
    fs::write(&dll, &bytes).unwrap();
    let paths = [dir.join("sing-box.exe"), resources.join("xray.exe")];
    let report = binaries(&paths).await;
    assert_eq!(report.verdict, Some(Verdict::Fail));
    assert!(
        report
            .details
            .iter()
            .any(|row| row.contains("check failed: wintun.dll"))
    );
    bytes[1024] ^= 1;
    fs::write(&dll, bytes).unwrap();
    assert!(vpnte_engine::pin::inspect(Engine::SingBox, &paths[0]).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

/// Run the production HTTP check against a fresh server. The checker never sees
/// the expected result, only what curl.exe actually received on its socket.
async fn public_ip_check(status: &str, body: &str) -> Verdict {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/echo", listener.local_addr().unwrap());
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 4096];
        let n = socket.read(&mut request).await.unwrap();
        assert!(request[..n].starts_with(b"GET /echo "));
        socket.write_all(reply.as_bytes()).await.unwrap();
    });
    let item = endpoints::Endpoint {
        url: &url,
        ..endpoints::ENDPOINTS[0]
    }
    .check(Capture::Idle)
    .await;
    tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    item.verdict.unwrap()
}

/// AT-04-001: the same GET, IP and port behaviour, but different HTTP semantics.
#[tokio::test]
async fn evidence_http_requires_a_real_echo() {
    assert_eq!(public_ip_check("200 OK", "8.8.4.4\n").await, Verdict::Ok);
    for (status, body) in [
        ("200 OK", "<html>Sign in: 8.8.4.4</html>"),
        ("200 OK", "127.0.0.1"),
        ("200 OK", "8.8.4.4\n9.9.9.9"),
        ("200 OK\r\ncOnTeNt-RaNgE: bytes 0-6/23", "8.8.4.4"),
        ("200 OK\r\nContent-Length: 7", "8.8.4.4"),
        ("200 OK", "error=denied\nip=8.8.4.4"),
        ("206 Partial Content", "8.8.4.4"),
        ("302 Redirect", "8.8.4.4"),
        ("401 Unauthorized", "8.8.4.4"),
        ("403 Forbidden", "8.8.4.4"),
        ("404 Not Found", "8.8.4.4"),
        ("429 Too Many Requests", "8.8.4.4"),
        ("500 Server Error", "8.8.4.4"),
    ] {
        assert_ne!(
            public_ip_check(status, body).await,
            Verdict::Ok,
            "{status}: {body}"
        );
    }
}

/// AT-03-004 / AT-04-001: a captive portal mentioning the direct IP is not an echo.
#[tokio::test]
async fn evidence_russian_page_is_not_an_ip_service() {
    let (fetch, _) = echo("9.9.9.9", "5.5.5.5", "<html>IP: 5.5.5.5</html>");
    let test = routing_test_with(&inputs(true, false, true), &fetch, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(test.verdict, RoutingVerdict::Partial);
    assert_eq!(test.smart_ru.ru_goes_direct, None);
}

/// AT-04-001: a loopback or LAN answer cannot establish that exits differ.
#[tokio::test]
async fn evidence_private_address_is_not_an_egress() {
    let (fetch, _) = echo("127.0.0.1", "5.5.5.5", "");
    let test = routing_test_with(
        &inputs(false, false, true),
        &fetch,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(test.verdict, RoutingVerdict::Inconclusive);
}

/// AT-04-001: neither order nor just the first healthy-looking answer decides the path.
#[tokio::test]
async fn one_bad_witness_cannot_be_hidden_by_a_fast_good_one() {
    use crate::diagnostics::routing::{DIRECT_ECHOES, EchoFn, EchoPath, TUNNEL_ECHOES};
    for target in TUNNEL_ECHOES.into_iter().chain(DIRECT_ECHOES) {
        for wrong in [Some("8.8.4.4"), None, Some("<html>5.5.5.5</html>")] {
            let f: EchoFn = std::sync::Arc::new(move |path, url| {
                Box::pin(async move {
                    if url == target {
                        return wrong.map(str::to_owned);
                    }
                    Some(
                        match path {
                            EchoPath::Tunnel => "9.9.9.9",
                            EchoPath::Direct => "5.5.5.5",
                        }
                        .into(),
                    )
                })
            });
            let result =
                routing_test_with(&inputs(false, false, true), &f, CancellationToken::new())
                    .await
                    .unwrap();
            assert_eq!(result.verdict, RoutingVerdict::Inconclusive);
            assert!(!result.split_works);
        }
    }
}
