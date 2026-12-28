//! Exercise the same console entry point an installed external-proxy user invokes.
//! The token, loopback listener and both responses are private to each test case.
use std::path::Path;
use std::process::Output;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use vpnte_proxies::control::client::{ENV_CONTROL_TOKEN, ENV_CONTROL_URL};

const TOKEN: &str = "local-cli-test-token";

async fn run(reply: &[u8]) -> Output {
    let exe = Path::new(env!("CARGO_BIN_EXE_vpnte_proxy"));
    // A failed liveness probe must never start an actual GUI in a test.
    assert!(!exe.with_file_name("VPN Tunnel Enforcer.exe").exists());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut command = Command::new(exe);
    command
        .kill_on_drop(true)
        .env(ENV_CONTROL_URL, url)
        .env(ENV_CONTROL_TOKEN, TOKEN)
        .args(["status", "-Slot", "2"]);
    let server = async {
        let alive = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        for (path, response) in [
            ("/status?format=text", alive.as_slice()),
            ("/status?slot=2&format=text", reply),
        ] {
            let (mut socket, peer) = listener.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 4096);
                head.push(socket.read_u8().await.unwrap());
            }
            let request = String::from_utf8(head).unwrap();
            assert_eq!(
                request.lines().next().unwrap(),
                format!("GET {path} HTTP/1.1")
            );
            assert!(
                request
                    .lines()
                    .any(|line| line == format!("x-vpnte-control-token: {TOKEN}"))
            );
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(command.output(), server)
    })
    .await
    .expect("CLI request exceeded the fixture deadline");
    result.expect("the CLI must start")
}

#[tokio::test]
async fn cli_only_reports_success_for_complete_control_replies() {
    let good = run(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrunning").await;
    assert_eq!(good.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&good.stdout).trim(), "running");
    assert!(good.stderr.is_empty());

    let short = run(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrun").await;
    assert_eq!(short.status.code(), Some(1));
    assert!(short.stdout.is_empty(), "never print a partial answer");
    let err = String::from_utf8_lossy(&short.stderr);
    assert!(err.contains("truncated HTTP answer"), "{err}");
    assert!(!err.contains(TOKEN));
}
