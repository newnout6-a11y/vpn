//! Uses the real installed service through its verified pipe. Neither this test
//! nor the sink needs a live server or credentials. See guest.ps1 for the other
//! half of the interlock: a disposable guest with a non-forwarding isolated NIC.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpSocket;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{AdaptiveMode, EnginePref, KillSwitchLevel, ProxyKind};
use vpnte_service::paths;
use vpnte_service::pipe::client::{Client, ServerCheck};
use vpnte_service::proto::{
    PROTOCOL, Reply, Request, RoutingInputs, StopTunnel, TunnelStart, Upstream,
};
use vpnte_service::scm::manage;
use vpnte_tunnel::api::Origin;
use vpnte_winnet::{adapters, wfp};

use crate::wire::{ORIGIN, reply, request};

const BUILT: &str = env!("CARGO_BIN_EXE_vpnte-service");
const NIC: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const STEP: Duration = Duration::from_secs(12);

/// Refuse existing installations, including unreadable paths and dangling links.
fn assert_clean() {
    assert!(manage::installed_binary().expect("query SCM").is_none());
    for path in [paths::install_dir().unwrap(), paths::data_dir().unwrap()] {
        assert_eq!(
            std::fs::symlink_metadata(path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    let engine = wfp::Engine::open_persistent().unwrap();
    assert!(engine.provider(&wfp::PROVIDER_KEY).unwrap().is_none());
    assert!(engine.sublayer(&wfp::SUBLAYER_KEY).unwrap().is_none());
    assert!(engine.owned_filters().unwrap().is_empty());
}

fn assert_guest_route() {
    let nics = adapters::physical_adapters().expect("fixture NIC");
    assert_eq!(nics.len(), 1);
    let nic = &nics[0];
    assert_eq!(nic.source_v4(), [NIC]);
    assert!(nic.global_v6().is_empty());
    assert_eq!(nic.gateways_v4(), [GATEWAY]);
    let route = adapters::best_route(IpAddr::V4(*ORIGIN.ip())).unwrap();
    assert_eq!(route.luid, nic.luid);
    assert_eq!(route.next_hop, Some(IpAddr::V4(GATEWAY)));
    assert_eq!(route.source, IpAddr::V4(NIC));
}

fn service_verb(resources: Option<&Path>) -> std::io::Result<()> {
    let mut command = Command::new(BUILT);
    if let Some(dir) = resources {
        command.args(["install", "--resources"]).arg(dir);
    } else {
        command.arg("uninstall");
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!("service verb: {status}")))
            };
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// Created only after all guards pass. Never adopt another installation.
struct Installation {
    attempted: bool,
}

impl Drop for Installation {
    fn drop(&mut self) {
        if self.attempted {
            let _ = service_verb(None);
        }
    }
}

async fn witness(tun: &adapters::OwnedTun, marker: &str) {
    // A successful TCP handshake alone is not evidence that the tunnel carried
    // payload. Verify Windows' chosen interface *and* bind this flow to its IP.
    assert!(adapters::route_proof(tun).expect("IP Helper route proof"));
    let route = adapters::best_route(IpAddr::V4(*ORIGIN.ip())).expect("fixture route");
    let source = IpAddr::V4(tun.v4.addr());
    assert_eq!(route.luid, tun.luid);
    assert_eq!(route.source, source);
    let s = TcpSocket::new_v4().unwrap();
    s.bind(SocketAddr::new(source, 0)).expect("bind TUN");
    let mut stream = s
        .connect(SocketAddr::V4(ORIGIN))
        .await
        .expect("connect via TUN");
    stream
        .write_all(request(marker).as_bytes())
        .await
        .expect("send marker");
    let mut bytes = Vec::new();
    stream
        .take(512)
        .read_to_end(&mut bytes)
        .await
        .expect("receipt");
    assert_eq!(bytes, reply(marker).as_bytes());
}

async fn cycle(exe: &Path, sink: &Path, marker: &str) {
    let mut helper = tokio::process::Command::new(sink)
        .arg(marker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start local sink");
    let mut events = BufReader::new(helper.stdout.take().unwrap()).lines();
    let hello = timeout(STEP, events.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let port: u16 = hello.strip_prefix("LISTEN ").unwrap().parse().unwrap();
    assert_ne!(port, 0);
    let mut client = Client::connect(
        vpnte_service::sddl::PIPE_NAME,
        &ServerCheck::Image(exe.to_owned()),
        STEP,
    )
    .await
    .expect("installed service pipe");
    assert_eq!(
        client.hello("windows-lab").await.expect("hello").0,
        PROTOCOL
    );
    let start = Request::Start(Box::new(TunnelStart {
        upstream: Upstream::LocalProxy {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            kind: ProxyKind::Socks5,
        },
        routing: RoutingInputs::default(),
        protection: wfp::ProtectionSettings {
            level: KillSwitchLevel::Standard,
            ..Default::default()
        },
        adaptive: AdaptiveMode::Baseline,
        engine: EnginePref::Auto,
        origin: Origin::User,
    }));
    assert!(matches!(
        client.call(start).await,
        Ok(Reply::Started(Some(_)))
    ));
    let Ok(Reply::Status(status)) = client.call(Request::Status).await else {
        panic!("no status after connect");
    };
    assert!(status.tunnel.running);
    let session = status.tunnel.session.as_ref().expect("owner endpoints");
    let alias = session.tun_alias.clone().expect("TUN alias");
    let cancel = CancellationToken::new();
    let tun = adapters::wait_owned_tun(
        &alias,
        adapters::TUN_V4,
        Some(adapters::TUN_V6),
        STEP,
        &cancel,
    )
    .await
    .expect("owned adapter");
    assert_eq!(session.tun_luid, Some(tun.luid));
    assert!(status.protection.dynamic_filters.unwrap_or(0) > 0);
    let filters = || {
        wfp::Engine::open_dynamic()
            .unwrap()
            .owned_filters()
            .unwrap()
            .len()
    };
    assert!(filters() > 0);
    timeout(STEP, witness(&tun, marker))
        .await
        .expect("timeout on TUN");
    let confirmed = timeout(STEP, events.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(confirmed, format!("SERVED {marker}"));
    let Ok(Reply::Stopped(receipt)) = client.call(Request::Stop(StopTunnel::default())).await
    else {
        panic!("no stop receipt");
    };
    assert!(receipt.ok && receipt.runtime_stopped && receipt.adapter_gone && !receipt.forced);
    assert_eq!(receipt.protection_released, Some(true));
    assert_eq!(receipt.baseline_restored, Some(true));
    let Ok(Reply::Status(status)) = client.call(Request::Status).await else {
        panic!("no status after disconnect");
    };
    assert!(!status.tunnel.running && status.tunnel.session.is_none());
    assert_eq!(filters(), 0, "WFP filters left after stop");
    assert_eq!(
        adapters::wait_released(&[alias], tun.v6, STEP, &cancel).await,
        adapters::Release::Released
    );
    let deadline = Instant::now() + STEP;
    while adapters::adapter_present(tun.luid).unwrap() {
        assert!(Instant::now() < deadline, "old TUN still present");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_guest_route();
    drop(helper.stdin.take());
    assert!(
        timeout(STEP, helper.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

pub(super) async fn run() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert_eq!(std::env::var("CI").as_deref(), Ok("true"));
    let nonce = std::env::var("VPNTE_WINDOWS_LAB").expect("isolated guest runner only");
    assert!(nonce.len() == 32 && nonce.bytes().all(|c| c.is_ascii_hexdigit()));
    let work = std::env::temp_dir();
    assert_eq!(work.file_name().unwrap(), format!("vpnte-{nonce}").as_str());
    assert_eq!(
        std::fs::read_to_string(work.join("isolated-guest")).unwrap(),
        nonce
    );
    assert!(vpnte_winnet::elevation::is_elevated(), "no UAC in tests");
    let sink = work.join("vpnte-lab-sink.exe");
    assert!(sink.is_file());
    let resources = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("resources");
    assert!(resources.join("sing-box.exe").is_file());
    assert_clean();
    assert_guest_route();
    let expected: PathBuf = paths::install_dir().unwrap().join(paths::EXE_NAME);
    let mut guard = Installation { attempted: true };
    for (n, marker) in [&nonce[..16], &nonce[16..]].into_iter().enumerate() {
        service_verb(Some(&resources)).expect("install or upgrade running service");
        assert_eq!(
            manage::installed_binary().unwrap().as_ref(),
            Some(&expected)
        );
        assert!(vpnte_service::sddl::path_admin_only(
            expected.parent().unwrap()
        ));
        timeout(Duration::from_secs(120), cycle(&expected, &sink, marker))
            .await
            .expect("bounded connect/disconnect");
        println!("LAB_STEP cycle_{}_route_payload_stop_clean", n + 1);
    }
    service_verb(None).expect("service uninstall");
    let deadline = Instant::now() + STEP;
    while manage::installed_binary().unwrap().is_some() {
        assert!(Instant::now() < deadline, "SCM registration left behind");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_clean();
    assert_guest_route();
    guard.attempted = false;
    println!("LAB_STEP scm_folders_filters_restored");
}
