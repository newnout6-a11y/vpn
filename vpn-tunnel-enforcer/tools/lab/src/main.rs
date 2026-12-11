//! Synthetic guest-only integration fixture. This is not a Linux VPN client.
mod dns;
mod speed;
mod witness;

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{AdaptiveMode, Creds, KillSwitchLevel, Loopback};
use vpnte_core::net::HostPort;
use vpnte_core::socks5;
use vpnte_engine::singbox_config::{Listeners, RoutingParts, TunStack, Upstream, select_mtu};
use vpnte_engine::tags::{DNS_REMOTE, PROXY_OUT};
use vpnte_profiles::emit_singbox::EmitPolicy;
use vpnte_profiles::uri::parse_uri;
use vpnte_tunnel::runtime::capture::{
    self, Capture, CaptureCheck, CapturePlan, EngineParts, Passing, ProxyCapture, TunForm,
};
use vpnte_winnet::adapters::TUN_PROBE_V4;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PEER: &str = "198.18.1.2";
const PORT: u16 = 19081;
const PROXY: u16 = 19082;
const CHECK: u16 = 19083;
const METHOD: &str = "aes-128-gcm";

fn secret() -> Result<String> {
    let mut seed = [0; 16];
    use std::io::Read;
    std::fs::File::open("/run/test-seed")?.read_exact(&mut seed)?;
    Ok(hex::encode(seed))
}

fn listener(port: u16) -> Result<Loopback> {
    Ok(Loopback {
        port,
        creds: Some(Creds {
            user: "fixture".into(),
            pass: format!("{port}-{}", secret()?),
        }),
    })
}

/// Peer-side fixture. Nothing is routable outside the guest, and the peer
/// namespace has neither IP forwarding nor a default route.
fn peer() -> Result<Value> {
    Ok(json!({
        "log": {"level":"info"},
        "inbounds": [{
            "type":"shadowsocks", "listen":PEER, "listen_port":PORT, "method":METHOD,
            "password":secret()?
        }],
        "outbounds":[{"type":"direct", "tag":"fixture-origin"}],
        "route":{"final":"fixture-origin"}
    }))
}

/// Only test identities; no adapter or WFP APIs run in this fixture.
fn plan(name: &str) -> Result<CapturePlan> {
    let (alias, form, stack) = match name {
        "proxy" => (
            PROXY.to_string(),
            TunForm {
                dual_stack: false,
                dns_hijack: false,
            },
            TunStack::Mixed,
        ),
        "mixed" | "gvisor" => (
            "labtun0".into(),
            capture::tun_form(KillSwitchLevel::Off, false),
            if name == "mixed" {
                TunStack::Mixed
            } else {
                TunStack::Gvisor
            },
        ),
        _ => return Err("unknown capture".into()),
    };
    Ok(CapturePlan {
        alias: Some(alias),
        form,
        stack,
        mtu: select_mtu(false, AdaptiveMode::default(), false),
        guard: KillSwitchLevel::Off,
        warnings: vec![],
    })
}

/// Production importer -> typed profile -> native emitter -> complete config.
/// No JSON rewriting after build(). Static target rules are not fabricated.
fn config(name: &str) -> Result<Value> {
    if name == "peer" {
        return peer();
    }
    let plan = plan(name)?;
    let uri = format!("ss://{METHOD}:{}@{PEER}:{PORT}#guest", secret()?);
    let profile = parse_uri(&uri).map_err(|_| io::Error::other("fixture import failed"))?;
    let upstream = Upstream::native(&profile, &EmitPolicy::default())?;
    let parts = EngineParts {
        upstream,
        listeners: Listeners {
            clash_port: 19084,
            clash_secret: format!("controller-{}", secret()?),
            direct: listener(19085)?,
            probe: Some(listener(CHECK)?),
            dns_bootstrap: None,
        },
        routing: RoutingParts {
            dns_servers: vec![json!({
                "tag":DNS_REMOTE, "type":"tcp", "server":dns::SERVER, "detour":PROXY_OUT,
            })],
            ..Default::default()
        },
        phys_dns: vec![],
    };
    let (out, _) = if name == "proxy" {
        ProxyCapture::new().config(&plan, &parts)?
    } else {
        capture::fixture_tun_config(&plan, &parts)?
    };
    if out["route"]["final"] != PROXY_OUT
        || out["dns"]["final"] != DNS_REMOTE
        || out["dns"]["servers"].as_array().map(Vec::len) != Some(1)
        || out["outbounds"][0]["server"] != PEER
    {
        return Err("unexpected engine config, not starting".into());
    }
    Ok(out)
}

async fn via_socks(marker: &str, authenticated: bool) -> Result<()> {
    let (port, creds) = if authenticated {
        (CHECK, listener(CHECK)?.creds)
    } else {
        (PROXY, None)
    };
    let stream = socks5::connect(
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        creds.as_ref(),
        &HostPort::parse(witness::ORIGIN)?,
        witness::TIMEOUT,
    )
    .await?;
    witness::exchange(stream.into_std()?, marker)?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if !std::path::Path::new("/vpn-test-guest").is_file()
        || !std::fs::read_to_string("/proc/cmdline")?
            .split_ascii_whitespace()
            .any(|token| token == "vpn_lab_guest")
    {
        return Err("run only inside the isolated test guest".into());
    }
    let mut args = std::env::args().skip(1);
    let action = args.next().ok_or("missing action")?;
    let value = args.next().unwrap_or_default();
    match action.as_str() {
        "config" => serde_json::to_writer(io::stdout(), &config(&value)?)?,
        "ready" => {
            let check = listener(CHECK)?;
            socks5::wait_ready(
                check.port,
                check.creds.as_ref(),
                Duration::from_secs(15),
                &CancellationToken::new(),
            )
            .await?;
            println!("CLIENT authenticated listener ready");
        }
        "proxy-ready" => {
            let capture = ProxyCapture::new();
            let proof = capture
                .ready(&plan("proxy")?, witness::TIMEOUT, &CancellationToken::new())
                .await?;
            if proof.port != Some(PROXY) || capture.check(&proof).await != CaptureCheck::Clear {
                return Err("mixed inbound not confirmed".into());
            }
            println!("CLIENT mixed inbound verified");
        }
        "proxy-released" => {
            if !ProxyCapture::new()
                .wait_gone(&plan("proxy")?, witness::TIMEOUT, &CancellationToken::new())
                .await
            {
                return Err("mixed inbound still occupied".into());
            }
            println!("CLIENT mixed inbound released");
        }
        "tun-ready" => {
            let passing =
                capture::wait_passing(capture::fixture_probe, &CancellationToken::new()).await?;
            if !matches!(passing, Passing::Answered(_)) {
                return Err("TUN-bound pass probe unanswered".into());
            }
            println!("CLIENT bound TUN probe answered");
            // Also require a strict TCP connect on a separate port, not a reset.
            let dst = SocketAddr::from((TUN_PROBE_V4, 53));
            drop(TcpStream::connect_timeout(&dst, witness::TIMEOUT)?);
            println!("CLIENT TUN probe ready {dst}");
        }
        "http-server" => witness::http_origin()?,
        "udp-server" => witness::udp_origin()?,
        "dns-server" => dns::server()?,
        "speed-server" => speed::server(&value)?,
        "speed" => speed::run(&value).await?,
        "dns" => dns::query(&value)?,
        "udp" => witness::udp_request(&value)?,
        "http" => witness::request(witness::ORIGIN.parse()?, &value)?,
        "unavailable" => witness::unavailable(&value)?,
        "probe" => via_socks(&value, true).await?,
        "proxy" => via_socks(&value, false).await?,
        _ => return Err("unknown action".into()),
    }
    Ok(())
}
