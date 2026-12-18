//! Exercise the real speed-test measure() entry point against a tiny guest-only
//! HTTP/1.1 endpoint. This is a functional check, not a throughput benchmark.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_probes::speedtest::{
    Adapt, Connection, DownloadTarget, Plan, Round, SpeedPath, SpeedPhase, SpeedProgress, Via,
    measure,
};
use vpnte_winnet::adapters::TUN_V4;

use crate::Result;
use crate::witness::{TIMEOUT, verify_marker};

const TARGET: &str = "192.0.2.17:18082";
const PIECE: usize = 8 * 1024;
const CAP: u64 = 3 * PIECE as u64;

fn handle(stream: TcpStream, marker: &str) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut reader = BufReader::new(stream);
    // All requests are constructed by the test plan below.
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let mut fields = line.split_whitespace();
        let method = fields.next();
        let path = fields.next().and_then(|v| v.split('?').next());
        let mut len = 0;
        for head in reader.by_ref().lines() {
            let head = head?;
            if head.is_empty() {
                break;
            }
            if let Some((name, value)) = head.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse::<usize>().map_err(io::Error::other)?;
            }
        }
        let path = path.and_then(|p| p.strip_suffix(marker));
        let body = match (method, path, len) {
            (Some("GET"), Some("/ping-"), 0) => {
                println!("SPEED ping {marker}");
                &b""[..]
            }
            (Some("GET"), Some("/down-"), 0) => {
                println!("SPEED down {marker}");
                &[0x5a; PIECE][..]
            }
            (Some("POST"), Some("/up-"), PIECE) => {
                let mut payload = [0; PIECE];
                reader.read_exact(&mut payload)?;
                println!("SPEED up {marker}");
                &b"ok"[..]
            }
            _ => return Err(io::Error::other("unexpected speed request")),
        };
        write!(
            reader.get_mut(),
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )?;
        reader.get_mut().write_all(body)?;
    }
}

pub fn server(marker: &str) -> io::Result<()> {
    verify_marker(marker)?;
    let server = TcpListener::bind(TARGET)?;
    println!("SPEED ready {TARGET}");
    for stream in server.incoming() {
        let stream = stream?;
        let marker = marker.to_owned();
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, &marker) {
                eprintln!("speed connection closed: {e}");
            }
        });
    }
    Ok(())
}

pub async fn run(marker: &str) -> Result<()> {
    verify_marker(marker)?;
    let round = Round {
        adapt: Adapt {
            start: 1,
            step: 1,
            max: 1,
            window: Duration::from_secs(2),
            measure: Duration::from_secs(3),
        },
        request_bytes: PIECE as u64,
        byte_cap: CAP,
        time_box: Duration::from_secs(8),
    };
    let plan = Plan {
        latency_urls: vec![format!("http://{TARGET}/ping-{marker}").parse()?],
        latency_samples: 3,
        download: vec![DownloadTarget {
            name: "guest".into(),
            url: format!("http://{TARGET}/down-{marker}").parse()?,
            sized: true,
            plain_http: true,
        }],
        upload_url: format!("http://{TARGET}/up-{marker}").parse()?,
        upload_name: "guest".into(),
        download_round: round,
        upload_round: round,
        min_round_bytes: PIECE as u64,
        latency_timeout: TIMEOUT,
        latency_budget: Duration::from_secs(10),
        setup_timeout: TIMEOUT,
        run_budget: Duration::from_secs(30),
        prior_knowledge: false,
    };
    let connection = Connection {
        via: Via::Tun(TUN_V4.addr()),
        profile: None,
        server: None,
    };
    // The diskless guest has no system CA bundle. Use the product's offline
    // verifier with bundled roots; never disable TLS checks or copy host CAs.
    vpnte_base::http::verify_offline();
    let (progress, rx) = watch::channel(SpeedProgress::default());
    let result = measure(
        &connection,
        None,
        &plan,
        &progress,
        &CancellationToken::new(),
    )
    .await?;
    if result.path != SpeedPath::Tunnel
        || result.data_bytes != Some(2 * CAP)
        || result.latency_samples.unwrap_or_default() == 0
        || result.download_mbps <= 0.0
        || result.upload_mbps.unwrap_or_default() <= 0.0
        || rx.borrow().phase != SpeedPhase::Complete
        || rx.borrow().percent != 100
    {
        return Err("speed test did not complete all phases".into());
    }
    println!("CLIENT speed {marker} tunnel bytes={} complete", 2 * CAP);
    Ok(())
}
