//! Endpoints and limits of a run: [`Plan::standard`] in production, shrunk plans in tests.
use std::time::Duration;

use url::Url;

use super::steady::Adapt;

const MIB: u64 = 1024 * 1024;

/// One download server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadTarget {
    pub name: String,
    pub url: Url,
    /// Accepts `bytes=<n>` (Cloudflare `__down`); otherwise a large static file is read, with a
    /// cache-buster per request.
    pub sized: bool,
    /// A plain-HTTP fallback: a result from it carries `TransportWarning::PlainHttp`.
    pub plain_http: bool,
}

/// A transfer round: parallel streams that repeat their requests until the steady rate is
/// measured, the time box closes or the byte cap is reached (both from the first byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    pub adapt: Adapt,
    /// Bytes one download request asks for; the largest upload request (upload requests start
    /// at 64 KiB and grow with the line).
    pub request_bytes: u64,
    pub time_box: Duration,
    pub byte_cap: u64,
}

/// Endpoints and limits of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// Tried in order; the first with samples gives the latency.
    pub latency_urls: Vec<Url>,
    /// Timed requests after the warm-up one.
    pub latency_samples: usize,
    /// HTTPS servers first, then the plain-HTTP fallbacks.
    pub download: Vec<DownloadTarget>,
    pub upload_url: Url,
    /// Name of the upload server as the page shows it.
    pub upload_name: String,
    pub download_round: Round,
    pub upload_round: Round,
    /// A round that ended early (its byte cap) must have moved at least this much, and a
    /// static file answer at least this much (B-ST-2); a round that measured its steady window
    /// or ran to its time box has its figure however few bytes that took.
    pub min_round_bytes: u64,
    /// Per latency request.
    pub latency_timeout: Duration,
    /// Whole latency phase.
    pub latency_budget: Duration,
    /// Until the first byte of a round arrives (or the first upload byte is taken).
    pub setup_timeout: Duration,
    /// Whole run (B-ST-7), waits for a slot of the VPN server's handshake budget left out.
    pub run_budget: Duration,
    /// HTTP/2 without negotiation, for plain-HTTP servers (loopback test servers only; real
    /// servers negotiate it by ALPN over TLS).
    pub prior_knowledge: bool,
}

impl Plan {
    /// The production endpoints and limits. Rounds start with 4 streams and add 4 while that
    /// still lifts the rate (16 down, 12 up at most), measure 3 s of steady rate, and stop at
    /// 12 s / 300 MiB down and 10 s / 100 MiB up, so a slow line spends a few megabytes.
    pub fn standard() -> Plan {
        let url = |s: &str| Url::parse(s).expect("static URL");
        let target = |name: &str, u: &str, sized: bool, plain_http: bool| DownloadTarget {
            name: name.to_owned(),
            url: url(u),
            sized,
            plain_http,
        };
        let adapt = |max| Adapt {
            start: 4,
            step: 4,
            max,
            window: Duration::from_secs(1),
            measure: Duration::from_secs(3),
        };
        Plan {
            latency_urls: [
                "https://speed.cloudflare.com/__down?bytes=0",
                "https://www.google.com/generate_204",
                "https://connectivitycheck.gstatic.com/generate_204",
                "https://detectportal.firefox.com/success.txt",
                "https://1.1.1.1/",
            ]
            .into_iter()
            .map(url)
            .collect(),
            latency_samples: 10,
            download: vec![
                target(
                    "Cloudflare",
                    "https://speed.cloudflare.com/__down",
                    true,
                    false,
                ),
                target("OVH", "https://proof.ovh.net/files/100Mb.dat", false, false),
                target(
                    "Tele2",
                    "https://speedtest.tele2.net/100MB.zip",
                    false,
                    false,
                ),
                // Plain-HTTP fallbacks (B-ST-4). `http://proof.ovh.net/...` was dropped: it
                // answers 301 to HTTPS (checked 2026-11-11), so it is no plain-HTTP path.
                target(
                    "thinkbroadband",
                    "http://ipv4.download.thinkbroadband.com/100MB.zip",
                    false,
                    true,
                ),
                target("Tele2", "http://speedtest.tele2.net/100MB.zip", false, true),
            ],
            upload_url: url("https://speed.cloudflare.com/__up"),
            upload_name: "Cloudflare".to_owned(),
            download_round: Round {
                adapt: adapt(16),
                request_bytes: 50 * MIB,
                time_box: Duration::from_secs(12),
                byte_cap: 300 * MIB,
            },
            upload_round: Round {
                adapt: adapt(12),
                request_bytes: 4 * MIB,
                time_box: Duration::from_secs(10),
                byte_cap: 100 * MIB,
            },
            min_round_bytes: MIB,
            latency_timeout: Duration::from_secs(3),
            latency_budget: Duration::from_secs(20),
            setup_timeout: Duration::from_secs(8),
            run_budget: Duration::from_secs(90),
            prior_knowledge: false,
        }
    }
}
