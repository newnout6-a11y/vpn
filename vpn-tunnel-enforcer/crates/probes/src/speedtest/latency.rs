//! Latency of the speed test: round trips on a warm connection, the handshake left out.
use std::time::Duration;

use reqwest::header::CACHE_CONTROL;
use tokio::time::Instant;
use url::Url;

use super::dials::Dials;
use super::{Plan, maths};

/// Ping targets normally return an empty response or a small text page.
/// Don't let a large answer turn a warm-up into an unmetered transfer.
const MAX_PING_BODY: u64 = 64 * 1024;

/// Latency: per URL in order, one warm-up request (name lookup, TCP and TLS set-up, not
/// counted), then up to `plan.latency_samples` timed requests on that warm connection; the
/// first URL with samples gives the median and the jitter, with its host. A URL whose warm-up
/// fails is skipped. A request that failed or timed out may take its connection with it, and
/// one that had to dial was no round trip on a warm connection: neither is a sample, and after
/// a failure an untimed request warms the next connection up first (a4). Any HTTP status is a
/// round trip if the body fits. `report` gets the host and the figures so far after every
/// sample. Waits for a slot of the VPN server's budget do not count against the phase's limits.
pub(super) async fn latency(
    client: &reqwest::Client,
    plan: &Plan,
    dials: &Dials,
    report: &(dyn Fn(&str, Option<maths::Latency>) + Sync),
) -> Option<(maths::Latency, String)> {
    let phase = Phase {
        client,
        dials,
        limit: plan.latency_timeout,
        start: Instant::now(),
        budget: plan.latency_budget,
        waited: dials.waited(),
    };
    for url in &plan.latency_urls {
        let host = url.host_str().unwrap_or_default().to_owned();
        report(&host, None);
        if phase.ping(url).await.is_none() {
            continue;
        }
        let mut samples = Vec::with_capacity(plan.latency_samples);
        let mut warm = true;
        for _ in 0..plan.latency_samples {
            if !warm && phase.ping(url).await.is_none() {
                break;
            }
            warm = true;
            match phase.ping(url).await {
                Some(Ping { ms, dialled: false }) => {
                    samples.push(ms);
                    report(&host, maths::latency(&samples));
                }
                // The request warmed a new connection up: the next one is timed on it.
                Some(Ping { dialled: true, .. }) => {}
                None => warm = false,
            }
        }
        if let Some(figures) = maths::latency(&samples) {
            return Some((figures, host));
        }
    }
    None
}

/// One answered request: its round trip and whether it opened a connection.
struct Ping {
    ms: u32,
    dialled: bool,
}

/// The phase's client, gate and limits.
struct Phase<'a> {
    client: &'a reqwest::Client,
    dials: &'a Dials,
    /// Per request.
    limit: Duration,
    start: Instant,
    /// The whole phase, slot waits left out.
    budget: Duration,
    waited: Duration,
}

impl Phase<'_> {
    async fn ping(&self, url: &Url) -> Option<Ping> {
        let end = self.start + self.budget + self.dials.waited().saturating_sub(self.waited);
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let opened = self.dials.opened();
        let started = Instant::now();
        let request = async {
            let mut resp = (self.client.get(url.clone()))
                .header(CACHE_CONTROL, "no-cache")
                .send()
                .await
                .ok()?;
            // Drain small replies to reuse the connection. Count chunks as well:
            // a chunked response has no declared length. Never build a body buffer.
            if resp.content_length().is_some_and(|n| n > MAX_PING_BODY) {
                return None;
            }
            let mut left = MAX_PING_BODY;
            while let Some(chunk) = resp.chunk().await.ok()? {
                left = left.checked_sub(chunk.len() as u64)?;
            }
            Some(())
        };
        self.dials.within(self.limit.min(left), request).await??;
        let ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        super::rounds::settle().await;
        Some(Ping {
            ms,
            dialled: self.dials.opened() != opened,
        })
    }
}
