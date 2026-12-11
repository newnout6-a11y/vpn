//! Transfers of the speed test: adaptive download / upload rounds whose streams repeat their
//! requests until the round ends ([`super::steady`] decides how many streams run and which
//! window the figure is taken over). A round opens one stream first: on HTTP/2 the others share
//! its connection; on HTTP/1.1 each needs its own, which through a session waits for a slot of
//! the VPN server's handshake budget (`super::dials`), so the round opens only those whose slot
//! comes while it runs.
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use reqwest::Version;
use reqwest::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use url::Url;

use super::dials::Dials;
use super::steady::{Next, Ramp, Sample, live_bps, rate_between};
use super::{DownloadTarget, Live, Plan, Round};

/// Upload chunk handed to the HTTP client per pull.
const CHUNK: usize = 64 * 1024;
/// First (and smallest) upload request: a slow line still confirms one within seconds.
const MIN_UPLOAD: u64 = 64 * 1024;
/// How often a running round samples its bytes and reports.
const TICK: Duration = Duration::from_millis(100);
/// Youngest round with a live rate, and the shortest window of one: before, the rate would be
/// one chunk (a TLS record, four 64 KiB confirmations) over a few milliseconds.
const LIVE_MIN: Duration = Duration::from_millis(500);

/// Why a round produced no figure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RoundError {
    /// No byte moved within the setup timeout.
    NoData,
    /// An answer ended before what was asked (captive portal, truncated answer).
    Short,
    /// A non-2xx status.
    Status(u16),
    /// The transfer failed in the network.
    Transport,
    /// Too little data for a meaningful figure (B-ST-2).
    TooSmall,
}

impl RoundError {
    /// The server answered (a status, a short body, data too thin for a figure): no reason to
    /// call it unreachable.
    pub(super) fn answered(self) -> bool {
        matches!(
            self,
            RoundError::Short | RoundError::Status(_) | RoundError::TooSmall
        )
    }
}

/// What a finished round measured.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Measured {
    pub mbps: f64,
    /// Streams open at the end.
    pub streams: usize,
    /// The byte cap ended the round before a steady window existed: the figure includes the
    /// ramp-up (a short estimate, a5).
    pub estimate: bool,
}

/// Reporter of a running round: share of the round done (0..=1) and the live figures (`None`
/// while the round is younger than half a second).
pub(super) type Report<'a> = &'a (dyn Fn(f64, Option<Live>) + Sync);

/// The run's byte counts per direction, every round and server included (the data the run
/// used and what its per-direction caps hold against).
#[derive(Debug, Default)]
pub(super) struct Tally {
    pub down: AtomicU64,
    /// Upload bytes handed to the connections (sent or about to be).
    pub up: AtomicU64,
}

impl Tally {
    pub(super) fn total(&self) -> u64 {
        self.down.load(Ordering::Relaxed) + self.up.load(Ordering::Relaxed)
    }
}

/// Bytes a round counts for its rate, when the first ones came and how many they were, and
/// whether the server speaks HTTP/2 (known with the first answer).
#[derive(Debug, Default)]
pub(super) struct Meter {
    bytes: AtomicU64,
    first: OnceLock<Instant>,
    /// What the first count brought (a TLS record, a confirmed upload request): it moved before
    /// the round's clock started, so no rate counts it (a6).
    first_bytes: AtomicU64,
    multiplexed: OnceLock<bool>,
}

impl Meter {
    fn add(&self, n: u64) {
        let total = self.bytes.fetch_add(n, Ordering::Relaxed) + n;
        if self.first.set(Instant::now()).is_ok() {
            self.first_bytes.store(total, Ordering::Relaxed);
        }
    }

    fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn answered(&self, version: Version) {
        let _ = self.multiplexed.set(version == Version::HTTP_2);
    }
}

/// What a round runs against: its limits, the run's gate and the direction's run-wide count.
pub(super) struct Bounds<'a> {
    pub round: &'a Round,
    pub plan: &'a Plan,
    pub dials: &'a Dials,
    /// Bytes the run moved in this direction so far (the byte cap holds across servers).
    pub moved: &'a AtomicU64,
    pub report: Report<'a>,
}

impl Bounds<'_> {
    /// Holds a stream before its next request once the direction's cap is spent: the round
    /// ends at its next tick, and the cap is not overshot by more than the requests in flight.
    async fn capped(&self) {
        if self.moved.load(Ordering::Relaxed) >= self.round.byte_cap {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs a round: opens one stream with `open(index)`, then as many as the ramp asks for once the
/// first answer tells the protocol (on HTTP/1.1 through a session only those whose connection
/// gets a slot while the round runs), samples the meter every tick, and ends once the steady
/// window is measured, at the time box (from the first byte), at the direction's byte cap, or
/// at the first failed stream (dropping the rest aborts their requests).
async fn run_round<Fut>(
    open: impl Fn(usize) -> Fut,
    meter: &Meter,
    b: &Bounds<'_>,
) -> Result<Measured, RoundError>
where
    Fut: Future<Output = Result<(), RoundError>>,
{
    let (round, plan) = (b.round, b.plan);
    let mut ramp = Ramp::new(round.adapt);
    let mut streams: FuturesUnordered<Fut> = std::iter::once(open(0)).collect();
    let mut opened = 1;
    let setup = tokio::time::Instant::now() + plan.setup_timeout;
    let waited = b.dials.waited();
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut samples: Vec<Sample> = Vec::new();
    // Ended by its time box or its steady window, not by the byte cap.
    let complete = loop {
        tokio::select! {
            Some(done) = streams.next() => {
                // A stream repeats its request until dropped: it only ends on a failure.
                done?;
            }
            _ = ticks.tick() => {
                let at = meter.first.get().map(Instant::elapsed);
                if let Some(&multiplexed) = meter.multiplexed.get() {
                    let want = ramp.streams().saturating_sub(opened);
                    let left = round.time_box.saturating_sub(at.unwrap_or_default());
                    let n = if multiplexed {
                        want
                    } else {
                        b.dials.slots_within(want, left)
                    };
                    streams.extend((opened..opened + n).map(&open));
                    opened += n;
                }
                let Some(at) = at else {
                    // A wait for a slot is no set-up time of the server's.
                    let setup = setup + b.dials.waited().saturating_sub(waited);
                    if tokio::time::Instant::now() >= setup {
                        return Err(RoundError::NoData);
                    }
                    continue;
                };
                if samples.is_empty() {
                    let seed = meter.first_bytes.load(Ordering::Relaxed);
                    samples.push(Sample { at: Duration::ZERO, bytes: seed });
                }
                let bytes = meter.bytes();
                samples.push(Sample { at, bytes });
                let live = (at >= LIVE_MIN).then(|| Live {
                    bps: live_bps(&samples, round.adapt.window.max(LIVE_MIN)),
                    bytes,
                    streams: u8::try_from(opened).unwrap_or(u8::MAX),
                    elapsed_ms: u32::try_from(at.as_millis()).unwrap_or(u32::MAX),
                });
                let moved = b.moved.load(Ordering::Relaxed);
                let by_time = at.as_secs_f64() / round.time_box.as_secs_f64().max(0.001);
                let by_bytes = moved as f64 / round.byte_cap.max(1) as f64;
                (b.report)(by_time.max(by_bytes).min(1.0), live);
                if at >= round.time_box {
                    break true;
                }
                if moved >= round.byte_cap {
                    break false;
                }
                // More streams open on the next tick, once the ramp asks for them.
                if ramp.tick(&samples) == Next::Done {
                    break true;
                }
            }
        }
    };
    drop(streams);
    measured(&ramp, &samples, opened, b, complete)
}

/// The figure of a round that ended: over the steady window, else the last `measure`. A round
/// cut by its time box is a slow but live link, and one that measured its steady window has
/// its figure however few bytes that took (a1: a flat 1 Mbit/s line moves under 1 MiB in 6 s);
/// any other must have moved a meaningful amount. A figure that rounds to zero is no figure.
fn measured(
    ramp: &Ramp,
    samples: &[Sample],
    opened: usize,
    b: &Bounds<'_>,
    complete: bool,
) -> Result<Measured, RoundError> {
    let Some(end) = samples.last().copied() else {
        return Err(RoundError::NoData);
    };
    let from = ramp.window_start(end.at);
    let bps = rate_between(samples, from, end.at).unwrap_or(0);
    let mbps = super::maths::mbps(bps);
    if (!complete && end.bytes < b.plan.min_round_bytes) || mbps <= 0.0 {
        return Err(RoundError::TooSmall);
    }
    // Only the byte cap ends a round early; before a steady window its figure has the ramp-up.
    let estimate = !complete && !ramp.steady();
    tracing::debug!(
        steady = ramp.steady(),
        estimate,
        streams = opened,
        window_ms = (end.at - from).as_millis() as u64,
        mbps,
        "speed test round measured"
    );
    let live = Live {
        bps,
        bytes: end.bytes,
        streams: u8::try_from(opened).unwrap_or(u8::MAX),
        elapsed_ms: u32::try_from(end.at.as_millis()).unwrap_or(u32::MAX),
    };
    (b.report)(1.0, Some(live));
    Ok(Measured {
        mbps,
        streams: opened,
        estimate,
    })
}

/// Latency replies and upload acknowledgements should be tiny. Drain them for
/// connection reuse, but never allocate a whole body or turn a ping or an upload
/// into an unmetered download. Chunked replies have no declared length.
pub(super) async fn drain_small(mut response: reqwest::Response) -> Result<(), RoundError> {
    const LIMIT: u64 = 64 * 1024;
    if response.content_length().is_some_and(|n| n > LIMIT) {
        return Err(RoundError::Transport);
    }
    let mut left = LIMIT;
    while let Some(chunk) = response.chunk().await.map_err(|_| RoundError::Transport)? {
        left = left
            .checked_sub(chunk.len() as u64)
            .ok_or(RoundError::Transport)?;
    }
    Ok(())
}

/// Lets an HTTP/1.1 connection that just finished an answer go back to the pool before the next
/// request: hyper returns it from tasks of its own (the connection's, then the pool's), and a
/// request that comes first opens another connection, through a session one more handshake
/// with the VPN server and a slot of its budget.
pub(super) async fn settle() {
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
}

/// URL of one download request: sized servers get the byte count, static files a cache-buster;
/// `run`, `stream` and `n` keep every request of a run distinct.
pub(super) fn stream_url(
    target: &DownloadTarget,
    bytes: u64,
    run: &str,
    stream: usize,
    n: u64,
) -> Url {
    let mut url = target.url.clone();
    if target.sized {
        url.query_pairs_mut()
            .append_pair("bytes", &bytes.to_string())
            .append_pair("run", run)
            .append_pair("stream", &format!("{stream}.{n}"));
    } else {
        url.query_pairs_mut()
            .append_pair("cb", &format!("{run}{stream}.{n}"));
    }
    url
}

/// One download stream: requests the target again and again until the round drops it. An
/// answer shorter than asked (a sized server) or than a meaningful round (a static file) is a
/// portal page or a cut answer. Every byte counts for the run's data and cap, failed or not.
async fn download_stream(
    client: &reqwest::Client,
    target: &DownloadTarget,
    b: &Bounds<'_>,
    run: &str,
    stream: usize,
    meter: &Meter,
) -> Result<(), RoundError> {
    let expected = if target.sized {
        b.round.request_bytes
    } else {
        b.plan.min_round_bytes
    };
    for n in 0.. {
        b.capped().await;
        let url = stream_url(target, b.round.request_bytes, run, stream, n);
        let mut resp = client
            .get(url)
            .header(CACHE_CONTROL, "no-cache")
            .send()
            .await
            .map_err(|_| RoundError::Transport)?;
        meter.answered(resp.version());
        if !resp.status().is_success() {
            return Err(RoundError::Status(resp.status().as_u16()));
        }
        let mut got = 0u64;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let n = chunk.len() as u64;
                    got += n;
                    b.moved.fetch_add(n, Ordering::Relaxed);
                    meter.add(n);
                }
                Ok(None) => break,
                Err(_) => return Err(RoundError::Transport),
            }
        }
        if got < expected {
            return Err(RoundError::Short);
        }
        settle().await;
    }
    Ok(())
}

/// The download round against `target`.
pub(super) async fn download_round(
    client: &reqwest::Client,
    target: &DownloadTarget,
    b: &Bounds<'_>,
) -> Result<Measured, RoundError> {
    let meter = Meter::default();
    let run = uuid::Uuid::new_v4().simple().to_string();
    let open = |stream| download_stream(client, target, b, &run, stream, &meter);
    run_round(open, &meter, b).await
}

/// Random upload payload, generated once per run and shared by every stream (B-ST-6). Random,
/// not zeros: a compressing hop would otherwise carry fewer bytes than we count.
pub(super) fn payload(len: u64) -> Arc<[u8]> {
    let mut bytes = vec![0u8; usize::try_from(len).unwrap_or(CHUNK).max(1)];
    fastrand::fill(&mut bytes);
    bytes.into()
}

/// Request body of `len` bytes cut from `payload` (wrapping around); every chunk handed to the
/// connection counts for the run's upload, confirmed or not (a2).
fn upload_body(payload: Arc<[u8]>, len: u64, tally: Arc<Tally>) -> reqwest::Body {
    let chunks = futures_util::stream::unfold(0u64, move |sent| {
        let (payload, tally) = (payload.clone(), tally.clone());
        async move {
            if sent >= len {
                return None;
            }
            // `payload` is never empty, so the offset is in bounds and `n` is at least 1.
            let offset = usize::try_from(sent % payload.len() as u64).unwrap_or(0);
            let left = usize::try_from(len - sent).unwrap_or(usize::MAX);
            let n = left.min(CHUNK).min(payload.len() - offset);
            let chunk = payload[offset..offset + n].to_vec();
            tally.up.fetch_add(n as u64, Ordering::Relaxed);
            Some((Ok::<_, io::Error>(chunk), sent + n as u64))
        }
    });
    reqwest::Body::wrap_stream(chunks)
}

/// The next upload request size: scaled so one request takes about `target` at the rate the
/// last one achieved (round trip included), at most 4x the last, within `MIN_UPLOAD..=max`.
pub(super) fn next_upload_size(last: u64, took: Duration, target: Duration, max: u64) -> u64 {
    let scale = target.as_secs_f64() / took.as_secs_f64().max(0.001);
    let next = (last as f64 * scale.min(4.0)) as u64;
    next.clamp(MIN_UPLOAD.min(max), max)
}

/// One upload stream: posts again and again until the round drops it. A request's bytes count
/// for the rate when the server's answer confirms it read them: the HTTP client takes a whole
/// body into the socket buffers at once (Windows' loopback and large send buffers), so counting
/// what it pulled reported buffers, not the line (the owner's 12.57 Mbit/s up next to 2.19
/// down). Sizes start small and grow so that a request takes about one rate window.
async fn upload_stream(
    client: &reqwest::Client,
    url: &Url,
    b: &Bounds<'_>,
    payload: &Arc<[u8]>,
    tally: &Arc<Tally>,
    meter: &Meter,
) -> Result<(), RoundError> {
    let round = b.round;
    let mut size = MIN_UPLOAD.min(round.request_bytes);
    loop {
        b.capped().await;
        let sent = Instant::now();
        let resp = client
            .post(url.clone())
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, size)
            .body(upload_body(payload.clone(), size, tally.clone()))
            .send()
            .await
            .map_err(|_| RoundError::Transport)?;
        meter.answered(resp.version());
        if !resp.status().is_success() {
            return Err(RoundError::Status(resp.status().as_u16()));
        }
        drain_small(resp).await?;
        settle().await;
        meter.add(size);
        size = next_upload_size(
            size,
            sent.elapsed(),
            round.adapt.window,
            round.request_bytes,
        );
    }
}

/// The upload round; the figure counts the bytes the server confirmed. `b.moved` must be
/// `tally.up`.
pub(super) async fn upload_round(
    client: &reqwest::Client,
    url: &Url,
    b: &Bounds<'_>,
    payload: &Arc<[u8]>,
    tally: &Arc<Tally>,
) -> Result<Measured, RoundError> {
    let meter = Meter::default();
    let open = |_| upload_stream(client, url, b, payload, tally, &meter);
    run_round(open, &meter, b).await
}
