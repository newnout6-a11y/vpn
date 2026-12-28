//! The steady-rate maths of a transfer round. A round reads the bytes moved every tick; this
//! module turns those samples into the rolling rate, decides when more parallel streams may
//! still find capacity, and leaves the ramp-up (each stream's TCP / TLS set-up and slow start)
//! out of the figure. Pure: the round feeds samples, the [`Ramp`] answers what to do next.
//!
//! WHY: on a 166 ms VPN path two short streams spent most of their 4 s in slow start and
//! reported 2.19 Mbit/s for a line that carried far more (owner run, 15.11.2026).
use std::time::Duration;

/// Bytes a round moved by `at` (counted from the round's first byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub at: Duration,
    pub bytes: u64,
}

/// The bytes moved by `at`, interpolated between the samples around it (samples are in time
/// order and start at zero bytes).
fn bytes_at(samples: &[Sample], at: Duration) -> u64 {
    let i = samples.partition_point(|s| s.at <= at);
    let Some(before) = i.checked_sub(1).and_then(|b| samples.get(b)) else {
        return 0;
    };
    let Some(after) = samples.get(i) else {
        return before.bytes;
    };
    let span = after.at.saturating_sub(before.at).as_secs_f64();
    if span <= 0.0 {
        return before.bytes;
    }
    let part = at.saturating_sub(before.at).as_secs_f64() / span;
    before.bytes + (after.bytes.saturating_sub(before.bytes) as f64 * part) as u64
}

/// Bits per second over `from..to`; `None` for an empty or reversed interval.
pub fn rate_between(samples: &[Sample], from: Duration, to: Duration) -> Option<u64> {
    if to <= from {
        return None;
    }
    let moved = bytes_at(samples, to).saturating_sub(bytes_at(samples, from));
    Some((moved as f64 * 8.0 / (to - from).as_secs_f64()).round() as u64)
}

/// The live rate: over the trailing `window`, or since the first byte while the round is younger.
pub fn live_bps(samples: &[Sample], window: Duration) -> u64 {
    let Some(last) = samples.last() else {
        return 0;
    };
    rate_between(samples, last.at.saturating_sub(window), last.at).unwrap_or(0)
}

/// `now` is at least 10 % above `before` (a rate still climbing, or streams that still help).
fn grows(before: u64, now: u64) -> bool {
    now as f64 >= before as f64 * 1.10 && now > before
}

/// How a round adapts its streams and how long it measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adapt {
    /// Streams the round opens first.
    pub start: usize,
    /// Streams added at a plateau that more streams may still lift.
    pub step: usize,
    pub max: usize,
    /// Rolling-rate window: growth is judged window over window.
    pub window: Duration,
    /// The steady window the figure is taken over.
    pub measure: Duration,
}

/// What the round does after a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Wait,
    /// Open this many more streams.
    Add(usize),
    /// The steady window is measured.
    Done,
}

/// The adaptive state of one round.
#[derive(Debug, Clone)]
pub struct Ramp {
    adapt: Adapt,
    streams: usize,
    /// When the stream count last changed (zero: the round's first byte).
    changed: Duration,
    /// The plateau before the last addition.
    plateau: Option<u64>,
    /// Start of the steady window, once the rate stopped growing for good.
    steady: Option<Duration>,
}

impl Ramp {
    pub fn new(adapt: Adapt) -> Ramp {
        Ramp {
            adapt,
            streams: adapt.start.clamp(1, adapt.max.max(1)),
            changed: Duration::ZERO,
            plateau: None,
            steady: None,
        }
    }

    /// Streams the round should have open.
    pub fn streams(&self) -> usize {
        self.streams
    }

    /// The steady window was found.
    pub fn steady(&self) -> bool {
        self.steady.is_some()
    }

    /// Judges the samples so far. A rate that grew by 10 % over the last window is still
    /// ramping; a plateau first tries more streams (two windows after a change: the first holds
    /// the new streams' own ramp-up), and once they no longer lift it the last window starts the
    /// steady measurement.
    pub fn tick(&mut self, samples: &[Sample]) -> Next {
        let Some(t) = samples.last().map(|s| s.at) else {
            return Next::Wait;
        };
        if let Some(from) = self.steady {
            return if t >= from + self.adapt.measure {
                Next::Done
            } else {
                Next::Wait
            };
        }
        let w = self.adapt.window;
        if t < self.changed + 2 * w {
            return Next::Wait;
        }
        let (Some(now), Some(before)) = (
            rate_between(samples, t - w, t),
            rate_between(samples, t - 2 * w, t - w),
        ) else {
            return Next::Wait;
        };
        if grows(before, now) {
            return Next::Wait;
        }
        let lifted = self.plateau.is_none_or(|p| grows(p, now));
        if lifted && self.streams < self.adapt.max {
            let add = self.adapt.step.max(1).min(self.adapt.max - self.streams);
            self.streams += add;
            self.plateau = Some(now);
            self.changed = t;
            return Next::Add(add);
        }
        self.steady = Some(t - w);
        if w >= self.adapt.measure {
            Next::Done
        } else {
            Next::Wait
        }
    }

    /// Start of the window the figure is taken over for a round that ended at `end`: the steady
    /// window, else (cut by its time box or byte cap while still climbing) the last `measure`,
    /// which is the closest the round came to the line.
    pub fn window_start(&self, end: Duration) -> Duration {
        self.steady
            .filter(|from| *from < end)
            .unwrap_or_else(|| end.saturating_sub(self.adapt.measure))
    }
}

#[cfg(test)]
mod tests;
