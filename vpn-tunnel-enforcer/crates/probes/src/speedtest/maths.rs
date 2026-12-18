//! Pure arithmetic of the speed test: throughput units, latency median and jitter, progress
//! percent, egress comparison.
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use vpnte_base::Msg;
use vpnte_core::net::unmap;

use super::SpeedPhase;

/// Megabits per second from bits per second, rounded to 2 decimals.
pub fn mbps(bps: u64) -> f64 {
    (bps as f64 / 10_000.0).round() / 100.0
}

/// Latency figures of a run, from requests on a warm connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Latency {
    /// Median round trip.
    pub ms: u32,
    /// Mean difference between consecutive round trips (how much the delay wanders); `None`
    /// with a single sample: there is nothing to compare (b5: never a measured-looking 0).
    pub jitter_ms: Option<u32>,
    /// Timed requests behind the figures.
    pub samples: u8,
}

/// Median (the upper middle for an even count) and jitter (mean absolute difference of
/// consecutive samples, in the order taken, from two samples on) of the timed round trips;
/// `None` without samples.
pub fn latency(samples: &[u32]) -> Option<Latency> {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let ms = *sorted.get(sorted.len() / 2)?;
    let steps: Vec<u64> = samples
        .windows(2)
        .map(|w| u64::from(w[0].abs_diff(w[1])))
        .collect();
    let jitter = (!steps.is_empty())
        .then(|| (steps.iter().sum::<u64>() as f64 / steps.len() as f64).round() as u32);
    Some(Latency {
        ms,
        jitter_ms: jitter,
        samples: u8::try_from(samples.len()).unwrap_or(u8::MAX),
    })
}

/// Progress percent of a phase at `ratio` (0..=1) of its work: download 5..=50, upload
/// 50..=100, latency 0, complete 100, error 0.
pub fn percent(phase: SpeedPhase, ratio: f64) -> u8 {
    let ratio = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    match phase {
        SpeedPhase::Latency | SpeedPhase::Error => 0,
        SpeedPhase::Download => 5 + (ratio * 45.0).round() as u8,
        SpeedPhase::Upload => 50 + (ratio * 50.0).round() as u8,
        SpeedPhase::Complete => 100,
    }
}

/// What the tunnel's exit looked like during the test (B-ST-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Egress {
    /// Every sample equals the adopted VPN exit.
    Match,
    /// A sample differs from the VPN exit (`seen: None` for imported old rows); a warning only,
    /// the figures are kept (owner decision §10.5 row 5).
    Changed { seen: Option<IpAddr> },
    /// A sample equals the user's real ISP address: the test bypassed the tunnel.
    Direct { seen: IpAddr },
    /// No sample, or nothing to compare with.
    #[default]
    NotChecked,
}

impl Egress {
    /// What the egress check means for the user (`probes.speed.egress.*`).
    pub fn msg(self) -> Msg {
        Msg::new(match self {
            Egress::Match => "probes.speed.egress.match",
            Egress::Changed { .. } => "probes.speed.egress.changed",
            Egress::Direct { .. } => "probes.speed.egress.direct",
            Egress::NotChecked => "probes.speed.egress.notChecked",
        })
    }
}

/// The reference addresses of the egress comparison.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressRef {
    /// The adopted VPN exit address of the current connection.
    pub baseline: Option<IpAddr>,
    /// The user's real address (measured through the engine's direct path).
    pub real_ip: Option<IpAddr>,
}

/// Compares the samples taken before the download and after the upload with the references.
pub fn egress_verdict(samples: &[Option<IpAddr>], reference: EgressRef) -> Egress {
    let seen: Vec<IpAddr> = samples.iter().flatten().map(|ip| unmap(*ip)).collect();
    if let Some(real) = reference.real_ip.map(unmap)
        && seen.contains(&real)
    {
        return Egress::Direct { seen: real };
    }
    let Some(baseline) = reference.baseline.map(unmap) else {
        return Egress::NotChecked;
    };
    match seen.iter().find(|ip| **ip != baseline) {
        Some(other) => Egress::Changed { seen: Some(*other) },
        None if seen.is_empty() => Egress::NotChecked,
        None => Egress::Match,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbps_is_rounded() {
        assert_eq!(mbps(10_000_000), 10.0);
        assert_eq!(mbps(2_666), 0.0);
        assert_eq!(mbps(987_648), 0.99);
        assert_eq!(mbps(2_194_999), 2.19);
    }

    /// The median of warm round trips and the jitter between consecutive ones (the order
    /// matters for jitter, not for the median). b5: one sample has a median but no jitter.
    #[test]
    fn latency_median_and_jitter() {
        let l = latency(&[50, 10, 30, 20, 40]).unwrap();
        assert_eq!((l.ms, l.jitter_ms, l.samples), (30, Some(23), 5));
        let steady = latency(&[166, 168, 165, 167, 166, 170]).unwrap();
        assert_eq!((steady.ms, steady.jitter_ms), (167, Some(2)));
        assert_eq!(latency(&[9, 3]).unwrap().ms, 9);
        assert_eq!(
            latency(&[4]).unwrap(),
            Latency {
                ms: 4,
                jitter_ms: None,
                samples: 1
            }
        );
        assert_eq!(latency(&[]), None);
    }

    #[test]
    fn percent_mapping() {
        assert_eq!(percent(SpeedPhase::Download, 0.0), 5);
        assert_eq!(percent(SpeedPhase::Download, 0.5), 28);
        assert_eq!(percent(SpeedPhase::Download, 2.0), 50);
        assert_eq!(percent(SpeedPhase::Upload, 0.0), 50);
        assert_eq!(percent(SpeedPhase::Upload, 1.0), 100);
        assert_eq!(percent(SpeedPhase::Upload, f64::NAN), 50);
        assert_eq!(percent(SpeedPhase::Complete, 0.0), 100);
    }

    /// speedTest.test.ts (F-010, AT-00-007): egress vs the monitor's addresses.
    #[test]
    fn egress_vectors() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let reference = EgressRef {
            baseline: Some(ip("198.51.100.9")),
            real_ip: Some(ip("192.0.2.44")),
        };
        assert_eq!(
            egress_verdict(&[Some(ip("203.0.113.7"))], reference),
            Egress::Changed {
                seen: Some(ip("203.0.113.7"))
            }
        );
        assert_eq!(
            egress_verdict(&[Some(ip("198.51.100.9")), None], reference),
            Egress::Match
        );
        assert_eq!(egress_verdict(&[None, None], reference), Egress::NotChecked);
        assert_eq!(
            egress_verdict(
                &[Some(ip("198.51.100.9")), Some(ip("::ffff:192.0.2.44"))],
                reference
            ),
            Egress::Direct {
                seen: ip("192.0.2.44")
            }
        );
        let no_baseline = EgressRef {
            baseline: None,
            ..reference
        };
        assert_eq!(
            egress_verdict(&[Some(ip("203.0.113.7"))], no_baseline),
            Egress::NotChecked
        );
        let json = serde_json::to_string(&Egress::Changed { seen: None }).unwrap();
        assert_eq!(json, r#"{"kind":"changed","seen":null}"#);
        assert_eq!(
            serde_json::from_str::<Egress>(r#"{"kind":"match"}"#).unwrap(),
            Egress::Match
        );
    }
}
