//! The exit check as the start page says it (p-fix-connectlive, the owner's VERIFY report of
//! 15.11): one read that got no answer no longer drops SECURE while the last read that showed
//! the session's exit is recent, and the sub-line under the exit address says the reads in
//! numbers. Pure: callers pass the time and the read interval.
use std::time::Duration;

use vpnte_base::types::UnixMs;
use vpnte_probes::ip_monitor::{IpEvidence, IpVerdict, MAX_INTERVAL, MIN_INTERVAL};
use vpnte_probes::public_ip::PROVIDERS;
use vpnte_view::labels::ExitCheck;

use crate::svc_tunnel::ExitRead;

/// How long a pass outlives reads that get no answer: two read intervals or 90 s, whichever is
/// longer (one slow or rate-limited read never flips the word).
pub(super) fn grace(every: Duration) -> Duration {
    let every = every.clamp(MIN_INTERVAL, MAX_INTERVAL);
    (every * 2).max(Duration::from_secs(90))
}

/// The last read that showed the session's adopted exit: when it ended.
fn passed_at(ev: &IpEvidence) -> Option<UnixMs> {
    let last = ev.last.filter(|s| ev.baseline == Some(s.ip))?;
    Some(last.at)
}

/// The monitor says «not checked» only because its latest read got no answer, and the last read
/// that passed is younger than `grace` at `now`: the page keeps the pass. The monitor itself
/// never reuses a verdict (a failed read is no pass); a changed exit or the real address is
/// never held.
pub(super) fn held(ev: &IpEvidence, now: UnixMs, grace: Duration) -> bool {
    let unanswered = ev.verdict == IpVerdict::NotChecked && !ev.fresh;
    // A clock rollback cannot establish how recent the previous pass was.
    unanswered
        && passed_at(ev)
            .is_some_and(|at| at <= now && Duration::from_millis(now.abs_diff(at)) <= grace)
}

/// What the sub-line says about the reads: who answered the latest one and how fast, when the
/// exit last passed, whether the latest read got no answer. `read`: the monitor's latest read.
pub(super) fn check(ev: &IpEvidence, read: Option<ExitRead>) -> ExitCheck {
    // IpEvidence coalesces repeated answers for the same address. The provider
    // and the elapsed time must both come from the corresponding timed read.
    let answered = ev
        .last
        .filter(|_| ev.fresh)
        .zip(read)
        .filter(|(last, read)| read.at >= last.at)
        .and_then(|(_, read)| Some((reader(read.provider?)?, read.ms)));
    ExitCheck {
        answered,
        passed_at: passed_at(ev),
        failed: !ev.fresh && ev.baseline.is_some(),
    }
}

/// A provider's short name: its address, or the name before the top-level domain («ipify»).
fn reader(provider: u8) -> Option<String> {
    let url = PROVIDERS.get(usize::from(provider))?.v4;
    let host = url.split("://").nth(1)?.split(['/', '?']).next()?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host.to_owned());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let name = labels.len().checked_sub(2).and_then(|i| labels.get(i))?;
    Some((*name).to_owned())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use vpnte_probes::public_ip::IpSample;

    use super::*;

    const T: UnixMs = 1_700_000_000_000;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn read_of(at: &str, fresh: bool, verdict: IpVerdict) -> IpEvidence {
        IpEvidence {
            baseline: Some(ip("198.51.100.1")),
            real_ip: Some(ip("203.0.113.7")),
            last: Some(IpSample {
                ip: ip(at),
                provider: 1,
                at: T,
            }),
            fresh,
            verdict,
        }
    }

    /// The owner's VERIFY report: one read without an answer keeps the pass for two intervals
    /// or 90 s; past that, or for a changed exit, a first read or the real address, nothing is
    /// held.
    #[test]
    fn one_unanswered_read_keeps_a_recent_pass() {
        let g = grace(Duration::from_secs(30));
        assert_eq!(g, Duration::from_secs(90));
        assert_eq!(grace(Duration::from_secs(120)), Duration::from_secs(240));
        let failed = read_of("198.51.100.1", false, IpVerdict::NotChecked);
        assert!(held(&failed, T + 31_000, g));
        assert!(held(&failed, T + 90_000, g));
        assert!(
            !held(&failed, T + 121_000, g),
            "failed longer than the grace"
        );
        let changed = read_of("198.51.100.9", true, IpVerdict::Indeterminate);
        assert!(!held(&changed, T + 1_000, g));
        let after_change = read_of("198.51.100.9", false, IpVerdict::NotChecked);
        assert!(
            !held(&after_change, T + 31_000, g),
            "the last read was no pass"
        );
        let fresh_start = IpEvidence {
            baseline: None,
            ..failed
        };
        assert!(!held(&fresh_start, T + 1_000, g));
    }

    /// The reader's short name and the answer time of a read that answered; a read without an
    /// answer says so and keeps the time of the last pass.
    #[test]
    fn the_check_names_the_reader_and_the_times() {
        let passed = read_of("198.51.100.1", true, IpVerdict::Passed);
        let read = ExitRead {
            at: T,
            ms: 420,
            provider: Some(1),
        };
        let c = check(&passed, Some(read));
        assert_eq!(c.answered, Some(("ipify".to_owned(), 420)));
        assert_eq!((c.passed_at, c.failed), (Some(T), false));
        let failed = read_of("198.51.100.1", false, IpVerdict::NotChecked);
        let none = ExitRead {
            provider: None,
            ms: 2_000,
            ..read
        };
        let c = check(&failed, Some(none));
        assert_eq!((c.answered, c.passed_at, c.failed), (None, Some(T), true));
        assert_eq!(reader(0).as_deref(), Some("1.1.1.1"));
        assert_eq!(reader(2).as_deref(), Some("icanhazip"));
        assert_eq!(reader(9), None);
    }

    #[test]
    fn a_future_or_extremely_old_pass_does_not_hold() {
        let g = grace(Duration::from_secs(30));
        let mut stale = read_of("198.51.100.1", false, IpVerdict::NotChecked);
        assert!(!held(&stale, T - 1, g), "the clock moved backwards");
        assert!(held(&stale, T, g), "equal timestamps are still valid");
        stale.last.as_mut().unwrap().at = UnixMs::MIN;
        assert!(!held(&stale, UnixMs::MAX, g));
    }

    #[test]
    fn repeated_exit_reads_keep_provider_and_latency_together() {
        // IpEvidence subscribers get no push when only provider/time change.
        let passed = read_of("198.51.100.1", true, IpVerdict::Passed);
        let newer = ExitRead {
            at: T + 30_000,
            ms: 37,
            provider: Some(2),
        };
        assert_eq!(
            check(&passed, Some(newer)).answered,
            Some(("icanhazip".to_owned(), 37))
        );
        for stale in [
            ExitRead { at: T - 1, ..newer },
            ExitRead {
                provider: None,
                ..newer
            },
            ExitRead {
                provider: Some(99),
                ..newer
            },
        ] {
            assert_eq!(check(&passed, Some(stale)).answered, None);
        }
        let failed = read_of("198.51.100.1", false, IpVerdict::NotChecked);
        assert_eq!(check(&failed, Some(newer)).answered, None);
    }
}
