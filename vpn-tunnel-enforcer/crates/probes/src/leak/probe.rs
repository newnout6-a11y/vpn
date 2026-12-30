//! One `curl.exe` probe: its arguments, and what its outcome proves (the launcher and the
//! reason for curl are in [`crate::curl`]).
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpnte_base::Msg;

pub use crate::curl::CurlOutcome;
pub(crate) use crate::curl::run_curl;
use crate::public_ip::Family;

/// Grace on top of curl's own `--max-time` before the process is killed.
const PROCESS_GRACE: Duration = Duration::from_secs(2);

/// Why a probe proved nothing either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// `curl.exe` missing or not startable.
    Launch,
    /// Killed after curl's own deadline plus grace.
    ProcessTimeout,
    /// curl 45: the local address could not be bound (gone, or mid-change).
    Bind,
    /// curl 6: name resolution failed.
    Dns,
    /// curl 35 / 60: TLS failed.
    Tls,
    /// Finished but printed no address of the family.
    BadAnswer,
    /// The same target also failed through the ordinary route.
    Control,
    /// Any other curl failure.
    Curl,
}

impl Why {
    /// User-facing reason.
    pub fn label(self) -> Msg {
        Msg::new(match self {
            Why::Launch => "probes.leak.why.launch",
            Why::ProcessTimeout => "probes.leak.why.processTimeout",
            Why::Bind => "probes.leak.why.bind",
            Why::Dns => "probes.leak.why.dns",
            Why::Tls => "probes.leak.why.tls",
            Why::BadAnswer => "probes.leak.why.badAnswer",
            Why::Control => "probes.leak.why.control",
            Why::Curl => "probes.leak.why.curl",
        })
    }
}

/// What a probe from one local address proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Reach {
    /// An answer came back: this address reaches the Internet outside the tunnel.
    #[serde(rename_all = "camelCase")]
    Reached { ip: IpAddr },
    /// No connection from the selected source, with a successful control to the same URL.
    /// This describes a measured difference, not its cause (WFP, OS routing or upstream).
    #[serde(rename_all = "camelCase")]
    NotReached { curl_exit: i32 },
    /// DNS / TLS / launch / bind / garbage: nothing established about egress.
    #[serde(rename_all = "camelCase")]
    Inconclusive { curl_exit: Option<i32>, why: Why },
}

/// Require a complete public echo for the control and the ordinary exit.
pub(super) fn observed(outcome: &CurlOutcome, family: Family) -> Option<IpAddr> {
    let r = outcome.complete()?;
    crate::ip_echo::public_echo(r.body).filter(|ip| Family::of(*ip) == family)
}

/// Verify the actual local socket, not just the requested `--interface`. A timeout
/// *after* connecting cannot count as a block. Positive evidence takes precedence.
pub fn classify(outcome: &CurlOutcome, bind: IpAddr, control: bool) -> Reach {
    let unknown = |why| Reach::Inconclusive {
        curl_exit: outcome.exit,
        why,
    };
    if !outcome.launched {
        return unknown(Why::Launch);
    }
    if let Some(r) = outcome.response() {
        if r.local.is_some_and(|local| local != bind) {
            return unknown(Why::Bind);
        }
        if r.status == 200
            && r.local == Some(bind)
            && r.remote.is_some()
            && r.connects == 1
            && matches!(outcome.exit, Some(0 | 28))
            && let Some(ip) = crate::ip_echo::public_echo(r.body)
            && Family::of(ip) == Family::of(bind)
        {
            return Reach::Reached { ip };
        }
        if let Some(code @ (7 | 28)) = outcome.exit
            && r.status == 0
            && r.connects == 0
            && r.remote.is_none()
            && r.body.is_empty()
        {
            return if control {
                Reach::NotReached { curl_exit: code }
            } else {
                unknown(Why::Control)
            };
        }
    }
    let why = match outcome.exit {
        None => Why::ProcessTimeout,
        Some(45) => Why::Bind,
        Some(6) => Why::Dns,
        Some(35 | 60) => Why::Tls,
        Some(0) => Why::BadAnswer,
        Some(_) => Why::Curl,
    };
    unknown(why)
}

/// Arguments of one probe: no curlrc (`-q` must come first), no proxy, no URL globbing (IPv6
/// literals), silent with errors, one deadline for connect and transfer.
pub(crate) fn curl_args(
    family: Family,
    bind: Option<IpAddr>,
    max_time_s: u64,
    url: &str,
) -> Vec<String> {
    let mut args = crate::curl::request(max_time_s);
    args.push(match family {
        Family::V4 => "-4".into(),
        Family::V6 => "-6".into(),
    });
    if let Some(ip) = bind {
        args.extend(["--interface".into(), ip.to_string()]);
    }
    args.push(url.into());
    args
}

/// Process deadline for a probe with curl's `--max-time` of `max_time_s`.
pub(crate) fn process_timeout(max_time_s: u64) -> Duration {
    Duration::from_secs(max_time_s) + PROCESS_GRACE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curl::{STDERR_TAIL, curl_path};

    fn out(exit: Option<i32>, stdout: &str) -> CurlOutcome {
        CurlOutcome {
            exit,
            stdout: stdout.into(),
            stderr: String::new(),
            launched: true,
        }
    }

    /// AT-04-001: a valid echo via the requested socket wins over a late timeout.
    /// A dial failure counts only with a positive control and no connection.
    #[test]
    fn outcomes_classify() {
        let bound: IpAddr = "10.0.0.2".parse().unwrap();
        let read = |code, body: &str| {
            classify(
                &out(Some(code), &format!("{body}\n200|10.0.0.2|1.1.1.1|1|0.5")),
                bound,
                true,
            )
        };
        let reached = read(0, "fl=1\nip=5.6.7.8\nts=2");
        assert_eq!(
            reached,
            Reach::Reached {
                ip: "5.6.7.8".parse().unwrap()
            }
        );
        assert_eq!(
            read(28, "1.2.3.4"),
            Reach::Reached {
                ip: "1.2.3.4".parse().unwrap()
            }
        );
        for code in [7, 28] {
            let failed = out(Some(code), "\n000|||0|4.0");
            assert_eq!(
                classify(&failed, bound, true),
                Reach::NotReached { curl_exit: code }
            );
            assert!(matches!(
                classify(&failed, bound, false),
                Reach::Inconclusive {
                    why: Why::Control,
                    ..
                }
            ));
            for payload in [
                "",
                "\n000|10.0.0.2|1.1.1.1|1|4.0",
                "8.8.8.8\n403|10.0.0.2|1.1.1.1|1|0.1",
                "8.8.8.8\n200|10.0.0.3|1.1.1.1|1|0.1",
                "10.0.0.1\n200|10.0.0.2|1.1.1.1|1|0.1",
            ] {
                assert!(
                    matches!(
                        classify(&out(Some(code), payload), bound, true),
                        Reach::Inconclusive { .. }
                    ),
                    "{payload:?}"
                );
            }
        }
        let why = |o: &CurlOutcome| match classify(o, bound, true) {
            Reach::Inconclusive { why, .. } => Some(why),
            _ => None,
        };
        assert_eq!(why(&out(None, "")), Some(Why::ProcessTimeout));
        assert_eq!(why(&out(Some(-1), "")), Some(Why::Curl));
        assert_eq!(
            why(&out(Some(0), "invalid IP response")),
            Some(Why::BadAnswer)
        );
        assert_eq!(why(&out(Some(6), "")), Some(Why::Dns));
        assert_eq!(why(&out(Some(35), "")), Some(Why::Tls));
        assert_eq!(why(&out(Some(60), "")), Some(Why::Tls));
        assert_eq!(why(&out(Some(45), "")), Some(Why::Bind));
        assert_eq!(why(&CurlOutcome::not_launched()), Some(Why::Launch));
        assert_eq!(why(&out(Some(0), "999.1.2.3")), Some(Why::BadAnswer));
        assert_eq!(
            why(&out(Some(0), "2001:db8::1")),
            Some(Why::BadAnswer),
            "IPv6 answer to an IPv4 probe"
        );
        let v6 = classify(
            &out(
                Some(0),
                "ip=2606:4700::1\n200|2001:db8::5|2606:4700::1111|1|0.1",
            ),
            "2001:db8::5".parse().unwrap(),
            false,
        );
        assert_eq!(
            v6,
            Reach::Reached {
                ip: "2606:4700::1".parse().unwrap()
            }
        );
    }

    #[test]
    fn stderr_tail_keeps_the_last_200_chars() {
        let mut o = out(Some(7), "");
        assert_eq!(o.stderr_tail(), None);
        o.stderr = format!("{}{}", "a".repeat(300), "Z\r\n");
        let tail = o.stderr_tail().unwrap();
        assert_eq!(tail.chars().count(), STDERR_TAIL);
        assert!(tail.ends_with('Z'));
    }

    #[test]
    fn arguments_and_binary() {
        let args = curl_args(
            Family::V6,
            Some("2001:db8::5".parse().unwrap()),
            4,
            "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        );
        assert_eq!(args[0], "-q", "curlrc must not be read");
        let option = |flag: &str| args.windows(2).find(|p| p[0] == flag).unwrap()[1].as_str();
        assert!(args.iter().any(|s| s == "-6"));
        assert_eq!(option("--interface"), "2001:db8::5");
        assert_eq!(option("--noproxy"), "*");
        assert_eq!(option("--max-time"), "4");
        assert!(option("--write-out").contains("%{local_ip}"));
        assert_eq!(
            args.last().unwrap(),
            "https://[2606:4700:4700::1111]/cdn-cgi/trace"
        );
        assert_eq!(process_timeout(4), Duration::from_secs(6));
        let exe = curl_path().unwrap();
        assert!(exe.is_absolute() && exe.ends_with("curl.exe"));
    }

    /// The real binary on this machine answers a local-only invocation (`--version`).
    #[tokio::test]
    async fn system_curl_runs_hidden() {
        let outcome = run_curl(
            vec!["-q".into(), "--version".into()],
            Duration::from_secs(10),
        )
        .await;
        assert!(outcome.launched);
        assert_eq!(outcome.exit, Some(0));
        assert!(outcome.stdout.starts_with("curl "));
    }
}
