//! Run actual HTTP GETs as an ordinary Windows process (not the WFP-exempt client).
//! Each target describes its success condition. No verdict follows from a host name,
//! a TCP handshake, a redirect to a portal, or an arbitrary HTTP error page.
use std::time::Duration;

use vpnte_base::Msg;
use vpnte_base::types::Verdict;

use super::{Category, CheckItem};
use crate::curl::{self, CurlOutcome};
use crate::ip_echo::public_echo;
use crate::leak::check::Capture;

#[derive(Clone, Copy)]
pub(super) enum Expect {
    PublicV4,
    Trace,
    NoContent,
    Text(&'static str),
}

#[derive(Clone, Copy)]
pub(super) struct Endpoint<'a> {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'a str,
    pub expect: Expect,
}

// The Store's bare API root is not a connectivity endpoint (HTTP 404 even on
// a healthy machine). Microsoft publishes an actual Internet connectivity test.
pub(super) const ENDPOINTS: [Endpoint<'static>; 4] = [
    Endpoint {
        id: "endpoint-ipv4",
        label: "probes.diag.endpoint.ipv4",
        url: "https://api.ipify.org",
        expect: Expect::PublicV4,
    },
    Endpoint {
        id: "endpoint-cloudflare",
        label: "probes.diag.endpoint.cloudflare",
        url: "https://www.cloudflare.com/cdn-cgi/trace",
        expect: Expect::Trace,
    },
    Endpoint {
        id: "endpoint-google",
        label: "probes.diag.endpoint.google",
        url: "https://www.google.com/generate_204",
        expect: Expect::NoContent,
    },
    Endpoint {
        id: "endpoint-msft",
        label: "probes.diag.endpoint.msft",
        url: "http://www.msftconnecttest.com/connecttest.txt",
        expect: Expect::Text("Microsoft Connect Test"),
    },
];

impl Expect {
    fn accepts(self, status: u16, body: &str) -> bool {
        match self {
            Self::NoContent => status == 204 && body.is_empty(),
            _ if status != 200 => false,
            Self::Text(expected) => body.trim() == expected,
            Self::PublicV4 => public_echo(body).is_some_and(|ip| ip.is_ipv4()),
            Self::Trace => {
                body.lines().any(|line| line.starts_with("ip=")) && public_echo(body).is_some()
            }
        }
    }
}

impl Endpoint<'_> {
    pub(super) fn item(self, out: &CurlOutcome) -> CheckItem {
        let mut rows = vec![format!("url={}", self.url)];
        let response = out.response();
        if let Some(r) = &response {
            rows.push(format!("HTTP {} · {:.3}s", r.status, r.seconds));
        }
        let (verdict, value) = match (out.launched, out.exit, response) {
            (false, _, _) => (Verdict::NotChecked, Msg::new("probes.diag.endpoint.notRun")),
            (_, None, _) => (
                Verdict::NotChecked,
                Msg::new("probes.diag.endpoint.incomplete"),
            ),
            (_, _, Some(r)) if matches!(r.status, 401 | 403) => (
                Verdict::NotChecked,
                Msg::new("probes.diag.endpoint.auth").arg("code", r.status),
            ),
            (_, Some(0), Some(r))
                if r.connects == 1
                    && r.local.is_some()
                    && r.remote.is_some()
                    && self.expect.accepts(r.status, r.body) =>
            {
                (
                    Verdict::Ok,
                    Msg::new("probes.diag.endpoint.http")
                        .arg("code", r.status)
                        .arg("ip", r.remote.map(|a| a.to_string()).unwrap_or_default()),
                )
            }
            (_, _, Some(r)) if r.status > 0 => (
                Verdict::Warn,
                Msg::new("probes.diag.endpoint.unexpected").arg("code", r.status),
            ),
            (_, Some(0), _) => (
                Verdict::NotChecked,
                Msg::new("probes.diag.endpoint.incomplete"),
            ),
            (_, Some(code), _) => {
                rows.push(format!("curl exit={code}"));
                (Verdict::Fail, Msg::new("probes.diag.endpoint.noConnection"))
            }
        };
        CheckItem::new(
            self.id,
            Category::Internet,
            self.label,
            Some(verdict),
            value,
        )
        .details(rows, 4)
    }

    pub(super) async fn check(self, capture: Capture) -> CheckItem {
        match capture {
            Capture::Idle | Capture::Tun => {
                let mut args = curl::request(12);
                args.push(self.url.into());
                self.item(&curl::run_curl(args, Duration::from_secs(15)).await)
            }
            Capture::Proxy(Some(port)) if port != 0 => {
                let out = curl::via_proxy(self.url, port, 12).await;
                self.item(&out)
                    .note(Msg::new("probes.diag.endpoint.proxy").arg("port", port))
            }
            // A GET from an excluded process proves nothing about a listed
            // program. An unknown capture must not silently become direct.
            _ => CheckItem::new(
                self.id,
                Category::Internet,
                self.label,
                Some(Verdict::NotChecked),
                Msg::new("probes.diag.endpoint.unknownPath"),
            ),
        }
    }
}

pub(super) async fn endpoint_items(capture: Capture) -> Vec<CheckItem> {
    futures_util::future::join_all(ENDPOINTS.map(|target| target.check(capture))).await
}
