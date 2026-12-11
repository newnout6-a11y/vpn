//! Opt-in site names for the domain history («обогащение»): fetches the main document of
//! `https://<registrable domain>/` and keeps its site name, title, description, canonical URL and
//! icon. Off by default; queued only by the 15 s background tick, never by a UI read.
//!
//! SSRF guard: every hop's host is resolved first and refused when any address is not public;
//! on the direct route the request is pinned to the vetted addresses, so a rebinding answer cannot
//! redirect it (F-177). Through a proxy the proxy resolves the name, only the pre-check applies.
use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use vpnte_base::types::{ProxyKind, UnixMs};
use vpnte_core::net::{Host, HostPort, Route};
use vpnte_core::store::Document;

use crate::domains::DomainRecord;

mod fetch;
mod page;
mod service;

pub use service::Enricher;

/// A site name stays fresh this long.
pub const READY_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
/// A failed lookup is retried after this long.
pub const FAILURE_TTL_MS: i64 = 24 * 3600 * 1000;
/// Cache entries kept (newest by fetch time).
pub const MAX_ENTRIES: usize = 1000;
/// Lookups running at the same time.
pub const MAX_CONCURRENT: usize = 2;
/// Domains queued or running at most; the next tick refills.
pub const MAX_PENDING: usize = 8;
/// Deadline of one lookup, redirects and name checks included.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// Background tick that queues the history's domains.
pub const TICK: Duration = Duration::from_secs(15);

/// Lookup state of one registrable domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrichStatus {
    /// Queued or running (never stored).
    Pending,
    Ready,
    Unavailable,
}

/// What is known about a site. Text is display data from the site itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainEnrichment {
    pub status: EnrichStatus,
    pub site_name: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub canonical_url: Option<String>,
    pub favicon_url: Option<String>,
    pub fetched_at: UnixMs,
}

impl DomainEnrichment {
    fn empty(status: EnrichStatus, now: UnixMs) -> Self {
        Self {
            status,
            site_name: None,
            title: None,
            description: None,
            canonical_url: None,
            favicon_url: None,
            fetched_at: now,
        }
    }

    /// Still valid at `now` (ready: 30 days, unavailable: 24 hours).
    pub fn is_fresh(&self, now: UnixMs) -> bool {
        let ttl = match self.status {
            EnrichStatus::Ready => READY_TTL_MS,
            EnrichStatus::Unavailable | EnrichStatus::Pending => FAILURE_TTL_MS,
        };
        self.fetched_at >= 0
            && now
                .checked_sub(self.fetched_at)
                .is_some_and(|age| (0..ttl).contains(&age))
    }
}

/// `cache/domain-info.json`: registrable domain → result, at most [`MAX_ENTRIES`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichmentDoc {
    #[serde(default)]
    pub entries: BTreeMap<String, DomainEnrichment>,
}

impl Document for EnrichmentDoc {
    const FILE: &'static str = "cache/domain-info.json";
    const VERSION: u32 = 1;
}

impl EnrichmentDoc {
    /// Converts the old `domain-intelligence.json` (`{entries: {key: DomainEnrichment}}`): keeps
    /// ready / unavailable entries with a valid key, URLs re-checked, newest [`MAX_ENTRIES`].
    pub fn from_legacy(old: &Value) -> Self {
        let entries = old
            .get("entries")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(key, entry)| {
                Some((key.clone(), serde_json::from_value(entry.clone()).ok()?))
            });
        Self::checked(entries)
    }

    /// Apply the same invariants on reopen as on one-time import. Normalize
    /// before limiting: otherwise aliases displace unrelated sites and an
    /// older duplicate can overwrite the freshest result.
    fn checked(entries: impl IntoIterator<Item = (String, DomainEnrichment)>) -> Self {
        let now = vpnte_base::types::now_ms();
        let mut unique = BTreeMap::<String, DomainEnrichment>::new();
        for (raw, mut e) in entries {
            if e.status == EnrichStatus::Pending || !(0..=now).contains(&e.fetched_at) {
                continue;
            }
            let Some(key) = registrable(&raw) else {
                continue;
            };
            if unique
                .get(&key)
                .is_some_and(|prev| prev.fetched_at >= e.fetched_at)
            {
                continue;
            }
            e.canonical_url = e.canonical_url.filter(|u| allowed_url_str(u));
            e.favicon_url = e.favicon_url.filter(|u| allowed_url_str(u));
            // The title may also be the fallback site name.
            e.site_name = page::clean_text(e.site_name, 180);
            e.title = page::clean_text(e.title, 180);
            e.description = page::clean_text(e.description, 360);
            unique.insert(key, e);
        }
        let mut entries: Vec<_> = unique.into_iter().collect();
        entries.sort_unstable_by(|(ka, a), (kb, b)| {
            b.fetched_at.cmp(&a.fetched_at).then_with(|| kb.cmp(ka))
        });
        entries.truncate(MAX_ENTRIES);
        Self {
            entries: entries.into_iter().collect(),
        }
    }
}

/// A host worth looking up, lowercased (IDN as punycode); `None` for paths, user info, single
/// labels, IP literals and local names.
pub fn normalize_domain(input: &str) -> Option<String> {
    // A history/cache key is a bare DNS name, not an origin. Reuse the
    // resolver's IDN normalisation instead of dropping a URL path or port.
    let Host::Name(host) = Host::parse(input).ok()? else {
        return None;
    };
    let local = [
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home",
        ".arpa",
    ]
    .iter()
    .any(|tld| host.ends_with(tld));
    (host.contains('.') && !local).then_some(host)
}

/// The registrable domain (public suffix + one label, private suffixes included) the cache is
/// keyed by: `contacts.google.com` → `google.com`.
pub fn registrable(host: &str) -> Option<String> {
    let host = normalize_domain(host)?;
    psl::domain_str(&host).map(str::to_owned)
}

/// A URL a lookup may load or keep: https on the default port, no user info, a valid host.
pub fn allowed_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.host_str().and_then(normalize_domain).is_some()
}

fn allowed_url_str(url: &str) -> bool {
    // A page head is capped at 512 KiB; a link should not make every
    // individual cache entry that large.
    url.len() <= 8192 && Url::parse(url).is_ok_and(|u| allowed_url(&u))
}

/// Route through the local proxy at `addr` (`host:port`, or `<kind>://host:port`): the scheme
/// must match `kind`; credentials, paths, queries and fragments are refused.
pub fn proxy_route(addr: &str, kind: ProxyKind) -> Option<Route> {
    let addr = addr.trim();
    let scheme = match kind {
        ProxyKind::Socks5 => "socks5",
        ProxyKind::Http => "http",
    };
    let host_port = match addr.split_once("://") {
        None => HostPort::parse(addr).ok()?,
        Some(_) => {
            let url = Url::parse(addr).ok()?;
            let clean = url.scheme() == scheme
                && url.username().is_empty()
                && url.password().is_none()
                && matches!(url.path(), "" | "/")
                && url.query().is_none()
                && url.fragment().is_none();
            if !clean {
                return None;
            }
            HostPort::new(url.host_str()?, url.port()?).ok()?
        }
    };
    Some(Route::proxy(kind, &host_port, None))
}

/// A history row with its site info, as the history page and «Последние сайты» show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    #[serde(flatten)]
    pub record: DomainRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrichment: Option<DomainEnrichment>,
}

/// What the enrichment needs from settings and the connection state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichInputs {
    /// The `domain_enrichment` setting.
    pub enabled: bool,
    /// Egress for lookups: the active local proxy in local-proxy mode ([`proxy_route`]), direct
    /// while the tunnel runs (sockets ride the TUN), else `None` (no lookups, nothing attached).
    pub route: Option<Route>,
}

#[cfg(test)]
mod tests;
