//! Mihomo `proxy-providers` of `type: http`: lists a Clash document points at instead of (or
//! besides) carrying them in `proxies`. Panels serve the servers that way, so the subscription
//! fetcher downloads each one like the subscription itself and merges what it finds.
use std::fmt;

use super::yaml::{self, Node};

/// Providers taken from one document.
pub const MAX_PROVIDERS: usize = 16;
/// Longest provider name kept (it is shown in the import report).
const MAX_NAME_CHARS: usize = 64;

/// One `type: http` provider. Its URL usually carries the same access token as the
/// subscription: `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpProvider {
    /// The provider's key in `proxy-providers` (control characters dropped).
    pub name: String,
    /// `http(s)` URL of the provider's list.
    pub url: String,
}

impl fmt::Debug for HttpProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A provider can use its token-bearing URL as its display name too.
        f.debug_struct("HttpProvider").finish_non_exhaustive()
    }
}

/// The `type: http` providers of a Clash document, in document order, without repeated URLs, at
/// most [`MAX_PROVIDERS`]. Anything else (`file`, `inline`, broken YAML) yields nothing.
pub fn http_providers(text: &str) -> Vec<HttpProvider> {
    scan_http_providers(text).providers
}

/// Bounded provider discovery. A partial list may add or update keys, never
/// establish that the previously published keys disappeared.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProviderScan {
    pub providers: Vec<HttpProvider>,
    pub incomplete: bool,
}

/// Unlike [`http_providers`], also reports an unreadable or clipped declaration.
pub fn scan_http_providers(text: &str) -> ProviderScan {
    let mut scan = ProviderScan::default();
    // Cheap guard: most bodies are not Clash documents with providers.
    if !text.contains("proxy-providers") {
        return scan;
    }
    let entries = match yaml::read_root(text, "proxy-providers") {
        Ok(Some(Node::Map(entries))) => entries,
        Ok(None) => return scan,
        Ok(Some(_)) => {
            scan.incomplete = true;
            return scan;
        }
        Err(_) => {
            // A word in a share-link remark is not a provider section.
            scan.incomplete = text.lines().any(|line| {
                line.trim_start()
                    .strip_prefix("proxy-providers")
                    .is_some_and(|tail| tail.trim_start().starts_with(':'))
            });
            return scan;
        }
    };
    for (name, node) in entries {
        if !node
            .get("type")
            .and_then(Node::as_str)
            .is_some_and(|ty| ty.trim().eq_ignore_ascii_case("http"))
        {
            continue;
        }
        let Some(found) = provider(&name, &node) else {
            scan.incomplete = true;
            continue;
        };
        if scan.providers.iter().any(|p| p.url == found.url) {
            continue;
        }
        // A duplicate, file or inline entry after the cap is not a missed request.
        if scan.providers.len() == MAX_PROVIDERS {
            scan.incomplete = true;
            break;
        }
        scan.providers.push(found);
    }
    scan
}

fn provider(name: &str, node: &Node) -> Option<HttpProvider> {
    let mut url = url::Url::parse(node.get("url")?.as_str()?.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    // Fragments never travel in an HTTP request; ignore them during deduplication too.
    url.set_fragment(None);
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| HttpProvider {
        name: name.to_owned(),
        url: url.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ru-2026 item 1: a Mihomo document whose servers live in providers (fake URLs).
    #[test]
    fn http_providers_in_document_order() {
        let doc = r#"
mixed-port: 7890
x-common: &common
  interval: 3600
  health-check: { enable: true, url: "https://www.gstatic.com/generate_204" }
proxy-providers:
  Main:
    <<: *common
    type: http
    url: "https://panel.example/sub/TOKEN?flag=clash"
    path: ./providers/main.yaml
  Local:
    type: file
    path: ./local.yaml
  Inline:
    type: inline
    payload: []
  Mirror:
    type: HTTP
    url: https://mirror.example/sub/TOKEN
  Again:
    type: http
    url: "https://panel.example/sub/TOKEN?flag=clash"
  Ftp:
    type: http
    url: ftp://files.example/list
proxies: []
"#;
        let got = http_providers(doc);
        let names: Vec<&str> = got.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Main", "Mirror"]);
        assert_eq!(got[0].url, "https://panel.example/sub/TOKEN?flag=clash");
        assert!(!format!("{got:?}").contains("TOKEN"));
        let named = HttpProvider {
            name: got[0].url.clone(),
            url: got[0].url.clone(),
        };
        assert!(!format!("{named:?}").contains("TOKEN"));
    }

    #[test]
    fn completeness_counts_only_distinct_usable_http_targets() {
        let mut body = String::from("proxy-providers:\n");
        for i in 0..MAX_PROVIDERS {
            body += &format!("  p{i}: {{type: http, url: 'https://p{i}.example/t'}}\n");
        }
        body += "  same: {type: http, url: 'https://p0.example/t#copy'}\n  disk: {type: file}\n";
        assert!(!scan_http_providers(&body).incomplete);
        body += "  other: {type: http, url: 'https://other.example/private'}\n";
        let scan = scan_http_providers(&body);
        assert!(scan.incomplete);
        assert_eq!(scan.providers.len(), MAX_PROVIDERS);
        assert!(!format!("{scan:?}").contains("private"));
        for invalid in ["  broken: {type: http, url: [bad]}\n", "  broken: [\n"] {
            assert!(scan_http_providers(&format!("proxy-providers:\n{invalid}")).incomplete);
        }
        assert!(!scan_http_providers("socks://x:1080#proxy-providers").incomplete);
    }

    #[test]
    fn nothing_without_http_providers() {
        assert!(http_providers("proxies:\n  - {name: a, type: ss}\n").is_empty());
        assert!(http_providers("proxy-providers: [1, 2]\n").is_empty());
        assert!(http_providers("proxy-providers:\n  a: {type: http, url: [x]}\n").is_empty());
        assert!(http_providers("vless://x#proxy-providers").is_empty());
        let many: String = (0..40)
            .map(|i| format!("  p{i}:\n    type: http\n    url: https://p{i}.example/s\n"))
            .collect();
        let got = http_providers(&format!("proxy-providers:\n{many}"));
        assert_eq!(got.len(), MAX_PROVIDERS);
    }
}
