//! Report and snapshot projection only. Never used to configure a proxy.
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use crate::local_proxy::SystemProxy;

// Bare WinHTTP/WinINet host:port or protocol=host:port lists. Anything
// ambiguous (such as a scheme-less username and password) stays opaque.
static ENDPOINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:(?:http|https|ftp|socks|socks5)=)?(?:[a-z0-9._-]+|\[[a-f0-9:]+\]):[0-9]{1,5}$",
    )
    .expect("static regex")
});

/// Render only endpoint information. PAC paths, query strings, fragments,
/// userinfo and opaque OS values must not enter report rows or snapshots.
pub fn strip_userinfo(raw: &str) -> String {
    const MASK: &str = "[configured]";
    let raw = raw.trim();
    if raw.chars().any(char::is_control) {
        return MASK.to_owned();
    }
    if raw.split(';').all(|item| ENDPOINT.is_match(item.trim())) {
        return raw.to_owned();
    }
    let Some((_, rest)) = raw.split_once("://") else {
        return MASK.to_owned();
    };
    // A slash inside malformed userinfo could make a username look like a host.
    if rest.contains('\\')
        || rest
            .split_once(['/', '?', '#'])
            .is_some_and(|(_, tail)| tail.contains('@'))
    {
        return MASK.to_owned();
    }
    let Ok(url) = url::Url::parse(raw) else {
        return MASK.to_owned();
    };
    if !matches!(
        url.scheme(),
        "http" | "https" | "socks" | "socks4" | "socks5" | "socks5h"
    ) {
        return MASK.to_owned();
    }
    // Non-special schemes may allow opaque hosts; never echo such text.
    if !url.host_str().is_some_and(|host| {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:[]_-".contains(&b))
    }) {
        return MASK.to_owned();
    }
    let origin = &url[url::Position::BeforeHost..url::Position::AfterPort];
    format!("{}://{origin}", url.scheme())
}

/// Do not copy the environment to snapshots. Preserve the distinction
/// between direct access, an unreadable setting and a proxy endpoint.
pub(in crate::diagnostics) fn snapshot_proxies(sp: &SystemProxy) -> (Value, Value) {
    let winhttp = match &sp.winhttp {
        Some(p) => json!(p.as_deref().map(strip_userinfo)),
        None => json!({ "error": "unreadable" }),
    };
    let wininet = match &sp.wininet {
        Some(w) => json!({
            "proxyEnable": w.proxy_enable,
            "proxyServer": w.proxy_server.as_deref().map(strip_userinfo),
            "autoConfigUrl": w.auto_config_url.as_deref().map(strip_userinfo),
            "autoDetect": w.auto_detect,
        }),
        None => json!({ "error": "unreadable" }),
    };
    (winhttp, wininet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_proxy::WinInet;

    #[test]
    fn reports_keep_proxy_origins_but_not_pac_paths_or_userinfo() {
        assert_eq!(
            strip_userinfo("socks5://name:fixture@part@127.0.0.1:1080"),
            "socks5://127.0.0.1:1080"
        );
        assert_eq!(
            strip_userinfo("https://proxy.test/pac/fixture-auto.pac?token=fixture#fixture"),
            "https://proxy.test"
        );
        assert_eq!(strip_userinfo("http://[::1]:8080"), "http://[::1]:8080");
        let list = "http=127.0.0.1:1080;https=proxy.test:1081";
        assert_eq!(strip_userinfo(list), list);
        for input in [
            "name:fixture@127.0.0.1:1080",
            "http=proxy.test:8080;https=name:fixture@other.test:8081",
            "file:///home/fixture/client.pac",
            "socks5://http=fixture:8000",
            "proxy.test:8000;\nfixture:8888",
            "http://fixture/domain:opaque@proxy.test:8000",
        ] {
            assert!(!strip_userinfo(input).contains("fixture"));
        }
    }

    #[test]
    fn snapshots_keep_proxy_flags_without_raw_configuration() {
        let sp = SystemProxy {
            winhttp: Some(Some("http://name:fixture@proxy.test:8080".into())),
            wininet: Some(WinInet {
                proxy_enable: Some(true),
                proxy_server: Some("name:fixture@127.0.0.1:1080".into()),
                auto_config_url: Some("https://pac.test/fixture?token=fixture".into()),
                auto_detect: Some(false),
            }),
            env: vec![("HTTP_PROXY".into(), "env-fixture".into())],
        };
        let (http, inet) = snapshot_proxies(&sp);
        assert_eq!(http, "http://proxy.test:8080");
        assert_eq!(inet["proxyEnable"], true);
        assert_eq!(inet["autoDetect"], false);
        assert_eq!(inet["autoConfigUrl"], "https://pac.test");
        assert!(!inet.to_string().contains("fixture"));
        let direct = SystemProxy {
            winhttp: Some(None),
            ..SystemProxy::default()
        };
        assert_eq!(
            snapshot_proxies(&direct),
            (Value::Null, json!({"error":"unreadable"}))
        );
        assert_eq!(
            snapshot_proxies(&SystemProxy::default()).0,
            json!({"error":"unreadable"})
        );
    }
}
