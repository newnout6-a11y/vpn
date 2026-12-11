//! An old quarantine or notice is a reason to check live state, not permanent
//! evidence that this installation owns the system proxy. Never write a value
//! inferred from an archive, or print an endpoint, URL, or archive contents.
use std::io;
use std::path::Path;

use vpnte_automation::tweaks::sysproxy::BYPASS;
use vpnte_core::net::{HostPort, is_loopback};
use vpnte_winnet::sysproxy::ProxyConfig;

/// Only consider the shapes of files this application's stores create. Do not
/// open the archived documents or build an unbounded directory listing.
fn historical(root: &Path) -> io::Result<Option<String>> {
    let mut notice = None;
    for entry in std::fs::read_dir(root)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let lower = name.to_ascii_lowercase();
        if let Some(stamp) = lower
            .strip_prefix("tweaks.corrupt-")
            .and_then(|s| s.strip_suffix(".json"))
            && !stamp.is_empty()
            && stamp.len() <= 20
            && stamp.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(Some(name.to_string()));
        }
        if lower == "tweaks.json.notice" {
            notice = Some(name.to_string());
        }
    }
    Ok(notice)
}

/// A match warrants inspection only, never automatic replacement. A disabled
/// setting, an unrelated corporate proxy or a PAC file is not a match.
fn looks_like_session(value: &ProxyConfig) -> bool {
    value.use_proxy
        && !value.use_pac
        && !value.auto_detect
        && value.pac_url.is_empty()
        && value
            .bypass
            .strip_prefix(BYPASS)
            .is_some_and(|s| s.is_empty() || s.starts_with(';'))
        && HostPort::parse(&value.server)
            .is_ok_and(|addr| addr.host().ip().is_some_and(is_loopback))
}

/// When the current verified journal holds the proxy, normal exact-value
/// rollback owns the decision. Otherwise a lost journal and a matching live
/// proxy require review. Once it is gone, no archive deletion is needed.
pub(super) fn check(
    root: &Path,
    has_proxy: bool,
    read_proxy: impl FnOnce() -> io::Result<ProxyConfig>,
) -> Result<Option<String>, String> {
    let Some(name) = historical(root).map_err(|e| {
        format!(
            "cannot inspect previous journal notices ({:?}); check data folder access and retry",
            e.kind()
        )
    })?
    else {
        return Ok(None);
    };
    if !has_proxy {
        let current = read_proxy().map_err(|e| format!(
            "previous journal issue ({name}); cannot check the current system proxy ({:?}); retry when readable", e.kind()
        ))?;
        if looks_like_session(&current) {
            return Err(format!(
                "previous journal issue ({name}); a local proxy still resembles a VPN session. Check Windows Proxy settings, turn off a stale VPN proxy or restore the original settings, then retry. Keep the archive"
            ));
        }
    }
    Ok(Some(format!(
        "previous journal issue ({name}); historical file retained, not used as rollback data"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpnte_automation::tweaks::sysproxy::{Bypass, applied_with};

    #[test]
    fn old_archives_are_neither_live_state_nor_permission_to_overwrite_a_proxy() {
        let root = std::env::temp_dir().join(format!("vpnte-custody-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let archived = root.join("tweaks.corrupt-1234.json");
        assert_eq!(check(&root, false, || panic!("no marker")).unwrap(), None);
        std::fs::write(root.join("tweaks.json.notice"), "untrusted").unwrap();
        let warning = check(&root, false, || Ok(ProxyConfig::default()))
            .unwrap()
            .unwrap();
        assert!(warning.contains("tweaks.json.notice"));
        std::fs::write(&archived, "untrusted historical bytes").unwrap();
        let applied = applied_with(
            &HostPort::parse("127.0.0.1:21457").unwrap(),
            &Bypass {
                proxy_override: vec!["local.example".into()],
                ..Bypass::default()
            },
        );
        let message = check(&root, false, || Ok(applied.clone())).unwrap_err();
        assert!(message.contains("tweaks.corrupt-1234.json") && message.contains("retry"));
        assert!(!message.contains("21457") && !message.contains("untrusted"));
        let issue =
            check(&root, false, || Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert!(issue.contains("tweaks.corrupt-1234.json") && issue.contains("cannot check"));
        for value in [
            ProxyConfig {
                use_proxy: false,
                ..applied.clone()
            },
            ProxyConfig {
                server: "proxy.example:3128".into(),
                ..applied.clone()
            },
            ProxyConfig {
                bypass: format!("{BYPASS}tail"),
                ..applied.clone()
            },
            ProxyConfig {
                use_pac: true,
                ..applied
            },
        ] {
            assert!(check(&root, false, || Ok(value)).unwrap().is_some());
        }
        assert!(
            check(&root, true, || panic!("already proven"))
                .unwrap()
                .is_some()
        );
        assert_eq!(
            std::fs::read_to_string(&archived).unwrap(),
            "untrusted historical bytes"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
