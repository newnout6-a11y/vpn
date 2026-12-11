//! Electron's receipts contain only the values *before* apply. They are not
//! authority to rewind a proxy the user or a different app has since configured.
use std::path::Path;

use serde_json::Value;
use vpnte_base::Msg;
use vpnte_core::legacy::LegacyDir;
use vpnte_core::net::HostPort;

use super::{Backend, Feature, LegacySources, Record, Target, Val, read_text, record};
use crate::tweaks::git;
use crate::tweaks::journal::{EnvVar, GitKey, LegacyKey};

pub(super) const OLD_NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Only the schemas written by autoconfig/{env,git}.ts. Reject future
/// receipts rather than silently treating unfamiliar fields as "unset".
fn receipt(path: &Path) -> Option<Value> {
    let text = read_text(path)?;
    let value: Value = serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok()?;
    (value.is_object()
        && value
            .get("schemaVersion")
            .is_none_or(|v| v.as_u64() == Some(0)))
    .then_some(value)
}

enum Source {
    /// An exact address and protocol recorded in the old settings.
    Override(String),
    /// No override: the old detector usually selected a local proxy.
    Detected,
    /// Unavailable, sealed or malformed; never open keys to infer ownership.
    Unknown,
}

impl Source {
    fn read(legacy: Option<&LegacyDir>) -> Self {
        let doc = match legacy.map(|dir| dir.read("settings")) {
            Some(Ok(Some(doc))) => doc,
            None | Some(Ok(None)) => return Self::Detected,
            Some(Err(_)) => return Self::Unknown,
        };
        let settings = doc.raw().get("settings").unwrap_or(doc.raw());
        let addr = match settings.get("proxyOverride") {
            None if settings.is_object() => return Self::Detected,
            Some(Value::String(s)) if s.trim().is_empty() => return Self::Detected,
            Some(Value::String(s)) if HostPort::parse(s).is_ok() => s.trim(),
            _ => return Self::Unknown,
        };
        let scheme = match settings.get("proxyType") {
            Some(Value::String(kind)) if kind == "http" => "http",
            Some(Value::String(kind)) if kind == "socks5" => "socks5h",
            None => "socks5h",
            _ => return Self::Unknown,
        };
        Self::Override(format!("{scheme}://{addr}"))
    }

    /// The detector writes the same local URL to three variables, then a
    /// fixed bypass list. A lone local URL or proxy-shaped value is not proof.
    fn endpoint<'a>(&'a self, env: &'a [Option<Val>; 4]) -> Option<&'a str> {
        match self {
            Self::Unknown => None,
            Self::Override(url) => Some(url),
            Self::Detected => {
                let bypass = matches!(&env[3], Some(Val::Sz(text)) if text == OLD_NO_PROXY);
                let urls = env[..3].iter().filter_map(|v| match v {
                    Some(Val::Sz(text)) => Some(text.as_str()),
                    _ => None,
                });
                urls.clone().find(|url| {
                    let count = urls.clone().filter(|other| other == url).count();
                    (count == 3 || (count == 2 && bypass)) && is_local_url(url)
                })
            }
        }
    }
}

fn is_local_url(url: &str) -> bool {
    let Some(address) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("socks5h://"))
    else {
        return false;
    };
    HostPort::parse(address).is_ok_and(|hp| {
        hp.to_string() == address && hp.host().ip().is_some_and(|ip| ip.is_loopback())
    })
}

fn env_field(var: EnvVar) -> &'static str {
    match var {
        EnvVar::HttpProxy => "httpProxy",
        EnvVar::HttpsProxy => "httpsProxy",
        EnvVar::AllProxy => "allProxy",
        EnvVar::NoProxy => "noProxy",
    }
}

fn env_baseline(receipt: &Value, var: EnvVar) -> Option<Val> {
    match receipt.get(env_field(var))? {
        Value::Null => Some(Val::Absent),
        Value::String(s) if s.contains('\0') => None,
        Value::String(s) if s.contains('%') => Some(Val::ExpandSz(s.clone())),
        Value::String(s) => Some(Val::Sz(s.clone())),
        _ => None,
    }
}

fn git_field(key: GitKey) -> &'static str {
    match key {
        GitKey::HttpProxy => "httpProxy",
        GitKey::HttpsProxy => "httpsProxy",
    }
}

fn git_baseline(receipt: &Value, key: GitKey) -> Option<Val> {
    match receipt.get(git_field(key))? {
        Value::Null => Some(Val::Absent),
        Value::String(s) if git::reversible(s) => Some(Val::Text(s.clone())),
        _ => None,
    }
}

fn proxy_shaped(value: &str) -> bool {
    value.starts_with("socks5h://") || value.starts_with("http://")
}

pub(super) fn collect(
    dir: &Path,
    backend: &dyn Backend,
    legacy: Option<&LegacyDir>,
) -> (Vec<Record>, Vec<LegacyKey>) {
    let env_path = dir.join("env-proxy-backup.json");
    let git_path = dir.join("git-proxy-backup.json");
    let check_env = !missing(&env_path) || !missing(&dir.join("env-proxy-backup.json.pending"));
    let check_git = !missing(&git_path);
    if !check_env && !check_git {
        return (Vec::new(), Vec::new());
    }
    let env = receipt(&env_path);
    let git = receipt(&git_path);
    let values = EnvVar::ALL.map(|var| {
        if check_env {
            backend.read(&Target::Env { var }).ok()
        } else {
            None
        }
    });
    let source = if env.is_some() || git.is_some() {
        Source::read(legacy)
    } else {
        Source::Unknown
    };
    // Without a receipt the old pending marker can warn, not corroborate Git.
    let url = source.endpoint(&values).filter(|_| {
        matches!(source, Source::Override(_))
            || env.as_ref().is_some_and(|doc| {
                EnvVar::ALL[..3]
                    .iter()
                    .any(|&var| env_baseline(doc, var).is_some())
            })
    });
    let matches_env = values[..3]
        .iter()
        .any(|v| matches!(v, Some(Val::Sz(text)) if Some(text.as_str()) == url));
    let mut records = Vec::new();
    let mut ambiguous = Vec::new();
    if check_env {
        for (var, value) in EnvVar::ALL.into_iter().zip(&values) {
            if env
                .as_ref()
                .is_some_and(|receipt| receipt.get(env_field(var)).is_none())
            {
                continue;
            }
            let Some(applied) = value else {
                ambiguous.push(LegacyKey::Env(var));
                continue;
            };
            let (Val::Sz(text) | Val::ExpandSz(text)) = applied else {
                continue;
            };
            let baseline = env.as_ref().and_then(|doc| env_baseline(doc, var));
            if baseline.as_ref() == Some(applied) {
                continue;
            }
            let ours = if var == EnvVar::NoProxy {
                if text != OLD_NO_PROXY {
                    continue;
                }
                matches_env
            } else {
                if !proxy_shaped(text) {
                    continue;
                }
                Some(text.as_str()) == url
            };
            if let Some(baseline) = baseline
                && ours
                && matches!(applied, Val::Sz(_))
            {
                records.push(record(
                    Feature::SoftEnv,
                    Target::Env { var },
                    baseline,
                    applied.clone(),
                    false,
                ));
            } else {
                ambiguous.push(LegacyKey::Env(var));
            }
        }
    }
    if check_git {
        for key in GitKey::ALL {
            if git
                .as_ref()
                .is_some_and(|receipt| receipt.get(git_field(key)).is_none())
            {
                continue;
            }
            let target = Target::Git { key };
            let Ok(applied) = backend.read(&target) else {
                ambiguous.push(LegacyKey::Git(key));
                continue;
            };
            let Val::Text(text) = &applied else {
                continue;
            };
            let baseline = git.as_ref().and_then(|doc| git_baseline(doc, key));
            if baseline.as_ref() == Some(&applied) || !proxy_shaped(text) {
                continue;
            }
            if let Some(baseline) = baseline
                && Some(text.as_str()) == url
            {
                records.push(record(Feature::DevGit, target, baseline, applied, false));
            } else {
                ambiguous.push(LegacyKey::Git(key));
            }
        }
    }
    (records, ambiguous)
}

pub(super) fn notice(src: &LegacySources, keys: &[LegacyKey]) -> Option<Msg> {
    if keys.is_empty() {
        return None;
    }
    let marker_only = src.receipts_dir.as_deref().is_some_and(|dir| {
        dir.join("env-proxy-backup.json.pending").is_file()
            && !dir.join("env-proxy-backup.json").is_file()
            && !dir.join("git-proxy-backup.json").is_file()
    });
    let key = if marker_only {
        "automation.tweaks.legacyLeftovers"
    } else {
        "automation.tweaks.legacyUnverified"
    };
    let names = keys.iter().map(|k| k.name()).collect::<Vec<_>>().join(", ");
    Some(Msg::new(key).arg("names", names))
}

fn missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Rechecking an ambiguous setting is not another import. Never grant a new
/// owner just because today's proxy happens to match a historical address.
pub(super) fn remaining(
    keys: &[LegacyKey],
    backend: &dyn Backend,
    src: &LegacySources,
) -> Vec<LegacyKey> {
    if keys.is_empty() {
        return Vec::new();
    }
    let Some(dir) = src.receipts_dir.as_deref() else {
        return keys.to_vec();
    };
    let env = dir.join("env-proxy-backup.json");
    let git = dir.join("git-proxy-backup.json");
    let env_receipt = receipt(&env);
    let git_receipt = receipt(&git);
    let mut pending = Vec::new();
    for var in EnvVar::ALL {
        let key = LegacyKey::Env(var);
        if !keys.contains(&key)
            || (missing(&env) && missing(&dir.join("env-proxy-backup.json.pending")))
        {
            continue;
        }
        let baseline = env_receipt.as_ref().and_then(|v| env_baseline(v, var));
        match backend.read(&Target::Env { var }) {
            Ok(Val::Absent) => {}
            Ok(current) if baseline.as_ref() == Some(&current) => {}
            Ok(Val::Sz(s) | Val::ExpandSz(s))
                if (var == EnvVar::NoProxy && s != OLD_NO_PROXY)
                    || (var != EnvVar::NoProxy && !proxy_shaped(&s)) => {}
            _ => pending.push(key),
        }
    }
    for k in GitKey::ALL {
        let key = LegacyKey::Git(k);
        if !keys.contains(&key) || missing(&git) {
            continue;
        }
        let baseline = git_receipt.as_ref().and_then(|v| git_baseline(v, k));
        match backend.read(&Target::Git { key: k }) {
            Ok(Val::Absent) => {}
            Ok(current) if baseline.as_ref() == Some(&current) => {}
            Ok(Val::Text(s)) if !proxy_shaped(&s) => {}
            _ => pending.push(key),
        }
    }
    pending
}
