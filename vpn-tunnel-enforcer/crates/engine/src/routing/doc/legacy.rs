//! One-time import from the Electron stores (`domain-routing.json`, `dns-profiles.json`,
//! `split-tunnel.json`; each argument is the whole store object). Every entry goes through the
//! same validation as the UI; what does not parse is dropped and counted in the warnings.
use std::collections::HashSet;

use serde_json::Value;
use uuid::Uuid;
use vpnte_base::Msg;

use super::{RulesDoc, profile_name};
use crate::routing::dns::{BUILTIN_PREFIX, DnsAddr, DnsProfile, find_profile};
use crate::routing::domain::{DomainAction, DomainPattern, DomainRule, MAX_RULES};
use crate::routing::process::{AppPath, AppRule, ProcessName, SplitApp, SplitTarget};

impl RulesDoc {
    /// Builds the document from the old stores; returns it with the import warnings.
    pub fn from_legacy(
        domain: Option<&Value>,
        dns: Option<&Value>,
        split: Option<&Value>,
    ) -> (RulesDoc, Vec<Msg>) {
        let mut doc = RulesDoc::default();
        let mut warnings = Vec::new();
        let mut report = |key: &'static str, n: usize| {
            if n > 0 {
                warnings.push(Msg::new(key).arg("count", n));
            }
        };
        // The app also uses warning counts to decide whether it can discard
        // the original stores. A missing optional field is not a lost value,
        // but a present malformed collection or unconverted setting is.
        let mut partial = [
            (domain, "domainRules"),
            (dns, "customProfiles"),
            (split, "splitTunnelApps"),
            (split, "splitTunnelRemovedPaths"),
        ]
        .into_iter()
        .filter(|(store, key)| {
            store
                .and_then(|s| s.get(*key))
                .is_some_and(|v| !v.is_null() && !v.is_array())
        })
        .count();
        partial += [domain, dns, split]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_object())
            .count();
        report(
            "engine.routing.legacy.domainDropped",
            doc.legacy_domain(domain),
        );
        report(
            "engine.routing.legacy.dnsDropped",
            doc.legacy_dns(dns, &mut partial),
        );
        let (dropped, disabled) = doc.legacy_split(split, &mut partial);
        report("engine.routing.legacy.splitDropped", dropped);
        report("engine.routing.legacy.partial", partial);
        report("engine.routing.legacy.disabledSplit", disabled);
        (doc, warnings)
    }

    /// `domainRules[]` sorted by `priority` (stable); dotless patterns become `~keyword`.
    fn legacy_domain(&mut self, store: Option<&Value>) -> usize {
        let mut rows: Vec<&Value> = list(store, "domainRules").collect();
        // Stored uncoerced by the old app: the string "5" sorted as 5 there.
        let priority = |r: &Value| {
            match r.get("priority") {
                Some(Value::String(s)) => s.trim().parse().ok(),
                v => v.and_then(Value::as_f64),
            }
            .unwrap_or(f64::MAX)
        };
        rows.sort_by(|a, b| priority(a).total_cmp(&priority(b)));
        let mut dropped = 0;
        let (mut patterns, mut ids) = (HashSet::new(), HashSet::new());
        for r in rows {
            let pattern = r
                .get("pattern")
                .and_then(Value::as_str)
                .map(DomainPattern::parse_legacy);
            let action = r
                .get("action")
                .cloned()
                .map(serde_json::from_value::<DomainAction>);
            let (Some(Ok(pattern)), Some(Ok(action))) = (pattern, action) else {
                dropped += 1;
                continue;
            };
            if self.domain_rules.len() >= MAX_RULES || !patterns.insert(pattern.clone()) {
                dropped += 1;
                continue;
            }
            let id = legacy_id(r)
                .filter(|id| ids.insert(*id))
                .unwrap_or_else(Uuid::new_v4);
            self.domain_rules.push(DomainRule {
                id,
                pattern,
                action,
            });
        }
        dropped
    }

    /// `customProfiles[]` + `activeProfileId` (kept only if it resolves; else automatic).
    fn legacy_dns(&mut self, store: Option<&Value>, partial: &mut usize) -> usize {
        let mut dropped = 0;
        let mut ids = HashSet::new();
        for p in list(store, "customProfiles") {
            let text = |k: &str| {
                p.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or_default()
            };
            let id = text("id");
            let name = profile_name(text("name"));
            let primary = text("primary").parse::<DnsAddr>();
            match (name, primary) {
                (Ok(name), Ok(primary))
                    if !id.is_empty()
                        && id.len() <= 200
                        && !id.starts_with(BUILTIN_PREFIX)
                        && ids.insert(id) =>
                {
                    let secondary = text("secondary").parse().ok();
                    if secondary.is_none() && p.get("secondary").is_some_and(has_value) {
                        *partial += 1;
                    }
                    self.dns.custom.push(DnsProfile {
                        id: id.to_owned(),
                        name,
                        primary,
                        secondary,
                    });
                }
                _ => dropped += 1,
            }
        }
        let active = store.and_then(|s| s.get("activeProfileId"));
        self.dns.active_id = active
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| find_profile(&self.dns.custom, id).is_some())
            .map(str::to_owned);
        if self.dns.active_id.is_none() && active.is_some_and(has_value) {
            *partial += 1;
        }
        dropped
    }

    /// `splitTunnelApps[]` (`kind` absent = app, `path` = target) + `splitTunnelRemovedPaths`.
    fn legacy_split(&mut self, store: Option<&Value>, partial: &mut usize) -> (usize, usize) {
        let (mut dropped, mut disabled) = (0, 0);
        let mut targets = HashSet::new();
        let mut ids = HashSet::new();
        // Both getDirectProcessTargets and getVpnProcessNames in Electron
        // return empty when disabled. Rust has per-entry controls instead.
        let enabled = match store.and_then(|s| s.get("splitTunnelEnabled")) {
            None | Some(Value::Null) => true,
            Some(Value::Bool(v)) => *v,
            Some(_) => {
                *partial += 1;
                false
            }
        };
        for a in list(store, "splitTunnelApps") {
            let path = a.get("path").and_then(Value::as_str).unwrap_or_default();
            let target = match a.get("kind").and_then(Value::as_str) {
                Some("process") => ProcessName::parse(path).map(SplitTarget::Command),
                _ => AppPath::parse(path).map(SplitTarget::App),
            };
            let Ok(target) = target else {
                dropped += 1;
                continue;
            };
            let key = match &target {
                SplitTarget::App(p) => (false, p.as_str().to_lowercase()),
                SplitTarget::Command(n) => (true, n.as_str().to_lowercase()),
            };
            if !targets.insert(key) {
                dropped += 1;
                continue;
            }
            let mut rule = match a.get("rule") {
                None | Some(Value::Null) => AppRule::None,
                Some(v) => serde_json::from_value(v.clone()).unwrap_or_else(|_| {
                    *partial += 1;
                    AppRule::None
                }),
            };
            if !enabled && rule != AppRule::None {
                rule = AppRule::None;
                disabled += 1;
            }
            // App names get the display-name hygiene the old app applied on every read.
            let raw = a
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let name = match &target {
                SplitTarget::App(p) => crate::apps::sanitize_name(raw, p.as_str()),
                SplitTarget::Command(n) if raw.is_empty() => n.to_string(),
                SplitTarget::Command(_) => raw.to_owned(),
            };
            let id = legacy_id(a).filter(|id| ids.insert(*id));
            self.split_tunnel.apps.push(SplitApp {
                id: id.unwrap_or_else(Uuid::new_v4),
                name,
                target,
                rule,
            });
        }
        for path in list(store, "splitTunnelRemovedPaths") {
            if let Some(s) = path.as_str() {
                let folded = AppPath::parse(s)
                    .map(|path| path.as_str().to_lowercase())
                    .unwrap_or_else(|_| s.to_lowercase());
                self.split_tunnel.removed_paths.insert(folded);
            } else {
                *partial += 1;
            }
        }
        (dropped, disabled)
    }
}

fn has_value(value: &Value) -> bool {
    !value.is_null() && !value.as_str().is_some_and(|s| s.trim().is_empty())
}

fn list<'a>(store: Option<&'a Value>, key: &str) -> impl Iterator<Item = &'a Value> {
    store
        .and_then(|s| s.get(key))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn legacy_id(entry: &Value) -> Option<Uuid> {
    entry
        .get("id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
}
