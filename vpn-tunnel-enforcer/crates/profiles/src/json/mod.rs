//! JSON importer: sing-box and Xray documents (outbounds, endpoints, wrappers) -> profiles.
//!
//! Traversal (profiles spec §3.4): a document's `outbounds` + `endpoints` first, then the value
//! itself as one outbound, then wrapper keys (`config`, `data`, …) down to depth 6. The first
//! place that yields profiles or skipped entries wins; arrays collect every item.
mod outbounds;
mod parts;
pub(crate) mod scan;
pub(crate) mod singbox;
mod strings;
#[cfg(test)]
mod tests;
mod values;
mod wireguard;
mod xray;
mod xray_hysteria;
mod xray_plain;
mod xray_proxy;
mod xray_stream;
#[cfg(test)]
mod xray_tests;

use serde_json::{Map, Value};

use crate::common::fields::reality_conflict;
use crate::model::{ParseReport, Profile, SkipReason, Skipped};
use outbounds::candidates;

use values::text;

/// Wrappers nested deeper than this are not searched.
const MAX_DEPTH: usize = 6;
/// Skipped-entry excerpts are cut to this many characters.
const EXCERPT_CHARS: usize = 80;

/// Keys providers wrap configs in, searched first and in this order (the old app's order).
const PREFERRED: &[&str] = &[
    "xrayFullConfig",
    "fullConfig",
    "full_config",
    "rawConfig",
    "raw_config",
    "config",
    "configs",
    "configuration",
    "outbound",
    "outbounds",
    "profile",
    "profiles",
    "server",
    "servers",
    "node",
    "nodes",
    "data",
    "result",
    "subscription",
];

/// Sections of a full sing-box / Xray config that never hold client outbounds. A server config's
/// `inbounds[]` used to become bogus profiles when the generic walk reached it first.
const NEVER_PROFILES: &[&str] = &[
    "inbounds",
    "log",
    "dns",
    "route",
    "routing",
    "experimental",
    "ntp",
    "api",
    "policy",
    "stats",
    "observatory",
    "burstObservatory",
    "fakedns",
    "metrics",
    "reverse",
    "services",
    "certificate",
];

/// Bound the standalone report too. Multi-document pastes use [`visit_json`] so the caller
/// can deduplicate before applying the common limit across JSON, Clash and link lines.
pub const MAX_PROFILES: usize = 5000;
const MAX_SKIPPED: usize = 5000;

/// Profiles found in one parsed JSON value. Unusable or clipped entries come back as `skipped`.
pub fn parse_json(value: &Value) -> ParseReport {
    let mut report = ParseReport::default();
    visit_json(value, |entry| collect(&mut report, entry));
    report
}

/// Collect a standalone report. Keep a single non-duplicate marker beyond the diagnostics
/// limit, but continue past bad rows as a usable profile may still follow them.
pub(crate) fn collect(report: &mut ParseReport, entry: Result<Profile, Skipped>) -> bool {
    let stop = match entry {
        Ok(profile) if report.profiles.len() < MAX_PROFILES => {
            report.profiles.push(profile);
            return true;
        }
        Err(skip) if report.skipped.len() < MAX_SKIPPED => {
            report.skipped.push(skip);
            return true;
        }
        other => other.is_ok(),
    };
    if report.skipped.len() <= MAX_SKIPPED {
        report.skipped.push(Skipped {
            excerpt: "{…}".to_owned(),
            reason: SkipReason::Invalid {
                scheme: "json".to_owned(),
                detail: if stop {
                    format!("more than {MAX_PROFILES} profiles: the rest were not read")
                } else {
                    format!("more than {MAX_SKIPPED} entries could not be imported")
                },
            },
        });
    }
    !stop
}

/// Visit each import result without collecting a document-sized temporary report.
/// Return `false` from the callback to stop. Returns whether the document was claimed.
pub fn visit_json(value: &Value, mut visit: impl FnMut(Result<Profile, Skipped>) -> bool) -> bool {
    let mut out = Out {
        visit: &mut visit,
        stopped: false,
        emitted: 0,
    };
    if let Some(report) = crate::amnezia::parse_document(value) {
        out.extend(report);
    } else {
        walk(value, 0, None, &mut out);
    }
    out.len() > 0
}

struct Out<'a> {
    visit: &'a mut dyn FnMut(Result<Profile, Skipped>) -> bool,
    stopped: bool,
    emitted: usize,
}

impl Out<'_> {
    fn len(&self) -> usize {
        self.emitted
    }

    fn send(&mut self, entry: Result<Profile, Skipped>) {
        if !self.stopped {
            self.emitted += 1;
            self.stopped = !(self.visit)(entry);
        }
    }

    fn push(&mut self, result: Result<Profile, SkipReason>, excerpt: impl FnOnce() -> String) {
        let result = result.and_then(|mut p| match reality_conflict(&p) {
            Some(detail) => Err(SkipReason::Invalid {
                scheme: p.kind.label().to_owned(),
                detail: detail.to_owned(),
            }),
            None => {
                crate::common::fields::diagnostic_notes(&mut p.notes);
                Ok(p)
            }
        });
        self.send(result.map_err(|reason| Skipped {
            excerpt: excerpt(),
            reason,
        }));
    }

    /// Takes over what the Clash importer reported for a Clash list inside a JSON string.
    fn extend(&mut self, report: ParseReport) {
        for entry in report
            .profiles
            .into_iter()
            .map(Ok)
            .chain(report.skipped.into_iter().map(Err))
        {
            if self.stopped {
                break;
            }
            self.send(entry);
        }
    }
}

/// Imports what `v` holds; true when anything (profile or skipped entry) came out of it.
fn walk(v: &Value, depth: usize, remarks: Option<&str>, out: &mut Out) -> bool {
    if depth > MAX_DEPTH || out.stopped {
        return false;
    }
    let before = out.len();
    match v {
        Value::String(s) => {
            strings::import(s, depth, out);
        }
        Value::Array(items) => {
            candidates(items.iter(), remarks, None, Some(depth + 1), out);
        }
        Value::Object(o) => {
            object(o, v, depth, remarks, out);
        }
        _ => {}
    }
    out.len() > before
}

fn object(
    o: &Map<String, Value>,
    v: &Value,
    depth: usize,
    inherited: Option<&str>,
    out: &mut Out,
) -> bool {
    if outbounds::ignored(o) {
        return false;
    }
    let remarks = text(o, &["remarks", "ps", "name"]).or(inherited);
    let lists = ["outbounds", "endpoints"]
        .into_iter()
        .filter_map(|k| o.get(k)?.as_array())
        .flatten();
    if lists.clone().next().is_some() && candidates(lists, remarks, Some(v), Some(depth + 2), out) {
        return true;
    }
    if candidates(std::iter::once(v), remarks, None, None, out) {
        return true;
    }
    for key in PREFERRED {
        if let Some(child) = o.get(*key)
            && walk(child, depth + 1, remarks, out)
        {
            return true;
        }
    }
    o.iter()
        .filter(|(k, _)| !PREFERRED.contains(&k.as_str()) && !NEVER_PROFILES.contains(&k.as_str()))
        .filter(|(_, child)| matches!(child, Value::Object(_) | Value::Array(_) | Value::String(_)))
        .any(|(_, child)| walk(child, depth + 1, remarks, out))
}
