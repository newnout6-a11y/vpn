//! One-time adoption of what the old app's browser hardening and location privacy left applied
//! (spec §2.15, §6.8 "Legacy import"). Its manifests and `.reg` exports are only read: never
//! imported, executed, restored whole, moved or deleted (spec B1/L1). Exactly the values this
//! package owns are parsed out of the exact key section of an export, and a record is adopted
//! only while the value still holds what the old app wrote, so the normal rollback puts the old
//! baseline back.
use std::collections::HashMap;
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vpnte_base::Msg;
use vpnte_core::store::{Document, Store};

mod evidence;
pub use evidence::can_retire_browser;
use evidence::{BrowserProof, small_file};

use super::admissible;
use super::browser::{WEBRTC_POLICY, canonical_key};
use super::location;
use super::system::System;
use crate::tweaks::env_dir;
use crate::tweaks::journal::{Feature, Journal, Record, RegHive, Target, Val};

/// Manifests and exports are a few KB (the HKCU location export with its per-app subkeys about
/// 40 KB); anything far larger is not one of them.
const MAX_FILE: u64 = 1 << 20;

/// `hardening.json` in the data dir: the old artefacts were looked at once. Its own marker,
/// because the tweak journal's flag belongs to the Soft-mode import.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardeningDoc {
    #[serde(default)]
    pub legacy_imported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser_proof: Option<BrowserProof>,
}

impl Document for HardeningDoc {
    const FILE: &'static str = "hardening.json";
    const VERSION: u32 = 1;
    const MAX_BYTES: Option<u64> = Some(MAX_FILE);
}

/// Where the old app kept its manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacySources {
    /// `<old data dir>\browser-hardening\latest-browser-hardening.json`.
    pub browser_manifest: Option<PathBuf>,
    /// `%ProgramData%\VPN-Tunnel-Enforcer\privacy-backups\latest-location-backup.json`. The older
    /// copy under the old data dir is stale and ignored (the old code never read it either).
    pub location_manifest: Option<PathBuf>,
}

impl LegacySources {
    /// The real places; `legacy_dir` is the old Electron data dir (`DataDirs::legacy_electron`).
    pub fn new(legacy_dir: &Path) -> Self {
        let program_data =
            env_dir("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self {
            browser_manifest: Some(evidence::manifest_path(legacy_dir)),
            location_manifest: Some(
                program_data
                    .join("VPN-Tunnel-Enforcer")
                    .join("privacy-backups")
                    .join("latest-location-backup.json"),
            ),
        }
    }
}

/// Outcome of the import.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyReport {
    /// Journal records taken over.
    pub adopted: usize,
    /// For the user: old changes this import cannot put back by itself.
    pub notices: Vec<Msg>,
    /// A journal/marker failure: do not publish an outer completion marker.
    pub retry: bool,
}

/// One value line of an export, as far as we care.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RegLine {
    Sz(String),
    Dword(u32),
    Other,
}

/// Text of a `.reg` export (`reg export` writes UTF-16LE with a BOM; UTF-8 is accepted too) with
/// the version 5 header, else `None`.
fn reg_text(bytes: &[u8]) -> Option<String> {
    let text = match bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some(utf16) => {
            let (pairs, extra) = utf16.as_chunks::<2>();
            if !extra.is_empty() {
                return None;
            }
            let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
            String::from_utf16(&units).ok()?
        }
        None => std::str::from_utf8(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes))
            .ok()?
            .to_owned(),
    };
    if text.contains('\0') || text.lines().next()?.trim() != "Windows Registry Editor Version 5.00"
    {
        return None;
    }
    Some(text)
}

/// The values of exactly the section `[section]` (ASCII case-insensitive), names lower-cased;
/// `None` when the section is missing. A subkey (`…\location\<app>`, with its own `"Value"`) is
/// another section, which is why the old exports are this large (LP:242-250).
fn section_values(text: &str, section: &str) -> Option<HashMap<String, RegLine>> {
    // A cut-off last line can hide a value. Never turn it into absence.
    if !text.ends_with('\n') {
        return None;
    }
    let mut inside = false;
    let mut found = false;
    let mut continued = false;
    let mut values = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if inside && continued {
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, b',' | b'\\'))
            {
                return None;
            }
            continued = trimmed.ends_with('\\');
        } else if let Some(header) = trimmed.strip_prefix('[') {
            let name = header.strip_suffix(']')?;
            inside = name.eq_ignore_ascii_case(section);
            if inside && found {
                return None;
            }
            found |= inside;
        } else if inside && trimmed.starts_with('"') {
            let (name, value) = value_line(trimmed)?;
            continued = trimmed.ends_with('\\');
            if values.insert(name.to_ascii_lowercase(), value).is_some() {
                return None;
            }
        } else if inside && trimmed.starts_with("@=") {
            continued = trimmed.ends_with('\\');
        } else if inside && !trimmed.is_empty() && !trimmed.starts_with(';') {
            return None;
        }
    }
    (found && !continued).then_some(values)
}

/// `"name"="text"` / `"name"=dword:0000001` / `"name"=<other type>`; anything else is `None`.
fn value_line(line: &str) -> Option<(String, RegLine)> {
    let (name, rest) = quoted(line.strip_prefix('"')?)?;
    let rest = rest.strip_prefix('=')?;
    let value = if let Some(body) = rest.strip_prefix('"') {
        match quoted(body) {
            Some((text, tail)) if tail.trim().is_empty() => RegLine::Sz(text),
            _ => RegLine::Other,
        }
    } else if let Some(hex) = rest.strip_prefix("dword:") {
        u32::from_str_radix(hex.trim(), 16).map_or(RegLine::Other, RegLine::Dword)
    } else {
        RegLine::Other
    };
    Some((name, value))
}

/// A quoted `reg export` string after its opening quote (`\\` and `\"` are escapes): the text and
/// what follows the closing quote.
fn quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => match chars.next()?.1 {
                c @ ('\\' | '"') => out.push(c),
                _ => return None,
            },
            '"' => return Some((out, &s[i + 1..])),
            c => out.push(c),
        }
    }
    None
}

fn root_name(hive: RegHive) -> &'static str {
    match hive {
        RegHive::Hklm => "HKEY_LOCAL_MACHINE",
        RegHive::Hkcu => "HKEY_CURRENT_USER",
    }
}

/// `HKLM\…` / `HKCU\…` (or the long root names) of an old manifest.
fn split_hive(full: &str) -> Option<(RegHive, &str)> {
    let (root, key) = full.split_once('\\')?;
    let hive = [RegHive::Hklm, RegHive::Hkcu].into_iter().find(|h| {
        root.eq_ignore_ascii_case(root_name(*h))
            || root.eq_ignore_ascii_case(match h {
                RegHive::Hklm => "HKLM",
                RegHive::Hkcu => "HKCU",
            })
    })?;
    Some((hive, key))
}

/// The baseline of `name` from an export's section values: the line's value when its type is
/// the expected one, `Absent` without a line, `None` (unknown) for anything else.
fn exported(values: &HashMap<String, RegLine>, name: &str, dword: bool) -> Option<Val> {
    match (values.get(&name.to_ascii_lowercase()), dword) {
        (None, _) => Some(Val::Absent),
        (Some(RegLine::Sz(s)), false) => Some(Val::Sz(s.clone())),
        (Some(RegLine::Dword(v)), true) => Some(Val::Dword(*v)),
        _ => None,
    }
}

/// A record for `target` if it still holds `ours` and its baseline is known and admissible;
/// `Err(())` when it holds ours but cannot be adopted (a leftover for the user to check).
fn adopt(
    sys: &dyn System,
    feature: Feature,
    target: Target,
    ours: Val,
    baseline: Option<Val>,
    created: bool,
) -> Result<Option<Record>, ()> {
    if matches!(
        target,
        Target::Reg {
            hive: RegHive::Hkcu,
            ..
        }
    ) {
        sys.check_user().map_err(|_| ())?;
    }
    if sys.read(&target).map_err(|_| ())? != ours || baseline.as_ref() == Some(&ours) {
        return Ok(None); // put back or changed since: not ours any more
    }
    match baseline {
        Some(baseline) if admissible(&target, &baseline) => Ok(Some(Record {
            feature,
            target,
            baseline,
            applied: ours,
            previous_owned: None,
            created,
        })),
        _ => Err(()),
    }
}

/// Records from the browser manifest (`registryBackups`); its `fileBackups` (Chromium
/// `Preferences`, Firefox `user.js`) are not edited any more and only reported.
fn browser_records(
    manifest: &Path,
    sys: &dyn System,
    out: &mut Vec<Record>,
    notices: &mut Vec<Msg>,
) -> Option<BrowserProof> {
    let inputs = match small_file(manifest).and_then(|raw| {
        raw.map(|bytes| evidence::browser_inputs(manifest, &bytes))
            .transpose()
    }) {
        Ok(input) => input?,
        Err(_) => {
            notices.push(Msg::new("automation.hardening.legacy.browserLeftover"));
            return None;
        }
    };
    let ours = Val::Sz(WEBRTC_POLICY.1.to_owned());
    let start = out.len();
    let mut leftover = false;
    for (target, baseline) in inputs.records {
        match adopt(
            sys,
            Feature::BrowserWebRtc,
            target,
            ours.clone(),
            baseline,
            false,
        ) {
            Ok(record) => out.extend(record),
            Err(()) => leftover = true,
        }
    }
    if leftover {
        notices.push(Msg::new("automation.hardening.legacy.browserLeftover"));
    }
    if inputs.files {
        notices.push(Msg::new("automation.hardening.legacy.browserFiles"));
    }
    if leftover {
        return None;
    }
    let mut proof = inputs.proof?;
    proof.journal = out.len() > start;
    Some(proof)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocationManifest {
    #[serde(default)]
    schema_version: u32,
    created_at: u64,
    hkcu_key_existed: bool,
    hklm_key_existed: bool,
    hkcu_backup: Value,
    hklm_backup: Value,
}

/// Records from the location manifest: the consent, and the two machine policies only in an
/// elevated process (unelevated they could never be rolled back: one notice instead, while one
/// the old app set is still set). Who set a machine policy is read from the manifest as the
/// elevated branch reads it: a value that was already there before the old app (an
/// administrator's policy) is nobody's leftover.
fn location_records(manifest: &Path, sys: &dyn System, out: &mut Vec<Record>) -> Vec<Msg> {
    let invalid = || vec![Msg::new("automation.hardening.legacy.locationLeftover")];
    let bytes = match small_file(manifest) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Vec::new(),
        Err(_) => return invalid(),
    };
    let json = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    if json.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return invalid();
    }
    let Ok(doc) = serde_json::from_slice::<LocationManifest>(json) else {
        return invalid();
    };
    if doc.schema_version != 0 || doc.created_at == 0 {
        return invalid();
    }
    let mut leftover = false;
    let mut machine_policy = false;
    for (feature, target, ours) in location::old_plan() {
        let Target::Reg { hive, key, name } = &target else {
            continue;
        };
        let (backup, existed) = match hive {
            RegHive::Hkcu => (&doc.hkcu_backup, doc.hkcu_key_existed),
            RegHive::Hklm => (&doc.hklm_backup, doc.hklm_key_existed),
        };
        let baseline = match (existed, backup) {
            (false, Value::Null) => Some(Val::Absent),
            (true, Value::String(path)) => evidence::export(path, manifest)
                .and_then(|bytes| reg_text(&bytes))
                .and_then(|text| section_values(&text, &format!(r"{}\{key}", root_name(*hive))))
                .and_then(|values| exported(&values, name, matches!(ours, Val::Dword(_)))),
            _ => None,
        };
        if *hive == RegHive::Hklm && !sys.elevated() {
            let Ok(now) = sys.read(&target) else {
                leftover = true;
                continue;
            };
            if now == ours {
                match &baseline {
                    Some(before) if *before == ours => {}
                    Some(_) => machine_policy = true,
                    // Who set it cannot be told: the hedged notice, as elevated.
                    None => leftover = true,
                }
            }
            continue;
        }
        let created = !existed;
        match adopt(sys, feature, target.clone(), ours, baseline, created) {
            Ok(record) => out.extend(record),
            Err(()) => leftover = true,
        }
    }
    let mut notices = Vec::new();
    if leftover {
        notices.push(Msg::new("automation.hardening.legacy.locationLeftover"));
    }
    if machine_policy {
        notices.push(Msg::new("automation.hardening.legacy.locationPolicy"));
    }
    notices
}

/// Adopts the old values still in place as journal records; nothing is written to the system.
/// Runs once per data dir (marker `hardening.json` under `root`). Call it on a blocking thread
/// at start, after `tweaks::legacy::import` (adopting records also sets the tweak journal's own
/// import flag) and before the startup recovery.
pub fn import(
    journal: &Journal,
    root: &Path,
    sys: &dyn System,
    src: &LegacySources,
) -> LegacyReport {
    let mut report = LegacyReport::default();
    let marker = match evidence::marker(root) {
        Err(_) => {
            report.retry = true;
            return report;
        }
        Ok(Some(marker)) if marker.read(|d| d.legacy_imported) => return report,
        Ok(marker) => marker,
    };
    let mut records = Vec::new();
    let mut browser_proof = src
        .browser_manifest
        .as_ref()
        .and_then(|path| browser_records(path, sys, &mut records, &mut report.notices));
    // A prior obligation with a different baseline is not proof of this
    // import. The journal keeps that obligation, never overwriting it.
    let requested = records.clone();
    if let Some(path) = &src.location_manifest {
        report
            .notices
            .extend(location_records(path, sys, &mut records));
    }
    if !records.is_empty() {
        match journal.adopt_legacy(records) {
            Ok(n) => report.adopted = n,
            Err(e) => {
                tracing::warn!(error = %e, "old hardening values not adopted");
                report.retry = true;
                return report;
            }
        }
    }
    if browser_proof.is_some() && !requested.is_empty() {
        let held = journal.records(Feature::BrowserWebRtc);
        if !requested.iter().all(|r| held.contains(r)) {
            browser_proof = None;
            report
                .notices
                .push(Msg::new("automation.hardening.legacy.browserLeftover"));
        }
    }
    let done = HardeningDoc {
        legacy_imported: true,
        browser_proof,
    };
    let saved = match marker {
        Some(marker) => marker.replace(done).is_ok(),
        None => matches!(Store::install_new(root, &done), Ok(true)),
    };
    if !saved {
        tracing::warn!("hardening import marker not saved");
        report.retry = true;
    }
    tracing::info!(adopted = report.adopted, "old hardening values looked at");
    report
}

#[cfg(test)]
mod tests;
