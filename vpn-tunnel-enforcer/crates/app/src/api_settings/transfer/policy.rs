//! Share the v2 level and exceptions, never the local leak/LAN/Wi-Fi policy.
//! A file preview performs no file-system calls on embedded paths. Validate a
//! newly requested local program against the OS only after separate consent.
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use vpnte_base::i18n::Lang;
use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_engine::routing::process::AppPath;
use vpnte_winnet::wfp::{self, ExceptionTarget, KillSwitchException, ProtectionSettings};

use super::dialogs::Dialogs;

pub(super) fn export(policy: &ProtectionSettings) -> Value {
    json!({"level":policy.level,"exceptions":policy.exceptions})
}
fn bad() -> AppError {
    AppError::validation(Msg::new("app.settings.transfer.policyInvalid"))
}
pub(super) fn clean(c: char) -> bool {
    !c.is_control()
        && !matches!(c,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}')
}

fn validate(row: &KillSwitchException) -> AppResult<()> {
    if !(1..=128).contains(&row.id.len())
        || !row
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || row.label.trim().is_empty()
        || row.label.trim() != row.label
        || !row.label.chars().all(clean)
        || row.label.encode_utf16().count() > 200
    {
        return Err(bad());
    }
    if let ExceptionTarget::App(path) = &row.target {
        let raw = path.to_str().ok_or_else(bad)?;
        let canonical = AppPath::parse(raw).map_err(|_| bad())?;
        if raw.starts_with('\\')
            || canonical.as_str() != raw
            || raw.get(2..).is_none_or(|tail| tail.contains(':'))
            || !raw.chars().all(clean)
            || !raw.to_ascii_lowercase().ends_with(".exe")
            || raw.encode_utf16().count() > 1024
        {
            return Err(bad());
        }
    }
    Ok(())
}

/// No partial interpretation: a missing level must not default to Off, and
/// one invalid exception must not clear the valid list during Replace.
pub(super) fn plan(
    before: &ProtectionSettings,
    source: &Value,
    merge: bool,
) -> AppResult<ProtectionSettings> {
    if source.get("redacted").is_some_and(|v| v != false) {
        return Err(bad());
    }
    let mut next = before.clone();
    next.level =
        KillSwitchLevel::deserialize(source.get("level").ok_or_else(bad)?).map_err(|_| bad())?;
    let rows = source
        .get("exceptions")
        .and_then(Value::as_array)
        .ok_or_else(bad)?;
    if rows.len() > wfp::MAX_EXCEPTIONS {
        return Err(bad());
    }
    if !merge {
        next.exceptions.clear();
    }
    let mut positions: HashMap<_, _> = next
        .exceptions
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.clone(), i))
        .collect();
    if positions.len() != next.exceptions.len() {
        return Err(bad());
    }
    let mut ids = HashSet::new();
    for raw in rows {
        if raw.get("redacted").is_some_and(|v| v != false) {
            return Err(bad());
        }
        let row = KillSwitchException::deserialize(raw).map_err(|_| bad())?;
        validate(&row)?;
        if !ids.insert(row.id.clone()) {
            return Err(bad());
        }
        if let Some(&i) = positions.get(&row.id) {
            next.exceptions[i] = row;
        } else {
            positions.insert(row.id.clone(), next.exceptions.len());
            next.exceptions.push(row);
        }
    }
    wfp::check_list(&next.exceptions).map_err(|_| bad())?;
    Ok(next)
}

fn additions<'a>(
    old: &'a ProtectionSettings,
    next: &'a ProtectionSettings,
) -> impl Iterator<Item = &'a KillSwitchException> {
    next.exceptions
        .iter()
        .filter(move |entry| !old.exceptions.contains(*entry))
}
pub(super) fn verify_targets(old: &ProtectionSettings, next: &ProtectionSettings) -> AppResult<()> {
    for row in additions(old, next) {
        let (target, label) =
            wfp::validate_exception(row.target.kind(), &row.target.value(), &row.label)
                .map_err(|_| bad())?;
        // Do not silently grant a different canonical executable than shown.
        if target != row.target || label != row.label {
            return Err(bad());
        }
    }
    Ok(())
}

fn level(level: KillSwitchLevel, lang: Lang) -> String {
    Msg::new(match level {
        KillSwitchLevel::Off => "app.settings.transfer.off",
        KillSwitchLevel::Standard => "app.settings.transfer.standard",
        KillSwitchLevel::Strict => "app.settings.transfer.strict",
    })
    .render(lang)
}
pub(super) async fn consent(
    dialogs: &dyn Dialogs,
    lang: Lang,
    old: &ProtectionSettings,
    next: &ProtectionSettings,
) -> AppResult<()> {
    if old == next {
        return Ok(());
    }
    let msg = Msg::new("app.settings.transfer.policy")
        .arg("from", level(old.level, lang))
        .arg("to", level(next.level, lang))
        .arg("previous", old.exceptions.len())
        .arg("new", next.exceptions.len());
    if !dialogs.confirm(msg, lang).await? {
        return Err(AppError::cancelled());
    }
    // Only trusted boilerplate and normalized targets; never let a file-supplied
    // friendly label, newline or bidirectional control stand in for the target.
    let mut pages = vec![];
    let mut page = String::new();
    for item in additions(old, next) {
        let mut line = item.target.value();
        if let Some(warning) = wfp::broad_warning(&item.target) {
            line.push_str("  ");
            line.push_str(&warning.render(lang));
        }
        if !page.is_empty() && (page.len() + line.len() > 950 || page.lines().count() >= 8) {
            pages.push(std::mem::take(&mut page));
        }
        page.push_str(&line);
        page.push('\n');
    }
    if !page.is_empty() {
        pages.push(page);
    }
    let total = pages.len();
    for (i, targets) in pages.into_iter().enumerate() {
        let notice = Msg::new("app.settings.transfer.exceptions")
            .arg("page", i + 1)
            .arg("pages", total)
            .arg("targets", targets);
        if !dialogs.confirm(notice, lang).await? {
            return Err(AppError::cancelled());
        }
    }
    Ok(())
}
