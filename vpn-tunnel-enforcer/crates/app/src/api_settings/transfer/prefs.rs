//! Portable settings v2: select fields explicitly in both directions. No OS
//! actions, opaque extras, credentials or process paths cross this boundary.
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use vpnte_base::i18n::Lang;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::settings::{NotificationPrefs, NotifyMethod, Settings};
use vpnte_ui::theme::{LEVELS, Rgb, ThemeMode};

use super::super::project::theme_exists;
use crate::svc_core::docs::{BUILTIN_DARK, BUILTIN_LIGHT, BUILTIN_SYSTEM, CustomTheme, ThemesDoc};

pub(super) fn export(settings: &Settings, themes: &ThemesDoc, with_secrets: bool) -> Value {
    let p = &settings.notifications;
    let mut out = json!({
        "notifications": {
            "vpnConnect": p.vpn_connect,
            "vpnDisconnect": p.vpn_disconnect,
            "leakDetected": p.leak_detected,
            "profileRotation": p.profile_rotation,
            "scheduleTriggered": p.schedule_triggered,
            "connectionError": p.connection_error,
            "method": p.method,
            "sound": p.sound
        },
        "appSettings": {
            "locale": settings.locale.map(Lang::code),
            "minimizeToTray": settings.minimize_to_tray,
            "desktopNotifications": settings.desktop_notifications
        }
    });
    let active = settings.active_theme_id.as_str();
    let mut exported = BTreeSet::new();
    if with_secrets {
        let mut rows = Vec::new();
        for theme in &themes.custom_themes {
            if !exported.contains(&theme.id)
                && let Some(t) = normalize(theme.clone())
            {
                rows.push(json!({
                    "id": t.id,
                    "name": t.name,
                    "mode": t.mode,
                    "colors": t.colors,
                    "isCustom": true
                }));
                exported.insert(t.id);
            }
        }
        // A refused entry must not turn a nonempty section into a request
        // to erase every theme at the destination.
        if !rows.is_empty() || themes.custom_themes.is_empty() {
            out["themes"] = Value::Array(rows);
        }
    }
    if matches!(active, BUILTIN_DARK | BUILTIN_LIGHT | BUILTIN_SYSTEM) || exported.contains(active)
    {
        out["appSettings"]["activeThemeId"] = Value::String(active.to_owned());
    }
    out
}

fn object(input: Option<&Value>) -> AppResult<Option<&Map<String, Value>>> {
    input
        .map(|value| {
            value
                .as_object()
                .ok_or_else(|| AppError::validation(Msg::new("core.transfer.format")))
        })
        .transpose()
}

/// Apply only to private snapshots, after validating both top-level shapes.
/// Missing sections do nothing. A partial failure may add usable values but
/// cannot clear unmentioned local entries in Replace mode.
pub(super) fn plan(
    settings: &mut Settings,
    themes: &mut ThemesDoc,
    notifications: Option<&Value>,
    app_settings: Option<&Value>,
    incoming: Option<&[Value]>,
    merge: bool,
) -> AppResult<u32> {
    let notifications = object(notifications)?;
    let app_settings = object(app_settings)?;
    let mut skipped = 0;
    if let Some(rows) = incoming {
        let active_existed = theme_exists(themes, &settings.active_theme_id);
        skipped += apply_themes(themes, rows, merge);
        if active_existed && !theme_exists(themes, &settings.active_theme_id) {
            settings.active_theme_id = BUILTIN_SYSTEM.to_owned();
        }
    }
    if let Some(values) = notifications {
        let prefs = &mut settings.notifications;
        // As in Electron, a valid replacement uses defaults for omitted
        // switches. With malformed fields, keep the unmentioned switches.
        if merge {
            skipped += update_notifications(prefs, values);
        } else {
            let mut replacement = NotificationPrefs::default();
            let invalid = update_notifications(&mut replacement, values);
            if invalid == 0 {
                replacement.extra = std::mem::take(&mut prefs.extra);
                *prefs = replacement;
            } else {
                skipped += update_notifications(prefs, values);
            }
        }
    }
    if let Some(values) = app_settings {
        for (key, value) in values {
            match (key.as_str(), value) {
                ("locale", Value::Null) => settings.locale = None,
                ("locale", Value::String(tag)) => match language(tag) {
                    Some(lang) => settings.locale = Some(lang),
                    None => skipped += 1,
                },
                ("minimizeToTray", Value::Bool(value)) => settings.minimize_to_tray = *value,
                ("desktopNotifications", Value::Bool(value)) => {
                    settings.desktop_notifications = *value
                }
                ("activeThemeId", Value::String(id)) if theme_exists(themes, id) => {
                    settings.active_theme_id.clone_from(id);
                }
                _ => skipped += 1,
            }
        }
    }
    Ok(skipped)
}

/// Accept ru, en, ru-RU or en_US as the original application did, but not
/// arbitrary words that happen to start with "ru" or "en".
fn language(tag: &str) -> Option<Lang> {
    let mut parts = tag.split(['-', '_']);
    let code = parts.next()?;
    if code.len() != 2
        || !parts.all(|part| {
            (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    {
        return None;
    }
    Lang::from_tag(code)
}

fn update_notifications(prefs: &mut NotificationPrefs, values: &Map<String, Value>) -> u32 {
    let mut skipped = 0;
    for (key, value) in values {
        match (key.as_str(), value) {
            ("vpnConnect", Value::Bool(on)) => prefs.vpn_connect = *on,
            ("vpnDisconnect", Value::Bool(on)) => prefs.vpn_disconnect = *on,
            ("leakDetected", Value::Bool(on)) => prefs.leak_detected = *on,
            ("profileRotation", Value::Bool(on)) => prefs.profile_rotation = *on,
            ("scheduleTriggered", Value::Bool(on)) => prefs.schedule_triggered = *on,
            ("connectionError", Value::Bool(on)) => prefs.connection_error = *on,
            ("sound", Value::Bool(on)) => prefs.sound = *on,
            ("method", Value::String(method)) => match method.as_str() {
                "system" => prefs.method = NotifyMethod::System,
                "inapp" | "inApp" => prefs.method = NotifyMethod::InApp,
                "both" => prefs.method = NotifyMethod::Both,
                _ => skipped += 1,
            },
            _ => skipped += 1,
        }
    }
    skipped
}

fn normalize(mut theme: CustomTheme) -> Option<CustomTheme> {
    if theme.id.trim().is_empty()
        || theme.id != theme.id.trim()
        || theme.id.starts_with("builtin-")
        || theme.id.chars().any(char::is_control)
        || theme.name.trim().is_empty()
        || theme.name.chars().any(char::is_control)
    {
        return None;
    }
    ThemeMode::from_name(&theme.mode)?;
    // Older themes can contain fewer than today's 13 colors. Unknown names
    // never get copied into a new document, even with consent.
    let had_colors = !theme.colors.is_empty();
    theme
        .colors
        .retain(|key, _| LEVELS.iter().any(|(name, _)| key == name));
    if had_colors && theme.colors.is_empty() {
        return None;
    }
    for value in theme.colors.values_mut() {
        if !value.starts_with('#') && value.len() != 6 {
            return None;
        }
        *value = Rgb::from_hex(value)?.hex();
    }
    Some(theme)
}

fn read_theme(value: &Value) -> Option<CustomTheme> {
    if value.get("isCustom").is_some_and(|v| v != true) || !value.get("colors")?.is_object() {
        return None;
    }
    normalize(CustomTheme::deserialize(value).ok()?)
}

fn apply_themes(doc: &mut ThemesDoc, rows: &[Value], merge: bool) -> u32 {
    let mut skipped = 0;
    let mut order = Vec::new();
    let mut accepted = BTreeMap::new();
    for row in rows {
        let Some(theme) = read_theme(row) else {
            skipped += 1;
            continue;
        };
        // Electron's Map: the last valid definition wins in the first slot.
        let id = theme.id.clone();
        if accepted.insert(id.clone(), theme).is_some() {
            skipped += 1;
        } else {
            order.push(id);
        }
    }
    if accepted.is_empty() && (merge || skipped > 0) {
        return skipped;
    }
    let mut next = Vec::new();
    if merge || skipped > 0 {
        let mut seen = BTreeSet::new();
        for local in std::mem::take(&mut doc.custom_themes) {
            if seen.insert(local.id.clone()) {
                next.push(accepted.remove(&local.id).unwrap_or(local));
            }
        }
    }
    next.extend(order.into_iter().filter_map(|id| accepted.remove(&id)));
    doc.custom_themes = next;
    skipped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, name: &str) -> Value {
        json!({
            "id":id, "name":name, "mode":"dark", "isCustom":true,
            "colors":{"accent":"#123456","future":"not portable"},
            "unknown":"not portable"
        })
    }

    fn local() -> (Settings, ThemesDoc) {
        let mut settings = Settings {
            active_theme_id: "custom-1".into(),
            locale: Some(Lang::En),
            ..Settings::default()
        };
        settings
            .extra
            .insert("future".into(), json!("not portable"));
        settings
            .notifications
            .extra
            .insert("newer".into(), json!("not portable"));
        let mut themes = ThemesDoc::from_legacy(&json!({
            "customThemes":[entry("custom-1","Old"), entry("custom-2","Keep")]
        }));
        themes.extra.insert("newer".into(), json!("not portable"));
        (settings, themes)
    }

    #[test]
    fn export_is_an_allowlist_even_after_consent() {
        let (mut s, t) = local();
        s.autostart = true;
        s.notifications.method = NotifyMethod::InApp;
        let redacted = export(&s, &t, false);
        assert!(redacted.get("themes").is_none());
        assert!(redacted["appSettings"].get("activeThemeId").is_none());
        assert!(!redacted.to_string().contains("custom-"));
        let full = export(&s, &t, true);
        assert_eq!(
            full["themes"][0],
            json!({
                "id":"custom-1", "name":"Old", "isCustom":true,
                "mode":"dark", "colors":{"accent":"#123456"}
            })
        );
        assert_eq!(
            full["appSettings"],
            json!({
                "activeThemeId":"custom-1", "locale":"en",
                "desktopNotifications":true, "minimizeToTray":true
            })
        );
        assert_eq!(full["notifications"]["method"], "inapp");
        for value in [&full, &redacted] {
            assert!(!value.to_string().contains("not portable"));
            assert!(value["appSettings"].get("autostart").is_none());
            assert_eq!(value["notifications"].as_object().unwrap().len(), 8);
        }
        s.active_theme_id = BUILTIN_LIGHT.into();
        assert_eq!(
            export(&s, &t, false)["appSettings"]["activeThemeId"],
            BUILTIN_LIGHT
        );
    }

    #[test]
    fn transfer_round_trip_chooses_the_imported_custom_theme() {
        let (mut src, themes) = local();
        src.notifications.method = NotifyMethod::Both;
        src.notifications.vpn_connect = false;
        src.notifications.sound = false;
        src.minimize_to_tray = false;
        let doc = export(&src, &themes, true);
        let mut dst = Settings::default();
        let mut incoming = ThemesDoc::default();
        let invalid = plan(
            &mut dst,
            &mut incoming,
            doc.get("notifications"),
            doc.get("appSettings"),
            doc["themes"].as_array().map(Vec::as_slice),
            false,
        )
        .unwrap();
        assert_eq!(invalid, 0);
        assert_eq!(export(&dst, &incoming, true), doc);
        assert_eq!(dst.active_theme_id, "custom-1");
        assert_eq!(incoming.custom_themes.len(), 2);
        assert!(dst.notifications.extra.is_empty());
        assert!(incoming.extra.is_empty());
    }

    #[test]
    fn merge_prefers_incoming_once_in_the_existing_order() {
        let (mut s, mut t) = local();
        let rows = [entry("custom-3", "New"), entry("custom-1", "Updated")];
        assert_eq!(
            plan(&mut s, &mut t, None, None, Some(&rows), true).unwrap(),
            0
        );
        assert_eq!(
            t.custom_themes
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["Updated", "Keep", "New"]
        );
        assert_eq!(s.active_theme_id, "custom-1");
        assert_eq!(t.extra["newer"], "not portable");
        assert_eq!(
            plan(&mut s, &mut t, None, None, Some(&rows), true).unwrap(),
            0
        );
        assert_eq!(t.custom_themes.len(), 3);
    }

    #[test]
    fn a_partial_replacement_reports_drops_without_wiping_other_themes() {
        let (mut s, mut t) = local();
        let mut bad = entry("bad", "Bad");
        bad["colors"]["accent"] = json!("red");
        let mut not_custom = entry("custom-4", "Bad");
        not_custom["isCustom"] = json!(false);
        let mut wrong_mode = entry("custom-5", "Bad");
        wrong_mode["mode"] = json!("unknown");
        let rows = [
            entry("custom-3", "New"),
            entry(BUILTIN_SYSTEM, "Reserved"),
            bad,
            not_custom,
            wrong_mode,
            entry(" ", "Empty ID"),
            entry("custom-3", "Latest"),
        ];
        let skipped = plan(&mut s, &mut t, None, None, Some(&rows), false).unwrap();
        assert_eq!(skipped, 6);
        assert_eq!(
            t.custom_themes
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["Old", "Keep", "Latest"]
        );
        assert_eq!(s.active_theme_id, "custom-1");
        let before = t.clone();
        assert_eq!(
            plan(&mut s, &mut t, None, None, Some(&[Value::Null]), false).unwrap(),
            1
        );
        assert_eq!(t, before);
    }

    #[test]
    fn selected_sections_and_theme_existence_govern_activation() {
        let (mut s, mut t) = local();
        let only_app = json!({"activeThemeId":"custom-3","locale":"ru-RU"});
        assert_eq!(
            plan(&mut s, &mut t, None, Some(&only_app), None, false).unwrap(),
            1
        );
        assert_eq!(s.active_theme_id, "custom-1");
        assert_eq!(s.locale, Some(Lang::Ru));
        let rows = [entry("custom-3", "New")];
        assert_eq!(
            plan(&mut s, &mut t, None, Some(&only_app), Some(&rows), false).unwrap(),
            0
        );
        assert_eq!(s.active_theme_id, "custom-3");
        assert_eq!(t.custom_themes.len(), 1);
        assert_eq!(
            plan(&mut s, &mut t, None, None, Some(&[]), false).unwrap(),
            0
        );
        assert!(t.custom_themes.is_empty());
        assert_eq!(s.active_theme_id, BUILTIN_SYSTEM);
        assert_eq!(s.locale, Some(Lang::Ru));
    }

    #[test]
    fn invalid_fields_do_not_reset_other_preferences_or_accept_launch_data() {
        let (mut s, mut t) = local();
        s.notifications.vpn_connect = false;
        let before = s.clone();
        let prefs = json!({"method":"inApp","sound":false,"vpnConnect":1,"newer":0});
        let app = json!({"autostart":true,"launch":"do-not-import","locale":"english",
            "desktopNotifications":false,"minimizeToTray":"no","future":0});
        assert_eq!(
            plan(&mut s, &mut t, Some(&prefs), Some(&app), None, false).unwrap(),
            7
        );
        let mut expected = before;
        expected.desktop_notifications = false;
        expected.notifications.method = NotifyMethod::InApp;
        expected.notifications.sound = false;
        assert_eq!(s, expected);
        let partial = json!({"method":"inapp"});
        plan(&mut s, &mut t, Some(&partial), None, None, true).unwrap();
        assert!(!s.notifications.sound);
        plan(&mut s, &mut t, Some(&partial), None, None, false).unwrap();
        assert!(s.notifications.sound);
        assert_eq!(s.notifications.extra["newer"], "not portable");
    }

    #[test]
    fn wrong_shapes_are_rejected_before_mutating_the_plan() {
        let (mut s, mut t) = local();
        let before = (s.clone(), t.clone());
        assert!(
            plan(
                &mut s,
                &mut t,
                Some(&json!({"sound":false})),
                Some(&json!(0)),
                Some(&[]),
                false
            )
            .is_err()
        );
        assert_eq!((s, t), before);
    }
}
