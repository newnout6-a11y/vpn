//! «Импорт / Экспорт» (ui-pages §3.7): export without / with secrets, import with a preview
//! (sections, conflicts, replace or merge). The picked file is single use: a failed apply keeps
//! the panel for inspection but cannot be retried; a new pick starts over.
use std::time::Duration;

use dioxus::prelude::*;

use super::model::{ConfigSection, ExportMode, ImportMode, ImportPreview};
use super::use_api;
use crate::lang::tr;
use crate::t;
use crate::widgets::{
    Badge, Button, ButtonKind, Checkbox, Modal, ModalSize, Segmented, Tone, UiError, use_job,
};

/// The import panel: what the file holds and the user's choices.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ImportPanel {
    pub preview: ImportPreview,
    pub selected: Vec<ConfigSection>,
    pub mode: ImportMode,
    /// An apply was attempted: the file is used up.
    pub consumed: bool,
}

impl ImportPanel {
    /// Every section selected, «Заменить» preselected.
    pub fn new(preview: ImportPreview) -> Self {
        Self {
            selected: preview.sections.clone(),
            preview,
            mode: ImportMode::Replace,
            consumed: false,
        }
    }

    pub fn toggle(&mut self, section: ConfigSection, on: bool) {
        self.selected.retain(|s| *s != section);
        if on {
            self.selected.push(section);
            self.selected.sort();
        }
    }

    /// Conflicting sections among the selected ones (the replace / merge choice is shown only
    /// when there are some).
    pub fn conflicts(&self) -> Vec<ConfigSection> {
        let conflicts = &self.preview.conflicts;
        self.selected
            .iter()
            .copied()
            .filter(|s| conflicts.contains(s))
            .collect()
    }

    pub fn can_apply(&self, applying: bool) -> bool {
        !applying && !self.consumed && !self.selected.is_empty()
    }
}

/// A flash line that disappears after 3 s (the old success flash).
#[derive(Clone, Copy, PartialEq)]
enum Flash {
    Exported(tokio::time::Instant),
    Imported(u64),
}

#[component]
pub(super) fn Transfer() -> Element {
    let api = use_api();
    let export_job = use_job::<()>();
    let pick_job = use_job::<()>();
    let apply_job = use_job::<()>();
    let mut panel = use_signal(|| None::<ImportPanel>);
    // The file belongs to this window, not to the lifetime of the whole backend.
    let drop_api = api.clone();
    use_drop(move || {
        if let Some(current) = panel.peek().as_ref() {
            drop_api.discard_config_import(current.preview.id);
        }
    });
    let mut flash = use_signal(|| None::<Flash>);
    let mut modal_error = use_signal(|| None::<(&'static str, UiError)>);
    let mut show_flash = move |kind: Flash| {
        flash.set(Some(kind));
        spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if *flash.peek() == Some(kind) {
                flash.set(None);
            }
        });
    };
    let export_api = api.clone();
    let mut export = move |mode: ExportMode| {
        // Match the backend's one transfer lane, even for clicks already
        // queued before a button's disabled state reached the webview.
        if export_job.running() || pick_job.running() || apply_job.running() {
            return;
        }
        flash.set(None);
        let api = export_api.clone();
        export_job.start(move |_| async move {
            let result = api.export_config(mode).await;
            match &result {
                Ok(()) => show_flash(Flash::Exported(tokio::time::Instant::now())),
                Err(err) if err.kind != vpnte_base::ErrorKind::Cancelled => {
                    modal_error.set(Some((
                        "ui.settings.transfer.exportError",
                        UiError::from(err),
                    )));
                }
                Err(_) => {}
            }
            result
        });
    };
    let mut export_secrets = export.clone();
    let pick_api = api.clone();
    let pick = move |_| {
        if export_job.running() || pick_job.running() || apply_job.running() {
            return;
        }
        flash.set(None);
        let api = pick_api.clone();
        pick_job.start(move |_| async move {
            let result = api.pick_config_import().await;
            match &result {
                Ok(Some(preview)) => panel.set(Some(ImportPanel::new(preview.clone()))),
                Ok(None) => {}
                Err(err) if err.kind != vpnte_base::ErrorKind::Cancelled => {
                    modal_error.set(Some(("settings.importError", UiError::from(err))));
                }
                Err(_) => {}
            }
            // The panel is the sole UI owner of the preview; do not retain a copy in the slot.
            result.map(drop)
        });
    };
    let exporting = export_job.running();
    let importing = pick_job.running() || apply_job.running();
    let preview_id = panel.read().as_ref().map(|p| p.preview.id);
    rsx! {
        crate::widgets::Panel { title: t!("settings.importExport"), id: "set-transfer",
            p { class: "set-hint", {t!("settings.importExportDescription")} }
            div { class: "set-form-actions",
                Button { kind: ButtonKind::Ghost, busy: exporting, disabled: importing, onclick: move |_| export(ExportMode::Redacted),
                    {t!("settings.exportSettings")}
                }
                Button { kind: ButtonKind::Ghost, disabled: exporting || importing, onclick: move |_| export_secrets(ExportMode::WithSecrets),
                    {t!("settings.exportSettingsWithSecrets")}
                }
                Button { kind: ButtonKind::Ghost, busy: pick_job.running(), disabled: exporting || apply_job.running(), onclick: pick,
                    {t!("settings.importSettings")}
                }
            }
            match flash() {
                Some(Flash::Exported(_)) => rsx! { p { class: "set-result", role: "status", {t!("settings.exportSuccess")} } },
                Some(Flash::Imported(_)) => rsx! { p { class: "set-result", role: "status", {t!("settings.importSuccess")} } },
                None => rsx! {},
            }
            for id in preview_id.iter() {
                ImportBox { key: "{id}", panel, pick_job, apply_job, export_job, modal_error, on_applied: move |id| show_flash(Flash::Imported(id)) }
            }
            Modal {
                open: modal_error.read().is_some(),
                title: modal_error.read().as_ref().map_or_else(String::new, |(key, _)| t!(key)),
                close_label: t!("common.close"),
                size: ModalSize::Sm,
                on_close: move |()| modal_error.set(None),
                footer: rsx! {
                    Button { kind: ButtonKind::Primary, initial_focus: true, onclick: move |_| modal_error.set(None),
                        {t!("common.ok")}
                    }
                },
                if let Some((_, err)) = modal_error() {
                    p { class: "w-confirm-text", {tr(&err.msg)} }
                }
            }
        }
    }
}

#[component]
fn ImportBox(
    panel: Signal<Option<ImportPanel>>,
    pick_job: crate::widgets::JobSlot<()>,
    apply_job: crate::widgets::JobSlot<()>,
    export_job: crate::widgets::JobSlot<()>,
    modal_error: Signal<Option<(&'static str, UiError)>>,
    on_applied: EventHandler<u64>,
) -> Element {
    let api = use_api();
    let Some(current) = panel() else {
        return rsx! {};
    };
    let id = current.preview.id;
    let is_current = move || panel.peek().as_ref().is_some_and(|p| p.preview.id == id);
    let applying = apply_job.running();
    let busy = applying || pick_job.running();
    let conflicts = current.conflicts();
    let discard_api = api.clone();
    let cancel = move |_| {
        if pick_job.running() || apply_job.running() || !is_current() {
            return;
        }
        discard_api.discard_config_import(id);
        panel.set(None);
    };
    let apply = move |_| {
        let Some(state) = panel.peek().clone() else {
            return;
        };
        if state.preview.id != id
            || !state.can_apply(apply_job.running() || pick_job.running() || export_job.running())
        {
            return;
        }
        if let Some(p) = panel.write().as_mut() {
            p.consumed = true;
        }
        let api = api.clone();
        apply_job.start(move |_| async move {
            let result = api
                .apply_config_import(id, state.selected.clone(), state.mode)
                .await;
            if !is_current() {
                return result;
            }
            match &result {
                Ok(()) => {
                    tracing::info!(target: "ui", sections = ?state.selected, "config imported");
                    panel.set(None);
                    on_applied.call(id);
                }
                Err(err) if err.kind != vpnte_base::ErrorKind::Cancelled => {
                    tracing::warn!(target: "ui", error = %err, "config import failed");
                    modal_error.set(Some(("settings.importError", UiError::from(err))));
                }
                Err(_) => {}
            }
            result
        });
    };
    rsx! {
        div { class: "set-note set-import", role: "group", aria_label: t!("settings.importSections"),
            p { class: "set-note-title",
                {t!("ui.settings.transfer.file", name = current.preview.file_name.clone())}
            }
            if current.preview.redacted {
                p { class: "set-hint", {t!("ui.settings.transfer.redacted")} }
            }
            if current.preview.invalid_entries > 0 {
                p { class: "set-result is-warn", {t!("ui.settings.transfer.invalid", count = current.preview.invalid_entries)} }
            }
            p { class: "set-subgroup-title", {t!("settings.importSections")} }
            div { class: "set-checklist",
                for section in current.preview.sections.iter().copied() {
                    div { key: "{section.label_key()}", class: "set-check-line",
                        Checkbox {
                            label: t!(section.label_key()),
                            checked: current.selected.contains(&section),
                            disabled: applying || current.consumed,
                            on_change: move |on| {
                                if let Some(p) = panel.write().as_mut() {
                                    p.toggle(section, on);
                                }
                            },
                        }
                        if current.preview.conflicts.contains(&section) {
                            Badge { tone: Tone::Warn, title: t!("settings.importConflictsDescription"),
                                {t!("ui.settings.transfer.hasData")}
                            }
                        }
                    }
                }
            }
            if !conflicts.is_empty() {
                div { class: "set-subgroup",
                    p { class: "set-subgroup-title", {t!("settings.importConflicts")} }
                    p { class: "set-hint", {t!("settings.importConflictsDescription")} }
                    Segmented {
                        label: t!("settings.importConflicts"),
                        options: vec![
                            (ImportMode::Replace, t!("settings.conflictReplace")),
                            (ImportMode::Merge, t!("settings.conflictMerge")),
                        ],
                        value: current.mode,
                        disabled: applying || current.consumed,
                        on_change: move |mode| {
                            if let Some(p) = panel.write().as_mut() {
                                p.mode = mode;
                            }
                        },
                    }
                }
            }
            if current.consumed && !applying {
                p { class: "set-hint", {t!("ui.settings.transfer.consumed")} }
            }
            div { class: "set-form-actions",
                Button {
                    kind: ButtonKind::Primary,
                    small: true,
                    busy: applying,
                    disabled: !current.can_apply(busy || export_job.running()),
                    onclick: apply,
                    {t!("settings.applyImport")}
                }
                Button { kind: ButtonKind::Ghost, small: true, disabled: busy, onclick: cancel,
                    {t!("common.cancel")}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview() -> ImportPreview {
        ImportPreview {
            id: 1,
            file_name: "selected.json".into(),
            sections: vec![ConfigSection::Dns, ConfigSection::Notifications],
            conflicts: vec![ConfigSection::Dns],
            redacted: true,
            invalid_entries: 0,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_file_that_was_previewed_can_be_consumed_or_discarded() {
        use crate::settings::{SettingsApi, demo::DemoSettingsApi};
        use vpnte_base::ErrorKind;

        let demo = DemoSettingsApi::new("fresh", Default::default());
        let first = demo.pick_config_import().await.unwrap().unwrap();
        let next = demo.pick_config_import().await.unwrap().unwrap();
        assert_eq!(first.file_name, next.file_name);
        assert_ne!(first.id, next.id);
        demo.discard_config_import(first.id);
        let apply = |id| demo.apply_config_import(id, vec![ConfigSection::Dns], ImportMode::Merge);
        assert_eq!(apply(first.id).await.unwrap_err().kind, ErrorKind::Conflict);
        apply(next.id)
            .await
            .expect("both stale operations left the new file in place");
        assert_eq!(apply(next.id).await.unwrap_err().kind, ErrorKind::Conflict);
        let last = demo.pick_config_import().await.unwrap().unwrap();
        demo.discard_config_import(last.id);
        assert_eq!(apply(last.id).await.unwrap_err().kind, ErrorKind::Conflict);
    }

    #[tokio::test(start_paused = true)]
    async fn the_ten_minute_preview_expires_even_if_the_window_stays_open() {
        use crate::settings::{SettingsApi, demo::DemoSettingsApi};
        use vpnte_base::ErrorKind;

        let demo = DemoSettingsApi::new("fresh", Default::default());
        let preview = demo.pick_config_import().await.unwrap().unwrap();
        tokio::time::advance(Duration::from_secs(600)).await;
        let result = demo
            .apply_config_import(preview.id, preview.sections, ImportMode::Replace)
            .await;
        assert_eq!(result.unwrap_err().kind, ErrorKind::Conflict);
        assert!(!demo.has_config_preview());
    }

    /// §7.11 Import/Export: all sections preselected, replace by default; the conflict choice
    /// follows the selection; nothing selected → no apply.
    #[test]
    fn panel_selection_and_conflicts() {
        let mut panel = ImportPanel::new(preview());
        assert_eq!(
            panel.selected,
            [ConfigSection::Dns, ConfigSection::Notifications]
        );
        assert_eq!(panel.mode, ImportMode::Replace);
        assert_eq!(panel.conflicts(), [ConfigSection::Dns]);
        panel.toggle(ConfigSection::Dns, false);
        assert!(panel.conflicts().is_empty());
        assert!(panel.can_apply(false));
        panel.toggle(ConfigSection::Notifications, false);
        assert!(!panel.can_apply(false));
    }

    /// §7.11: after a failed apply the panel stays but Apply is disabled (the file is used up);
    /// a new pick starts with a fresh panel that can be applied.
    #[test]
    fn a_consumed_file_cannot_be_applied_again() {
        let mut panel = ImportPanel::new(preview());
        panel.consumed = true;
        assert!(!panel.can_apply(false));
        let fresh = ImportPanel::new(preview());
        assert!(fresh.can_apply(false));
        assert!(!fresh.can_apply(true));
    }

    /// U-10: every section has a label key, `serverGroups` included.
    #[test]
    fn every_section_has_a_label() {
        for section in ConfigSection::ALL {
            assert_eq!(section.label_key().split('.').next(), Some("settings"));
        }
        assert_eq!(
            ConfigSection::ServerGroups.label_key(),
            "settings.sectionServerGroups"
        );
    }
}
