//! An explicitly chosen replacement for a service-attested lost policy, scoped to this panel.
use dioxus::prelude::*;

use super::{ActionError, KillSwitchLevel, LEVELS, use_api, use_ctx};
use crate::pages::use_page_active;
use crate::settings::PolicyRecoveryView;
use crate::t;
use crate::widgets::{Button, ButtonKind, Spinner, use_job};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Choice {
    #[default]
    None,
    Picked(KillSwitchLevel),
    Confirming(KillSwitchLevel),
}

fn available(level: KillSwitchLevel, always: bool) -> bool {
    level != KillSwitchLevel::Strict || always
}

impl Choice {
    fn selected(self) -> Option<KillSwitchLevel> {
        match self {
            Self::None => None,
            Self::Picked(level) | Self::Confirming(level) => Some(level),
        }
    }

    fn begin(self, always: bool) -> Self {
        match self {
            Self::Picked(level) if available(level, always) => Self::Confirming(level),
            _ => self,
        }
    }

    fn cancel(self) -> Self {
        match self {
            Self::Confirming(level) => Self::Picked(level),
            _ => self,
        }
    }

    fn confirmed(self, always: bool, current: bool) -> Option<KillSwitchLevel> {
        match self {
            Self::Confirming(level) if current && available(level, always) => Some(level),
            _ => None,
        }
    }
}

fn words(level: KillSwitchLevel) -> [&'static str; 3] {
    match level {
        KillSwitchLevel::Off => [
            "ui.settings.killSwitch.off",
            "ui.settings.killSwitch.recoveryOff",
            "ui.settings.killSwitch.recoveryConfirmOff",
        ],
        KillSwitchLevel::Standard => [
            "ui.settings.killSwitch.onDrop",
            "ui.settings.killSwitch.recoveryOnDrop",
            "ui.settings.killSwitch.recoveryConfirmOnDrop",
        ],
        KillSwitchLevel::Strict => [
            "ui.settings.killSwitch.always",
            "ui.settings.killSwitch.recoveryAlways",
            "ui.settings.killSwitch.recoveryConfirmAlways",
        ],
    }
}

#[component]
pub(super) fn RecoveryPanel(offer: PolicyRecoveryView, always_available: bool) -> Element {
    let api = use_api();
    let ctx = use_ctx();
    let active = use_page_active();
    let mut choice = use_signal(Choice::default);
    let job = use_job::<()>();
    let waiting = matches!(job.last(), Some(Ok(())));
    let busy = job.running() || waiting;
    let selected = choice().selected();
    let confirming = choice().confirmed(always_available, true);
    let still_current = move || active() && ctx.kill.peek().recovery.as_ref() == Some(&offer);
    let confirm = move |_| {
        if job.running() || matches!(job.last(), Some(Ok(()))) {
            return;
        }
        let Some(level) = choice
            .peek()
            .confirmed(ctx.kill.peek().always_available, still_current())
        else {
            return;
        };
        // The watch channel, not an optimistic local write, dismisses this panel.
        let Some(ticket) = ctx
            .kill
            .peek()
            .recovery
            .as_ref()
            .map(|offer| offer.ticket.clone())
        else {
            return;
        };
        let api = api.clone();
        choice.set(Choice::Picked(level));
        job.clear();
        job.start(move |_| async move { api.recover_policy(ticket, level).await });
    };
    let error = match job.last() {
        Some(Err(err)) => Some(err),
        _ => None,
    };

    rsx! {
        div { class: "set-subgroup", "data-policy-recovery": "true",
            div { class: "set-recovery-notice", role: "status",
                p { class: "set-subgroup-title", {t!("ui.settings.killSwitch.recoveryTitle")} }
                p { class: "set-hint", {t!("ui.settings.killSwitch.recoveryStatus")} }
            }
            p { class: "set-hint", {t!("ui.settings.killSwitch.recoveryPrompt")} }
            div { class: "set-choices", role: "radiogroup", aria_label: t!("settings.killSwitch"),
                for level in LEVELS {
                    {
                        let [name, line, _] = words(level);
                        let unavailable = !available(level, always_available);
                        rsx! {
                            label { key: "{level:?}", class: "set-choice", class: if unavailable { "is-unavailable" },
                                input {
                                    r#type: "radio",
                                    name: "kill-switch-recovery-level",
                                    checked: selected == Some(level),
                                    disabled: busy || unavailable,
                                    onchange: move |_| {
                                        if !job.running() && available(level, ctx.kill.peek().always_available) {
                                            choice.set(Choice::Picked(level));
                                            job.clear();
                                        }
                                    },
                                }
                                span { class: "set-choice-text",
                                    span { class: "set-choice-name", {t!(name)} }
                                    span { class: "set-choice-line", {t!(line)} }
                                    if unavailable {
                                        span { class: "set-choice-note", {t!("ui.settings.killSwitch.needsService")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            p { class: "set-hint", {t!("ui.settings.killSwitch.recoveryUnavailable")} }
            ActionError { error }
            if let Some(level) = confirming {
                div { class: "set-form", role: "group", aria_label: t!("ui.settings.killSwitch.recoveryConfirmAction"),
                    div { role: "status",
                        p {
                            class: "set-form-title",
                            tabindex: "-1",
                            onmounted: move |event| async move { let _ = event.set_focus(true).await; },
                            {t!("ui.settings.killSwitch.recoveryConfirm", mode = t!(words(level)[0]))}
                        }
                        p { class: "set-hint", {t!(words(level)[2])} }
                    }
                    div { class: "set-form-actions",
                        Button { kind: ButtonKind::Ghost,
                            onclick: move |_| {
                                let current = *choice.peek();
                                choice.set(current.cancel());
                            },
                            {t!("common.cancel")}
                        }
                        Button { kind: ButtonKind::Primary, onclick: confirm,
                            {t!("ui.settings.killSwitch.recoveryConfirmAction")}
                        }
                    }
                }
            } else {
                div { class: "set-form-actions",
                    Button { kind: ButtonKind::Primary,
                        disabled: busy || selected.is_none_or(|level| !available(level, always_available)),
                        onclick: move |_| {
                            let current = *choice.peek();
                            choice.set(current.begin(ctx.kill.peek().always_available));
                        },
                        {t!("ui.settings.killSwitch.recoveryApply")}
                    }
                    if selected.is_none() {
                        p { class: "set-hint", {t!("ui.settings.killSwitch.recoveryNone")} }
                    }
                    if busy {
                        span { class: "set-applying", role: "status", Spinner {}
                            {t!("ui.settings.killSwitch.recoveryVerifying")}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Choice, KillSwitchLevel::*};

    #[test]
    fn there_is_no_implicit_choice_or_submission() {
        let initial = Choice::default();
        assert_eq!(initial.selected(), None);
        assert!(matches!(initial.begin(true), Choice::None));
        assert_eq!(Choice::Picked(Off).confirmed(true, true), None);
    }

    #[test]
    fn cancel_has_no_confirmed_action_and_needs_another_apply() {
        let pending = Choice::Picked(Off).begin(true);
        assert_eq!(pending.cancel().confirmed(true, true), None);
        assert_eq!(pending.cancel().selected(), Some(Off));
    }

    #[test]
    fn confirmation_requires_a_current_offer_and_an_available_mode() {
        assert_eq!(
            Choice::Picked(Off).begin(true).confirmed(true, true),
            Some(Off)
        );
        assert_eq!(Choice::Picked(Off).begin(true).confirmed(true, false), None);
        assert_eq!(
            Choice::Picked(Strict).begin(false).confirmed(false, true),
            None
        );
        assert_eq!(
            Choice::Picked(Strict).begin(true).confirmed(false, true),
            None
        );
    }
}
