//! Links and QR codes from phones and messengers (RU-2026 item 4): the overlay that opens the
//! Servers page for a link Windows handed over, the page hook that puts it into the add dialog,
//! and the add dialog's sources (clipboard, key file, QR picture, QR on screen). Every source
//! only fills the dialog: the user confirms with «Добавить».
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use dioxus::desktop::{DesktopContext, use_window};
use dioxus::prelude::*;
#[cfg(windows)]
use tokio::sync::oneshot;
use vpnte_base::ErrorKind;

use super::actions::Actions;
use super::api::use_servers_api;
use crate::pages::{Page, use_nav};
use crate::t;
#[cfg(windows)]
use crate::tray::show_window;
use crate::widgets::{Button, ButtonKind, UiError};

/// How long the hidden window needs to leave the screen before it is read (DWM animation).
#[cfg(windows)]
const HIDE_SETTLE: Duration = Duration::from_millis(350);

/// Mount once under the shell (the root's overlays): each link Windows hands the app opens the
/// Servers page, whose add dialog takes it.
#[component]
pub fn LinkHandoff() -> Element {
    let api = use_servers_api();
    let nav = use_nav();
    use_future(move || {
        let mut arrivals = api.link_arrivals();
        async move {
            let mut seen = 0;
            loop {
                let seq = *arrivals.borrow_and_update();
                if seq != seen {
                    seen = seq;
                    nav.go(Page::Servers);
                }
                if arrivals.changed().await.is_err() {
                    return;
                }
            }
        }
    });
    rsx! {}
}

/// The page's side: each handed-over link opens the add dialog with it (once). While the dialog
/// imports or reads a source the link waits in the inbox (that work would overwrite it) and
/// opens as soon as the dialog is free: a clicked link is never lost.
pub(crate) fn use_link_intake(actions: &Actions) {
    let mut arrived = use_signal(|| 0u64);
    let api = actions.api.clone();
    use_future(move || {
        let mut arrivals = api.link_arrivals();
        async move {
            loop {
                arrived.set(*arrivals.borrow_and_update());
                if arrivals.changed().await.is_err() {
                    return;
                }
            }
        }
    });
    let actions = actions.clone();
    use_effect(move || {
        let _arrival = *arrived.read();
        let free = {
            let f = actions.store.add.read();
            !f.busy && !f.reading
        };
        if free && let Some(link) = actions.api.take_link() {
            offer_link(&actions, link);
        }
    });
}

/// Puts `link` into the free add dialog, with the new-group defaults, and opens it.
pub(super) fn offer_link(actions: &Actions, link: String) {
    let (mut form, mut open) = (actions.store.add, actions.store.add_open);
    form.write().linked(link);
    open.set(true);
}

/// Where the add dialog's text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Clipboard,
    File,
    QrFile,
    QrScreen,
}

/// The source buttons above the key field.
#[component]
pub(crate) fn AddSources() -> Element {
    let actions = use_context::<Actions>();
    #[cfg(windows)]
    let desktop = use_window();
    let f = actions.store.add.read();
    let off = f.busy || f.reading;
    drop(f);
    let button = |source: Source, label: String, title: String| {
        let actions = actions.clone();
        #[cfg(windows)]
        let click = {
            let desktop = desktop.clone();
            move |_| fill(&actions, desktop.clone(), source)
        };
        #[cfg(not(windows))]
        let click = move |_| fill(&actions, source);
        rsx! {
            Button {
                kind: ButtonKind::Ghost,
                small: true,
                disabled: off,
                title,
                onclick: click,
                {label}
            }
        }
    };
    rsx! {
        div { class: "srv-add-sources", role: "group", aria_label: t!("ui.servers.phones.sources"),
            span { class: "w-field-label", {t!("ui.servers.phones.sources")} }
            {button(Source::Clipboard, t!("ui.servers.phones.clipboard"), t!("ui.servers.phones.clipboardTitle"))}
            {button(Source::File, t!("ui.servers.phones.file"), t!("ui.servers.phones.fileTitle"))}
            {button(Source::QrFile, t!("ui.servers.phones.qrFile"), t!("ui.servers.phones.qrFileTitle"))}
            {button(Source::QrScreen, t!("ui.servers.phones.qrScreen"), t!("ui.servers.phones.qrScreenTitle"))}
        }
    }
}

/// Reads `source` in the page's scope (the dialog may close meanwhile) and puts the text into the
/// draft; a dismissed dialog changes nothing, a failure shows under the field.
fn fill(actions: &Actions, #[cfg(windows)] desktop: DesktopContext, source: Source) {
    let mut form = actions.store.add;
    if form.peek().reading || form.peek().busy {
        return;
    }
    form.write().reading = true;
    let api = actions.api.clone();
    actions.spawn(async move {
        let result = match source {
            Source::Clipboard => api.read_clipboard().await.map(Some),
            Source::File => api.read_key_file().await,
            Source::QrFile => api.scan_qr_file().await,
            #[cfg(not(windows))]
            Source::QrScreen => Err(vpnte_base::AppError::conflict(vpnte_base::Msg::new(
                "ui.helper.notInVersion",
            ))),
            #[cfg(windows)]
            Source::QrScreen => {
                // Our own window would cover what the user wants read; it comes back as soon as
                // the screen is read, not after the slower decoding.
                desktop.window.set_visible(false);
                tokio::time::sleep(HIDE_SETTLE).await;
                let (captured, read) = oneshot::channel();
                let back = async {
                    let _ = read.await;
                    show_window(&desktop);
                };
                let (scan, ()) = tokio::join!(api.scan_qr_screen(captured), back);
                scan.map(Some)
            }
        };
        finish_read(&mut form.write(), source, result);
    });
}

fn finish_read(
    f: &mut super::state::AddForm,
    source: Source,
    result: vpnte_base::AppResult<Option<String>>,
) {
    f.reading = false;
    match result {
        Ok(Some(text)) => {
            // A QR code can name a different provider. Never send that provider
            // an earlier draft's headers or HWID; the chosen local group stays.
            if matches!(source, Source::QrFile | Source::QrScreen) {
                f.input = text;
                f.error = None;
                f.from_link = false;
                f.request = super::model::SubscriptionRequest {
                    from_outside: true,
                    ..Default::default()
                };
            } else {
                f.edit_input(text);
            }
        }
        Ok(None) => {}
        Err(err) if err.kind == ErrorKind::Cancelled => {}
        Err(err) => f.error = Some(UiError::from(&err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servers::state::AddForm;
    use crate::servers::{AddTarget, SubscriptionRequest};

    fn draft() -> AddForm {
        AddForm {
            reading: true,
            input: "https://a.example/sub".into(),
            target: AddTarget::Group("chosen".into()),
            request: SubscriptionRequest {
                send_hwid: true,
                headers: "X-Panel-Token: fixture".into(),
                from_outside: false,
            },
            ..AddForm::default()
        }
    }

    #[test]
    fn both_qr_inputs_start_without_the_previous_providers_request_data() {
        for source in [Source::QrFile, Source::QrScreen] {
            let mut f = draft();
            let scanned = "https://b.example/sub";
            finish_read(&mut f, source, Ok(Some(scanned.into())));
            assert!(!f.reading && !f.from_link);
            assert_eq!(f.input, scanned);
            assert_eq!(f.target, AddTarget::Group("chosen".into()));
            assert!(f.request.from_outside);
            assert!(f.request.headers.is_empty());
            assert!(!f.request.send_hwid);
        }
    }

    #[test]
    fn changing_provider_via_paste_or_file_leaves_request_data_behind() {
        for source in [Source::Clipboard, Source::File] {
            for new in [
                "https://b.example/sub",
                "http://a.example/sub",
                "https://a.example:8080/sub",
                "hiddify://import/https://b.example/new",
                "key list",
                "",
            ] {
                let mut f = draft();
                finish_read(&mut f, source, Ok(Some(new.into())));
                assert_eq!(f.target, draft().target);
                assert_eq!(f.input, new);
                assert_eq!(f.request, SubscriptionRequest::default());
            }
        }
    }

    #[test]
    fn a_path_correction_or_first_paste_keeps_the_chosen_request_data() {
        for old in ["https://a.example/sub", ""] {
            let mut f = draft();
            f.input = old.into();
            finish_read(
                &mut f,
                Source::Clipboard,
                Ok(Some("https://A.example/new?q=1".into())),
            );
            assert_eq!(f.request, draft().request);
        }
    }

    #[test]
    fn a_duplicate_paste_does_not_change_the_origin_of_a_handed_over_link() {
        let mut f = draft();
        f.linked("https://a.example/sub".into());
        finish_read(
            &mut f,
            Source::Clipboard,
            Ok(Some(" https://a.example/sub ".into())),
        );
        assert!(f.request.from_outside && f.from_link);
    }

    #[test]
    fn cancelled_qr_read_keeps_the_request_with_its_original_input() {
        let mut f = draft();
        finish_read(&mut f, Source::QrFile, Ok(None));
        assert!(!f.reading);
        assert_eq!(f.input, draft().input);
        assert_eq!(f.request, draft().request);
    }
}
