//! The Settings page in each helper service state (p-noadmin-ui), unelevated unless the scene
//! says otherwise: what needs the service says so where it lives, with its install where that
//! helps; nothing extra while it works; nothing offered that cannot run.
use std::rc::Rc;

use dioxus::prelude::*;

use super::demo::DemoSettingsApi;
use super::{SettingsApi, SettingsPage};
use crate::helper::HelperApi;
use crate::helper::demo::{DemoHelper, HelperScene};
use crate::pages::{Page, PageHost, PageRegistry, use_nav_provider};
use crate::test_support::{Shown, shown};
use crate::theme::ThemeMode;
use crate::widgets::Toasts;

#[component]
fn Root() -> Element {
    let advanced = use_signal(|| true);
    use_nav_provider(Page::Settings, advanced.into());
    Toasts::use_provider();
    let mut registry = PageRegistry::new();
    registry.register(Page::Settings, SettingsPage);
    rsx! {
        PageHost { registry }
    }
}

async fn page(scene: HelperScene) -> (VirtualDom, Shown) {
    crate::test_locales::init_locales();
    let demo = DemoSettingsApi::new("default", ThemeMode::default());
    demo.set_always_available(matches!(scene, HelperScene::Installed | HelperScene::Older));
    let api: Rc<dyn SettingsApi> = demo;
    let helper: Rc<dyn HelperApi> = Rc::new(DemoHelper::new(scene));
    let mut dom = VirtualDom::new(Root)
        .with_root_context(api)
        .with_root_context(helper);
    let seen = shown(&mut dom).await;
    (dom, seen)
}

fn text(dom: &VirtualDom, key: &str) -> String {
    dom.in_runtime(|| crate::lang::translate_now(key, &[]))
}

fn count(seen: &Shown, text: &str) -> usize {
    seen.texts.iter().filter(|t| *t == text).count()
}

/// No service: Tunnel mode and the kill switch say they work through it, each with the
/// install; browser policies are not in this version (no buttons); the exceptions stay
/// read-only; «Всегда» needs no note of its own.
#[tokio::test]
async fn without_the_service_each_privileged_control_says_so_up_front() {
    let (dom, seen) = page(HelperScene::Missing).await;
    assert!(seen.has("data-helper", "tunnel"), "{:?}", seen.texts);
    assert!(seen.has("data-helper", "kill-switch"));
    assert!(seen.has("data-helper", "policies"));
    assert!(seen.shows(&text(&dom, "ui.helper.tunnel")));
    assert!(seen.shows(&text(&dom, "ui.helper.killSwitch")));
    assert!(seen.shows(&text(&dom, "ui.helper.notInVersion")));
    assert_eq!(count(&seen, &text(&dom, "ui.helper.install")), 2);
    assert!(!seen.shows(&text(&dom, "ui.settings.browser.apply")));
    assert!(!seen.shows(&text(&dom, "killSwitch.addException")));
    assert!(!seen.shows(&text(&dom, "ui.settings.killSwitch.needsService")));
}

/// Installed: Tunnel mode and the kill switch say nothing; the exceptions can be added; the
/// browser policies are still not in this version (the service carries no registry writes).
#[tokio::test]
async fn an_installed_service_leaves_only_what_this_version_lacks() {
    let (dom, seen) = page(HelperScene::Installed).await;
    assert!(!seen.has("data-helper", "tunnel"));
    assert!(!seen.has("data-helper", "kill-switch"));
    assert!(seen.has("data-helper", "policies"));
    assert!(!seen.shows(&text(&dom, "ui.helper.install")));
    assert!(seen.shows(&text(&dom, "killSwitch.addException")));
    assert!(!seen.shows(&text(&dom, "ui.settings.browser.apply")));
}

/// An older service (one protocol version back, the oldest the app links to) carries Tunnel mode
/// and the kill switch as it is and updates itself: no line, no install (p-fix-review8: the
/// app-scope line could no longer show after protocol 5).
#[tokio::test]
async fn an_older_service_says_nothing_and_offers_no_install() {
    let (dom, seen) = page(HelperScene::Older).await;
    assert!(!seen.has("data-helper", "tunnel"));
    assert!(!seen.has("data-helper", "kill-switch"));
    assert!(!seen.shows(&text(&dom, "ui.helper.install")));
}

/// An elevated app without the service: everything it hosts works in-process, as before; no
/// line, no install, the browser buttons are there.
#[tokio::test]
async fn an_elevated_app_works_in_process_without_a_line() {
    let (dom, seen) = page(HelperScene::Elevated).await;
    for id in ["tunnel", "kill-switch", "policies"] {
        assert!(!seen.has("data-helper", id), "{id}");
    }
    assert!(!seen.shows(&text(&dom, "ui.helper.install")));
    assert!(seen.shows(&text(&dom, "ui.settings.browser.apply")));
    assert!(seen.shows(&text(&dom, "killSwitch.addException")));
}

/// A real switch and both Save clicks in the settings page. The second edit
/// restores the still-live value while the first write is waiting for its reply.
#[tokio::test(start_paused = true)]
async fn reverting_during_save_still_requires_the_next_explicit_save() {
    use crate::test_support::{click, settle};
    use dioxus::core::{AttributeValue, Mutation, Mutations};
    use std::time::Duration;

    crate::test_locales::init_locales();
    dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
    let demo = DemoSettingsApi::new("fresh", ThemeMode::default());
    let api: Rc<dyn SettingsApi> = demo.clone();
    let helper: Rc<dyn HelperApi> = Rc::new(DemoHelper::new(HelperScene::Missing));
    let mut dom = VirtualDom::new(Root)
        .with_root_context(api)
        .with_root_context(helper);
    let mut mount = Mutations::default();
    dom.rebuild(&mut mount);
    let label = text(&dom, "ui.settings.behaviour.tray");
    let at = mount
        .edits
        .iter()
        .position(|m| matches!(m, Mutation::CreateTextNode {value, ..} if value == &label))
        .expect("tray switch label");
    let target = mount.edits[..at]
        .iter()
        .rev()
        .find_map(|m| match m {
            Mutation::SetAttribute {
                name: "for",
                value: AttributeValue::Text(v),
                ..
            } => Some(v),
            _ => None,
        })
        .expect("switch label's target");
    let tray = mount
        .edits
        .iter()
        .find_map(|m| match m {
            Mutation::SetAttribute {
                name: "id",
                value: AttributeValue::Text(v),
                id,
                ..
            } if v == target => Some(*id),
            _ => None,
        })
        .expect("labelled button");

    assert!(demo.live().minimize_to_tray);
    click(&dom, tray);
    let mut edits = Mutations::default();
    dom.render_immediate(&mut edits);
    let save = edits
        .edits
        .iter()
        .find_map(|m| match m {
            Mutation::SetAttribute {
                name: "class",
                value: AttributeValue::Text(v),
                id,
                ..
            } if v.contains("is-primary") => Some(*id),
            _ => None,
        })
        .expect("save button");
    click(&dom, save);
    settle(&mut dom, 3, 10).await;
    click(&dom, tray);
    settle(&mut dom, 3, 10).await;
    assert!(
        demo.live().minimize_to_tray,
        "the first save is still pending"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    settle(&mut dom, 6, 10).await;
    assert!(
        !demo.live().minimize_to_tray,
        "only the first edit was saved"
    );
    click(&dom, save);
    settle(&mut dom, 3, 10).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    settle(&mut dom, 6, 10).await;
    assert!(
        demo.live().minimize_to_tray,
        "the second save restores the user's choice"
    );
}
