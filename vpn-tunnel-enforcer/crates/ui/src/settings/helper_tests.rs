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

mod overlapping_edits {
    use super::*;
    use crate::test_support::{attr, button, click, input, settle};
    use dioxus::core::{AttributeValue, ElementId, Mutation, Mutations};
    use std::time::Duration;

    fn start() -> (VirtualDom, Rc<DemoSettingsApi>, Mutations) {
        crate::test_locales::init_locales();
        dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
        let demo = DemoSettingsApi::new("fresh", ThemeMode::default());
        let api: Rc<dyn SettingsApi> = demo.clone();
        let helper: Rc<dyn HelperApi> = Rc::new(DemoHelper::new(HelperScene::Installed));
        let mut dom = VirtualDom::new(Root)
            .with_root_context(api)
            .with_root_context(helper);
        let mut mount = Mutations::default();
        dom.rebuild(&mut mount);
        (dom, demo, mount)
    }

    async fn finish(dom: &mut VirtualDom) {
        settle(dom, 3, 10).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        settle(dom, 6, 10).await;
    }

    #[tokio::test(start_paused = true)]
    async fn new_dns_profile_survives_the_previous_save() {
        let (mut dom, demo, mount) = start();
        let name = attr(
            &dom,
            &mount,
            "placeholder",
            "settings.dnsProfileNamePlaceholder",
        );
        let address = attr(
            &dom,
            &mount,
            "placeholder",
            "settings.dnsPrimaryPlaceholder",
        );
        let add = button(&dom, &mount, "settings.dnsCreate");
        input(&dom, name, "One");
        input(&dom, address, "192.0.2.1");
        settle(&mut dom, 3, 10).await;
        click(&dom, add);
        settle(&mut dom, 3, 10).await;
        input(&dom, name, "Two");
        input(&dom, address, "192.0.2.2");
        finish(&mut dom).await;
        let dns = demo.dns();
        assert_eq!(dns.borrow().profiles.last().unwrap().name, "One");
        click(&dom, add);
        finish(&mut dom).await;
        let snapshot = dns.borrow();
        let next = snapshot.profiles.last().unwrap();
        assert_eq!(next.name, "Two");
        assert_eq!(next.address, "192.0.2.2");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_exception_does_not_clear_the_next_value_and_label() {
        let (mut dom, demo, mount) = start();
        let value = attr(
            &dom,
            &mount,
            "placeholder",
            "killSwitch.valuePlaceholderApp",
        );
        let label = attr(&dom, &mount, "placeholder", "killSwitch.labelPlaceholder");
        let add = button(&dom, &mount, "common.add");
        input(&dom, value, r"C:\Test\One.exe");
        settle(&mut dom, 3, 10).await;
        click(&dom, add);
        settle(&mut dom, 3, 10).await;
        input(&dom, value, r"C:\Test\Two.exe");
        input(&dom, label, "Second");
        finish(&mut dom).await;
        let kill = demo.kill_switch();
        assert_eq!(
            kill.borrow().exceptions.last().unwrap().value,
            r"C:\Test\One.exe"
        );
        click(&dom, add);
        finish(&mut dom).await;
        let snapshot = kill.borrow();
        let next = snapshot.exceptions.last().unwrap();
        assert_eq!(next.value, r"C:\Test\Two.exe");
        assert_eq!(next.label, "Second");
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_app_picker_does_not_overwrite_manual_entry() {
        let (mut dom, demo, mount) = start();
        let value = attr(
            &dom,
            &mount,
            "placeholder",
            "killSwitch.valuePlaceholderApp",
        );
        let browse = button(&dom, &mount, "killSwitch.browseApp");
        let add = button(&dom, &mount, "common.add");
        click(&dom, browse);
        settle(&mut dom, 3, 10).await;
        input(&dom, value, r"C:\Test\Picked.exe");
        finish(&mut dom).await;
        click(&dom, add);
        finish(&mut dom).await;
        assert_eq!(
            demo.kill_switch().borrow().exceptions.last().unwrap().value,
            r"C:\Test\Picked.exe"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_rule_can_be_typed_while_the_previous_rule_is_saving() {
        let (mut dom, demo, mount) = start();
        let add = button(&dom, &mount, "domainRouting.addRule");
        click(&dom, add);
        let mut form = Mutations::default();
        dom.render_immediate(&mut form);
        let pattern = attr(
            &dom,
            &form,
            "placeholder",
            "domainRouting.patternPlaceholder",
        );
        let save = attr(&dom, &form, "aria-label", "common.save");
        input(&dom, pattern, "first.example");
        settle(&mut dom, 3, 10).await;
        click(&dom, save);
        settle(&mut dom, 3, 10).await;
        input(&dom, pattern, "second.example");
        finish(&mut dom).await;
        let rules = demo.domains();
        assert_eq!(
            rules.borrow().rules.last().unwrap().pattern,
            "first.example"
        );
        click(&dom, save);
        finish(&mut dom).await;
        assert_eq!(
            rules.borrow().rules.last().unwrap().pattern,
            "second.example"
        );
    }

    async fn pick_file(dom: &mut VirtualDom, pick: ElementId) -> Mutations {
        click(dom, pick);
        settle(dom, 3, 10).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut edits = Mutations::default();
        for _ in 0..6 {
            tokio::select! {
                () = dom.wait_for_work() => {}
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            dom.render_immediate(&mut edits);
        }
        edits
    }

    async fn preview(dom: &mut VirtualDom, pick: ElementId) -> ElementId {
        let edits = pick_file(dom, pick).await;
        button(dom, &edits, "ui.settings.domains.importApply")
    }

    #[tokio::test(start_paused = true)]
    async fn import_finishes_before_another_picker_can_replace_the_preview() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "domainRouting.import");
        let apply = preview(&mut dom, pick).await;
        click(&dom, apply);
        settle(&mut dom, 3, 10).await;
        click(&dom, pick);
        // The demo picker finishes in 400ms; import takes 500ms. Unmounting
        // the first preview here would cancel the import job that it owned.
        settle(&mut dom, 3, 10).await;
        tokio::time::advance(Duration::from_millis(400)).await;
        settle(&mut dom, 3, 10).await;
        finish(&mut dom).await;
        assert_eq!(demo.domains().borrow().rules.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_replacement_cannot_apply_the_previous_preview() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "domainRouting.import");
        let apply = preview(&mut dom, pick).await;
        click(&dom, pick);
        settle(&mut dom, 3, 10).await;
        click(&dom, apply);
        let mut edits = Mutations::default();
        dom.render_immediate(&mut edits);
        assert!(
            !edits.edits.iter().any(|m| matches!(m,
                Mutation::SetAttribute {name: "aria-busy", id, value: AttributeValue::Text(v), ..}
                    if *id == apply && v == "true"
            )),
            "the old preview must not start a write while a new pick is pending"
        );
        finish(&mut dom).await;
        assert!(demo.domains().borrow().rules.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn closing_or_unmounting_releases_the_pending_file_synchronously() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "settings.importSettings");
        let opened = pick_file(&mut dom, pick).await;
        assert!(demo.has_config_preview());
        click(&dom, button(&dom, &opened, "common.cancel"));
        assert!(
            !demo.has_config_preview(),
            "Cancel must release the file before the next poll"
        );
        finish(&mut dom).await;
        pick_file(&mut dom, pick).await;
        assert!(demo.has_config_preview());
        drop(dom);
        assert!(!demo.has_config_preview(), "no stale file after unmount");
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_settings_window_cannot_discard_another_windows_preview() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "settings.importSettings");
        pick_file(&mut dom, pick).await;
        assert!(demo.has_config_preview());
        let other = demo.pick_config_import().await.unwrap().unwrap();
        drop(dom);
        demo.apply_config_import(other.id, other.sections, Default::default())
            .await
            .expect("the replacement is still valid");
    }

    async fn watch_transfer(dom: &mut VirtualDom) -> Shown {
        let mut seen = Shown::default();
        let until = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            tokio::select! {
                () = dom.wait_for_work() => dom.render_immediate(&mut seen),
                () = tokio::time::sleep_until(until) => return seen,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_replacement_config_pick_owns_the_preview_until_it_finishes() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "settings.importSettings");
        let opened = pick_file(&mut dom, pick).await;
        let apply = button(&dom, &opened, "settings.applyImport");
        click(&dom, pick);
        // Another queued event may arrive before the disabled state has rendered.
        click(&dom, apply);
        let seen = watch_transfer(&mut dom).await;
        assert!(
            !seen.shows(&text(&dom, "settings.importSuccess")),
            "no stale success over the new pick"
        );
        assert!(demo.has_config_preview());
        drop(dom);
        assert!(
            !demo.has_config_preview(),
            "the new pick is still owned by its panel"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_native_import_never_flashes_success() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "settings.importSettings");
        let opened = pick_file(&mut dom, pick).await;
        demo.cancel_next_config_apply.set(true);
        click(&dom, button(&dom, &opened, "settings.applyImport"));
        let seen = watch_transfer(&mut dom).await;
        assert!(!seen.shows(&text(&dom, "settings.importSuccess")));
        assert!(!seen.shows(&text(&dom, "settings.importError")));
        assert!(
            !demo.has_config_preview(),
            "the cancelled attempt was single use"
        );
        assert!(seen.shows(&text(&dom, "ui.settings.transfer.consumed")));
        let replacement = pick_file(&mut dom, pick).await;
        click(&dom, button(&dom, &replacement, "settings.applyImport"));
        let seen = watch_transfer(&mut dom).await;
        assert!(
            seen.shows(&text(&dom, "settings.importSuccess")),
            "only the fresh file succeeded"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_export_cannot_use_up_the_import_preview_on_a_queued_apply() {
        let (mut dom, demo, mount) = start();
        let pick = button(&dom, &mount, "settings.importSettings");
        let opened = pick_file(&mut dom, pick).await;
        let apply = button(&dom, &opened, "settings.applyImport");
        let export = button(&dom, &mount, "settings.exportSettings");
        click(&dom, export);
        // Both events arrived before the disabled state reached the renderer.
        click(&dom, apply);
        settle(&mut dom, 3, 10).await;
        assert!(demo.has_config_preview(), "export owns the transfer lane");
        finish(&mut dom).await;
        click(&dom, apply);
        let shown = watch_transfer(&mut dom).await;
        assert!(shown.shows(&text(&dom, "settings.importSuccess")));
        assert!(!demo.has_config_preview());
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_export_retires_the_first_success_and_gets_its_own_deadline() {
        async fn after(dom: &mut VirtualDom, ms: u64) -> Mutations {
            tokio::time::advance(Duration::from_millis(ms)).await;
            let mut edits = Mutations::default();
            for _ in 0..4 {
                tokio::select! {
                    () = dom.wait_for_work() => {}
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                dom.render_immediate(&mut edits);
            }
            edits
        }

        fn status(edits: &Mutations, expected: &str) -> ElementId {
            let mut parent = None;
            for edit in &edits.edits {
                match edit {
                    Mutation::LoadTemplate { id, .. } => parent = Some(*id),
                    Mutation::CreateTextNode { value, .. } if value == expected => {
                        return parent.expect("status line");
                    }
                    _ => {}
                }
            }
            panic!("no success line");
        }

        fn removed(edits: &Mutations, target: ElementId) -> bool {
            edits.edits.iter().any(|e| {
                matches!(e,
                    Mutation::ReplaceWith { id, .. } | Mutation::Remove { id } if *id == target
                )
            })
        }

        let (mut dom, _, mount) = start();
        let export = button(&dom, &mount, "settings.exportSettings");
        let success = text(&dom, "settings.exportSuccess");
        click(&dom, export);
        settle(&mut dom, 3, 10).await;
        let first = status(&after(&mut dom, 800).await, &success);
        click(&dom, export);
        assert!(
            removed(&after(&mut dom, 0).await, first),
            "do not imply a second export has already succeeded"
        );
        let second = status(&after(&mut dom, 800).await, &success);
        assert!(
            !removed(&after(&mut dom, 2300).await, second),
            "the first timer dismissed the second result"
        );
        assert!(removed(&after(&mut dom, 900).await, second));
    }
}
