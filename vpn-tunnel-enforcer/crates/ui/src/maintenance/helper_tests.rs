//! The Maintenance page in each helper service state (p-noadmin-ui), unelevated unless the
//! scene says otherwise: the protection read-back and the repair steps say up front what needs
//! the service (or is not in this version) instead of failing after «Починить».
use std::rc::Rc;

use dioxus::prelude::*;

use super::demo::{DemoMaintenanceApi, Scene};
use super::{MaintenanceApi, MaintenancePage};
use crate::helper::HelperApi;
use crate::helper::demo::{DemoHelper, HelperScene};
use crate::test_support::{Shown, shown};
use crate::widgets::Toasts;

#[component]
fn Root() -> Element {
    Toasts::use_provider();
    rsx! {
        MaintenancePage {}
    }
}

async fn page(scene: HelperScene) -> (VirtualDom, Shown) {
    crate::test_locales::init_locales();
    let demo = DemoMaintenanceApi::new(Scene::Off);
    if scene == HelperScene::Missing {
        demo.without_service();
    }
    let api: Rc<dyn MaintenanceApi> = demo;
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

#[test]
fn only_a_completed_success_draws_the_check_icon() {
    use super::view::Mark;
    use crate::widgets::{Icon, IconGlyph};
    use vpnte_base::types::Verdict;

    let paths = |root: fn() -> Element| {
        let mut seen = Shown::default();
        VirtualDom::new(root).rebuild(&mut seen);
        seen.attrs
            .into_iter()
            .filter(|(name, _)| *name == "d")
            .collect::<Vec<_>>()
    };
    let check = paths(|| rsx! { Icon { glyph: IconGlyph::Check } });
    assert!(!check.is_empty());
    assert_eq!(
        paths(|| rsx! { Mark { verdict: Some(Verdict::Ok) } }),
        check
    );
    assert!(
        paths(|| rsx! {
            Mark { verdict: Some(Verdict::Ok), running: true }
            Mark { verdict: None }
            Mark { verdict: Some(Verdict::NotChecked) }
            Mark { verdict: Some(Verdict::Warn) }
            Mark { verdict: Some(Verdict::Fail) }
        })
        .is_empty()
    );
}

/// No service: no filters to read back is said calmly (not a failure), the kill switch's line
/// offers the install once. No administrator request for a hypothetical old version.
#[tokio::test]
async fn without_the_service_the_page_says_so_before_a_click() {
    let (dom, seen) = page(HelperScene::Missing).await;
    assert!(seen.shows(&text(&dom, "ui.maintenance.protection.state.proxyOnly")));
    assert!(seen.has("data-helper", "kill-switch"), "{:?}", seen.texts);
    assert!(seen.shows(&text(&dom, "ui.helper.killSwitch")));
    assert_eq!(
        seen.texts
            .iter()
            .filter(|t| **t == text(&dom, "ui.helper.install"))
            .count(),
        1
    );
    assert!(seen.shows(&text(&dom, "ui.helper.viaService")));
    assert!(!seen.shows(&text(&dom, "ui.maintenance.steps.legacyNeedsAdmin")));
    assert!(!seen.has("data-step", "legacy"));
}

/// An installed helper is sufficient for the regular repair.
#[tokio::test]
async fn with_the_service_no_extra_privileges_are_requested() {
    for scene in [HelperScene::Installed, HelperScene::Older] {
        let (dom, seen) = page(scene).await;
        assert!(!seen.has("data-helper", "kill-switch"), "{scene:?}");
        assert!(
            !seen.shows(&text(&dom, "ui.helper.viaService")),
            "{scene:?}"
        );
        assert!(!seen.shows(&text(&dom, "ui.helper.install")), "{scene:?}");
        assert!(
            !seen.shows(&text(&dom, "ui.maintenance.steps.legacyNeedsAdmin")),
            "{scene:?}"
        );
        assert!(seen.has("data-step", "legacy"));
        assert!(seen.shows(&text(&dom, "ui.maintenance.steps.legacyCheck")));
        assert!(!seen.shows(&text(&dom, "ui.maintenance.steps.legacy")));
        assert!(!seen.shows(&text(&dom, "ui.maintenance.protection.state.proxyOnly")));
    }
}

/// Elevated without the service: every step runs in-process; nothing is marked.
#[tokio::test]
async fn an_elevated_app_marks_nothing() {
    let (dom, seen) = page(HelperScene::Elevated).await;
    assert!(seen.has("data-step", "legacy"));
    assert!(seen.shows(&text(&dom, "ui.maintenance.steps.legacy")));
    assert!(!seen.shows(&text(&dom, "ui.maintenance.steps.legacyCheck")));
    assert!(!seen.has("data-helper", "kill-switch"));
    for key in [
        "ui.helper.viaService",
        "ui.maintenance.steps.legacyNeedsAdmin",
        "ui.helper.install",
    ] {
        assert!(!seen.shows(&text(&dom, key)), "{key}");
    }
}
