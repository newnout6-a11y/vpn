//! Drive a real Dioxus click against the reference backend. In particular a second
//! click in the same render and an in-flight stop must not produce a success signal.
use super::*;
use crate::panels::demo::{DemoPanels, DemoScene};
use crate::test_support::{attr, click, settle};
use dioxus::core::{AttributeValue, Mutation, Mutations};
use std::cell::RefCell;

#[derive(Default, Clone)]
struct Feedback {
    mascot: Rc<RefCell<Vec<MascotEvent>>>,
    notices: Rc<RefCell<Vec<Notice>>>,
}

fn root() -> Element {
    let api = use_context::<Rc<dyn PanelsApi>>();
    let view = use_signal(|| api.proxies().borrow().clone());
    let Feedback { mascot, notices } = use_context::<Feedback>();
    rsx! {
        ProxiesPanel {
            view,
            active: None,
            on_mascot: move |event| mascot.borrow_mut().push(event),
            on_notice: move |notice| notices.borrow_mut().push(notice),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stop_announcements_follow_the_reply_not_the_click() {
    crate::test_locales::init_locales();
    dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
    for (all, event, title, remaining) in [
        (false, MascotEvent::ProxyStop, "ui.panels.proxy.stopped", 1),
        (
            true,
            MascotEvent::ProxyStopAll,
            "ui.panels.proxy.stoppedAll",
            0,
        ),
    ] {
        let (api, _feed) = DemoPanels::handle(DemoScene::Connected);
        let feedback = Feedback::default();
        let mut dom = VirtualDom::new(root)
            .with_root_context(api.clone())
            .with_root_context(feedback.clone());
        let mut mount = Mutations::default();
        dom.rebuild(&mut mount);
        let button = if all {
            attr(&dom, &mount, "title", "ui.panels.proxy.stopAllTitle")
        } else {
            let stop = dom.in_runtime(|| tr(&Msg::new("ui.panels.proxy.stop").arg("slot", 1)));
            mount
                .edits
                .iter()
                .find_map(|m| match m {
                    Mutation::SetAttribute {
                        id,
                        name: "aria-label",
                        value: AttributeValue::Text(v),
                        ..
                    } if *v == stop => Some(*id),
                    _ => None,
                })
                .expect("accessible stop action on the first slot")
        };
        click(&dom, button);
        click(&dom, button);
        settle(&mut dom, 3, 10).await;
        assert_eq!(api.proxies().borrow().rows.len(), 2);
        assert!(feedback.mascot.borrow().is_empty());
        assert!(feedback.notices.borrow().is_empty());
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        settle(&mut dom, 4, 10).await;
        assert_eq!(api.proxies().borrow().rows.len(), remaining);
        assert_eq!(feedback.mascot.borrow().as_slice(), [event]);
        let notices = feedback.notices.borrow();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].title.key, title);
    }
}
