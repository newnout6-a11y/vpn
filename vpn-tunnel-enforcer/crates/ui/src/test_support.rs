//! Helpers for the component tests that drive a `VirtualDom` without a webview.

use std::rc::Rc;
use std::time::Duration;

use dioxus::core::{AttributeValue, ElementId, Mutation, Mutations, NoOpMutations};
use dioxus::prelude::*;

/// Runs `rounds` rounds of "wait for work (at most `step_ms`), then render": enough for spawned
/// tasks and the state they publish to reach the DOM.
pub(crate) async fn settle(dom: &mut VirtualDom, rounds: usize, step_ms: u64) {
    for _ in 0..rounds {
        tokio::select! {
            () = dom.wait_for_work() => {}
            () = tokio::time::sleep(Duration::from_millis(step_ms)) => {}
        }
        dom.render_immediate(&mut NoOpMutations);
    }
}

/// What a `VirtualDom` was asked to show: every text it created or set, and every dynamic
/// attribute with a text value (`data-*` markers), in order. Render tests read pages through it.
#[derive(Default)]
pub(crate) struct Shown {
    pub texts: Vec<String>,
    pub attrs: Vec<(&'static str, String)>,
}

impl Shown {
    /// A text node with exactly `text`.
    pub(crate) fn shows(&self, text: &str) -> bool {
        self.texts.iter().any(|t| t == text)
    }

    /// An attribute `name` with exactly `value`.
    pub(crate) fn has(&self, name: &str, value: &str) -> bool {
        self.attrs.iter().any(|(n, v)| *n == name && v == value)
    }
}

impl dioxus::core::WriteMutations for Shown {
    fn append_children(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn assign_node_id(&mut self, _: &'static [u8], _: dioxus::core::ElementId) {}
    fn create_placeholder(&mut self, _: dioxus::core::ElementId) {}
    fn create_text_node(&mut self, value: &str, _: dioxus::core::ElementId) {
        self.texts.push(value.to_owned());
    }
    fn load_template(&mut self, _: dioxus::core::Template, _: usize, _: dioxus::core::ElementId) {}
    fn replace_node_with(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn replace_placeholder_with_nodes(&mut self, _: &'static [u8], _: usize) {}
    fn insert_nodes_after(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn insert_nodes_before(&mut self, _: dioxus::core::ElementId, _: usize) {}
    fn set_attribute(
        &mut self,
        name: &'static str,
        _: Option<&'static str>,
        value: &dioxus::core::AttributeValue,
        _: dioxus::core::ElementId,
    ) {
        if let dioxus::core::AttributeValue::Text(text) = value {
            self.attrs.push((name, text.clone()));
        }
    }
    fn set_node_text(&mut self, value: &str, _: dioxus::core::ElementId) {
        self.texts.push(value.to_owned());
    }
    fn create_event_listener(&mut self, _: &'static str, _: dioxus::core::ElementId) {}
    fn remove_event_listener(&mut self, _: &'static str, _: dioxus::core::ElementId) {}
    fn remove_node(&mut self, _: dioxus::core::ElementId) {}
    fn push_root(&mut self, _: dioxus::core::ElementId) {}
}

/// Builds the whole tree and lets its tasks (signal pumps, pushed state) run a few rounds,
/// recording everything shown.
pub(crate) async fn shown(dom: &mut VirtualDom) -> Shown {
    let mut seen = Shown::default();
    dom.rebuild(&mut seen);
    for _ in 0..6 {
        tokio::select! {
            () = dom.wait_for_work() => {}
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        dom.render_immediate(&mut seen);
    }
    seen
}

/// A mouse click on `id`, as the webview would send it.
pub(crate) fn click(dom: &VirtualDom, id: dioxus::core::ElementId) {
    let data = dioxus::html::PlatformEventData::new(Box::new(
        dioxus::html::SerializedMouseData::default(),
    ));
    let event = dioxus::core::Event::new(Rc::new(data) as Rc<dyn std::any::Any>, true);
    dom.runtime().handle_event("click", event, id);
}

fn text(dom: &VirtualDom, key: &str) -> String {
    dom.in_runtime(|| crate::lang::translate_now(key, &[]))
}

pub(crate) fn attr(dom: &VirtualDom, edits: &Mutations, name: &str, key: &str) -> ElementId {
    let expected = text(dom, key);
    edits
        .edits
        .iter()
        .find_map(|m| match m {
            Mutation::SetAttribute {
                name: n,
                value: AttributeValue::Text(v),
                id,
                ..
            } if *n == name && v == &expected => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no {name} for {key}"))
}

pub(crate) fn button(dom: &VirtualDom, edits: &Mutations, key: &str) -> ElementId {
    let label = text(dom, key);
    let mut last = None;
    for m in &edits.edits {
        match m {
            Mutation::SetAttribute {
                name: "class",
                value: AttributeValue::Text(v),
                id,
                ..
            } if v.starts_with("w-btn ") => last = Some(*id),
            Mutation::CreateTextNode { value, .. } if value == &label => {
                return last.expect("button");
            }
            _ => {}
        }
    }
    panic!("no button for {key}")
}

pub(crate) fn input(dom: &VirtualDom, id: ElementId, value: &str) {
    let data = dioxus::html::PlatformEventData::new(Box::new(
        dioxus::html::SerializedFormData::new(value.to_owned(), Vec::new()),
    ));
    let event = dioxus::core::Event::new(Rc::new(data) as Rc<dyn std::any::Any>, true);
    dom.runtime().handle_event("input", event, id);
}

/// Wait for a mounted page to change a specific line, without assuming the
/// number of unrelated mutations. The deadlines use the system wall clock.
pub(crate) async fn expect_changed_text(dom: &mut VirtualDom, needle: &str) {
    let mut shown = Shown::default();
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        while !shown.texts.iter().any(|text| text.contains(needle)) {
            dom.wait_for_work().await;
            dom.render_immediate(&mut shown);
        }
    })
    .await;
    assert!(result.is_ok(), "expected {needle:?}, got {:?}", shown.texts);
}
