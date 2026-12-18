//! Servers panel: one row per server with flag, name (select), the last key check under it
//! («работает · 9 мин назад»), the ping with its unit (re-ping on click); «ping all». Every
//! figure says on hover what was measured and what answered.
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use dioxus::prelude::*;
use vpnte_base::Msg;
use vpnte_base::types::{Level, Notice, now_ms};
use vpnte_view::identity::{LocalPing, ServerHealth};

use super::icons::{Flag, Spinner};
use super::model::{Selected, ServersView};
use super::rules::{LocalPings, ServerLine, server_lines};
use super::{PanelHead, PanelsApi, notify};
use crate::lang::tr;
use crate::t;

/// Check ages («3 мин назад») advance between pushes on this tick.
const AGE_TICK: Duration = Duration::from_secs(30);

fn health_dot(health: ServerHealth) -> &'static str {
    match health {
        ServerHealth::Offline => "swiss-health-dot is-offline",
        ServerHealth::Unknown => "swiss-health-dot is-unknown",
        ServerHealth::Online => "swiss-health-dot",
    }
}

/// The servers panel.
#[component]
pub(super) fn ServersPanel(
    view: Signal<ServersView>,
    local: Signal<LocalPings>,
    on_notice: Option<EventHandler<Notice>>,
) -> Element {
    let api = use_context::<Rc<dyn PanelsApi>>();
    let mut pinging_all = use_signal(|| false);
    let mut selecting = use_signal(|| false);
    let mut now = use_signal(now_ms);
    use_future(move || async move {
        loop {
            tokio::time::sleep(AGE_TICK).await;
            now.set(now_ms());
        }
    });
    // A server switch can change the route without an intervening disconnected frame.
    let last_route = use_hook(|| Rc::new(Cell::new(None)));
    use_effect(move || {
        let rows = view.read();
        let active = rows
            .active_id
            .as_deref()
            .filter(|_| rows.tun_running)
            .map(|id| {
                let tag = rows
                    .rows
                    .iter()
                    .find(|row| row.id == id)
                    .map(|row| row.endpoint_tag);
                (id.to_owned(), tag)
            });
        let next = (rows.tun_running, active);
        if last_route
            .replace(Some(next.clone()))
            .is_some_and(|was| was != next)
        {
            local.write().new_route();
        } else {
            local.write().sync_endpoints(&rows);
        }
    });

    // A second click can arrive before the re-render has disabled the button: ignore it.
    let ping_all = {
        let api = api.clone();
        move |_| {
            if *pinging_all.peek() {
                return;
            }
            let api = api.clone();
            pinging_all.set(true);
            let through = local.write().begin_bulk();
            spawn(async move {
                match api.ping_all().await {
                    Ok(()) => local.write().finish_bulk(through),
                    Err(err) => {
                        tracing::warn!(%err, "ping all failed");
                        let notice = Notice::new(Level::Error, Msg::new("swiss.pingFailed"));
                        notify(on_notice, notice.body(err.user_msg()));
                    }
                }
                pinging_all.set(false);
            });
        }
    };
    let ping_one = use_callback({
        let api = api.clone();
        move |id: String| {
            let epoch = {
                let rows = view.peek();
                let Some(row) = rows.rows.iter().find(|r| r.id == id) else {
                    return;
                };
                if local.peek().for_row(row) == Some(LocalPing::Pinging) {
                    return;
                }
                local.write().begin_at(&id, row.endpoint_tag)
            };
            let api = api.clone();
            spawn(async move {
                match api.ping_one(&id).await {
                    Ok(ms) => local.write().finish(&id, epoch, ms),
                    Err(err) => {
                        tracing::debug!(%err, "server ping failed");
                        local.write().failed(&id, epoch);
                    }
                }
            });
        }
    });
    let select = use_callback(move |id: String| {
        let skip = {
            let v = view.read();
            v.locked || v.active_id.as_deref() == Some(id.as_str())
        };
        if skip || selecting() {
            return;
        }
        let api = api.clone();
        selecting.set(true);
        spawn(async move {
            match api.select_server(&id).await {
                Ok(Selected::Done) => tracing::info!("server selected from the panel"),
                Ok(Selected::Cancelled) => tracing::info!("server switch cancelled"),
                Err(err) => {
                    tracing::warn!(%err, "server select failed");
                    let notice = Notice::new(Level::Error, Msg::new("swiss.serverSelectFailed"));
                    notify(on_notice, notice.body(err.user_msg()));
                }
            }
            selecting.set(false);
        });
    });

    let lines = server_lines(&view.read(), &local.read(), now());
    rsx! {
        section { class: "swiss-panel",
            PanelHead { title: t!("swiss.servers"), perch: "servers",
                button {
                    r#type: "button",
                    class: "swiss-fact-action",
                    disabled: pinging_all() || lines.is_empty(),
                    onclick: ping_all,
                    if pinging_all() {
                        Spinner { class: "mr-1 inline h-3 w-3 animate-spin" }
                    }
                    {t!("swiss.pingAll")}
                }
            }
            div { class: "swiss-panel-body",
                if lines.is_empty() {
                    p { class: "swiss-empty", {t!("swiss.serversEmpty")} }
                }
                for line in lines {
                    ServerRow {
                        key: "{line.id}",
                        line: line.clone(),
                        on_select: select,
                        on_ping: ping_one,
                    }
                }
            }
        }
    }
}

/// One server row: the name with the last key check under it, the ping on the right.
#[component]
fn ServerRow(line: ServerLine, on_select: Callback<String>, on_ping: Callback<String>) -> Element {
    let ping_title = line.ping_hover(tr);
    let mut ping_aria = format!("{}: {}", t!("swiss.pingOne"), line.name);
    if line.best {
        ping_aria.push_str(&format!(", {}", t!("swiss.best")));
    }
    let ping = line.ping_text(tr);
    let status = line.status(tr);
    let offline = line.health == ServerHealth::Offline;
    let (select_id, ping_id) = (line.id.clone(), line.id.clone());
    rsx! {
        div {
            class: "swiss-server-row group",
            class: if line.selected { "is-selected" },
            class: if line.muted { "is-offline" },
            "data-perch": "server-{line.id}",
            "data-perch-y": "bottom",
            "data-perch-x": "0.55",
            "data-perch-scale": "0.3",
            "data-perch-fit": "gap",
            span { class: "swiss-server-flag",
                if let Some(country) = line.country.clone() {
                    Flag { country, size: 14 }
                }
            }
            div { class: "swiss-server-main",
                button {
                    r#type: "button",
                    class: "swiss-server-name",
                    title: "{line.name}",
                    onclick: move |_| on_select.call(select_id.clone()),
                    span { class: "truncate", "{line.name}" }
                }
                span {
                    class: "swiss-mono swiss-server-health",
                    class: if offline { "is-offline" },
                    title: tr(&line.health_title),
                    span { class: health_dot(line.health) }
                    span { class: "truncate", "{status}" }
                }
            }
            button {
                r#type: "button",
                class: "swiss-mono swiss-server-ping",
                class: if line.best { "is-best" },
                disabled: line.pinging,
                title: "{ping_title}",
                aria_label: "{ping_aria}",
                onclick: move |_| on_ping.call(ping_id.clone()),
                if line.pinging {
                    Spinner { class: "h-3 w-3 animate-spin" }
                } else {
                    span { "{ping}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The rows as rendered (VirtualDom): the status with the age of the check, the ping with its
    //! unit, and the hover texts, each from the panel rules.
    use super::*;
    use crate::panels::model::ServerRowView;
    use crate::test_support::shown;

    #[derive(Clone)]
    struct Lines(Vec<ServerLine>);

    fn root() -> Element {
        let lines = use_context::<Lines>();
        let noop = use_callback(|_: String| {});
        rsx! {
            for line in lines.0 {
                ServerRow { key: "{line.id}", line, on_select: noop, on_ping: noop }
            }
        }
    }

    #[tokio::test]
    async fn rows_say_what_they_mean() {
        crate::test_locales::init_locales();
        const NOW: i64 = 1_794_387_900_000;
        let row = |id: &str, health, rtt: Option<u32>, ago_min: Option<i64>| ServerRowView {
            id: id.into(),
            name: id.into(),
            ping: rtt,
            health_latency: rtt,
            health,
            checked_at: ago_min.map(|m| NOW - m * 60_000),
            ..ServerRowView::default()
        };
        let view = ServersView {
            rows: vec![
                row("nl", ServerHealth::Online, Some(166), Some(9)),
                row("us", ServerHealth::Offline, None, Some(2)),
                row("se", ServerHealth::Unknown, None, None),
            ],
            ..ServersView::default()
        };
        let lines = server_lines(&view, &LocalPings::default(), NOW);
        let mut dom = VirtualDom::new(root).with_root_context(Lines(lines.clone()));
        let seen = shown(&mut dom).await;
        dom.in_runtime(|| {
            for line in &lines {
                assert!(seen.shows(&line.status(tr)), "{}", line.status(tr));
                assert!(
                    seen.has("title", &tr(&line.health_title)),
                    "{:?}",
                    line.health_title
                );
                assert!(
                    seen.has("title", &line.ping_hover(tr)),
                    "{}",
                    line.ping_hover(tr)
                );
            }
            assert!(seen.shows(&lines[0].ping_text(tr)));
            let offline =
                |(name, value): &(&str, String)| *name == "class" && value.contains("is-offline");
            assert!(seen.attrs.iter().any(offline), "the offline row is marked");
        });
    }
}

#[cfg(test)]
mod refresh_tests {
    use super::*;
    use crate::panels::demo::{DemoPanels, DemoScene};
    use crate::test_support::{click, settle};
    use dioxus::core::{AttributeValue, ElementId, Mutation, Mutations};

    type Panel = (Signal<ServersView>, Signal<LocalPings>);
    type Observe = Rc<Cell<Option<Panel>>>;

    fn root() -> Element {
        let api = use_context::<Rc<dyn PanelsApi>>();
        let view = use_signal(|| api.servers().borrow().clone());
        let local = use_signal(LocalPings::default);
        use_context::<Observe>().set(Some((view, local)));
        rsx! { ServersPanel { view, local, on_notice: None } }
    }

    async fn panel() -> (VirtualDom, Panel, ElementId, ElementId) {
        crate::test_locales::init_locales();
        dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
        let (api, _feed) = DemoPanels::handle(DemoScene::Connected);
        let observe = Observe::default();
        let mut dom = VirtualDom::new(root)
            .with_root_context(api)
            .with_root_context(observe.clone());
        let mut mount = Mutations::default();
        dom.rebuild(&mut mount);
        let one = mount
            .edits
            .iter()
            .find_map(|m| match m {
                Mutation::SetAttribute {
                    id,
                    name: "class",
                    value: AttributeValue::Text(v),
                    ..
                } if v.contains("swiss-server-ping") => Some(*id),
                _ => None,
            })
            .expect("first row ping");
        let all = mount
            .edits
            .iter()
            .find_map(|m| match m {
                Mutation::NewEventListener { id, name }
                    if name == "click" && !mount.edits.iter().any(|e| {
                        matches!(e, Mutation::SetAttribute { id: other, name: "title", .. } if other == id)
                    }) => Some(*id),
                _ => None,
            })
            .expect("panel header button");
        settle(&mut dom, 4, 10).await;
        (dom, observe.get().expect("panel"), one, all)
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_keeps_renames_but_drops_a_replaced_or_removed_endpoint() {
        for removed in [false, true] {
            let (mut dom, (mut view, local), one, _) = panel().await;
            let id = dom.in_runtime(|| view.peek().rows[0].id.clone());
            click(&dom, one);
            settle(&mut dom, 4, 10).await;
            dom.in_runtime(|| view.write().rows[0].name = "renamed".into());
            settle(&mut dom, 4, 10).await;
            dom.in_runtime(|| {
                assert_eq!(local.peek().get(&id), Some(LocalPing::Pinging));
                if removed {
                    view.write().rows.remove(0);
                } else {
                    view.write().rows[0].endpoint_tag += 1;
                }
            });
            settle(&mut dom, 4, 10).await;
            tokio::time::advance(Duration::from_secs(1)).await;
            settle(&mut dom, 4, 10).await;
            dom.in_runtime(|| assert_eq!(local.peek().get(&id), None));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn switching_the_active_server_while_connected_discards_the_old_ping() {
        let (mut dom, (mut view, local), one, _) = panel().await;
        let id = dom.in_runtime(|| view.peek().rows[0].id.clone());
        click(&dom, one);
        settle(&mut dom, 4, 10).await;
        dom.in_runtime(|| {
            let next = view.peek().rows[1].id.clone();
            view.write().active_id = Some(next);
        });
        settle(&mut dom, 4, 10).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        settle(&mut dom, 4, 10).await;
        dom.in_runtime(|| assert_eq!(local.peek().get(&id), None));
    }

    #[tokio::test(start_paused = true)]
    async fn an_older_bulk_completion_does_not_forget_a_newer_local_ping() {
        let (mut dom, (view, mut local), one, all) = panel().await;
        let id = dom.in_runtime(|| view.peek().rows[0].id.clone());
        let older = dom.in_runtime(|| {
            let other = view.peek().rows[1].id.clone();
            let epoch = local.write().begin(&other);
            local.write().finish(&other, epoch, Some(99));
            other
        });
        click(&dom, all);
        settle(&mut dom, 4, 10).await;
        click(&dom, one);
        settle(&mut dom, 4, 10).await;
        tokio::time::advance(Duration::from_millis(800)).await;
        settle(&mut dom, 4, 10).await;
        let result = dom.in_runtime(|| local.peek().get(&id));
        assert!(matches!(result, Some(LocalPing::Done(Some(_)))));
        tokio::time::advance(Duration::from_secs(1)).await;
        settle(&mut dom, 4, 10).await;
        dom.in_runtime(|| {
            assert_eq!(local.peek().get(&older), None, "bulk must have completed");
            assert_eq!(local.peek().get(&id), result);
        });
    }

    #[test]
    fn clearing_and_restarting_does_not_resurrect_a_late_measurement() {
        let mut local = LocalPings::default();
        let first = local.begin("same");
        local.clear();
        let second = local.begin("same");
        local.finish("same", second, Some(77));
        local.finish("same", first, Some(1));
        assert_eq!(local.get("same"), Some(LocalPing::Done(Some(77))));
    }
}
