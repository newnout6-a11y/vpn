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
    // Endpoint round trips depend on the route: a connect or disconnect voids the panel's pings.
    let last_route = use_hook(|| Rc::new(Cell::new(None::<bool>)));
    use_effect(move || {
        let running = view.read().tun_running;
        if last_route.get().is_some_and(|was| was != running) {
            local.write().new_route();
        }
        last_route.set(Some(running));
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
            spawn(async move {
                match api.ping_all().await {
                    Ok(()) => local.write().clear(),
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
            if local.peek().get(&id) == Some(LocalPing::Pinging) {
                return;
            }
            let api = api.clone();
            let route = local.write().begin(&id);
            spawn(async move {
                let ms = api.ping_one(&id).await.unwrap_or_else(|err| {
                    tracing::debug!(%err, "server ping failed");
                    None
                });
                local.write().finish(&id, route, ms);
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
