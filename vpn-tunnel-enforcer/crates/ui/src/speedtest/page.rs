//! Speed test page markup: the root reads the controller (`ctl.rs`) and the pushed state; the
//! panels below only render.
use std::rc::Rc;

use dioxus::prelude::*;
use jiff::tz::TimeZone;
use vpnte_base::i18n::Lang;
use vpnte_base::types::{UnixMs, now_ms};

use super::SpeedTestApi;
use super::ctl::use_controller;
use super::format::{
    egress_look, figure, format_date_time, live_line, method_line, next_run, path_keys, phase_key,
    readout, result_line,
};
use super::model::{Egress, SpeedPhase, SpeedProgress, SpeedResult, SpeedTestState};
use crate::availability::{text, text_with};
use crate::hooks::use_watch;
use crate::lang::LANG;
use crate::pages::{Page, nav_number};
use crate::widgets::{
    Align, Badge, Button, ButtonKind, Cell, EmptyState, HeadCell, Panel, ProgressBar,
    SectionHeader, Table, Tone,
};

/// The page root; register it as [`Page::SpeedTest`]. Needs `Rc<dyn SpeedTestApi>` in context.
/// The shell keeps a visited page mounted, so a running test survives navigation (as in the old
/// app); Cancel or unmounting cancels it.
#[component]
pub fn SpeedTestPage() -> Element {
    let api = use_context::<Rc<dyn SpeedTestApi>>();
    let state = use_watch(|| api.state());
    let ctl = use_controller(api);
    let lang = *LANG.read();
    let snapshot = state.read();
    let running = ctl.job.running();
    let error = ctl.error().map(|msg| msg.render(lang));
    let shown = ctl.shown(&snapshot.history);
    let progress = (ctl.progress)();
    let number = Page::ALL
        .iter()
        .position(|p| *p == Page::SpeedTest)
        .unwrap_or(3);
    // A held state (a connect, a pause, a closed kill switch) says why instead (b1).
    let hold = snapshot.hold.as_ref().map(|msg| msg.render(lang));
    let route = hold
        .clone()
        .unwrap_or_else(|| next_run(lang, snapshot.path, snapshot.profile.as_deref()));
    let path = snapshot.path;
    let mut now = use_signal(now_ms);
    // The countdown of a wait for the next connection to the VPN server, while one runs.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if ctl
                .progress
                .peek()
                .as_ref()
                .is_some_and(|p| p.slot_at.is_some())
            {
                now.set(now_ms());
            }
        }
    });
    rsx! {
        div { class: "c-swiss swiss-skin",
            div { class: "st",
                SectionHeader {
                    number: nav_number(number),
                    title: text(lang, "sidebar.speedTest"),
                    description: text(lang, "ui.speedTest.about"),
                }
                Panel { title: text(lang, "speedTest.results"), id: "st-run", flush: true,
                    Figures { result: shown.clone(), progress: progress.clone() }
                    if let Some(result) = shown.filter(|_| progress.is_none()) {
                        ResultNotes { result }
                    } else if progress.is_none() {
                        p { class: "st-meta", id: "st-meta", {text(lang, "ui.speedTest.noResult")} }
                    }
                    div { class: "st-controls",
                        Button {
                            id: "st-start",
                            busy: running,
                            disabled: hold.is_some(),
                            disabled_reason: hold.clone(),
                            onclick: move |_| ctl.start(path),
                            if running {
                                {text(lang, "speedTest.running")}
                            } else {
                                {text(lang, "speedTest.runTest")}
                            }
                        }
                        if running {
                            Button { id: "st-cancel", kind: ButtonKind::Ghost, onclick: move |_| ctl.cancel(),
                                {text(lang, "common.cancel")}
                            }
                        }
                        if let Some(p) = progress.as_ref() {
                            RunProgress { progress: p.clone(), now: now() }
                        } else {
                            p { class: "st-route", id: "st-route", role: "status", "{route}" }
                        }
                    }
                    if let Some(error) = error {
                        p { class: "st-error", id: "st-error", role: "alert", "{error}" }
                    }
                }
                HistoryPanel { state: snapshot.clone() }
            }
        }
    }
}

/// The bar, the phase and what runs right now (server, rate, streams, data, time, or the wait
/// for the next connection to the VPN server counted down from `now`).
#[component]
fn RunProgress(progress: SpeedProgress, now: UnixMs) -> Element {
    let lang = *LANG.read();
    let path = text(lang, path_keys(progress.path).0);
    let live = live_line(lang, &progress, now);
    rsx! {
        div { class: "st-progress",
            ProgressBar {
                value: f64::from(progress.percent.min(100)) / 100.0,
                label: text(lang, "speedTest.title"),
                show_value: true,
            }
            p { class: "st-phase", id: "st-phase",
                {text(lang, phase_key(progress.phase))}
                " · {path}"
            }
            if let Some(live) = live {
                p { class: "st-live swiss-mono", id: "st-live", role: "status", "{live}" }
            }
        }
    }
}

/// The three big readouts: live while a run is in flight, else the shown result.
#[component]
fn Figures(result: Option<SpeedResult>, progress: Option<SpeedProgress>) -> Element {
    let lang = *LANG.read();
    let mbps = text(lang, "speedTest.mbps");
    let ms = text(lang, "speedTest.ms");
    let r = readout(result.as_ref(), progress.as_ref());
    // b5: a jitter needs two samples; without one the line is a dash, never «± 0 мс».
    let jitter = r.latency.as_ref().map(|_| match r.jitter_ms {
        Some(j) => text_with(lang, "ui.speedTest.jitter", &[("ms", j.to_string())]),
        None => "± —".to_owned(),
    });
    let missing = result
        .as_ref()
        .filter(|r| progress.is_none() && r.upload_mbps.is_none())
        .map(|_| text(lang, "ui.speedTest.uploadMissing"));
    rsx! {
        div { class: "st-figures", class: if progress.is_some() { "is-running" },
            Figure {
                id: "st-down",
                label: text(lang, "speedTest.download"),
                value: r.down,
                unit: mbps.clone(),
                live: r.live == Some(SpeedPhase::Download),
            }
            Figure {
                id: "st-up",
                label: text(lang, "speedTest.upload"),
                value: r.up,
                unit: mbps,
                missing,
                live: r.live == Some(SpeedPhase::Upload),
            }
            Figure {
                id: "st-latency",
                label: text(lang, "speedTest.latency"),
                value: r.latency,
                unit: ms,
                sub: jitter,
                live: r.live == Some(SpeedPhase::Latency),
            }
        }
    }
}

/// The context of the shown result (servers, path, VPN server, time), how it was measured, and
/// its warnings. A direct run has no exit to compare, so it carries no exit-IP note.
#[component]
fn ResultNotes(result: SpeedResult) -> Element {
    let lang = *LANG.read();
    let line = result_line(lang, &result, &TimeZone::system());
    let method = method_line(lang, &result);
    let egress = egress_look(result.egress).filter(|_| result.path.ours());
    let seen = match result.egress {
        Egress::Changed { seen: Some(ip) } | Egress::Direct { seen: ip } => Some(ip),
        _ => None,
    };
    rsx! {
        p { class: "st-meta swiss-mono", id: "st-meta", "{line}" }
        if let Some(method) = method {
            p { class: "st-method swiss-mono", id: "st-method", "{method}" }
        }
        if let Some((key, _, tone)) = egress {
            p { class: "st-note", id: "st-egress", "data-tone": tone.name(),
                {text(lang, key)}
                if let Some(ip) = seen {
                    " "
                    span { class: "swiss-mono",
                        {text_with(lang, "ui.speedTest.egressSeen", &[("ip", ip.to_string())])}
                    }
                }
            }
        }
        if result.plain_http {
            p { class: "st-note", id: "st-plain-http", "data-tone": "warn", {text(lang, "ui.speedTest.plainHttp")} }
        }
        if result.upload_mbps.is_none() {
            p { class: "st-note", "data-tone": "unknown", {text(lang, "ui.speedTest.uploadMissing")} }
        }
    }
}

/// One readout: caption, big number, unit, an optional line under it; «—» without a unit when
/// there is no value. The readout being measured is marked live.
#[component]
fn Figure(
    id: &'static str,
    label: String,
    value: Option<String>,
    unit: String,
    #[props(default)] missing: Option<String>,
    #[props(default)] sub: Option<String>,
    #[props(default)] live: bool,
) -> Element {
    rsx! {
        div { class: "st-figure", class: if live { "is-live" }, id,
            span { class: "swiss-label", "{label}" }
            if let Some(value) = value {
                div { class: "st-big",
                    span { class: "st-value", "{value}" }
                    span { class: "st-unit", "{unit}" }
                }
            } else {
                div { class: "st-big is-empty", title: missing,
                    span { class: "st-value", "—" }
                }
            }
            if let Some(sub) = sub {
                span { class: "st-sub swiss-mono", "{sub}" }
            }
        }
    }
}

/// Saved results in the backend's order, with the path and the exit-IP mark (U-06: a failed
/// read is shown).
#[component]
fn HistoryPanel(state: SpeedTestState) -> Element {
    let lang = *LANG.read();
    let tz = TimeZone::system();
    let mbps = text(lang, "speedTest.mbps");
    let ms = text(lang, "speedTest.ms");
    rsx! {
        Panel { title: text(lang, "speedTest.history"), id: "st-history", flush: true,
            if let Some(error) = &state.history_error {
                p { class: "st-error st-history-note", role: "alert", {error.render(lang)} }
            } else if state.history.is_empty() {
                EmptyState { title: text(lang, "speedTest.noHistory") }
            } else {
                Table { caption: text(lang, "speedTest.history"),
                    thead {
                        tr {
                            HeadCell { label: text(lang, "ui.speedTest.time") }
                            HeadCell { label: text(lang, "speedTest.download"), align: Align::End }
                            HeadCell { label: text(lang, "speedTest.upload"), align: Align::End }
                            HeadCell { label: text(lang, "speedTest.latency"), align: Align::End }
                            HeadCell { label: text(lang, "ui.speedTest.pathColumn") }
                            HeadCell { label: text(lang, "ui.speedTest.server") }
                        }
                    }
                    tbody {
                        for row in state.history.iter() {
                            HistoryRow { key: "{row.id}", row: row.clone(), lang, tz: tz.clone(), mbps: mbps.clone(), ms: ms.clone() }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn HistoryRow(row: SpeedResult, lang: Lang, tz: TimeZone, mbps: String, ms: String) -> Element {
    let upload = row.upload_mbps.map_or_else(
        || "—".to_owned(),
        |v| format!("{} {mbps}", figure(v, row.upload_estimate)),
    );
    let download = figure(row.download_mbps, row.download_estimate);
    let estimate =
        (row.download_estimate || row.upload_estimate).then(|| text(lang, "ui.speedTest.estimate"));
    let (path_long, path_short) = path_keys(row.path);
    let mark = egress_look(row.egress).filter(|_| row.path.ours());
    let who = match row.profile_used.as_deref() {
        Some(profile) => format!("{} · {profile}", row.server_name),
        None => row.server_name.clone(),
    };
    rsx! {
        tr { class: "st-row",
            Cell { mono: true, muted: true, {format_date_time(lang, row.timestamp, &tz)} }
            Cell { align: Align::End, mono: true,
                span { title: estimate.clone(), "↓ {download} {mbps}" }
            }
            Cell { align: Align::End, mono: true,
                span { title: estimate, "↑ {upload}" }
            }
            Cell { align: Align::End, mono: true, "{row.latency_ms} {ms}" }
            Cell { muted: true,
                span { title: text(lang, path_long), {text(lang, path_short)} }
            }
            Cell { grow: true,
                span { class: "st-server",
                    span { class: "w-trunc", title: "{who}", "{who}" }
                    if let Some((sentence, mark_key, tone)) = mark {
                        Badge { tone, title: text(lang, sentence), {text(lang, mark_key)} }
                    }
                    if row.plain_http {
                        Badge { tone: Tone::Warn, title: text(lang, "ui.speedTest.plainHttp"), {text(lang, "ui.speedTest.markPlainHttp")} }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The page as rendered (VirtualDom over the demo backend): where the next run goes, the
    //! shown result with its context and method, and the history's path words and readable marks.
    use super::*;
    use crate::speedtest::demo::DemoSpeedTest;
    use crate::speedtest::model::SpeedPath;
    use crate::test_support::shown;

    /// The page under the root context's `Rc<dyn SpeedTestApi>`.
    fn root() -> Element {
        rsx! {
            SpeedTestPage {}
        }
    }

    #[tokio::test]
    async fn the_page_says_where_it_measures_and_what_it_measured() {
        crate::test_locales::init_locales();
        for path in [SpeedPath::Tunnel, SpeedPath::Direct] {
            let api: Rc<dyn SpeedTestApi> = Rc::new(DemoSpeedTest::new(path));
            let state = api.state().borrow().clone();
            let mut dom = VirtualDom::new(root).with_root_context(api);
            let seen = shown(&mut dom).await;
            dom.in_runtime(|| {
                let lang = *LANG.peek();
                let route = next_run(lang, path, state.profile.as_deref());
                assert!(seen.shows(&route), "{route}");
                let newest = &state.history[0];
                let line = result_line(lang, newest, &TimeZone::system());
                assert!(seen.shows(&line), "{line}");
                let method = method_line(lang, newest).unwrap_or_default();
                assert!(seen.shows(&method), "{method}");
                for key in [
                    "ui.speedTest.pathShort.tunnel",
                    "ui.speedTest.pathShort.direct",
                    "ui.speedTest.markChanged",
                    "ui.speedTest.markPlainHttp",
                ] {
                    assert!(seen.shows(&text(lang, key)), "{key}");
                }
            });
        }
    }

    /// b1: a held VPN turns Start off and says why, on the button and in the line next to it
    /// (no «измерит ваш канал напрямую»). a5: a short estimate reads «≈» in the history. b5: a
    /// result without jitter shows a dash, never «± 0 мс».
    #[tokio::test]
    async fn the_start_button_says_why_it_waits() {
        crate::test_locales::init_locales();
        let demo = DemoSpeedTest::new(SpeedPath::Direct);
        let mut state = demo.state().borrow().clone();
        state.history[0].jitter_ms = None;
        let held =
            DemoSpeedTest::with_state(state).with_hold(vpnte_base::Msg::new("ui.tools.demo.hold"));
        let api: Rc<dyn SpeedTestApi> = Rc::new(held);
        let mut dom = VirtualDom::new(root).with_root_context(api);
        let seen = shown(&mut dom).await;
        dom.in_runtime(|| {
            let lang = *LANG.peek();
            let hold = text(lang, "ui.tools.demo.hold");
            assert!(seen.shows(&hold), "{hold}");
            assert!(seen.has("title", &hold), "the button's reason");
            assert!(!seen.shows(&next_run(lang, SpeedPath::Direct, None)));
            let mbps = text(lang, "speedTest.mbps");
            assert!(seen.shows(&format!("↓ ≈ 92.1 {mbps}")), "{:?}", seen.texts);
            assert!(seen.shows("± —"));
        });
    }
}
