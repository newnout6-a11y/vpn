//! Markup of the state, steps, results and leak result panels.
use dioxus::prelude::*;
use vpnte_base::types::{UnixMs, Verdict};

use super::ctl::{Controller, render};
use super::model::{
    AdapterProbe, DiagCategory, DiagItem, LeakVerdict, ProbeReach, ProtectionTest, RepairStep,
    StepState, SystemReport,
};
use super::rules::{self, Outcome};
use crate::helper::{Feature, HelperLine, Service, use_capability};
use crate::lang::tr;
use crate::t;
use crate::widgets::{Badge, Button, ButtonKind, Icon, IconGlyph, Panel, ProgressBar, Tone};

/// Local wall-clock time of a timestamp («14:03:27», with the date when not today).
pub(crate) fn fmt_time(ms: UnixMs) -> String {
    let Ok(ts) = jiff::Timestamp::from_millisecond(ms) else {
        return "—".into();
    };
    let tz = jiff::tz::TimeZone::system();
    let at = ts.to_zoned(tz.clone());
    let today = jiff::Timestamp::now().to_zoned(tz).date();
    if at.date() == today {
        at.strftime("%H:%M:%S").to_string()
    } else {
        at.strftime("%d.%m.%Y %H:%M").to_string()
    }
}

/// Badge text of a verdict.
pub(crate) fn verdict_label(v: Verdict) -> String {
    match v {
        Verdict::Ok => t!("ui.maintenance.verdict.ok"),
        Verdict::Warn => t!("ui.maintenance.verdict.warn"),
        Verdict::Fail => t!("ui.maintenance.verdict.fail"),
        Verdict::NotChecked => t!("ui.maintenance.verdict.notChecked"),
    }
}

/// A check only for a confirmed result. Pending, unknown and informational rows stay distinct.
#[component]
pub(crate) fn Mark(verdict: Option<Verdict>, #[props(default)] running: bool) -> Element {
    let name = match (running, verdict) {
        (true, _) => "running",
        (_, Some(v)) => Tone::from(v).name(),
        (_, None) => "info",
    };
    rsx! {
        span { class: "mt-mark", "data-state": name, aria_hidden: "true",
            if !running && verdict == Some(Verdict::Ok) {
                Icon { glyph: IconGlyph::Check }
            }
        }
    }
}

/// A result line (`role=status`), tinted by its verdict.
#[component]
pub(crate) fn OutcomeLine(outcome: Option<Outcome>) -> Element {
    let Some(outcome) = outcome else {
        return rsx! {
            p { class: "mt-outcome is-empty", role: "status" }
        };
    };
    rsx! {
        p {
            class: "mt-outcome",
            role: "status",
            "data-verdict": Tone::from(outcome.verdict).name(),
            if outcome.verdict == Verdict::Ok {
                Icon { glyph: IconGlyph::Check }
            }
            {render(&outcome)}
        }
    }
}

/// «Состояние»: the summary badge, the four actions, export progress and the result line.
#[component]
pub(crate) fn StatePanel(ctl: Controller) -> Element {
    let state = ctl.state.read();
    let results = ctl.results.read();
    let stale = results.stale(&state);
    let report = results.report.as_ref().filter(|_| !stale);
    let test = results.test.as_ref().filter(|_| !stale);
    let mut summary = rules::health_summary(state.protection.as_ref(), report);
    if let Some(report) = report
        && let Some(evidence) = &state.repair.evidence
        && let Ok(after) = &evidence.after
        && &after.report == report
    {
        summary = rules::combine(summary, rules::repair_outcome(&state.repair).verdict);
    }
    if let Some(test) = test {
        let verdict = rules::protection_outcome(test).verdict;
        summary = if report.is_some() {
            rules::combine(summary, verdict)
        } else {
            verdict
        };
    }
    if !stale {
        for error in results.errors() {
            summary = rules::combine(summary, error.verdict);
        }
    }
    let title = if test.is_some() && report.is_none() && results.health_error.is_none() {
        t!("ui.maintenance.protectionTest.title")
    } else {
        t!("ui.maintenance.state.title")
    };
    let busy = ctl.busy();
    let export = state.export.clone();
    let exporting = ctl.export.running() || export.running;
    rsx! {
        Panel {
            title,
            id: "mt-state",
            actions: rsx! {
                Badge { tone: Tone::from(summary), "{verdict_label(summary)}" }
            },
            div { class: "mt-actions",
                Button {
                    kind: ButtonKind::Ghost,
                    busy: ctl.health.running(),
                    disabled: busy,
                    onclick: move |_| ctl.health_check(),
                    {t!("ui.maintenance.actions.check")}
                }
                Button {
                    busy: ctl.repair.running() || state.repair.running,
                    disabled: busy,
                    onclick: move |_| ctl.repair(),
                    {t!("ui.maintenance.actions.repair")}
                }
                Button {
                    kind: ButtonKind::Ghost,
                    busy: ctl.protect.running(),
                    disabled: busy,
                    onclick: move |_| ctl.protection_test(),
                    {t!("ui.maintenance.actions.protectionTest")}
                }
                Button {
                    kind: ButtonKind::Link,
                    busy: exporting,
                    disabled: busy,
                    title: t!("ui.maintenance.actions.zipTitle"),
                    onclick: move |_| ctl.export_zip(),
                    {t!("ui.maintenance.actions.zip")}
                }
            }
            if exporting {
                div { class: "mt-export",
                    ProgressBar {
                        value: export.progress,
                        label: t!("ui.maintenance.export.progress"),
                        show_value: true,
                    }
                    if let Some(stage) = &export.stage {
                        span { class: "mt-export-stage swiss-mono", {tr(stage)} }
                    }
                }
            }
            if stale && (results.has_checks() || results.outcome.is_none()) {
                p { class: "mt-outcome", role: "status", "data-verdict": "unknown",
                    {t!("ui.maintenance.results.stale")}
                }
            } else {
                OutcomeLine { outcome: results.outcome.clone() }
                for error in results.errors().filter(|e| Some(*e) != results.outcome.as_ref()) {
                    OutcomeLine { outcome: Some(error.clone()) }
                }
            }
        }
    }
}

/// «Что делает авто-починка»: a status readout, not controls (no row looks pressable).
#[component]
pub(crate) fn StepsPanel(ctl: Controller) -> Element {
    let repair = ctl.state.read().repair.clone();
    let cap = use_capability();
    let check_only = cap.as_ref().is_some_and(|c| !c.elevated);
    let mut steps = repair.steps.clone();
    if check_only && cap.as_ref().is_some_and(|c| c.service == Service::Missing) {
        steps.retain(|row| !matches!(row, (RepairStep::Legacy, StepState::Idle)));
    }
    let waiting = repair.running && steps.iter().all(|(_, s)| *s == StepState::Pending);
    let checking = repair.running
        && steps.iter().all(|(step, s)| {
            matches!(
                s,
                StepState::Done(_) | StepState::Disabled(_) | StepState::Unverified(_)
            ) || (check_only && *step == RepairStep::Legacy && *s == StepState::Running)
        });
    let last = !repair.running && (repair.evidence.is_some() || repair.stopped.is_some());
    let title = if last {
        t!("ui.maintenance.repair.last")
    } else {
        t!("ui.maintenance.steps.title")
    };
    let results = ctl.results.read();
    let summary = last.then(|| rules::repair_outcome(&repair));
    let show_summary = last && (results.stale(&ctl.state.read()) || summary != results.outcome);
    rsx! {
        Panel { title, id: "mt-steps",
            if show_summary {
                OutcomeLine { outcome: summary }
            }
            if waiting {
                p { class: "mt-meta", role: "status", {t!("ui.maintenance.repair.measuring")} }
            } else if checking {
                p { class: "mt-meta", role: "status", {t!("ui.maintenance.repair.verifying")} }
            }
            if repair.stopped.is_none() {
                ul { class: "mt-steps",
                    for (step , state) in steps {
                        li { key: "{step.id()}", class: "mt-step", "data-step": step.id(),
                            StepMark { state: state.clone() }
                            div { class: "mt-step-text",
                                p { class: "mt-step-label",
                                    if check_only && step == RepairStep::Legacy {
                                        {t!("ui.maintenance.steps.legacyCheck")}
                                    } else {
                                        {t!(step.label_key())}
                                    }
                                }
                                StepDetail { up_front: rules::step_up_front(step, cap.as_ref()), state }
                            }
                        }
                    }
                }
            }
            if let Some(evidence) = &repair.evidence {
                if let Some(delta) = rules::comparison(&repair) {
                    details { class: "mt-report", "data-block": "comparison",
                        summary { class: "mt-report-toggle",
                            {t!("ui.maintenance.repair.comparison", time = fmt_time(evidence.before.report.ran_at))}
                        }
                        p { class: "mt-meta", {tr(&delta.summary())} }
                        ul { class: "mt-lines",
                            for (i, change) in delta.changes.iter().enumerate() {
                                li { key: "{i}", class: "mt-line",
                                    Mark { verdict: Some(change.after.unwrap_or(Verdict::NotChecked)) }
                                    span {
                                        {tr(&change.label)}
                                        ": "
                                        {verdict_label(change.before.unwrap_or(Verdict::NotChecked))}
                                        " → "
                                        {verdict_label(change.after.unwrap_or(Verdict::NotChecked))}
                                    }
                                }
                            }
                        }
                        if let Ok(after) = &evidence.after {
                            if results.report.as_ref() != Some(&after.report) {
                                ReportBlock { report: after.report.clone() }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn StepMark(state: StepState) -> Element {
    match state {
        StepState::Running => rsx! {
            Mark { verdict: None, running: true }
        },
        StepState::Done(o) => rsx! {
            Mark { verdict: Some(rules::step_status(&o)) }
        },
        StepState::Unverified(_) => rsx! {
            Mark { verdict: Some(Verdict::NotChecked) }
        },
        StepState::Idle | StepState::Pending | StepState::Disabled(_) => rsx! {
            Mark { verdict: None }
        },
    }
}

/// A step's line: its outcome, or before any run what keeps it from running here
/// (`up_front`, said calmly instead of after the click).
#[component]
fn StepDetail(up_front: Option<&'static str>, state: StepState) -> Element {
    let (text, tone) = match &state {
        StepState::Unverified(reason) => (tr(reason), "unknown"),
        StepState::Disabled(reason) => (tr(reason), "info"),
        StepState::Idle => match up_front {
            Some(key) => (t!(key), "info"),
            None => return rsx! {},
        },
        StepState::Pending => (t!("ui.maintenance.steps.pending"), "info"),
        StepState::Running => (t!("ui.maintenance.steps.running"), "running"),
        StepState::Done(o) => (
            tr(&rules::step_detail(o)),
            Tone::from(rules::step_status(o)).name(),
        ),
    };
    rsx! {
        p { class: "mt-step-detail", "data-state": tone, "{text}" }
    }
}

/// «Результаты проверки»: the protection read-back, the important report items and the whole
/// report folded away.
#[component]
pub(crate) fn ResultsPanel(ctl: Controller) -> Element {
    let state = ctl.state.read();
    let results = ctl.results.read();
    let stale = results.stale(&state);
    let report = results.report.clone();
    let protection = state.protection.clone();
    if protection.is_none() && report.is_none() && !(stale && results.has_checks()) {
        return rsx! {};
    }
    rsx! {
        Panel { title: t!("ui.maintenance.results.title"), id: "mt-results",
            if !stale {
                if let Some(report) = report {
                    ReportBlock { report }
                }
            } else if results.has_checks() {
                details { class: "mt-report", "data-block": "previous",
                    summary { class: "mt-report-toggle", {t!("ui.maintenance.results.previous")} }
                    if let Some(report) = report {
                        ReportBlock { report }
                    }
                    if let Some(test) = results.test.clone() {
                        TestResult { test }
                    }
                    for error in results.errors() {
                        OutcomeLine { outcome: Some(error.clone()) }
                    }
                }
            }
            if let Some(p) = protection {
                div { class: "mt-block", "data-block": "protection",
                    div { class: "mt-block-head",
                        span { class: "mt-block-title", {t!("ui.maintenance.protection.title")} }
                        Badge { tone: Tone::from(rules::protection_verdict(&p)),
                            "{verdict_label(rules::protection_verdict(&p))}"
                        }
                    }
                    ProtectionLines { lines: rules::protection_lines(&p).into_iter().filter(|l| l.verdict != Verdict::Ok).collect() }
                    details { class: "mt-report",
                        summary { class: "mt-report-toggle", {t!("ui.maintenance.results.details")} }
                        ProtectionLines { lines: rules::protection_lines(&p) }
                        if let Some(at) = p.last_verified {
                            p { class: "mt-meta swiss-mono",
                                {t!("ui.maintenance.protection.verified", time = fmt_time(at))}
                            }
                        }
                    }
                    HelperLine { feature: Feature::KillSwitch }
                }
            }
        }
    }
}

#[component]
fn ProtectionLines(lines: Vec<rules::ProtectionLine>) -> Element {
    if lines.is_empty() {
        return rsx! {};
    }
    rsx! {
        ul { class: "mt-lines",
            for (i , line) in lines.iter().enumerate() {
                li { key: "{i}", class: "mt-line",
                    Mark { verdict: Some(line.verdict) }
                    span { {tr(&line.text)} }
                }
            }
        }
    }
}

#[component]
fn ReportBlock(report: SystemReport) -> Element {
    let important: Vec<DiagItem> = rules::important_items(&report)
        .into_iter()
        .cloned()
        .collect();
    let total = report.items.len();
    rsx! {
        div { class: "mt-block", "data-block": "report",
            div { class: "mt-block-head",
                span { class: "mt-block-title", {t!("ui.maintenance.results.important")} }
                span { class: "mt-meta swiss-mono",
                    {t!("ui.maintenance.results.ranAt", time = fmt_time(report.ran_at))}
                }
            }
            if !report.identifiable() {
                p { class: "mt-quiet", {t!("ui.maintenance.health.incomplete")} }
            }
            if important.is_empty() && report.identifiable() {
                p { class: "mt-quiet", {t!("ui.maintenance.results.nothingCritical")} }
            } else if !important.is_empty() {
                ul { class: "mt-items",
                    for (i, item) in important.into_iter().enumerate() {
                        ItemRow { key: "{i}-{item.id}", item, full: false }
                    }
                }
            }
            details { class: "mt-report",
                summary { class: "mt-report-toggle",
                    {t!("ui.maintenance.results.fullReport", count = total)}
                }
                for category in DiagCategory::ALL {
                    CategoryGroup { category, report: report.clone() }
                }
            }
        }
    }
}

#[component]
fn CategoryGroup(category: DiagCategory, report: SystemReport) -> Element {
    let items: Vec<DiagItem> = report
        .items
        .into_iter()
        .filter(|i| i.category == category)
        .collect();
    if items.is_empty() {
        return rsx! {};
    }
    rsx! {
        section { class: "mt-group", "data-category": category.label_key(),
            h3 { class: "mt-group-title", {t!(category.label_key())} }
            ul { class: "mt-items",
                for (i, item) in items.into_iter().enumerate() {
                    ItemRow { key: "{i}-{item.id}", item, full: true }
                }
            }
        }
    }
}

/// One report item: mark, label, value; notes and technical rows under it.
#[component]
fn ItemRow(item: DiagItem, full: bool) -> Element {
    let tone = item.verdict.map_or("info", |v| Tone::from(v).name());
    rsx! {
        li { class: "mt-item", "data-id": "{item.id}", "data-state": tone,
            div { class: "mt-item-head",
                Mark { verdict: item.verdict }
                span { class: "mt-item-label", {tr(&item.label)} }
                span { class: "mt-item-value swiss-mono", {tr(&item.value)} }
            }
            if full {
                for (i , note) in item.notes.iter().enumerate() {
                    p { key: "n{i}", class: "mt-item-note", {tr(note)} }
                }
                if !item.details.is_empty() {
                    pre { class: "mt-item-details swiss-mono", {item.details.join("\n")} }
                }
            }
        }
    }
}

/// «Результат проверки утечек» (DiagnosticsCard's panel, re-homed): the verdict with its
/// evidence, never a stored summary; an inconclusive run never takes the success colour.
#[component]
pub(crate) fn TestPanel(ctl: Controller) -> Element {
    let results = ctl.results.read();
    let Some(test) = results
        .test
        .as_ref()
        .filter(|_| !results.stale(&ctl.state.read()))
    else {
        return rsx! {};
    };
    rsx! {
        Panel { title: t!("ui.maintenance.leak.title"), id: "mt-leak",
            TestResult { test: test.clone() }
        }
    }
}

#[component]
pub(super) fn TestResult(test: ProtectionTest) -> Element {
    let tone = Tone::from(rules::protection_outcome(&test).verdict);
    let route = test.route;
    let test = test.leak;
    let verdict = test.verified_verdict();
    let label = t!("ui.maintenance.leak.title");
    let tun_ip = test.tun_ip.clone().unwrap_or_else(|| "—".into());
    rsx! {
        div {
            class: "mt-leak",
            role: "status",
            aria_label: "{label}",
            "data-verdict": verdict.name(),
            "data-tone": tone.name(),
            if verdict == test.verdict {
                p { class: "mt-leak-headline", {tr(&test.headline)} }
            } else {
                p { class: "mt-leak-headline", {t!("ui.maintenance.protectionTest.inconclusive")} }
            }
            p { class: "mt-leak-note", {tr(&route.message)} }
            p { class: "mt-meta swiss-mono",
                {t!("ui.maintenance.leak.checkedAt", time = fmt_time(test.at))}
            }
            details { class: "mt-report",
                summary { class: "mt-report-toggle", {t!("ui.maintenance.results.details")} }
                if let Some(d) = &route.detail {
                    p { class: "mt-leak-note", {tr(d)} }
                }
                if let Some(d) = &test.disagreement {
                    p { class: "mt-leak-note", {tr(d)} }
                }
                p { class: "mt-meta swiss-mono", {t!("ui.maintenance.leak.tunIp", ip = tun_ip)} }
                ul { class: "mt-lines",
                    for (i , probe) in test.adapters.iter().enumerate() {
                        ProbeRow { key: "{i}", probe: probe.clone(), confirmed: verdict == LeakVerdict::Leak }
                    }
                }
            }
        }
    }
}

#[component]
fn ProbeRow(probe: AdapterProbe, confirmed: bool) -> Element {
    let local = probe
        .local
        .clone()
        .unwrap_or_else(|| t!("ui.maintenance.leak.noIp"));
    let (verdict, text) = match &probe.reach {
        ProbeReach::Reached { public_ip } => (
            if confirmed {
                Verdict::Fail
            } else {
                Verdict::Warn
            },
            t!("ui.maintenance.leak.reached", ip = public_ip.clone()),
        ),
        ProbeReach::NotReached { curl_exit } => (
            Verdict::Ok,
            t!("ui.maintenance.leak.notReached", code = curl_exit),
        ),
        ProbeReach::Unknown { curl_exit, why } => (
            Verdict::NotChecked,
            t!(
                "ui.maintenance.leak.unknown",
                code = curl_exit.map_or_else(|| "?".to_owned(), |c| c.to_string()),
                why = tr(why)
            ),
        ),
    };
    rsx! {
        li { class: "mt-line mt-probe", "data-state": Tone::from(verdict).name(),
            Mark { verdict: Some(verdict) }
            div {
                p {
                    span { class: "mt-probe-alias", "{probe.alias} ({local})" }
                    " "
                    span { class: "mt-probe-result", "{text}" }
                }
                if let Some(tail) = &probe.stderr_tail {
                    pre { class: "mt-item-details swiss-mono", "{tail}" }
                }
            }
        }
    }
}
