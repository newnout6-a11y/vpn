//! Ported vectors of ui-pages §7.6 / §7.8 / §7.9 / §7.10 (the pure rules), new-design vectors of
//! the protection read-back (firewall-recovery §6.5) and the locale gate.
use vpnte_base::i18n::Lang;
use vpnte_base::types::{KillSwitchLevel, Verdict};
use vpnte_base::{ErrorKind, Msg};

use super::model::*;
use super::rules::*;
use crate::widgets::{Tone, UiError};

mod comparison;

fn item(id: &str, category: DiagCategory, verdict: Option<Verdict>) -> DiagItem {
    DiagItem {
        id: id.into(),
        category,
        label: Msg::new("ui.maintenance.demo.label.adapters"),
        verdict,
        value: Msg::new("ui.maintenance.demo.raw").arg("text", "v"),
        details: Vec::new(),
        notes: Vec::new(),
    }
}

fn report(items: Vec<DiagItem>) -> SystemReport {
    SystemReport { ran_at: 1, items }
}

fn healthy() -> ProtectionView {
    ProtectionView {
        level: KillSwitchLevel::Standard,
        kill_switch: KillSwitchState::Engaged,
        leak_protection_active: true,
        idle: false,
        dynamic_filters: Some(12),
        persistent_filters: Some(0),
        bfe_running: Some(true),
        firewall_blocks: Some(Vec::new()),
        last_verified: Some(1),
    }
}

fn keys(outcome: &Outcome) -> Vec<String> {
    outcome.parts.iter().map(|m| m.key.to_string()).collect()
}

/// AT-04-001: a new check must affect the headline without a hardcoded row ID.
#[test]
fn evidence_missing_critical_measurement_is_visible() {
    for category in [
        DiagCategory::Network,
        DiagCategory::Routing,
        DiagCategory::Proxy,
        DiagCategory::Windows,
        DiagCategory::Profile,
    ] {
        let r = report(vec![
            item("ok", DiagCategory::App, Some(Verdict::Ok)),
            item("new-check", category, Some(Verdict::NotChecked)),
        ]);
        assert_eq!(
            health_summary(Some(&healthy()), Some(&r)),
            Verdict::NotChecked
        );
        assert_eq!(important_items(&r), vec![&r.items[1]]);
    }
}

/// AT-00-005: a Network warning with the protection fine → «есть пункты для внимания», logged
/// at warn; a failure → error; both fine → «no critical problems» at info.
#[test]
fn health_summary_levels() {
    let warn = report(vec![item("ip", DiagCategory::Network, Some(Verdict::Warn))]);
    let o = health_outcome(Some(&healthy()), &warn);
    assert_eq!(o.verdict, Verdict::Warn);
    assert_eq!(keys(&o), ["ui.maintenance.health.attention"]);
    assert_eq!(journal_level(o.verdict), tracing::Level::WARN);

    let fail = report(vec![item("ip", DiagCategory::Network, Some(Verdict::Fail))]);
    let o = health_outcome(Some(&healthy()), &fail);
    assert_eq!(
        (o.verdict, journal_level(o.verdict)),
        (Verdict::Fail, tracing::Level::ERROR)
    );

    let ok = report(vec![item(
        "adapters",
        DiagCategory::Network,
        Some(Verdict::Ok),
    )]);
    let o = health_outcome(Some(&healthy()), &ok);
    assert_eq!(keys(&o), ["ui.maintenance.health.ok"]);
    assert_eq!(journal_level(o.verdict), tracing::Level::INFO);
}

/// §7.6 `systemSummary`: none → not checked; only App ok → ok; a Proxy warn → warn; only
/// a non-critical failure is visible but does not mean the tunnel failed.
#[test]
fn system_summary_counts_critical_categories_only() {
    assert_eq!(system_summary(None), Verdict::NotChecked);
    let app_ok = report(vec![item("app", DiagCategory::App, Some(Verdict::Ok))]);
    assert_eq!(system_summary(Some(&app_ok)), Verdict::Ok);
    let proxy_warn = report(vec![
        item("app", DiagCategory::App, Some(Verdict::Ok)),
        item("proxy", DiagCategory::Proxy, Some(Verdict::Warn)),
    ]);
    assert_eq!(system_summary(Some(&proxy_warn)), Verdict::Warn);
    let windows_only = report(vec![
        item("svc", DiagCategory::Windows, Some(Verdict::Fail)),
        item("info", DiagCategory::Tun, None),
    ]);
    assert_eq!(system_summary(Some(&windows_only)), Verdict::Warn);
}

/// AT-04-001: failures first, then warnings; at most eight independent of category.
#[test]
fn important_items_filter_and_limit() {
    let r = report(vec![
        item("a", DiagCategory::App, Some(Verdict::Fail)),
        item("b", DiagCategory::App, Some(Verdict::Warn)),
        item("c", DiagCategory::Proxy, Some(Verdict::Warn)),
        item("d", DiagCategory::Windows, Some(Verdict::Fail)),
    ]);
    let ids: Vec<&str> = important_items(&r).iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["a", "d", "b", "c"]);
    let many = report(
        (0..12)
            .map(|i| item(&format!("n{i}"), DiagCategory::Network, Some(Verdict::Fail)))
            .collect(),
    );
    assert_eq!(important_items(&many).len(), IMPORTANT_LIMIT);
}

/// §7.6 `stepStatus`: blocked → warn; success false → fail; warning → warn; otherwise ok.
#[test]
fn step_status_vectors() {
    let m = Msg::new("x");
    assert_eq!(step_status(&StepOutcome::blocked(m.clone())), Verdict::Warn);
    assert_eq!(step_status(&StepOutcome::failed(m)), Verdict::Fail);
    let warned = StepOutcome {
        warning: true,
        ..StepOutcome::done(Vec::new())
    };
    assert_eq!(step_status(&warned), Verdict::Warn);
    assert_eq!(step_status(&StepOutcome::done(Vec::new())), Verdict::Ok);
}

/// §7.6 `resultDetail` (Rust shape): own message wins; no changes → «Изменений не
/// потребовалось»; changes → «Изменено: …»; nothing reported → «Готово».
#[test]
fn step_detail_vectors() {
    let own = StepOutcome {
        message: Some(Msg::new("m")),
        ..StepOutcome::done(vec!["x".into()])
    };
    assert_eq!(step_detail(&own), Msg::new("m"));
    assert_eq!(
        step_detail(&StepOutcome::done(Vec::new())).key,
        "ui.maintenance.steps.noChanges"
    );
    let changed = step_detail(&StepOutcome::done(vec!["Ethernet".into()]));
    assert_eq!(
        changed,
        Msg::new("ui.maintenance.steps.changed").arg("items", "Ethernet")
    );
    let silent = StepOutcome {
        changes: None,
        ..StepOutcome::done(Vec::new())
    };
    assert_eq!(step_detail(&silent).key, "ui.maintenance.steps.done");
}

fn steps(outcomes: [StepState; RepairStep::ALL.len()]) -> Vec<(RepairStep, StepState)> {
    RepairStep::ALL.into_iter().zip(outcomes).collect()
}

fn ok() -> StepState {
    StepState::Done(StepOutcome::done(Vec::new()))
}

/// AT-00-004/008 auto-repair honesty: a refusal is a warning (no error); a partial runtime
/// cleanup and a partial rollback are failures that keep their evidence; all fine → done; a step
/// without an outcome never reads as done.
#[test]
fn receipts_alone_only_judge_the_steps() {
    let disabled = StepState::Disabled(Msg::new("app.maintenance.smartRu.off"));
    assert_eq!(
        steps_verdict(&steps([ok(), ok(), ok(), disabled.clone()])),
        Verdict::Ok
    );
    assert_eq!(
        steps_verdict(&steps([disabled, ok(), ok(), ok()])),
        Verdict::Warn
    );
    assert_eq!(
        steps_verdict(&steps([ok(), StepState::NotApplicable, ok(), ok()])),
        Verdict::Ok
    );
    assert_eq!(
        steps_verdict(&steps([ok(), ok(), StepState::NotApplicable, ok()])),
        Verdict::Warn
    );
    let refused = StepState::Done(StepOutcome::blocked(Msg::new("conflict")));
    assert_eq!(
        steps_verdict(&steps([ok(), refused, ok(), ok()])),
        Verdict::Warn
    );

    let partial = StepOutcome::failed(
        Msg::new("ui.maintenance.demo.steps.enginesPartial")
            .arg("killed", 1)
            .arg("total", 2),
    );
    assert_eq!(
        steps_verdict(&steps([ok(), ok(), StepState::Done(partial.clone()), ok()])),
        Verdict::Fail
    );
    assert_eq!(step_status(&partial), Verdict::Fail);
    assert!(
        step_detail(&partial)
            .args
            .iter()
            .any(|(k, v)| k == "killed" && v == "1")
    );

    let rollback = StepState::Done(StepOutcome::failed(Msg::new("errors.permission")));
    assert_eq!(
        steps_verdict(&steps([ok(), rollback, ok(), ok()])),
        Verdict::Fail
    );

    assert_eq!(
        steps_verdict(&steps(std::array::from_fn(|_| ok()))),
        Verdict::Ok
    );

    assert_eq!(
        steps_verdict(&steps([ok(), StepState::Idle, ok(), ok()])),
        Verdict::Warn
    );
}

fn leak(verdict: LeakVerdict, headline: Msg) -> LeakTestView {
    LeakTestView {
        at: 1,
        verdict,
        cancelled: false,
        headline,
        tun_ip: Some("1.2.3.4".into()),
        adapters: vec![AdapterProbe {
            alias: "Ethernet".into(),
            local: Some("192.168.0.2".into()),
            reach: ProbeReach::NotReached { curl_exit: 7 },
            stderr_tail: None,
        }],
        disagreement: None,
    }
}

fn test_of(leak_verdict: LeakVerdict, route_verdict: RouteVerdict) -> ProtectionTest {
    ProtectionTest {
        leak: leak(leak_verdict, Msg::new("leak.headline")),
        route: RouteTestView {
            verdict: route_verdict,
            message: Msg::new("route.message"),
            detail: None,
        },
    }
}

/// AT-00-008 evidence (§7.6): only Ok + Ok passes; an inconclusive or possible leak is a warning
/// and never says «пройдена»; a leak in either half fails.
#[test]
fn protection_outcome_vectors() {
    use LeakVerdict as L;
    use RouteVerdict as R;
    let passed = protection_outcome(&test_of(L::Ok, R::Ok));
    assert_eq!(passed.verdict, Verdict::Ok);
    let mut missing = test_of(L::Ok, R::Ok);
    missing.leak.adapters.clear();
    assert_ne!(protection_outcome(&missing).verdict, Verdict::Ok);
    assert_eq!(keys(&passed), ["ui.maintenance.protectionTest.passed"]);
    let warnings = [
        (L::Inconclusive, R::Ok),
        (L::PossibleLeak, R::Ok),
        (L::Ok, R::Partial),
        (L::Ok, R::Inconclusive),
    ];
    for (l, r) in warnings {
        let o = protection_outcome(&test_of(l, r));
        assert_eq!(o.verdict, Verdict::Warn, "{l:?} / {r:?}");
        assert_eq!(o.parts[0].key, "ui.maintenance.protectionTest.inconclusive");
        assert!(!keys(&o).iter().any(|k| k.ends_with(".passed")));
    }
    for (l, r) in [
        (L::Leak, R::Ok),
        (L::Ok, R::Leak),
        (L::Inconclusive, R::Leak),
    ] {
        let o = protection_outcome(&test_of(l, r));
        assert_eq!(o.verdict, Verdict::Fail);
        assert_eq!(o.parts[0].key, "ui.maintenance.protectionTest.failed");
    }
}

/// §7.6: addresses and probe failures remain inspectable without printing
/// them in the toast or repeating them above the disclosure.
#[tokio::test]
async fn protection_evidence_survives_without_leaking_into_the_toast() {
    use super::view::TestResult;
    use crate::test_support::shown;
    use dioxus::prelude::*;
    fn root() -> Element {
        let test = use_context::<ProtectionTest>();
        rsx! { TestResult { test } }
    }
    crate::test_locales::init_locales();
    for lang in [Lang::Ru, Lang::En] {
        let mut test = test_of(LeakVerdict::PossibleLeak, RouteVerdict::Partial);
        let raw = |text: &str| Msg::new("ui.maintenance.demo.raw").arg("text", text);
        test.leak.headline = raw("user finding");
        test.route.message = raw("route finding");
        test.leak.disagreement = Some(raw("5.6.7.8"));
        test.route.detail = Some(raw("route evidence"));
        test.leak.adapters[0].stderr_tail = Some("technical error".into());
        let summary = render(lang, &protection_outcome(&test));
        assert!(!summary.contains("5.6.7.8"));
        let mut dom = VirtualDom::new(root).with_root_context(test);
        dom.in_runtime(|| *crate::lang::LANG.write() = lang);
        let seen = shown(&mut dom).await;
        // Mutations are not emitted in DOM order. Check the rendered
        // content here; the webview checks the collapsed/expanded states.
        assert!(
            seen.shows(&crate::test_locales::text(lang, "ui.maintenance.results.details").unwrap())
        );
        for evidence in [
            "user finding",
            "route finding",
            "technical error",
            "5.6.7.8",
            "route evidence",
        ] {
            assert!(seen.shows(evidence), "{evidence}: {:?}", seen.texts);
        }
    }
}

/// AT-08-004/005, F-198 (§7.9): an unconfirmed stop wins over everything; a legacy leftover
/// shows its own localized sentence (never the raw backend text); an unreadable status is never
/// "stopped"; otherwise the backend's reason is the alert.
#[test]
fn capture_badge_vectors() {
    let legacy = CaptureView {
        cleanup_pending: true,
        legacy_cleanup_required: true,
        ..CaptureView::default()
    };
    let b = capture_badge(&legacy);
    assert_eq!(b.label.key, "diagnosticsCapture.pendingLabel");
    assert_eq!(
        b.alert,
        Some(Msg::new("diagnosticsCapture.legacyCleanupRequired"))
    );

    let unreadable = CaptureView {
        status_unavailable: true,
        ..CaptureView::default()
    };
    let b = capture_badge(&unreadable);
    assert_eq!(b.label.key, "diagnosticsCapture.pendingLabel");
    assert_eq!(
        b.alert,
        Some(Msg::new("diagnosticsCapture.statusUnavailable"))
    );

    let why = Msg::new("forensics.capture.stopUnconfirmed").arg("detail", "pktmon exit 1");
    for running in [true, false] {
        let pending = CaptureView {
            running,
            cleanup_pending: true,
            last_error: Some(why.clone()),
            ..CaptureView::default()
        };
        let b = capture_badge(&pending);
        assert_eq!(b.label.key, "diagnosticsCapture.pendingLabel");
        assert_eq!(b.alert.as_ref(), Some(&why));
    }
    let bare = CaptureView {
        cleanup_pending: true,
        ..CaptureView::default()
    };
    let alert = capture_badge(&bare).alert;
    assert_eq!(alert, Some(Msg::new("diagnosticsCapture.stopUnconfirmed")));

    let running = capture_badge(&CaptureView {
        running: true,
        ..CaptureView::default()
    });
    assert_eq!(running.label.key, "diagnosticsCapture.runningLabel");
    assert_eq!((running.tone, running.alert), (Tone::Ok, None));
    let failed = capture_badge(&CaptureView {
        start_failed: true,
        ..CaptureView::default()
    });
    assert_eq!(failed.label.key, "diagnosticsCapture.failedLabel");
    assert_eq!(failed.title.key, "diagnosticsCapture.startFailed");
    let stopped = capture_badge(&CaptureView::default());
    assert_eq!(stopped.label.key, "diagnosticsCapture.stoppedLabel");
}

/// New design (firewall-recovery §6.5): BFE down, a failed apply or a strict level without its
/// persistent set fail; leftovers, a standard block after a drop and an active Windows Firewall
/// outbound block warn; strict blocking outside the VPN is intended.
#[test]
fn protection_read_back_vectors() {
    assert_eq!(protection_verdict(&healthy()), Verdict::Ok);
    let strict_blocking = |p: &mut ProtectionView| {
        p.level = KillSwitchLevel::Strict;
        p.persistent_filters = Some(9);
        p.kill_switch = KillSwitchState::Blocking;
    };
    type Change<'a> = &'a dyn Fn(&mut ProtectionView);
    let cases: &[(Change, Verdict)] = &[
        (&|p| p.bfe_running = Some(false), Verdict::Fail),
        (&|p| p.bfe_running = None, Verdict::NotChecked),
        (&|p| p.firewall_blocks = None, Verdict::NotChecked),
        (&|p| p.persistent_filters = None, Verdict::NotChecked),
        (&|p| p.idle = true, Verdict::Warn),
        (
            &|p| p.kill_switch = KillSwitchState::Failed(Msg::new("x")),
            Verdict::Fail,
        ),
        (&|p| p.level = KillSwitchLevel::Strict, Verdict::Fail),
        (&|p| p.persistent_filters = Some(3), Verdict::Warn),
        (
            &|p| p.kill_switch = KillSwitchState::Blocking,
            Verdict::Warn,
        ),
        (&strict_blocking, Verdict::Ok),
        (
            &|p| {
                p.firewall_blocks = Some(vec![FirewallBlock {
                    profile: FwProfile::Public,
                    active: true,
                }])
            },
            Verdict::Warn,
        ),
        (
            &|p| {
                p.firewall_blocks = Some(vec![FirewallBlock {
                    profile: FwProfile::Domain,
                    active: false,
                }])
            },
            Verdict::Ok,
        ),
    ];
    for (i, &(change, expected)) in cases.iter().enumerate() {
        let mut p = healthy();
        change(&mut p);
        assert_eq!(protection_verdict(&p), expected, "case {i}");
    }
    let mut p = healthy();
    p.firewall_blocks = Some(vec![FirewallBlock {
        profile: FwProfile::Private,
        active: true,
    }]);
    let lines = protection_lines(&p);
    assert!(
        lines
            .iter()
            .any(|l| l.text.key == "ui.maintenance.protection.fwBlockActive.private")
    );
}

/// An old success cannot supply today's unreadable counts.
#[test]
fn unread_filter_counts_are_not_shown() {
    let unread = ProtectionView {
        kill_switch: KillSwitchState::Failed(Msg::new("app.base.needsAdmin")),
        dynamic_filters: None,
        persistent_filters: None,
        last_verified: Some(7),
        ..healthy()
    };
    let lines = protection_lines(&unread);
    assert!(
        lines.iter().all(
            |l| !l.text.key.starts_with("ui.maintenance.protection.filters")
                && l.text.key != "ui.maintenance.protection.strictMissing"
        ),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.text.key == "app.base.needsAdmin"));
    let counted = protection_lines(&healthy());
    assert!(
        counted
            .iter()
            .any(|l| l.text.key == "ui.maintenance.protection.filters")
    );
}

/// The badge stays «not checked» until a report exists, and nothing unverified reads as Ok.
#[test]
fn health_summary_needs_a_report() {
    assert_eq!(health_summary(Some(&healthy()), None), Verdict::NotChecked);
    let ok = report(vec![item("a", DiagCategory::Network, Some(Verdict::Ok))]);
    assert_eq!(health_summary(None, Some(&ok)), Verdict::NotChecked);
    assert_eq!(health_summary(Some(&healthy()), Some(&ok)), Verdict::Ok);
    assert_eq!(
        combine(Verdict::Ok, Verdict::NotChecked),
        Verdict::NotChecked
    );
    assert_eq!(combine(Verdict::Warn, Verdict::NotChecked), Verdict::Warn);
    assert_eq!(combine(Verdict::Fail, Verdict::Warn), Verdict::Fail);
}

/// §7.10: a permission error adds where to save; other errors do not.
#[test]
fn export_failure_hint_only_for_permission() {
    let perm = UiError {
        kind: ErrorKind::Permission,
        msg: Msg::new("errors.permission"),
    };
    assert_eq!(
        keys(&export_failure(&perm)),
        [
            "ui.maintenance.export.failed",
            "errors.permission",
            "ui.maintenance.export.permissionHint"
        ]
    );
    let net = UiError {
        kind: ErrorKind::Network,
        msg: Msg::new("errors.network"),
    };
    assert_eq!(
        keys(&export_failure(&net)),
        ["ui.maintenance.export.failed", "errors.network"]
    );
}

/// DiagnosticsCard facts kept: category order, engine labels, the restart line.
#[test]
fn capture_helpers() {
    let c = |n: &str, k| Counted {
        name: n.into(),
        count: k,
    };
    let ordered = ordered_categories(&[
        c("zz", 5),
        c("udp", 1),
        c("tcp", 2),
        c("aa", 9),
        c("dns", 3),
    ]);
    let names: Vec<&str> = ordered.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["tcp", "dns", "udp", "aa", "zz"]);
    let label = |e| etw_engine_label(Some(e)).key;
    assert_eq!(label("etw-inproc"), "ui.maintenance.capture.etwRealtime");
    assert_eq!(
        label("ferrisetw-realtime"),
        "ui.maintenance.capture.etwRealtime"
    );
    assert_eq!(
        label("powershell-poller"),
        "ui.maintenance.capture.etwPoller"
    );
    let restarted = capture_restart_outcome(&CaptureView {
        running: true,
        ..CaptureView::default()
    });
    assert_eq!(keys(&restarted), ["ui.maintenance.capture.restarted"]);
    let idle = capture_restart_outcome(&CaptureView::default());
    assert_eq!(idle.verdict, Verdict::Warn);
    assert_eq!(
        keys(&idle),
        [
            "ui.maintenance.capture.notRestarted",
            "ui.maintenance.capture.noSession"
        ]
    );
}

const RU: &str = include_str!("../../locales/ui-maintenance.ru.json");
/// p-noadmin-ui's fragment adds the calm protection state without the helper service.
const NOADMIN_RU: &str = include_str!("../../locales/p-noadmin-ui.ru.json");

/// Every `ui.maintenance.*` key the code names exists (a family prefix must name an object).
#[test]
fn every_key_the_code_uses_exists() {
    let mut keys: Vec<String> = crate::test_locales::flatten(RU).into_keys().collect();
    keys.extend(crate::test_locales::flatten(NOADMIN_RU).into_keys());
    let exists = |key: &str| {
        keys.iter()
            .any(|k| k == key || k.starts_with(&format!("{key}.")))
    };
    let sources = [
        include_str!("../maintenance.rs"),
        include_str!("ctl.rs"),
        include_str!("rules.rs"),
        include_str!("rules/comparison.rs"),
        include_str!("network.rs"),
        include_str!("model.rs"),
        include_str!("view.rs"),
        include_str!("capture.rs"),
        include_str!("legacy.rs"),
    ];
    for source in sources {
        for chunk in source.split("\"ui.maintenance.").skip(1) {
            let key = format!("ui.maintenance.{}", chunk.split('"').next().unwrap_or(""));
            assert!(exists(&key), "missing {key}");
        }
    }
    for chunk in include_str!("demo.rs").split("demo(\"").skip(1) {
        let key = format!(
            "ui.maintenance.demo.{}",
            chunk.split('"').next().unwrap_or("")
        );
        assert!(exists(&key), "missing {key}");
    }
    for step in RepairStep::ALL {
        assert!(exists(step.label_key()));
    }
    for category in DiagCategory::ALL {
        assert!(exists(category.label_key()));
    }
    for profile in [FwProfile::Domain, FwProfile::Private, FwProfile::Public] {
        assert!(exists(&format!(
            "ui.maintenance.protection.fwBlock.{}",
            profile.id()
        )));
        assert!(exists(&format!(
            "ui.maintenance.protection.fwBlockActive.{}",
            profile.id()
        )));
    }
    for scene in ["default", "off", "problems"] {
        for item in super::demo::report(super::demo::Scene::parse(scene)).items {
            assert!(exists(&item.label.key), "missing {}", item.label.key);
            assert!(exists(&item.value.key), "missing {}", item.value.key);
        }
    }
}

/// The outcome's parts in `lang` through the catalog as the app registers it (old strings, every
/// UI fragment, the canonical errors).
fn render(lang: Lang, outcome: &Outcome) -> String {
    crate::test_locales::init_locales();
    outcome
        .parts
        .iter()
        .map(|m| m.render(lang))
        .collect::<Vec<_>>()
        .join(" ")
}

/// §7.10 A permission rejection includes a concrete location the user can try.
#[test]
fn rendered_error_lines() {
    let perm = UiError::from(vpnte_base::AppError::new(ErrorKind::Permission));
    let text = render(Lang::Ru, &export_failure(&perm));
    assert!(
        text.starts_with("Не удалось создать архив: Недостаточно прав для операции"),
        "{text}"
    );
    assert!(text.contains("«Документы»"), "{text}");
    let net = UiError::from(vpnte_base::AppError::new(ErrorKind::Network));
    assert_eq!(
        render(Lang::Ru, &Outcome::error(&net)),
        "Сетевая операция не выполнена"
    );
    assert_eq!(
        render(Lang::En, &Outcome::error(&net)),
        "Network operation failed"
    );
}

/// §7.9: the legacy alert is the localized sentence in either language, never the backend text.
#[test]
fn legacy_capture_alert_is_localized() {
    let view = CaptureView {
        cleanup_pending: true,
        legacy_cleanup_required: true,
        ..CaptureView::default()
    };
    let alert = capture_badge(&view).alert.expect("alert");
    let as_outcome = Outcome::new(Verdict::Warn, alert);
    assert!(render(Lang::Ru, &as_outcome).starts_with("Остановка захвата старого клиента"));
    assert!(render(Lang::En, &as_outcome).starts_with("Stopping the old client's capture"));
}

/// Review a7 / b6: «Проверить все серверы» counts a group whose check failed (engine missing or
/// blocked, another check of the group running, every key postponed) and keeps its reason,
/// instead of reading as a clean run; only an empty or vanished group is nothing to check.
#[test]
fn list_check_counts_failed_groups() {
    use super::network::ListCheck;
    use crate::servers::{HealthReport, KeyHealth};
    use vpnte_base::AppError;
    let health = |online| KeyHealth {
        online,
        latency_ms: None,
        reason: None,
        checked_at: 0,
    };
    let mut sum = ListCheck::default();
    sum.add(Ok(HealthReport {
        results: vec![("a".into(), health(true)), ("b".into(), health(false))],
        not_checked: 1,
    }));
    sum.add(Err(AppError::validation(Msg::new(
        "probes.keyHealth.groupEmpty",
    ))));
    sum.add(Err(AppError::conflict(Msg::new("servers.group.notFound"))));
    assert_eq!((sum.online, sum.offline, sum.deferred), (1, 1, 1));
    assert_eq!((sum.failed, sum.reason.clone()), (0, None));
    sum.add(Err(AppError::msg(
        ErrorKind::Internal,
        Msg::new("engine.binaryMissing"),
    )));
    sum.add(Err(AppError::conflict(Msg::new("core.ops.busy"))));
    assert_eq!(sum.failed, 2);
    assert_eq!(
        sum.reason.map(|m| m.key.into_owned()),
        Some("engine.binaryMissing".to_owned()),
        "the first reason is shown"
    );
}

#[test]
fn refresh_guard_missing_or_duplicate_steps_are_not_a_confirmed_repair() {
    let mut all = steps(std::array::from_fn(|_| ok()));
    for n in 0..all.len() {
        assert_eq!(steps_verdict(&all[..n]), Verdict::Warn);
    }
    all[0].0 = RepairStep::Legacy;
    assert_eq!(steps_verdict(&all), Verdict::Warn);
    all[0].1 = StepState::Done(StepOutcome::failed(Msg::new("x")));
    assert_eq!(steps_verdict(&all), Verdict::Fail);
}

#[test]
fn refresh_guard_unconfirmed_capture_cannot_be_a_successful_restart() {
    for c in [
        CaptureView {
            running: true,
            cleanup_pending: true,
            ..CaptureView::default()
        },
        CaptureView {
            running: true,
            status_unavailable: true,
            ..CaptureView::default()
        },
        CaptureView {
            running: true,
            legacy_cleanup_required: true,
            ..CaptureView::default()
        },
    ] {
        let o = capture_restart_outcome(&c);
        assert_ne!(o.verdict, Verdict::Ok);
        assert!(o.parts.contains(&capture_badge(&c).alert.unwrap()));
    }
}

#[test]
fn refresh_guard_cancelled_or_conflicting_check_is_not_confirmed() {
    let mut t = test_of(LeakVerdict::Ok, RouteVerdict::Ok);
    t.leak.cancelled = true;
    assert_eq!(protection_outcome(&t).verdict, Verdict::Warn);
    t.leak.cancelled = false;
    t.leak.disagreement = Some(Msg::new("mismatch"));
    assert_eq!(protection_outcome(&t).verdict, Verdict::Warn);
    t.route.verdict = RouteVerdict::Leak;
    assert_eq!(protection_outcome(&t).verdict, Verdict::Fail);
}

#[test]
fn refresh_guard_deferred_counts_are_not_wrapped() {
    let mut sum = super::network::ListCheck::default();
    for n in [u32::MAX, 1] {
        sum.add(Ok(crate::servers::HealthReport {
            results: vec![],
            not_checked: n,
        }));
    }
    assert_eq!(sum.deferred, u64::from(u32::MAX) + 1);
}
