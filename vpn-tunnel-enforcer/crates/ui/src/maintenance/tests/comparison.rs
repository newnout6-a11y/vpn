//! Vary the observation contract rather than checking for the implementation
//! of any particular repair step or the name of any production diagnostic.
use std::sync::Arc;

use super::*;

fn sample(at: i64, items: Vec<DiagItem>) -> HealthSample {
    HealthSample {
        report: SystemReport { ran_at: at, items },
        protection: ProtectionView {
            idle: true,
            kill_switch: KillSwitchState::Armed,
            leak_protection_active: false,
            dynamic_filters: Some(0),
            ..healthy()
        },
    }
}

fn receipt(before: HealthSample, after: HealthSample) -> RepairView {
    RepairView {
        running: false,
        stopped: None,
        steps: steps(std::array::from_fn(|_| ok())),
        evidence: Some(Arc::new(RepairEvidence {
            before,
            after: Ok(after),
        })),
    }
}

#[test]
fn comparison_follows_unfamiliar_checks_across_order_label_and_result_changes() {
    let seed = std::process::id();
    let row = |i: usize, v| item(&format!("new-{seed}-{i}"), DiagCategory::Network, Some(v));
    for n in 2..18 {
        let before = sample(5, (0..n).map(|i| row(i, Verdict::Fail)).collect());
        let mut after = sample(7, (0..n).rev().map(|i| row(i, Verdict::Ok)).collect());
        for result in &mut after.report.items {
            result.label = Msg::new("translated");
        }
        let view = receipt(before.clone(), after.clone());
        assert_eq!(comparison(&view).unwrap().resolved, n);
        assert_eq!(repair_outcome(&view).verdict, Verdict::Ok);
        // Every command still returns success; leave one measured fault in place.
        after.report.items[(n - 1) / 2].verdict = Some(Verdict::Fail);
        let view = receipt(before.clone(), after.clone());
        assert_eq!(repair_outcome(&view).verdict, Verdict::Fail);
        let delta = comparison(&view).unwrap();
        assert_eq!((delta.resolved, delta.remaining), (n - 1, 1));
        after.report.items.pop();
        after.report.items.insert(0, row(n + 1, Verdict::Warn));
        let delta = comparison(&receipt(before, after)).unwrap();
        assert_eq!(
            (delta.resolved, delta.remaining, delta.new, delta.unknown),
            (n - 2, 1, 1, 1)
        );
    }
}

#[test]
fn missing_duplicate_stale_or_unverified_evidence_cannot_turn_green() {
    let rows = vec![
        item("one", DiagCategory::App, Some(Verdict::Ok)),
        item("two", DiagCategory::Routing, Some(Verdict::Ok)),
    ];
    let mut before = sample(1, rows.clone());
    before.report.items[1].verdict = Some(Verdict::Warn);
    let clean = sample(2, rows);
    let mut view = receipt(before.clone(), clean.clone());
    view.evidence = None;
    assert_ne!(repair_outcome(&view).verdict, Verdict::Ok);
    let variants: [fn(&mut HealthSample); 12] = [
        |s| s.report.items.clear(),
        |s| {
            s.report.items.pop();
        },
        |s| s.report.items[1].id = "other".into(),
        |s| s.report.items[1].category = DiagCategory::Proxy,
        |s| s.report.items[1].id = "one".into(),
        |s| s.report.items.push(s.report.items[1].clone()),
        |s| s.report.items[1].verdict = Some(Verdict::NotChecked),
        |s| s.report.items[1].verdict = None,
        |s| s.report.ran_at = 1,
        |s| s.protection.idle = false,
        |s| s.protection.level = KillSwitchLevel::Off,
        |s| s.protection.dynamic_filters = None,
    ];
    for (i, mutate) in variants.into_iter().enumerate() {
        let mut after = clean.clone();
        mutate(&mut after);
        let o = repair_outcome(&receipt(before.clone(), after));
        assert_ne!(o.verdict, Verdict::Ok, "mutation {i}");
        assert!(!keys(&o).iter().any(|k| k.ends_with(".done")));
    }
    let mut after = clean.clone();
    after
        .report
        .items
        .push(item("new", DiagCategory::Network, Some(Verdict::Fail)));
    let view = receipt(before.clone(), after);
    let delta = comparison(&view).unwrap();
    assert_eq!((delta.resolved, delta.new), (1, 1));
    assert_eq!(repair_outcome(&view).verdict, Verdict::Fail);
    let mut view = receipt(before, clean);
    view.steps[1].1 = StepState::Unverified(Msg::new("unverified"));
    assert_eq!(repair_outcome(&view).verdict, Verdict::NotChecked);
    view.steps[0].1 = StepState::Done(StepOutcome::failed(Msg::new("x")));
    assert_eq!(repair_outcome(&view).verdict, Verdict::Fail);
}

#[test]
fn protection_is_measured_even_when_all_report_rows_stay_green() {
    let rows = vec![item("fresh", DiagCategory::Internet, Some(Verdict::Ok))];
    let mut before = sample(3, rows.clone());
    let after = sample(4, rows);
    before.protection.dynamic_filters = Some(7);
    let view = receipt(before.clone(), after.clone());
    assert_eq!(comparison(&view).unwrap().resolved, 1);
    assert_eq!(repair_outcome(&view).verdict, Verdict::Ok);
    let mut missing = after.clone();
    missing.protection.firewall_blocks = None;
    assert_ne!(
        repair_outcome(&receipt(before.clone(), missing)).verdict,
        Verdict::Ok
    );
    let mut stale = before.clone();
    stale.report.ran_at += 1;
    let view = receipt(before, stale);
    assert_eq!(comparison(&view).unwrap().remaining, 1);
    assert_eq!(repair_outcome(&view).verdict, Verdict::Warn);
}
