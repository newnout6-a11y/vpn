//! Compare observations, not commands. A disappearing row is not a fix, a
//! renamed label is not a new check, and an OK result does not establish cause.
use std::collections::HashMap;

use super::{Msg, Outcome, Verdict, combine, health_summary, protection_verdict, steps_verdict};
use crate::maintenance::{DiagCategory, DiagItem, RepairView};

pub(in crate::maintenance) struct Change {
    pub label: Msg,
    pub before: Option<Verdict>,
    pub after: Option<Verdict>,
}

#[derive(Default)]
pub(in crate::maintenance) struct Comparison {
    pub changes: Vec<Change>,
    pub resolved: usize,
    pub remaining: usize,
    pub new: usize,
    pub unknown: usize,
}

impl Comparison {
    fn add(&mut self, label: &Msg, before: Option<Verdict>, after: Option<Verdict>) {
        use Verdict::{Fail, NotChecked, Ok, Warn};
        match (before, after) {
            (Some(Fail | Warn), Some(Ok)) => self.resolved += 1,
            (Some(Fail | Warn), Some(Fail | Warn)) => self.remaining += 1,
            (_, Some(Fail | Warn)) => self.new += 1,
            (Some(_), None) | (_, Some(NotChecked)) => self.unknown += 1,
            _ => return,
        }
        self.changes.push(Change {
            label: label.clone(),
            before,
            after,
        });
    }

    pub fn summary(&self) -> Msg {
        Msg::new("ui.maintenance.repair.delta")
            .arg("resolved", self.resolved)
            .arg("remaining", self.remaining)
            .arg("new", self.new)
            .arg("unknown", self.unknown)
    }
}

fn key(row: &DiagItem) -> (DiagCategory, &str) {
    (row.category, &row.id)
}

pub(in crate::maintenance) fn comparison(view: &RepairView) -> Option<Comparison> {
    let evidence = view.evidence.as_ref()?;
    let before = &evidence.before;
    let after = evidence.after.as_ref().ok()?;
    if view.running
        || !before.report.identifiable()
        || !after.report.identifiable()
        || after.report.ran_at <= before.report.ran_at
        || !before.protection.idle
        || !after.protection.idle
        || before.protection.level != after.protection.level
    {
        return None;
    }
    let mut result = Comparison::default();
    let mut previous: HashMap<_, _> = before
        .report
        .items
        .iter()
        .map(|row| (key(row), row))
        .collect();
    for row in &after.report.items {
        let old = previous.remove(&key(row)).and_then(|item| item.verdict);
        result.add(&row.label, old, row.verdict);
    }
    // Keep the original display order for lost observations too.
    for row in &before.report.items {
        if previous.contains_key(&key(row)) {
            result.add(&row.label, row.verdict, None);
        }
    }
    result.add(
        &Msg::new("ui.maintenance.protection.title"),
        Some(protection_verdict(&before.protection)),
        Some(protection_verdict(&after.protection)),
    );
    Some(result)
}

/// The headline and toast must agree with the read-back even when every
/// operation claims success. Preserve a failed step if a later probe passes.
pub(in crate::maintenance) fn repair_outcome(view: &RepairView) -> Outcome {
    if let Some(reason) = &view.stopped {
        return Outcome::new(Verdict::NotChecked, reason.clone());
    }
    let mut verdict = steps_verdict(&view.steps);
    let mut parts = Vec::new();
    if let Some(after) = view.evidence.as_ref().map(|e| &e.after) {
        match after {
            Err(reason) => {
                verdict = combine(verdict, Verdict::Warn);
                parts.push(Msg::new("ui.maintenance.repair.recheckFailed"));
                parts.push(reason.clone());
            }
            Ok(sample) => {
                verdict = combine(
                    verdict,
                    health_summary(Some(&sample.protection), Some(&sample.report)),
                );
                match comparison(view) {
                    None => {
                        verdict = combine(verdict, Verdict::NotChecked);
                        parts.push(Msg::new("ui.maintenance.repair.incomparable"));
                    }
                    Some(delta) if !delta.changes.is_empty() => {
                        if delta.unknown > 0 {
                            verdict = combine(verdict, Verdict::NotChecked);
                        }
                        let issues = delta.remaining + delta.new;
                        if issues > 0 {
                            parts.push(
                                Msg::new("ui.maintenance.repair.issues").arg("count", issues),
                            );
                        } else if delta.unknown > 0 {
                            parts.push(
                                Msg::new("ui.maintenance.repair.unknown")
                                    .arg("count", delta.unknown),
                            );
                        } else if delta.resolved > 0 {
                            parts.push(
                                Msg::new("ui.maintenance.repair.resolved")
                                    .arg("count", delta.resolved),
                            );
                        }
                    }
                    Some(_) => {}
                }
            }
        }
    } else {
        verdict = combine(verdict, Verdict::NotChecked);
        parts.push(Msg::new("ui.maintenance.repair.incomparable"));
    }
    let key = match verdict {
        Verdict::Ok => "ui.maintenance.repair.done",
        Verdict::Warn => "ui.maintenance.repair.warned",
        Verdict::Fail => "ui.maintenance.repair.failed",
        Verdict::NotChecked => "ui.maintenance.repair.incomplete",
    };
    parts.insert(0, Msg::new(key));
    Outcome { verdict, parts }
}
