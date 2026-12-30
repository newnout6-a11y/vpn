//! Lists for the next connection. Never change the user's choice of source or
//! download route, and never equate a successful update call with healthy files.
use std::sync::Arc;

use vpnte_base::types::Verdict;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::settings::Settings;
use vpnte_engine::routing::rulesets::handover::RuleSetFiles;
use vpnte_engine::routing::rulesets::{
    ActiveSource, ManagedState, RefreshOutcome, RefreshSettings, RuleSetHealth, RuleSetService,
};
use vpnte_probes::diagnostics::{Category, CheckItem};
use vpnte_ui::maintenance::StepOutcome;

use super::{Shared, observation::Observation, refused};
use crate::services::Backend;
use crate::support::blocking;

const INSTALL: &str = "app.maintenance.smartRu.install";
const CHANGED: &str = "app.maintenance.smartRu.changed";

fn item(verdict: Option<Verdict>, key: &'static str) -> CheckItem {
    CheckItem::new(
        "routing-smart-ru-files",
        Category::Routing,
        "app.maintenance.smartRu.label",
        verdict,
        Msg::new(key),
    )
}

fn describe(health: &RuleSetHealth, auto: bool) -> CheckItem {
    let mut row = match health.managed {
        _ if health.source.is_none() => item(Some(Verdict::Fail), INSTALL),
        _ if !health.bundled_ok => item(Some(Verdict::Warn), INSTALL),
        ManagedState::Disabled => item(Some(Verdict::Ok), "app.maintenance.smartRu.bundled"),
        ManagedState::Damaged => item(Some(Verdict::Warn), "app.maintenance.smartRu.fallback"),
        ManagedState::Absent => item(
            if auto || health.last_error.is_some() {
                Some(Verdict::Warn)
            } else {
                Some(Verdict::Ok)
            },
            "app.maintenance.smartRu.absent",
        ),
        ManagedState::Verified if health.last_error.is_some() => {
            item(Some(Verdict::Warn), "app.maintenance.smartRu.update")
        }
        ManagedState::Verified => item(Some(Verdict::Ok), "app.maintenance.smartRu.managed"),
    };
    if let Some(fault) = &health.last_error {
        row.notes.push(fault.msg());
    }
    row
}

pub(super) async fn check(backend: &Backend, settings: &Settings) -> CheckItem {
    if !settings.smart_ru_split {
        return item(None, "app.maintenance.smartRu.off");
    }
    let cfg = RefreshSettings::from_settings(settings);
    let service = backend.tunnel().ok().and_then(|t| t.service_rule_sets());
    let lists = backend.rule_sets.clone();
    tokio::task::spawn_blocking(move || {
        let health = lists.inspect(cfg.managed);
        let mut row = describe(&health, cfg.auto_update);
        if let Some(report) = service {
            let digest = lists
                .active(cfg.managed)
                .and_then(|(_, dir)| RuleSetFiles::read(&dir))
                .map(|files| files.digest());
            if let Some(note) = crate::api_settings::tunnel_note(&report, digest.as_deref()) {
                if row.verdict == Some(Verdict::Ok) {
                    // Sound files on disk are not proof that the active
                    // connection uses them. Put the difference in plain sight.
                    row.verdict = Some(Verdict::Warn);
                    row.notes.push(std::mem::replace(&mut row.value, note));
                } else {
                    row.notes.push(note);
                }
            }
        }
        row
    })
    .await
    .unwrap_or_else(|_| item(Some(Verdict::NotChecked), "probes.diag.readFailed"))
}

async fn inspect(lists: Arc<RuleSetService>, managed: bool) -> AppResult<RuleSetHealth> {
    blocking(move || Ok(lists.inspect(managed))).await
}

pub(super) async fn repair(shared: &Shared) -> StepOutcome {
    match repair_checked(shared).await {
        Ok(result) => result,
        Err(err) if err.kind == vpnte_base::ErrorKind::Internal => {
            StepOutcome::failed(err.user_msg())
        }
        Err(_) => StepOutcome::blocked(Msg::new(CHANGED)),
    }
}

async fn repair_checked(shared: &Shared) -> AppResult<StepOutcome> {
    let backend = &shared.backend;
    let mut changes = backend.settings.subscribe();
    let settings = backend.settings.snapshot();
    let cfg = RefreshSettings::from_settings(&settings);
    if !settings.smart_ru_split {
        // Disabled features are skipped by the caller. A change after admission is a race.
        return Err(refused(CHANGED));
    }
    let tunnel = backend.tunnel()?;
    let cancel = backend.shutdown.child_token();
    let _stop = cancel.clone().drop_guard();
    let observed = Observation::begin(tunnel.as_ref(), shared.epoch.current(), &cancel)?;
    let status = &observed.status;
    if status.running || status.pid.is_some() || status.session.is_some() {
        return Err(refused(CHANGED));
    }
    let before = observed
        .during(inspect(backend.rule_sets.clone(), cfg.managed))
        .await??;
    if changes.has_changed().unwrap_or(true) {
        return Err(refused(CHANGED));
    }
    if !before.bundled_ok {
        return Ok(StepOutcome::blocked(Msg::new(INSTALL)));
    }
    if !before.needs_refresh() {
        return Ok(verified_lists(&before));
    }
    if !cfg.auto_refresh(settings.smart_ru_split) {
        if before.managed == ManagedState::Absent && before.last_error.is_none() {
            // With updates disabled the intact bundle is the intended source.
            return Ok(verified_lists(&before));
        }
        return Ok(StepOutcome::blocked(Msg::new(
            "app.maintenance.smartRu.disabled",
        )));
    }

    // The non-Send validator runs on a worker. If the inputs change we cancel
    // the real transfer and wait for the worker to release staging and its lock.
    let lists = backend.rule_sets.clone();
    let handle = tokio::runtime::Handle::current();
    let token = cancel.clone();
    let mut work = tokio::task::spawn_blocking(move || handle.block_on(lists.repair(&cfg, &token)));
    let result = tokio::select! {
        biased;
        _ = observed.during(std::future::pending::<()>()) => None,
        _ = changes.changed() => None,
        result = &mut work => Some(result),
    };
    let Some(result) = result else {
        cancel.cancel();
        let _ = work.await;
        return Err(refused(CHANGED));
    };
    let outcome = result.map_err(AppError::internal)?;
    crate::svc_journal::smart_ru_refreshed(&backend.dirs.root, &outcome);
    if let Some(notice) = outcome.notice() {
        backend.notifier.notify(notice, None);
    }
    let after = observed
        .during(inspect(backend.rule_sets.clone(), true))
        .await??;
    if changes.has_changed().unwrap_or(true) {
        return Err(refused(CHANGED));
    }
    Ok(confirmed(&outcome, &after))
}

fn verified_lists(health: &RuleSetHealth) -> StepOutcome {
    let key = match health.source {
        Some(ActiveSource::Managed { .. }) => "app.maintenance.smartRu.managed",
        Some(ActiveSource::Bundled) => "app.maintenance.smartRu.bundled",
        None => return StepOutcome::failed(Msg::new(INSTALL)),
    };
    StepOutcome {
        message: Some(Msg::new(key)),
        ..StepOutcome::done(Vec::new())
    }
}

fn confirmed(outcome: &RefreshOutcome, after: &RuleSetHealth) -> StepOutcome {
    let same_source = match (&after.source, outcome) {
        (
            Some(ActiveSource::Managed { generation, .. }),
            RefreshOutcome::Updated {
                generation: published,
            },
        ) => generation == published,
        (Some(ActiveSource::Managed { .. }), RefreshOutcome::Fresh) => true,
        _ => false,
    };
    match outcome {
        RefreshOutcome::Cancelled => StepOutcome::blocked(Msg::new(CHANGED)),
        RefreshOutcome::Failed(fault) => StepOutcome::failed(fault.msg()),
        _ if !same_source
            || !after.bundled_ok
            || after.managed != ManagedState::Verified
            || after.last_error.is_some() =>
        {
            StepOutcome::failed(Msg::new("app.maintenance.smartRu.unconfirmed"))
        }
        RefreshOutcome::Fresh => verified_lists(after),
        RefreshOutcome::Updated { .. } => StepOutcome {
            message: Some(Msg::new("app.maintenance.smartRu.restored")),
            ..StepOutcome::done(Vec::new())
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_receipt_does_not_certify_other_files_or_a_fallback() {
        let published = RefreshOutcome::Updated {
            generation: "gen-123".into(),
        };
        let mut after = RuleSetHealth {
            source: Some(ActiveSource::Managed {
                generation: "gen-123".into(),
                since: 123,
            }),
            managed: ManagedState::Verified,
            bundled_ok: true,
            last_error: None,
        };
        assert!(confirmed(&published, &after).success);
        assert_eq!(
            confirmed(&RefreshOutcome::Fresh, &after).message,
            Some(Msg::new("app.maintenance.smartRu.managed"))
        );
        after.source = Some(ActiveSource::Managed {
            generation: "gen-122".into(),
            since: 122,
        });
        assert!(!confirmed(&published, &after).success);
        for source in [Some(ActiveSource::Bundled), None] {
            after.source = source;
            assert!(!confirmed(&published, &after).success);
            assert!(!confirmed(&RefreshOutcome::Fresh, &after).success);
        }
    }
}
