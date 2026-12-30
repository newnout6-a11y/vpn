use super::*;

#[tokio::test]
async fn failed_stale_or_ambiguous_baselines_prevent_mutation_and_release_the_claim() {
    let changes: [MeasureHook; 6] = [
        |_, _, _| Err(vpnte_base::AppError::new(ErrorKind::Timeout)),
        |_, _, s| {
            s.report.items.clear();
            Ok(())
        },
        |_, _, s| {
            s.report.ran_at -= 60_000;
            Ok(())
        },
        |_, _, s| {
            s.report.items.push(s.report.items[0].clone());
            Ok(())
        },
        |_, _, s| {
            s.protection.idle = false;
            Ok(())
        },
        |_, shared, _| {
            for _ in 0..2 {
                shared
                    .backend
                    .settings
                    .update(|s| s.smart_ru_split = !s.smart_ru_split)?;
            }
            Ok(())
        },
    ];
    for change in changes {
        let r = rig("baseline");
        *r.host.hook.lock() = Some(change);
        assert!(r.api.repair().await.is_err());
        assert_eq!(r.host.reads.load(Ordering::SeqCst), 1);
        assert!(r.tunnel.filter_actions.lock().is_empty());
        assert_eq!(r.host.legacy_runs.load(Ordering::SeqCst), 0);
        assert!(r.host.sweeps.lock().is_empty());
        assert!(!r.shared.state.borrow().repair.running);
        assert!(r.shared.state.borrow().repair.evidence.is_none());
        assert!(r.shared.state.borrow().repair.stopped.is_some());
        assert!(r.shared.state.borrow().protection.is_none());
    }
}

#[tokio::test]
async fn after_a_change_or_a_broken_followup_commands_still_have_no_confirmation() {
    let changes: [MeasureHook; 4] = [
        |n, _, _| {
            if n == 1 {
                return Err(vpnte_base::AppError::new(ErrorKind::Network));
            }
            Ok(())
        },
        |n, _, s| {
            if n == 1 {
                s.report.ran_at -= 1_000;
            }
            Ok(())
        },
        |n, _, s| {
            if n == 1 {
                s.protection.level = KillSwitchLevel::Strict;
            }
            Ok(())
        },
        |n, shared, _| {
            if n == 1 {
                crate::api_maintenance::network::network_changed(&shared.epoch, &shared.state);
            }
            Ok(())
        },
    ];
    for change in changes {
        let r = rig("post");
        *r.host.hook.lock() = Some(change);
        let result = r.api.repair().await.unwrap();
        assert_eq!(r.host.reads.load(Ordering::SeqCst), 2);
        assert_eq!(r.host.sweeps.lock().len(), 1);
        assert!(result.evidence.unwrap().after.is_err());
        assert!(r.shared.state.borrow().protection.is_none());
        assert!(r.shared.last_report.lock().is_none());
        assert!(!r.shared.state.borrow().repair.running);
    }
}

#[tokio::test]
async fn leaving_the_page_neither_cancels_nor_duplicates_the_postflight() {
    let r = rig("left-page");
    r.host.hold_post.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = r.api.repair() => panic!("re-check did not wait: {result:?}"),
            _ = r.host.reached_post.notified() => {}
        }
        // The original caller future has been dropped, not the verification.
        assert!(r.shared.state.borrow().repair.running);
        assert_eq!(
            refusal_key(r.api.repair().await).1,
            "app.maintenance.repair.running"
        );
        let mut state = r.shared.state.subscribe();
        r.shared
            .backend
            .settings
            .update(|s| s.ui.expanded_groups.push("example".into()))
            .unwrap();
        r.host.resume.notify_one();
        let finished = state.wait_for(|s| !s.repair.running).await.unwrap();
        assert!(finished.repair.evidence.as_ref().unwrap().after.is_ok());
        assert!(finished.protection.is_some());
        let revision = finished.revision;
        drop(finished);
        r.shared
            .backend
            .settings
            .update(|s| s.smart_ru_split = true)
            .unwrap();
        let changed = state.wait_for(|s| s.revision != revision).await.unwrap();
        assert!(
            changed.protection.is_none(),
            "the old read-back was retired"
        );
        assert!(
            changed.repair.evidence.is_some(),
            "the receipt is still available"
        );
        assert_eq!(r.host.reads.load(Ordering::SeqCst), 2);
        assert_eq!(r.host.sweeps.lock().len(), 1);
    })
    .await
    .expect("detached repair should complete");
}
