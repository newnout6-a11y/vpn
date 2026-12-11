//! AT-02-004/005/009, B-18: preparation, replacement and exit confirmation are distinct.
use super::*;

fn replacement() -> StartRequest {
    StartRequest {
        port: Some(26_000),
        ..connect(1, "profile-2")
    }
}

fn refusing(engine: &FakeEngine, refuse: bool) {
    engine.refuse_stop.store(refuse, Ordering::SeqCst);
}

async fn assert_retained(r: &Rig, old: &InstanceStatus) {
    let now = r.manager.status(slot(1)).await.instance;
    assert_eq!(
        (now.pid, now.port, now.generation),
        (old.pid, old.port, old.generation)
    );
    assert_eq!(now.profile_id, old.profile_id);
    assert!(now.process_running && !now.running && !now.ready);
    assert_eq!(now.state, Lifecycle::Failed);
    assert_eq!(now.last_error.as_deref(), Some("engine did not exit"));
    let conflict = StartRequest {
        port: old.port,
        ..connect(2, "profile-2")
    };
    assert!(matches!(
        r.manager.start(conflict).await,
        Err(ProxyError::Conflict(_))
    ));
}

fn with_refusal() -> Vec<ProxyProfile> {
    let mut profiles = samples(2);
    profiles[1].profile = vpnte_profiles::uri::parse_uri(
        "tuic://00000000-0000-4000-8000-000000000003:fake-password@203.0.113.13:443?sni=example.com#T",
    ).unwrap();
    profiles[1].engine = EnginePref::Xray; // No compatible plan; no DNS or child needed.
    profiles
}

#[tokio::test]
async fn refused_plan_leaves_the_working_generation_untouched() {
    let profiles = with_refusal();
    let r = rig(profiles, slow_timing());
    r.manager.start(connect(1, "profile-1")).await.unwrap();
    let before = r.manager.check_health(slot(1)).await;
    assert!(before.ready);
    let req = StartRequest {
        action: Action::Rotate,
        rotate_reason: Some("new reason".into()),
        idempotency_key: Some("not-consumed".into()),
        ..replacement()
    };
    assert!(matches!(
        r.manager.start(req.clone()).await,
        Err(ProxyError::Refused(_))
    ));
    assert_eq!(r.manager.status(slot(1)).await.instance, before);
    assert_eq!(r.launch.engine(0).stop_attempts.load(Ordering::SeqCst), 0);
    assert!(r.manager.check_health(slot(1)).await.ready);
    assert_eq!(r.prober.total(), 2, "the old health loop is still alive");
    assert_eq!(r.launch.starts(), 1);
    *r.source.profiles.lock() = samples(2);
    let after = r.manager.start(req).await.unwrap().instance;
    assert_eq!(after.port, Some(26_000));
    assert_eq!(after.profile_id.as_deref(), Some("profile-2"));
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(r.launch.starts(), 2);
    // A prepared rotation must still compare the old and new addresses.
    assert_eq!(
        after.degradation_reason,
        Some(Degradation::RotationDidNotChangeEgressIp)
    );
}

#[tokio::test]
async fn unconfirmed_exit_blocks_replacement_and_keeps_old_port_for_retry() {
    let r = rig(samples(2), slow_timing());
    let original = r
        .manager
        .start(connect(1, "profile-1"))
        .await
        .unwrap()
        .instance;
    let first = r.launch.engine(0);
    refusing(&first, true);
    let err = r.manager.start(replacement()).await.unwrap_err();
    assert_eq!(err.detail(), "engine did not exit");
    assert_eq!(r.launch.starts(), 1);
    assert_retained(&r, &original).await;
    // A failure holds the original port only, not the abandoned target.
    let second = StartRequest {
        slot: Some(slot(2)),
        ..replacement()
    };
    r.manager.start(second).await.unwrap();
    r.manager.stop(slot(2), StopReason::Api).await.unwrap();
    refusing(&first, false);
    let after = r.manager.start(replacement()).await.unwrap().instance;
    assert_eq!(first.stop_attempts.load(Ordering::SeqCst), 2);
    assert_ne!(after.pid, original.pid);
    assert_eq!(after.port, Some(26_000));
    assert_eq!(after.generation, original.generation + 1);
}

#[tokio::test]
async fn replacement_reserves_both_ports_and_selectively_releases_on_cancellation() {
    let r = rig(samples(2), slow_timing());
    let old = r
        .manager
        .start(connect(1, "profile-1"))
        .await
        .unwrap()
        .instance;
    let first = r.launch.engine(0);
    *first.stop_gate.lock() = Some(Arc::new(tokio::sync::Notify::new()));
    let m = r.manager.clone();
    let task = tokio::spawn(async move { m.start(replacement()).await });
    assert!(eventually(|| first.stop_attempts.load(Ordering::SeqCst) == 1).await);
    for port in [old.port, replacement().port] {
        let req = StartRequest {
            port,
            ..connect(2, "profile-2")
        };
        assert!(matches!(
            r.manager.start(req).await,
            Err(ProxyError::Conflict(_))
        ));
    }
    let during = r.manager.status(slot(1)).await.instance;
    assert!(!during.ready);
    assert_eq!((during.pid, during.port), (old.pid, old.port));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let aborted = r.manager.status(slot(1)).await.instance;
    assert_eq!(aborted.state, Lifecycle::Failed);
    assert_eq!(aborted.pid, old.pid);
    let other = StartRequest {
        slot: Some(slot(2)),
        ..replacement()
    };
    r.manager.start(other).await.unwrap();
    r.manager.stop(slot(1), StopReason::Api).await.unwrap();
    assert_eq!(first.stop_attempts.load(Ordering::SeqCst), 2);
    assert!(first.exit.borrow().is_some());
}

#[tokio::test]
async fn bulk_stop_attempts_all_and_reports_unconfirmed_exit() {
    let r = three_ready_routes().await;
    let original = r.manager.status(slot(1)).await.instance;
    let first = r.launch.engine(0);
    refusing(&first, true);
    let err = r.manager.stop_all(StopReason::Ui).await.unwrap_err();
    assert_eq!(err.detail(), "engine did not exit");
    assert_eq!(r.manager.snapshot().borrow().instances.len(), 1);
    assert!(r.launch.engine(1).exit.borrow().is_some());
    assert!(r.launch.engine(2).exit.borrow().is_some());
    assert_retained(&r, &original).await;
    refusing(&first, false);
    let done = r.manager.stop_all(StopReason::VpnStop).await.unwrap();
    assert!(done.instances.is_empty());
    assert_eq!(first.stop_attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn shutdown_retains_unconfirmed_handles_and_retries_without_accepting_starts() {
    let r = three_ready_routes().await;
    let first = r.launch.engine(0);
    refusing(&first, true);
    r.manager.shutdown().await;
    let incomplete = r.manager.status(slot(1)).await;
    assert_eq!(incomplete.instances.len(), 1);
    assert_eq!(incomplete.instance.pid, Some(first.pid));
    assert!(!incomplete.instance.running && incomplete.instance.process_running);
    assert_eq!(incomplete.instance.health, Health::Failed);
    assert!(matches!(
        r.manager.start(replacement()).await,
        Err(ProxyError::Unavailable(_))
    ));
    refusing(&first, false);
    r.manager.shutdown().await;
    assert_eq!(first.stop_attempts.load(Ordering::SeqCst), 2);
    assert!(r.manager.status(slot(1)).await.instances.is_empty());
}

#[tokio::test]
async fn listener_failure_and_single_child_exit_keep_unconfirmed_handles() {
    for listener in [true, false] {
        let r = rig(samples(2), slow_timing());
        let before = r
            .manager
            .start(connect(1, "profile-1"))
            .await
            .unwrap()
            .instance;
        let first = r.launch.engine(0);
        refusing(&first, true);
        if listener {
            r.prober
                .set(|_| Err(ProbeError::LocalInbound("refused".into())));
            assert!(!r.manager.check_health(slot(1)).await.ready);
        } else {
            // One child crashed; its sibling has not yet been confirmed stopped.
            first.crash(1);
        }
        assert!(eventually(|| first.stop_attempts.load(Ordering::SeqCst) == 1).await);
        assert_retained(&r, &before).await;
        refusing(&first, false);
        r.manager.stop(slot(1), StopReason::Api).await.unwrap();
        assert_eq!(first.stop_attempts.load(Ordering::SeqCst), 2);
        assert!(r.manager.status(slot(1)).await.instances.is_empty());
    }
}

#[tokio::test]
async fn bulk_stop_waits_for_outstanding_batch() {
    let r = rig(samples(2), slow_timing());
    let held = r.manager.inner.lock_slot(slot(2)).await;
    let m = r.manager.clone();
    let batch = tokio::spawn(async move {
        m.start_profiles(vec!["profile-1".into(), "profile-2".into()])
            .await
    });
    assert!(eventually(|| r.launch.starts() == 1).await);
    let m = r.manager.clone();
    let stop = tokio::spawn(async move { m.stop_all(StopReason::VpnStop).await });
    tokio::task::yield_now().await;
    drop(held);
    assert_eq!(batch.await.unwrap().started.len(), 2);
    assert!(stop.await.unwrap().unwrap().instances.is_empty());
    assert!(r.manager.snapshot().borrow().instances.is_empty());
    assert!(
        r.launch
            .engines
            .lock()
            .iter()
            .all(|e| e.exit.borrow().is_some())
    );
}

#[tokio::test]
async fn cancelled_initial_launch_does_not_consume_a_forever_starting_slot() {
    let r = rig(samples(1), slow_timing());
    *r.launch.launch_gate.lock() = Some(Arc::new(tokio::sync::Notify::new()));
    let m = r.manager.clone();
    let pending = tokio::spawn(async move { m.start(connect(1, "profile-1")).await });
    assert!(eventually(|| r.launch.starts() == 1).await);
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    let state = r.manager.status(slot(1)).await.instance;
    assert!(!state.process_running);
    assert_eq!(state.state, Lifecycle::Failed);
    let restarted = r.manager.start_profiles(vec!["profile-1".into()]).await;
    assert_eq!(restarted.started.len(), 1);
    assert_eq!(restarted.started[0].slot, slot(1));
}

#[tokio::test]
async fn partial_launch_retains_cleanup_without_health_tasks() {
    let r = rig(samples(2), slow_timing());
    r.launch.retain_next.store(true, Ordering::SeqCst);
    let err = r.manager.start(connect(1, "profile-1")).await.unwrap_err();
    assert_eq!(err.detail(), "engine did not exit");
    let child = r.launch.engine(0);
    let status = r.manager.check_health(slot(1)).await;
    assert_eq!(r.prober.total(), 0);
    assert_eq!(status.pid, Some(child.pid));
    assert_retained(&r, &status).await;
    r.manager.stop(slot(1), StopReason::Api).await.unwrap();
    assert!(child.exit.borrow().is_some());
    assert_eq!(child.stop_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn shutdown_catches_a_late_successful_launch() {
    let r = rig(samples(1), slow_timing());
    let gate = Arc::new(tokio::sync::Notify::new());
    *r.launch.launch_gate.lock() = Some(gate.clone());
    let m = r.manager.clone();
    let pending = tokio::spawn(async move { m.start(connect(1, "profile-1")).await });
    assert!(eventually(|| r.launch.starts() == 1).await);
    let m = r.manager.clone();
    let exit = tokio::spawn(async move { m.shutdown().await });
    assert!(eventually(|| r.manager.inner.closing.is_cancelled()).await);
    gate.notify_one();
    assert!(matches!(
        pending.await.unwrap(),
        Err(ProxyError::Unavailable(_))
    ));
    exit.await.unwrap();
    assert!(r.launch.engine(0).exit.borrow().is_some());
    assert!(r.manager.snapshot().borrow().instances.is_empty());
}

#[tokio::test]
async fn stale_exit_or_output_cannot_poison_a_new_generation() {
    let r = rig(samples(2), slow_timing());
    let old = r
        .manager
        .start(connect(1, "profile-1"))
        .await
        .unwrap()
        .instance;
    r.manager.start(replacement()).await.unwrap();
    let live = r.manager.check_health(slot(1)).await;
    assert!(live.ready);
    r.manager
        .inner
        .engine_line(slot(1), old.generation, "timeout");
    r.manager.inner.engine_exited(
        slot(1),
        old.generation,
        &Exit {
            code: Some(1),
            tail: String::new(),
        },
    );
    assert_eq!(r.manager.status(slot(1)).await.instance, live);
}

#[tokio::test]
async fn clock_rollback_triggers_a_fresh_probe_without_disabling_the_route() {
    let r = rig(samples(1), slow_timing());
    r.manager.start(connect(1, "profile-1")).await.unwrap();
    assert!(r.manager.check_health(slot(1)).await.ready);
    {
        let mut reg = r.manager.inner.reg.lock();
        let route = &mut reg.slots.get_mut(&slot(1)).unwrap().route;
        route.last_success_at = Some(i64::MAX);
        route.last_checked_at = Some(i64::MAX);
    }
    let status = r.manager.instances().await;
    assert!(!status.instances[0].ready && status.instances[0].process_running);
    assert!(eventually(|| r.prober.total() >= 2).await);
    let status = r.manager.status(slot(1)).await.instance;
    assert!(status.ready && !status.auto_disabled);
    assert_eq!(r.launch.starts(), 1);
}

/// Exercise the CLI HTTP client, the authenticated control API, the real manager and
/// its production probe together. Only the child process is scripted; both control
/// and data traffic use actual ephemeral loopback sockets, never a public IP service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_api_preserves_the_listener_on_refusal_and_reports_failed_shutdown() {
    use crate::control::{ControlConfig, ControlServer, client, read_token};
    use crate::test_support::TempDir;

    let dir = TempDir::new("slot");
    let r = rig(with_refusal(), slow_timing());
    let manager = ProxyManager::with_parts(
        r.source,
        r.launch.clone(),
        Arc::new(crate::probe::tests::test_config()),
        slow_timing(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_port = listener.local_addr().unwrap().port();
    *r.launch.listener.lock() = Some(listener);
    let cancel = CancellationToken::new();
    let server = ControlServer::start(
        Arc::new(manager.clone()),
        ControlConfig {
            dir: dir.0.clone(),
            port: 0,
            fallback: false,
        },
        cancel.clone(),
    )
    .await
    .unwrap();
    let url = client::discover(server.endpoint_file().unwrap()).unwrap();
    let token = read_token(server.token_file()).unwrap();
    let post = |path: &str| {
        let (url, token, path) = (url.clone(), token.clone(), path.to_owned());
        tokio::task::spawn_blocking(move || {
            url.request("POST", &path, Some(&token), Duration::from_secs(8))
                .unwrap()
        })
    };
    let connect = format!("/connect?slot=1&profileId=profile-1&port={data_port}");
    assert_eq!(post(&connect).await.unwrap().status, 200);
    for pass in 0..2 {
        if pass == 1 {
            assert_eq!(
                post("/connect?slot=1&profileId=profile-2")
                    .await
                    .unwrap()
                    .status,
                422
            );
        }
        let reply = post("/healthcheck?slot=1").await.unwrap();
        assert_eq!(reply.status, 200);
        let route: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(route["ready"], true);
        assert_eq!(route["egressIp"], "198.51.100.88");
        assert_eq!(route["port"], data_port);
        assert_eq!(route["profileId"], "profile-1");
    }
    assert_eq!(r.launch.starts(), 1);
    let trace = "GET http://trace.test/cdn-cgi/trace HTTP/1.1";
    assert_eq!(*r.launch.requests.lock(), [trace, trace]);
    let first = r.launch.engine(0);
    refusing(&first, true);
    assert_eq!(post("/stop?slot=1").await.unwrap().status, 500);
    assert!(manager.status(slot(1)).await.instance.process_running);
    refusing(&first, false);
    assert_eq!(post("/stop?slot=1").await.unwrap().status, 200);
    assert!(manager.instances().await.instances.is_empty());
    assert!(TcpStream::connect(("127.0.0.1", data_port)).await.is_err());
    let control_port = server.port();
    cancel.cancel();
    server.join().await;
    assert!(
        TcpStream::connect(("127.0.0.1", control_port))
            .await
            .is_err()
    );
    manager.shutdown().await;
}

/// Block every health permit without blocking a process launch. Once the
/// children have been published, the user must be able to stop them without
/// first waiting for a network timeout or the other routes' probes.
#[tokio::test]
async fn bulk_stop_interrupts_prewarm_waiting_for_health() {
    let r = rig(samples(4), slow_timing());
    let permits = r.manager.inner.permits.clone();
    let held = permits
        .acquire_many(u32::try_from(permits.available_permits()).unwrap())
        .await
        .unwrap();
    let m = r.manager.clone();
    let warm = tokio::spawn(async move { m.prewarm(4, None).await });
    assert!(
        eventually(|| r
            .manager
            .snapshot()
            .borrow()
            .instances
            .iter()
            .filter(|s| s.process_running)
            .count()
            == 4)
        .await
    );
    assert!(!warm.is_finished());
    let done = tokio::time::timeout(Duration::from_secs(2), r.manager.stop_all(StopReason::Ui))
        .await
        .expect("a health check delayed Stop All")
        .unwrap();
    assert!(done.instances.is_empty());
    assert!(matches!(
        warm.await.unwrap(),
        Err(ProxyError::Unavailable(_))
    ));
    assert_eq!(r.prober.total(), 0);
    drop(held);
    assert!(r.manager.prewarm(1, None).await.unwrap().ready);
}

#[tokio::test]
async fn targeted_stop_interrupts_rotate_waiting_for_health() {
    let r = rig(samples(2), slow_timing());
    r.manager.start(connect(1, "profile-1")).await.unwrap();
    let permits = r.manager.inner.permits.clone();
    let held = permits
        .acquire_many(u32::try_from(permits.available_permits()).unwrap())
        .await
        .unwrap();
    let m = r.manager.clone();
    let rotate = tokio::spawn(async move { m.rotate(slot(1), None).await });
    assert!(
        eventually(|| r
            .manager
            .snapshot()
            .borrow()
            .instances
            .iter()
            .any(|s| s.generation == 2 && s.process_running))
        .await
    );
    assert!(!rotate.is_finished());
    let done = tokio::time::timeout(
        Duration::from_secs(2),
        r.manager.stop(slot(1), StopReason::Ui),
    )
    .await
    .expect("a health check delayed Stop")
    .unwrap();
    assert!(done.instances.is_empty());
    assert!(matches!(
        rotate.await.unwrap(),
        Err(ProxyError::Unavailable(_))
    ));
    assert_eq!(r.prober.total(), 0);
    drop(held);
    assert!(r.manager.prewarm(1, None).await.unwrap().ready);
}
