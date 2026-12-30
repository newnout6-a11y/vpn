//! The service's re-checks against fakes: a counting filter check, a fake curl / adapter
//! environment, a hand-driven wake counter and network-change stream.
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use vpnte_base::types::KillSwitchLevel;
use vpnte_probes::leak::{
    CurlOutcome, LeakEnv, LeakEvent, PhysicalAddr, SelfTestVerdict, WatchConfig, run_self_test,
    verdict,
};
use vpnte_tunnel::api::{CaptureKind, NativeSession, TunStatus};
use vpnte_winnet::adapters::NetChange;

use super::{Recheck, SessionTest};

/// Curl answers: the default route reaches the internet; a probe bound to the physical adapter
/// reaches it only when `leaky` (the filters let it out).
struct FakeEnv {
    leaky: AtomicBool,
    online: bool,
    pause_first: Option<(CancellationToken, CancellationToken)>,
}

impl LeakEnv for FakeEnv {
    fn curl(&self, args: Vec<String>, _: Duration) -> BoxFuture<'static, CurlOutcome> {
        if let Some((began, dropped)) = &self.pause_first
            && !began.is_cancelled()
        {
            began.cancel();
            let guard = dropped.clone().drop_guard();
            return async move {
                let _guard = guard;
                std::future::pending().await
            }
            .boxed();
        }
        let bound = args.windows(2).find(|pair| pair[0] == "--interface");
        let reached = self.online && (bound.is_none() || self.leaky.load(Ordering::SeqCst));
        // Simulate the transport, not the verdict. The bound response must
        // name the adapter below; the independent control uses the TUN.
        let source = if bound.is_some() {
            "192.0.2.10"
        } else {
            "172.19.0.1"
        };
        let outcome = CurlOutcome {
            exit: Some(if reached { 0 } else { 7 }),
            stdout: if reached {
                format!("8.8.4.4\n200|{source}|1.1.1.1|1|0.1")
            } else {
                "\n000|||0|0.1".into()
            },
            stderr: String::new(),
            launched: true,
        };
        async move { outcome }.boxed()
    }

    fn physical_addresses(&self) -> BoxFuture<'static, Result<Vec<PhysicalAddr>, ()>> {
        let ip: IpAddr = "192.0.2.10".parse().expect("ip");
        async move {
            Ok(vec![PhysicalAddr {
                alias: "Ethernet".into(),
                ip,
            }])
        }
        .boxed()
    }
}

struct Rig {
    ticks: Arc<AtomicUsize>,
    results: watch::Receiver<Option<SessionTest>>,
    status: watch::Sender<TunStatus>,
    wakes: watch::Sender<u64>,
    changes: mpsc::Sender<NetChange>,
    cancel: CancellationToken,
}

/// A re-check over the fakes: `gate` open or closed, `leaky` adapters, background runs every
/// `every`; with its filter-check count.
fn recheck(
    gate: bool,
    leaky: bool,
    every: Duration,
) -> (Arc<Recheck>, Arc<AtomicUsize>, watch::Sender<TunStatus>) {
    let (status, rx) = watch::channel(TunStatus {
        running: true,
        capture: Some(CaptureKind::Tun),
        native_session: NativeSession::started(1),
        started_at: Some(10),
        pid: Some(42),
        ..TunStatus::default()
    });
    let ticks = Arc::new(AtomicUsize::new(0));
    let counted = ticks.clone();
    let env = Arc::new(FakeEnv {
        leaky: AtomicBool::new(leaky),
        online: true,
        pause_first: None,
    });
    let recheck = Arc::new(Recheck {
        tick: Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
        env,
        status: rx,
        config: WatchConfig {
            every,
            coalesce: Duration::from_millis(10),
        },
        level: Arc::new(move || {
            if gate {
                KillSwitchLevel::Standard
            } else {
                KillSwitchLevel::Off
            }
        }),
        results: watch::channel(None).0,
        settle: Duration::from_millis(50),
    });
    (recheck, ticks, status)
}

/// A running re-check (see [`recheck`]).
fn rig(gate: bool, leaky: bool, every: Duration) -> Rig {
    let (recheck, ticks, status) = recheck(gate, leaky, every);
    let results = recheck.results.subscribe();
    let wakes = watch::channel(0).0;
    let (changes, rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    tokio::spawn(recheck.run(wakes.subscribe(), Some(rx), cancel.clone()));
    Rig {
        status,
        ticks,
        results,
        wakes,
        changes,
        cancel,
    }
}

const QUIET: Duration = Duration::from_secs(3600);

/// Waits up to 5 s for `done`.
async fn until(done: impl Fn() -> bool) -> bool {
    for _ in 0..500 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

fn latest(r: &Rig) -> Option<SelfTestVerdict> {
    r.results
        .borrow()
        .as_ref()
        .map(|sample| verdict(&sample.result))
}

/// RU audit item 11: a wake re-verifies the filters at once, then the self-test runs and its
/// result is published for the pipe status.
#[tokio::test]
async fn a_wake_reverifies_the_filters_at_once_then_self_tests() {
    let r = rig(true, false, QUIET);
    r.wakes.send_modify(|n| *n += 1);
    assert!(until(|| r.ticks.load(Ordering::SeqCst) == 1).await);
    assert!(until(|| latest(&r) == Some(SelfTestVerdict::Ok)).await);
    r.cancel.cancel();
}

/// RU audit item 11: a network change does the same.
#[tokio::test]
async fn a_network_change_reverifies_the_filters_too() {
    let r = rig(true, false, QUIET);
    let change = NetChange {
        before: 2,
        after: 3,
    };
    r.changes.send(change).await.expect("watch running");
    assert!(until(|| r.ticks.load(Ordering::SeqCst) == 1).await);
    assert!(until(|| latest(&r) == Some(SelfTestVerdict::Ok)).await);
    r.cancel.cancel();
}

/// A periodic run that finds a leak is published, and the filters are re-verified at once.
#[tokio::test]
async fn a_leak_is_published_and_repaired_at_once() {
    let r = rig(true, true, Duration::from_millis(100));
    assert!(until(|| latest(&r) == Some(SelfTestVerdict::Leak)).await);
    assert!(until(|| r.ticks.load(Ordering::SeqCst) >= 1).await);
    r.cancel.cancel();
}

/// AT-04-001: the same refused adapter dial is inconclusive if the reference
/// request also failed. Do not promote an offline sample or start a repair.
#[tokio::test]
async fn an_offline_control_neither_certifies_the_filters_nor_triggers_repair() {
    let (mut monitor, ticks, status) = recheck(true, false, QUIET);
    Arc::get_mut(&mut monitor).unwrap().env = Arc::new(FakeEnv {
        leaky: AtomicBool::new(false),
        online: false,
        pause_first: None,
    });
    let session = status.borrow().native_tun().unwrap();
    let active = CancellationToken::new();
    let result = run_self_test(&*monitor.env, KillSwitchLevel::Standard, &active).await;
    assert!(!result.probes.is_empty());
    let event = LeakEvent {
        reason: "offline",
        verdict: verdict(&result),
        result,
    };
    monitor.take(event, session, &active).await;
    let sample = monitor.results.borrow();
    assert_eq!(
        verdict(&sample.as_ref().unwrap().result),
        SelfTestVerdict::Inconclusive
    );
    assert_eq!(ticks.load(Ordering::SeqCst), 0);
}

/// With the kill switch off (gate closed) no self-test runs; the filter check still does.
#[tokio::test]
async fn no_self_test_while_the_gate_is_closed() {
    let r = rig(false, true, Duration::from_millis(50));
    r.wakes.send_modify(|n| *n += 1);
    assert!(until(|| r.ticks.load(Ordering::SeqCst) == 1).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(latest(&r), None);
    assert_eq!(
        r.ticks.load(Ordering::SeqCst),
        1,
        "no leak, no second check"
    );
    r.cancel.cancel();
}

/// Released filters clear the published result: it described filters that are gone.
#[tokio::test]
async fn a_release_clears_the_result() {
    let r = rig(true, false, Duration::from_millis(50));
    assert!(until(|| latest(&r).is_some()).await);
    r.cancel.cancel();
    assert!(until(|| latest(&r).is_none()).await);
}

/// PR #137 review: once the self-tests' stream closed nothing arrives any more, and a closed
/// stream answers at once: the loop ends instead of spinning until the filters are released.
#[tokio::test]
async fn a_closed_self_test_stream_ends_the_loop() {
    let (recheck, ticks, _status) = recheck(true, false, QUIET);
    let closed = broadcast::channel::<LeakEvent>(1).1;
    let wakes = watch::channel(0).0;
    let (mut resumes, mut changes) = (wakes.subscribe(), None);
    let cancel = CancellationToken::new();
    let ended = recheck.follow(
        closed,
        |_| {},
        &mut resumes,
        &mut changes,
        &cancel,
        NativeSession::started(1),
    );
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("ended without a release");
    assert_eq!(ticks.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_new_run_drops_the_old_probe_even_with_the_same_pid_and_start_time() {
    let (mut monitor, _, status) = recheck(true, false, QUIET);
    let (began, dropped) = (CancellationToken::new(), CancellationToken::new());
    Arc::get_mut(&mut monitor).expect("not yet shared").env = Arc::new(FakeEnv {
        leaky: AtomicBool::new(false),
        online: true,
        pause_first: Some((began.clone(), dropped.clone())),
    });
    let results = monitor.results.subscribe();
    let wakes = watch::channel(0).0;
    let cancel = CancellationToken::new();
    let task = tokio::spawn(monitor.run(wakes.subscribe(), None, cancel.clone()));
    wakes.send_modify(|n| *n += 1);
    assert!(until(|| began.is_cancelled()).await);
    status.send_modify(|s| s.native_session = NativeSession::started(2));
    assert!(until(|| dropped.is_cancelled()).await);
    assert!(results.borrow().is_none());
    wakes.send_modify(|n| *n += 1);
    assert!(
        until(|| results.borrow().as_ref().map(|s| s.session) == NativeSession::started(2)).await
    );
    cancel.cancel();
    task.await.expect("watch ended");
}

#[tokio::test]
async fn a_switch_during_the_filter_check_cannot_publish_an_old_result() {
    let (mut monitor, _, status) = recheck(true, true, QUIET);
    let first = status.borrow().native_tun().expect("start");
    let active = CancellationToken::new();
    let changes = status.clone();
    Arc::get_mut(&mut monitor).expect("not yet shared").tick = Arc::new(move || {
        changes.send_modify(|s| {
            s.native_session.as_mut().expect("same start").switch += 1;
        });
    });
    let result = run_self_test(&*monitor.env, KillSwitchLevel::Standard, &active).await;
    assert_eq!(verdict(&result), SelfTestVerdict::Leak);
    let event = LeakEvent {
        reason: "fixture",
        verdict: verdict(&result),
        result,
    };
    monitor.take(event.clone(), first, &active).await;
    assert_eq!(status.borrow().native_tun().expect("new slot").switch, 1);
    assert!(monitor.results.borrow().is_none());
    // An event still queued for a departed session does not start a filter check.
    monitor.take(event, first, &active).await;
    assert_eq!(status.borrow().native_tun().expect("new slot").switch, 1);
}

#[tokio::test]
async fn unstamped_status_still_verifies_filters_but_has_no_self_test() {
    let r = rig(true, true, QUIET);
    assert!(NativeSession::started(0).is_none());
    r.status.send_modify(|s| s.native_session = None);
    r.wakes.send_modify(|n| *n += 1);
    assert!(until(|| r.ticks.load(Ordering::SeqCst) == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(r.results.borrow().is_none());
    assert_eq!(r.ticks.load(Ordering::SeqCst), 1);
    r.cancel.cancel();
}
