//! A stop takes precedence over read-only admission and recovery work.
//! Timers are virtual; no adapter, DNS server or real inputs are used.
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use vpnte_base::ErrorKind;
use vpnte_base::types::{AdaptiveMode, EnginePref};

use super::{World, XRAY_KEY, XRAY_KEY_2, deps, local_req, until, vpn_req};
use crate::api::{Runtime, StopOptions, SwitchOutcome, TunnelEvent};
use crate::runtime::TunnelHandle;

async fn stop_during(w: &World, h: &TunnelHandle, marker: &str) {
    timeout(Duration::from_secs(5), async {
        while w.count(marker) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("read started");
    let receipt = timeout(Duration::from_secs(1), h.stop(StopOptions::default()))
        .await
        .expect("stop must not wait for the pending read");
    assert!(receipt.confirms_cleanup(), "{receipt:?}");
    assert!(!h.status().borrow().running);
    sleep(Duration::from_secs(35)).await;
    assert_eq!(w.count("inputs-done"), 0, "{:?}", w.log());
    assert_eq!(w.count("dns-done"), 0, "{:?}", w.log());
    assert_eq!(w.count("spawn:4101"), 0, "no late restart");
    assert_eq!(w.count("xray-start:b"), 0, "no late switch");
}

#[tokio::test(start_paused = true)]
async fn stop_interrupts_initial_adapter_read() {
    let w = World::new();
    let h = TunnelHandle::spawn(deps(&w));
    w.dns_ms.store(30_000, Ordering::SeqCst);
    let start = h.start(local_req(), CancellationToken::new());
    let (result, ()) = tokio::join!(start, stop_during(&w, &h, "dns-pending"));
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
    assert_eq!(w.count("spawn:4100"), 0);
}

#[tokio::test(start_paused = true)]
async fn stop_interrupts_pending_settings_restarts() {
    for adaptive in [false, true] {
        let w = World::new();
        let h = TunnelHandle::spawn(deps(&w));
        h.start(local_req(), CancellationToken::new())
            .await
            .unwrap();
        w.inputs_ms.store(30_000, Ordering::SeqCst);
        let restart = async {
            if adaptive {
                h.restart_adaptive(AdaptiveMode::Baseline, "settings".into(), None)
                    .await
                    .map(Some)
            } else {
                h.restart_with_last("settings".into()).await
            }
        };
        let (result, ()) = tokio::join!(restart, stop_during(&w, &h, "inputs-pending"));
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
        assert_eq!(w.count("release"), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn stop_interrupts_pending_switch_admission() {
    for dns in [false, true] {
        let w = World::new();
        let h = TunnelHandle::spawn(deps(&w));
        h.start(
            vpn_req(XRAY_KEY, EnginePref::Xray),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let marker = if dns {
            w.dns_ms.store(30_000, Ordering::SeqCst);
            "dns-pending"
        } else {
            w.inputs_ms.store(30_000, Ordering::SeqCst);
            "inputs-pending"
        };
        let switch = h.switch_upstream(
            vpn_req(XRAY_KEY_2, EnginePref::Xray),
            CancellationToken::new(),
            Arc::new(|| true),
        );
        let (result, ()) = tokio::join!(switch, stop_during(&w, &h, marker));
        let receipt = result.expect("no protected restart after a stop");
        assert_eq!(receipt.outcome, SwitchOutcome::Cancelled);
        assert!(receipt.ownership_lost && !receipt.committed && !receipt.verified());
        assert_eq!(w.count("release"), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn stop_interrupts_crash_policy_and_retry_reads() {
    for during_retry in [false, true] {
        let w = World::new();
        let mut d = deps(&w);
        d.timings.backoff = [Duration::from_secs(2); 3];
        let h = TunnelHandle::spawn(d);
        let mut events = h.subscribe();
        h.start(local_req(), CancellationToken::new())
            .await
            .unwrap();
        if during_retry {
            w.core(0).crash();
            until(&mut events, |e| {
                matches!(e, TunnelEvent::RestartScheduled { .. })
            })
            .await;
            w.inputs_ms.store(30_000, Ordering::SeqCst);
        } else {
            w.inputs_ms.store(30_000, Ordering::SeqCst);
            w.core(0).crash();
        }
        stop_during(&w, &h, "inputs-pending").await;
        assert_eq!(w.count("release"), 1);
    }
}
