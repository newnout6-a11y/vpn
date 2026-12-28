use std::net::IpAddr;

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[tokio::test(start_paused = true)]
async fn traffic_only_proof_bounds_a_stalled_counter_read() {
    let start = tokio::time::Instant::now();
    let token = CancellationToken::new();
    let delayed = || async {
        tokio::time::sleep(Duration::from_secs(4)).await;
        true
    };
    assert!(!proves_by_download(&token, delayed).await.unwrap());
    assert_eq!(start.elapsed(), TRAFFIC_PROOF);
    let pending = proves_by_download(&token, std::future::pending::<bool>);
    let stop = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
    };
    let stopped = tokio::time::Instant::now();
    let (proof, ()) = tokio::join!(pending, stop);
    assert_eq!(proof.unwrap_err().kind, ErrorKind::Cancelled);
    assert!(stopped.elapsed() < TRAFFIC_POLL);
    // Even a ready response must not win when a stop is already pending.
    let result = proves_by_download(&token, || std::future::ready(true)).await;
    assert_eq!(result.unwrap_err().kind, ErrorKind::Cancelled);
}

/// A dual-stack echo may spell the same endpoint as IPv4-mapped IPv6.
/// This is not a switch failure. Another host remains a mismatch.
#[test]
fn switch_proof_compares_the_canonical_address() {
    let v4 = ip("198.51.100.1");
    let mapped = ip("::ffff:198.51.100.1");
    assert!(tunnel_exit_matches(Ok(mapped), v4, false).is_ok());
    assert!(tunnel_exit_matches(Ok(v4), mapped, false).is_ok());
    assert!(tunnel_exit_matches(Ok(ip("::ffff:198.51.100.2")), v4, false).is_err());
    assert!(tunnel_exit_matches(Ok(ip("2001:db8::1")), v4, false).is_err());
}

/// Lab live-8 L8-1: a plain slot's tunnel exit must be the slot's own; a balanced slot's
/// may be any member's (or an answer without an address), a silent tunnel never passes.
#[test]
fn a_balanced_slot_confirms_by_any_answer() {
    let (slot, other) = (ip("198.51.100.1"), ip("198.51.100.2"));
    assert!(tunnel_exit_matches(Ok(slot), slot, false).is_ok());
    assert!(tunnel_exit_matches(Ok(other), slot, false).is_err());
    assert!(tunnel_exit_matches(Ok(other), slot, true).is_ok());
    let no_address = || Err(echo_failed(EchoFailure::NoAddress));
    assert!(tunnel_exit_matches(no_address(), slot, true).is_ok());
    assert!(tunnel_exit_matches(no_address(), slot, false).is_err());
    let silent = Err(echo_failed(EchoFailure::NoReply));
    assert!(tunnel_exit_matches(silent, slot, true).is_err());
}
