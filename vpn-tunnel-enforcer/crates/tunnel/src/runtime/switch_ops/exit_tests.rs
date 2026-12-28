use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::EnginePref;

use super::super::tests::{World, XRAY_KEY, XRAY_KEY_2, deps, vpn_req};
use crate::api::{OwnerCheck, Runtime};
use crate::runtime::TunnelHandle;

/// Lab L10-7 (p-wire5): a committed switch publishes the exit its new slot's proof saw; the
/// start's address does not stay behind.
#[tokio::test]
async fn a_committed_switch_reports_the_new_slots_exit() {
    let w = World::new();
    let h = TunnelHandle::spawn(deps(&w));
    h.start(
        vpn_req(XRAY_KEY, EnginePref::Xray),
        CancellationToken::new(),
    )
    .await
    .expect("start");
    let start = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    assert_eq!(h.status().borrow().proven_exit, Some(start));
    let before = h.status().borrow().native_session.expect("local start");
    assert_eq!(before.switch, 0);
    let owner: OwnerCheck = Arc::new(|| true);
    let next = vpn_req(XRAY_KEY_2, EnginePref::Xray);
    let sw = h
        .switch_upstream(next, CancellationToken::new(), owner)
        .await
        .expect("in place");
    assert!(sw.committed, "{sw:?}");
    let exit = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 43));
    assert_eq!(h.status().borrow().proven_exit, Some(exit));
    let after = h.status().borrow().native_session.expect("still running");
    assert_eq!(before.start, after.start);
    assert_ne!(before.switch, after.switch);
}
