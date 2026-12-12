//! Debug output reaches diagnostics, including through wrappers and assertions.
//! Only synthetic markers below; no profile or network access.

use super::identity::IdentityRow;
use super::{ProfileView, Sibling};
use vpnte_base::types::Engine;

#[test]
fn profile_debug_omits_the_entire_outbound_and_identifiers() {
    let profile = ProfileView {
        id: "profile-marker".into(),
        outbound: serde_json::json!([{"password": "private-marker"}]),
        client_device: None,
        client_fingerprint: Some("client-marker".into()),
        engine: Engine::SingBox,
        tls_compat_applies: false,
    };
    assert_eq!(format!("{profile:?}"), "ProfileView(..)");
    let nested = Sibling {
        profile,
        latency_ms: None,
    };
    assert!(!format!("{nested:#?}").contains("marker"));
}

#[test]
fn adapter_debug_omits_the_entire_identity() {
    let row = IdentityRow {
        guid: "adapter-marker".into(),
        mac: "interface-marker".into(),
        prefixes: vec!["prefix-marker".into()],
        gateways: vec!["gateway-marker".into()],
    };
    assert_eq!(format!("{row:?}"), "IdentityRow(..)");
    assert_eq!(format!("{row:#?}"), "IdentityRow(..)");
}
