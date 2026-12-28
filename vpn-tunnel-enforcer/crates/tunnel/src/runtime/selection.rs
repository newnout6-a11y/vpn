//! Engine and profile decisions shared by the first start and a live upstream switch.
use std::path::PathBuf;

use vpnte_base::Msg;
use vpnte_base::types::{AdaptiveMode, Engine, EnginePref};
use vpnte_engine::xray_config::{self, Decision, Reject};
use vpnte_profiles::model::Profile;

use super::engines::Engines;
use crate::api::{CaptureKind, EngineRun, Mode, StartRequest, VpnProfile};

/// The engine `server` runs on under its own choice and the app setting, with the reason; a
/// profile the chosen engine cannot run is refused, never moved to the other engine.
pub(super) fn choose(server: &VpnProfile, setting: EnginePref) -> Result<EngineRun, Reject> {
    let pref = xray_config::server_pref(setting, server.engine);
    match xray_config::select_engine(&server.profile, pref) {
        Decision::Selected { engine, reason } => Ok(EngineRun {
            kind: engine,
            reason: Some(reason),
        }),
        Decision::Rejected(reject) => Err(reject),
    }
}

/// The engine run of `req` before any effect (a local upstream proxy is forwarded by sing-box).
pub(super) fn run_of(req: &StartRequest) -> Result<EngineRun, Reject> {
    match &req.mode {
        Mode::LocalProxy { .. } => Ok(EngineRun {
            kind: Engine::SingBox,
            reason: None,
        }),
        Mode::DirectVpn { profile } => choose(profile, req.engine),
    }
}

/// Stealth or adaptive TLS compatibility: the app default of TLS tricks is «Сильно».
pub(super) fn tls_compat(req: &StartRequest) -> bool {
    req.stealth || req.adaptive == AdaptiveMode::TlsCompatibility
}

/// `profile` as Xray runs it under `req`: `proxy_graph` has no stealth input, so the app's
/// default TLS tricks are resolved into the key's own value first (item 18), the same rule as
/// the sing-box emitter's.
pub(super) fn xray_profile(profile: &Profile, req: &StartRequest) -> Profile {
    let mut run = profile.clone();
    let tricks = run.tls_tricks_for(tls_compat(req));
    if let Some(tls) = run.tls.as_mut() {
        tls.tricks = Some(tricks);
    }
    run
}

/// What Xray drops of `profile` under `req` (stealth / TLS compatibility included): shown with
/// the start and the server switch (engine API: call it whenever Xray runs the profile, with
/// the profile [`xray_profile`] made).
pub(super) fn xray_warnings(profile: &Profile, req: &StartRequest) -> Vec<Msg> {
    xray_config::warnings(profile, tls_compat(req))
}

/// Engines whose own traffic leaves directly: `own` (the session's Xray or local-proxy owner)
/// and, while our TUN captures the machine, the bundled sing-box and Xray images. The main
/// sing-box dials from the physical interface and never enters its own TUN, so that rule matches
/// only the other processes of these images: external proxy slots and probe engines, whose
/// traffic would otherwise loop through the tunnel (spec external-proxy §3.28, decision 5).
pub(super) fn direct_engines(
    engines: &dyn Engines,
    capture: CaptureKind,
    mut own: Vec<PathBuf>,
) -> Vec<PathBuf> {
    if capture == CaptureKind::Tun {
        own.extend([engines.singbox_exe(), engines.xray_exe()]);
    }
    own
}
