//! «Защита сети» read back from Windows: the WFP status of the protection (the helper service's,
//! or this elevated process's), else what an unelevated process can still read honestly (BFE
//! state and the Windows Firewall profiles) under a calm state line: without the service the
//! kill switch acts through the system proxy. Filter counts that could not be read are never
//! shown as a verified state.
use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppResult, Msg};
use vpnte_ui::maintenance::{FirewallBlock, FwProfile, KillSwitchState, ProtectionView};
use vpnte_winnet::wfp::{self, FwProfileBlock, KillSwitchState as WfpState, ProtectionStatus};

use super::{Shared, observation::Observation};
use crate::support::blocking;

/// Reads the protection back, publishes it in the snapshot and returns it.
pub(crate) async fn verify(shared: &Shared) -> AppResult<ProtectionView> {
    let revision = shared.state.borrow().revision;
    let view = read(shared).await?;
    if !shared.state.send_if_modified(|s| {
        if s.revision != revision || s.repair.running {
            return false;
        }
        s.protection = Some(view.clone());
        true
    }) {
        return Err(super::refused("app.maintenance.inputsChanged"));
    }
    Ok(view)
}

/// A repair measures twice. Its initial read must not be presented as the
/// final state while steps are running or when the re-check fails.
pub(super) async fn read(shared: &Shared) -> AppResult<ProtectionView> {
    let tunnel = shared.backend.tunnel()?.clone();
    let observed = Observation::begin(
        tunnel.as_ref(),
        shared.epoch.current(),
        &shared.backend.shutdown,
    )?;
    let expected = crate::api_helper::capability_now(&shared.backend)
        .kill_switch
        .works();
    let started = vpnte_base::types::now_ms();
    let (status, machine) = observed
        .during(async { tokio::join!(tunnel.kill_switch(), blocking(|| Ok(read_machine()))) })
        .await?;
    let machine = machine?;
    let level = status.settings.level.effective(tunnel.always_available());
    let mut view = match &status.wfp {
        Some(wfp) => from_status(wfp, &machine),
        None if expected
            || crate::api_helper::capability_now(&shared.backend)
                .kill_switch
                .works() =>
        {
            ProtectionView {
                kill_switch: KillSwitchState::Failed(Msg::new(
                    "app.maintenance.protection.unreadable",
                )),
                ..unelevated(level, &machine)
            }
        }
        None => unelevated(level, &machine),
    };
    if view.level != level {
        view.kill_switch = KillSwitchState::Failed(Msg::new("app.maintenance.protection.mismatch"));
        view.last_verified = None;
    }
    let finished = vpnte_base::types::now_ms();
    view.last_verified = view
        .last_verified
        .filter(|time| (started..=finished).contains(time));
    view.idle = !observed.status.running
        && observed.status.pid.is_none()
        && observed.status.session.is_none()
        && tunnel.session().borrow().is_none()
        && tunnel.kill_switch_view().borrow().pause.is_none()
        && tunnel.snapshot().borrow().state == vpnte_tunnel::fsm::TunnelState::Disconnected;
    observed.current()?;
    tracing::info!(
        level = ?view.level,
        dynamic = view.dynamic_filters,
        persistent = view.persistent_filters,
        bfe = view.bfe_running,
        hosted = status.wfp.is_some(),
        "maintenance: protection read back"
    );
    Ok(view)
}

/// What any process may read: the BFE service and the firewall's outbound defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Machine {
    /// `None`: the service state could not be read.
    pub bfe_running: Option<bool>,
    /// `None`: the firewall policy could not be read.
    pub firewall_blocks: Option<Vec<FwProfileBlock>>,
}

fn read_machine() -> Machine {
    Machine {
        bfe_running: vpnte_probes::diagnostics::service("BFE").running,
        firewall_blocks: wfp::outbound_block_profiles().ok(),
    }
}

/// A historical verification timestamp is not evidence about unreadable filters today.
pub(crate) fn from_status(s: &ProtectionStatus, machine: &Machine) -> ProtectionView {
    let unread = s.dynamic_filters.is_none() || s.persistent_filters.is_none();
    let bfe_running = match (s.bfe_running, machine.bfe_running) {
        (Some(a), Some(b)) if a != b => None,
        (owner, machine) => owner.or(machine),
    };
    // Do not let a stale state label override a fresh census, even if the
    // service implements an older protocol or replied during a transition.
    let active = match s.level {
        KillSwitchLevel::Strict => s.persistent_filters.is_some_and(|n| n > 0),
        KillSwitchLevel::Standard => s.dynamic_filters.is_some_and(|n| n > 0),
        KillSwitchLevel::Off => false,
    };
    let consistent = match s.kill_switch {
        WfpState::Off => s.level == KillSwitchLevel::Off,
        WfpState::Armed => s.level == KillSwitchLevel::Standard,
        WfpState::Engaged => active && s.conn == wfp::Conn::Up,
        WfpState::Blocking => active && s.conn != wfp::Conn::Up,
        WfpState::Failed => false,
    };
    let readable = !unread && bfe_running == Some(true);
    let kill_switch = match s.kill_switch {
        WfpState::Failed => KillSwitchState::Failed(s.last_error.as_ref().map_or_else(
            || Msg::new("app.maintenance.protection.failed"),
            |e| e.msg(),
        )),
        _ if !readable => {
            KillSwitchState::Failed(Msg::new("app.maintenance.protection.unreadable"))
        }
        _ if !consistent => {
            KillSwitchState::Failed(Msg::new("app.maintenance.protection.inconsistent"))
        }
        WfpState::Off => KillSwitchState::Off,
        WfpState::Armed => KillSwitchState::Armed,
        WfpState::Engaged => KillSwitchState::Engaged,
        WfpState::Blocking => KillSwitchState::Blocking,
    };
    ProtectionView {
        level: s.level,
        kill_switch,
        leak_protection_active: readable
            && consistent
            && s.leak_protection_active
            && s.dynamic_filters.is_some_and(|n| n > 0),
        idle: false,
        dynamic_filters: s.dynamic_filters,
        persistent_filters: s.persistent_filters,
        bfe_running,
        firewall_blocks: match (&s.windows_firewall_outbound_block, &machine.firewall_blocks) {
            (Some(a), Some(b)) if a.len() != b.len() || !a.iter().all(|row| b.contains(row)) => {
                None
            }
            (owner, local) => blocks(owner.as_ref().or(local.as_ref())),
        },
        last_verified: s.last_verified.filter(|_| readable && consistent),
    }
}

/// No WFP reader here: this client can only protect through the system proxy.
pub(crate) fn unelevated(level: KillSwitchLevel, machine: &Machine) -> ProtectionView {
    ProtectionView {
        level,
        kill_switch: KillSwitchState::ProxyOnly,
        leak_protection_active: false,
        idle: false,
        dynamic_filters: None,
        persistent_filters: None,
        bfe_running: machine.bfe_running,
        firewall_blocks: blocks(machine.firewall_blocks.as_ref()),
        // Nothing of ours was verified: no "verified at" line.
        last_verified: None,
    }
}

fn blocks(list: Option<&Vec<FwProfileBlock>>) -> Option<Vec<FirewallBlock>> {
    list.map(|list| {
        list.iter()
            .map(|b| FirewallBlock {
                profile: match b.profile {
                    wfp::FwProfile::Domain => FwProfile::Domain,
                    wfp::FwProfile::Private => FwProfile::Private,
                    wfp::FwProfile::Public => FwProfile::Public,
                },
                active: b.active,
            })
            .collect()
    })
}
