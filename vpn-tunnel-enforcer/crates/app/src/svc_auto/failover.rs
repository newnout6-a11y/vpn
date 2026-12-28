//! The tunnel runtime's post-trial failover over the server list: when a crashed server cannot
//! come back (restart budget spent, or its quiet window after a freeze), the next live sibling of
//! the same group starts instead; the selection follows a sibling that started.
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_automation::adaptive::reaction::Verdicts;
use vpnte_base::types::{Level, Notice, UnixMs, now_ms};
use vpnte_servers::model::{ProfileId, ServerRow, ServerVerdict};
use vpnte_servers::store::Servers;
use vpnte_tunnel::api::VpnProfile;
use vpnte_tunnel::lifecycle::SessionView;
use vpnte_tunnel::runtime::Failover;

use super::host::{Fingerprints, latency};
use crate::svc_core::notify::Notifier;
use crate::svc_tunnel::vpn_profile;

/// A server that crashed out of a session is not picked again for this long: the RU freeze
/// window, which a dial inside it extends (the runtime's `Timings::freeze`).
const CRASHED_QUIET: Duration = Duration::from_secs(130);

/// speed3 S3-07: a key check younger than this lets a user's switch select first (the autopick's
/// `FRESH`: a stored check this young is used as it is).
const FRESH_MS: UnixMs = 10 * 60 * 1000;
/// ... and only when its first answer came this fast: a provider cascade's 5-8 s first answers
/// keep their probe and its 15 s budget (the switch's one proof has 2 s).
const FRESH_RTT_MS: u32 = 1000;

/// Capture *before* starting the switch. The runtime's success is not proof
/// that we may still replace the user's choice when the disk write runs.
pub(super) struct PendingSelection {
    id: ProfileId,
    generation: u64,
    identity: [u8; 16],
}

impl PendingSelection {
    pub(super) fn capture(row: &ServerRow, generation: u64) -> Option<Self> {
        Some(Self {
            id: row.id.clone(),
            generation,
            identity: row.identity()?,
        })
    }

    pub(super) async fn save(self, servers: Arc<Servers>, notifier: Arc<Notifier>) {
        let result = tokio::task::spawn_blocking(move || {
            servers.select_after_switch(&self.id, self.generation, self.identity)
        })
        .await;
        match result {
            // A newer selection supersedes this one. Never retry over it.
            Ok(Ok(_)) => return,
            Ok(Err(e)) => tracing::warn!(error = %e, "switched server not saved as the selection"),
            Err(e) => tracing::warn!(error = %e, "selection task failed"),
        }
        // The new tunnel is live. Report the persistence failure separately
        // instead of initiating recovery for a switch that did not fail.
        notifier.notify(
            Notice::new(Level::Warn, "app.tunnel.selectionNotSaved"),
            None,
        );
    }
}

#[derive(Default)]
struct Round {
    base: String,
    tried: Vec<String>,
    pending: Option<PendingSelection>,
}

pub struct ServerFailover {
    servers: Arc<Servers>,
    fingerprints: Fingerprints,
    notifier: Arc<Notifier>,
    /// The lane's session (which server crashed: the lifecycle moves it to the sibling that runs
    /// after a failover); set once the lifecycle exists.
    session: OnceLock<watch::Receiver<Option<SessionView>>>,
    /// The check verdicts of this network (the reactions' memory); set once they exist.
    verdicts: OnceLock<Arc<Verdicts>>,
    /// The crashed server of this round and the siblings already tried for it.
    round: Mutex<Round>,
    /// The crashed server of every recent round: a later round never goes back to one still in
    /// its freeze window.
    crashed: Mutex<Vec<(String, Instant)>>,
}

impl ServerFailover {
    pub fn new(servers: Arc<Servers>, fingerprints: Fingerprints, notifier: Arc<Notifier>) -> Self {
        Self {
            servers,
            fingerprints,
            notifier,
            session: OnceLock::new(),
            verdicts: OnceLock::new(),
            round: Mutex::default(),
            crashed: Mutex::new(Vec::new()),
        }
    }

    pub fn attach(&self, session: watch::Receiver<Option<SessionView>>, verdicts: Arc<Verdicts>) {
        let _ = self.session.set(session);
        let _ = self.verdicts.set(verdicts);
    }
}

/// What the stored evidence says about a row: `Some(false)` = a check found it dead or blocked,
/// `Some(true)` = healthy, `None` = nothing known. A verdict older than the last health record is
/// superseded by it (a later check without a verdict has spoken since).
pub(super) fn alive(row: &ServerRow) -> Option<bool> {
    let verdict =
        (row.verdict.as_ref()).filter(|v| row.health.as_ref().is_none_or(|h| v.at >= h.at));
    match (verdict, &row.health) {
        (Some(v), _) => match v.verdict {
            ServerVerdict::Healthy => Some(true),
            ServerVerdict::Frozen
            | ServerVerdict::HandshakeFailed
            | ServerVerdict::KeyRejected
            | ServerVerdict::IpBanned
            | ServerVerdict::UdpBlocked
            | ServerVerdict::Offline
            | ServerVerdict::Refused => Some(false),
            _ => None,
        },
        (None, Some(h)) => Some(h.online),
        (None, None) => None,
    }
}

/// speed3 S3-07: the row's last key check (a full check: engine up, trace and transfer; a ping
/// never writes it) found it online less than [`FRESH_MS`] before `now` with a first answer
/// within [`FRESH_RTT_MS`], and no later verdict ruled it out. A session's credit carries no
/// latency, so it never qualifies on its own.
pub(super) fn fresh(row: &ServerRow, now: UnixMs) -> bool {
    let Some(h) = &row.health else {
        return false;
    };
    alive(row) == Some(true)
        && !row.is_locked()
        && h.online
        && (0..FRESH_MS).contains(&now.saturating_sub(h.at))
        && h.rtt_ms.is_some_and(|ms| ms <= FRESH_RTT_MS)
}

/// [`fresh`] for the stored row `profile_id` now: the app's evidence a user's switch to it may
/// select first (in-process through [`Failover::fresh`]; in Tunnel mode the remote sends it with
/// the switch as `ServerUpstream::fresh`, protocol 5).
pub fn fresh_server(servers: &Servers, profile_id: &str) -> bool {
    let row = servers.get(&ProfileId::from(profile_id));
    row.is_some_and(|row| fresh(&row, now_ms()))
}

/// The siblings of `base` worth a try, best first: same group, usable, not `skip`ped (tried, or
/// ruled out on this network), not known dead; healthy before unknown, then the lower latency,
/// then store order.
pub fn candidates<'a>(
    rows: &'a [ServerRow],
    base: &ServerRow,
    skip: impl Fn(&str) -> bool,
) -> Vec<&'a ServerRow> {
    let mut found: Vec<_> = (rows.iter().enumerate())
        .filter(|(_, r)| r.group_id == base.group_id && r.id != base.id)
        .filter(|(_, r)| r.archived.is_none() && !r.is_locked() && !skip(r.id.as_str()))
        .filter(|(_, r)| alive(r) != Some(false))
        .collect();
    found.sort_by_key(|(i, r)| (alive(r) != Some(true), latency(r).unwrap_or(u32::MAX), *i));
    found.into_iter().map(|(_, r)| r).collect()
}

/// Lab L11-4: the rows a user is likely to pick next from `base`'s group, most likely first: its
/// siblings a check found healthy, the fastest first (their names are resolved ahead).
pub fn likely_picks<'a>(rows: &'a [ServerRow], base: &ServerRow) -> Vec<&'a ServerRow> {
    let checked = candidates(rows, base, |_| false).into_iter();
    checked.filter(|r| alive(r) == Some(true)).collect()
}

#[async_trait]
impl Failover for ServerFailover {
    async fn next_live_sibling(&self, _cancel: &CancellationToken) -> Option<VpnProfile> {
        let base_id = self
            .session
            .get()?
            .borrow()
            .as_ref()?
            .server_id()?
            .to_owned();
        let selection = self.servers.geo_generation();
        let base = self.servers.get(&ProfileId::from(base_id.as_str()))?;
        let rows = self.servers.read(|doc| doc.profiles.clone());
        let mut round = self.round.lock();
        if round.base != base_id {
            let mut crashed = self.crashed.lock();
            crashed.retain(|(_, at)| at.elapsed() < CRASHED_QUIET);
            crashed.push((base_id.clone(), Instant::now()));
            *round = Round {
                base: base_id,
                ..Round::default()
            };
        }
        let quiet: Vec<String> = (self.crashed.lock().iter())
            .filter(|(_, at)| at.elapsed() < CRASHED_QUIET)
            .map(|(id, _)| id.clone())
            .collect();
        let verdicts = self.verdicts.get();
        let skip = |id: &str| {
            round.tried.iter().chain(&quiet).any(|t| t == id)
                || verdicts.is_some_and(|v| v.avoided(id))
        };
        let pick = candidates(&rows, &base, skip)
            .first()
            .map(|r| (*r).clone())?;
        round.tried.push(pick.id.0.clone());
        round.pending = PendingSelection::capture(&pick, selection);
        drop(round);
        vpn_profile(pick, &self.fingerprints)
    }

    fn fresh(&self, profile_id: &str) -> bool {
        fresh_server(&self.servers, profile_id)
    }

    fn commit(&self, profile_id: &str) {
        let mut round = self.round.lock();
        let Some(pending) = round.pending.take_if(|p| p.id.as_str() == profile_id) else {
            return;
        };
        *round = Round::default();
        drop(round);
        // Called on the runtime actor or while forwarding a service event:
        // neither can wait for disk I/O or block Stop.
        tokio::spawn(pending.save(self.servers.clone(), self.notifier.clone()));
    }
}
