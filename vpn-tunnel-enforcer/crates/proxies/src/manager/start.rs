//! Start, rotate and connect (spec 3.21 with B-3, B-10, B-14, B-17): picking the profile,
//! the port rules, the engine start outside the registry lock and the forced probe of a rotate.
//! Every write runs under the slot's guard; the registry lock is only taken for the state
//! changes in between the awaits.
use std::collections::HashSet;
use std::sync::Arc;

use vpnte_base::types::{Engine as EngineKind, now_ms};

use super::launch;
use super::pick::{Want, matches_country, pick};
use super::registry::{Assigned, Live, Registry, SlotState};
use super::stop::Stop;
use super::{Inner, ProxyProfile};
use crate::health::ms;
use crate::model::{Action, Lifecycle, ProxyError, StartRequest};
use crate::slot::Slot;

/// The old listener still owns its port while a replacement is prepared. A different target
/// port is reserved too, but never leaked when preparation fails or the caller goes away.
struct Reservation<'a> {
    inner: &'a Inner,
    slot: Slot,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut reg = self.inner.reg.lock();
        if let Some(state) = reg.slots.get_mut(&self.slot) {
            state.pending_port = None;
            // An aborted prepare / launch must not keep an empty slot "starting" forever.
            // A live previous generation whose preparation failed keeps its exact state.
            if matches!(
                state.route.lifecycle,
                Lifecycle::Starting | Lifecycle::Rotating
            ) && state
                .live
                .as_ref()
                .is_none_or(|live| live.cancel.is_cancelled())
            {
                let now = now_ms();
                state.route.process_failed("start cancelled".into(), now);
                state.updated_at = Some(now);
                self.inner.publish(&reg);
            }
        }
    }
}

/// Assign only after the old generation has been retired, or immediately for an empty slot.
fn assign(
    state: &mut SlotState,
    picked: &ProxyProfile,
    port: u16,
    country: Option<String>,
    req: &StartRequest,
) {
    state.configured = true;
    state.port = Some(port);
    state.profile = Some(Assigned {
        id: picked.id.clone(),
        name: picked.name.clone(),
        country: picked.country.clone(),
    });
    state.country_query = country;
    state.auto_disabled = false;
    state.generation += 1;
    if req.action == Action::Rotate {
        let reason = req
            .rotate_reason
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        let reason = if reason.is_empty() { "manual" } else { reason };
        state.last_rotate_reason = Some(reason.to_owned());
    }
    state.updated_at = Some(now_ms());
}

impl Inner {
    /// Start, rotate or connect `slot` (3.21). The caller holds the slot guard. A start of a
    /// configured running slot returns at once (it does not switch profile or country); a
    /// failed start leaves the slot configured and `failed` until an explicit stop.
    pub(super) async fn start_held(
        self: &Arc<Self>,
        slot: Slot,
        req: &StartRequest,
    ) -> Result<(), ProxyError> {
        let action = req.action;
        let explicit = req
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        if action == Action::Connect && explicit.is_none() {
            // B-3: the old answer ("No VPN profiles with outbound config found") misled.
            return Err(ProxyError::BadRequest(
                "profileId is required for connect/trigger".into(),
            ));
        }
        if req.port == Some(0) {
            return Err(ProxyError::BadRequest("invalid port".into()));
        }
        let profiles = self.source.profiles();
        let active_vpn = self.source.active_vpn_profile_id();
        let choice = self.source.engine_choice();
        let (port, picked, country, replacing) = {
            let mut guard = self.reg.lock();
            let reg = &mut *guard;
            if self.closing.is_cancelled() {
                return Err(ProxyError::Unavailable(
                    "external proxies are shutting down".into(),
                ));
            }
            let state = reg.slots.get(&slot);
            let configured = state.is_some_and(|s| s.configured);
            let own_port = state.filter(|s| s.configured).and_then(|s| s.port);
            let sticky = state.and_then(|s| s.country_query.clone());
            let current = state.and_then(|s| s.profile.as_ref()).map(|p| p.id.clone());
            if action == Action::Start && configured && state.is_some_and(|s| s.live.is_some()) {
                return Ok(());
            }
            let port = req.port.or(own_port).unwrap_or_else(|| slot.default_port());
            self.check_port(
                reg,
                slot,
                port,
                own_port.filter(|_| state.is_some_and(|s| s.live.is_some())),
            )?;
            // An explicit (even empty) country replaces the sticky filter.
            let country = req.country.clone().or(sticky);
            let filter = country.as_deref().unwrap_or_default();
            let usable: Vec<&ProxyProfile> = profiles
                .iter()
                .filter(|p| p.usable() && matches_country(p, filter))
                .collect();
            let used = reg.used_profiles(Some(slot));
            let used: HashSet<&str> = used.iter().map(String::as_str).collect();
            let want = Want {
                profile_id: explicit,
                action,
                current: current.as_deref(),
            };
            let picked = pick(&usable, want, &used, active_vpn.as_deref())
                .ok_or_else(|| no_profile(explicit, filter))?;
            let state = reg.slots.entry(slot).or_default();
            let replacing = state.live.is_some();
            if replacing {
                state.pending_port = Some(port);
            } else {
                state.route.begin(action == Action::Rotate);
                assign(state, picked, port, country.clone(), req);
                self.publish(reg);
            }
            (port, picked, country, replacing)
        };
        let _reservation = Reservation { inner: self, slot };
        let reason = match action {
            Action::Start => "start",
            Action::Rotate => "rotate",
            Action::Connect => "connect",
        };
        let choice = choice.for_profile(picked);
        let prepared = tokio::select! {
            biased;
            () = self.closing.cancelled() => Err(ProxyError::Unavailable("external proxies are shutting down".into())),
            plan = launch::prepare(&picked.profile, port, choice, &self.names) => plan,
        };
        // A refusal or DNS failure must not disturb a working route, its health tasks, or its
        // previous identity. Likewise, an unconfirmed exit never permits a second launch.
        if replacing {
            prepared.as_ref().map_err(Clone::clone)?;
            self.stop_held(
                slot,
                "replace",
                Stop::Replace {
                    rotating: action == Action::Rotate,
                },
            )
            .await?;
            let mut reg = self.reg.lock();
            let state = reg.slots.entry(slot).or_default();
            assign(state, picked, port, country, req);
            self.publish(&reg);
        }
        if self.closing.is_cancelled() {
            return Err(ProxyError::Unavailable(
                "external proxies are shutting down".into(),
            ));
        }
        let started = match prepared {
            Ok(plan) => {
                // An Xray child carries the server; sing-box then only bridges to it.
                let kind = if plan.xray.is_some() {
                    EngineKind::Xray
                } else {
                    EngineKind::SingBox
                };
                let notice = plan.notice.clone();
                let started = self.launcher.start(plan, &self.closing).await;
                started.map(|engine| (engine, kind, notice))
            }
            Err(err) => Err(err.into()),
        };
        // A bulk stop (including shutdown) waits for the start gate. Even a launch racing a
        // cancellation publishes its handle so that cleanup can confirm or retry its exit.
        let mut reg = self.reg.lock();
        let state = reg.slots.entry(slot).or_default();
        let now = now_ms();
        state.updated_at = Some(now);
        match started {
            Ok((engine, kind, notice)) => {
                let pid = engine.pid();
                state.live = Some(self.go_live(slot, state.generation, port, engine, kind, notice));
                state.started_at = Some(now);
                state.route.next_check_at = Some(now.saturating_add(ms(self.timing.first(slot))));
                self.publish(&reg);
                if self.closing.is_cancelled() {
                    return Err(ProxyError::Unavailable(
                        "external proxies are shutting down".into(),
                    ));
                }
                tracing::info!(slot = %slot, pid, port, profile = %picked.id, reason, "instance started");
                Ok(())
            }
            Err(failure) => {
                if let Some((engine, kind)) = failure.retained {
                    state.live = Some(Live::retained(engine, kind));
                }
                let err = failure.error;
                state.route.process_failed(err.detail().to_owned(), now);
                self.publish(&reg);
                tracing::warn!(slot = %slot, profile = %picked.id, reason, error = %err, "instance start failed");
                Err(err)
            }
        }
    }

    /// The port rules of a start (2.13): not the control API's, not another slot's, and free
    /// unless this slot's own engine already holds it.
    fn check_port(
        &self,
        reg: &Registry,
        slot: Slot,
        port: u16,
        own: Option<u16>,
    ) -> Result<(), ProxyError> {
        if self.control_port() == Some(port) {
            return Err(ProxyError::Conflict(format!(
                "Port {port} is reserved for the external proxy Control API"
            )));
        }
        if let Some(owner) = reg.port_owner(port, slot) {
            return Err(ProxyError::Conflict(format!(
                "Port {port} is already used by external proxy slot {owner}"
            )));
        }
        if own == Some(port) {
            return Ok(());
        }
        self.launcher
            .check_port(port)
            .map_err(|why| ProxyError::Conflict(format!("Port {port} is unavailable: {why}")))
    }

    /// `POST /start` and friends: start / connect under the slot guard, or rotate.
    pub(super) async fn start_op(self: &Arc<Self>, req: StartRequest) -> Result<Slot, ProxyError> {
        let slot = req.slot.unwrap_or(Slot::DEFAULT);
        let starting = self.starts.read().await;
        let guard = self.lock_slot(slot).await;
        if self.closing.is_cancelled() {
            return Err(ProxyError::Unavailable(
                "external proxies are shutting down".into(),
            ));
        }
        if req.action != Action::Rotate {
            self.start_held(slot, &req).await?;
            return Ok(slot);
        }
        // A retried request with a used key gets the current status, no second rotation.
        let key = req
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty());
        if let Some(key) = key
            && self
                .reg
                .lock()
                .slots
                .get_mut(&slot)
                .is_some_and(|s| s.rotated_with(key))
        {
            return Ok(slot);
        }
        self.start_held(slot, &req).await?;
        // A launched rotation has already consumed its key. A client timeout
        // or a stop during the first probe must not allow a second rotation.
        let interrupted = || ProxyError::Unavailable("rotation interrupted".into());
        let (generation, waiter) = {
            let mut reg = self.reg.lock();
            let state = reg.slots.get_mut(&slot).ok_or_else(interrupted)?;
            if let Some(key) = key {
                state.remember_rotation(key.to_owned());
            }
            (state.generation, state.request_probe())
        };
        // No more spawning or identity changes: let Stop cancel a slow probe.
        drop(guard);
        drop(starting);
        if let Some(waiter) = waiter {
            waiter.await.map_err(|_| interrupted())?;
        }
        if !self
            .reg
            .lock()
            .slots
            .get(&slot)
            .is_some_and(|s| s.configured && s.generation == generation)
        {
            return Err(interrupted());
        }
        Ok(slot)
    }

    /// Probes `slot` now, or joins the probe in flight, and waits for it.
    pub(super) async fn probe_now(&self, slot: Slot) {
        let waiter = self
            .reg
            .lock()
            .slots
            .get(&slot)
            .and_then(SlotState::request_probe);
        if let Some(waiter) = waiter {
            let _ = waiter.await;
        }
    }
}

fn no_profile(explicit: Option<&str>, country: &str) -> ProxyError {
    ProxyError::Engine(match (explicit, country.trim()) {
        (Some(id), _) => format!("VPN profile not found or unusable: {id}"),
        (None, "") => "No VPN profiles with outbound config found".into(),
        (None, country) => format!("No VPN profiles found for country: {country}"),
    })
}
