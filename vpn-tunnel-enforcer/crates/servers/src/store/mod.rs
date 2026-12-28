//! [`Servers`]: the one owner of the server list. Every change is a closure applied to the current
//! document under the store's writer lock (S-10: no read-await-write races), written through
//! atomically, then announced on a broadcast channel. Pings live in memory only.
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::broadcast;
use vpnte_base::types::{ClientDevice, UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::store::{Mode, Store};
use vpnte_profiles::model::SubscriptionMeta;
use vpnte_profiles::text::Controls;

use crate::model::{
    ArchiveReason, GroupId, GroupSummary, HealthRecord, ProfileId, ServerRow, ServerSummary,
    ServersDoc, ServersView, VerdictRecord, VerifiedCountry,
};

mod add;
mod edit;
mod placeholders;
#[cfg(test)]
mod placeholders_tests;
mod probes;
mod request;
#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod verdict_tests;
mod whitelist;

pub use add::subscription_name;
pub use request::hidden_refused;

/// Something changed in the list; re-read with [`Servers::view`] / [`Servers::active`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServersEvent {
    /// Groups or rows changed.
    Changed,
    /// The stored selection changed (`None`: cleared; [`Servers::active`] then falls back).
    ActiveChanged(Option<ProfileId>),
    /// A ping result was recorded (memory only).
    Ping(ProfileId),
    /// A subscription refresh started / finished (sent by the refresh code).
    RefreshStarted(GroupId),
    RefreshFinished(GroupId),
}

/// Who selects: automation refuses every archived row, the user only rows they removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectBy {
    User,
    Automation,
}

/// The server a connection uses.
#[derive(Debug, Clone, PartialEq)]
pub struct Active {
    pub row: ServerRow,
    /// True when this is not the user's selection but the first usable row (the UI says so, S-37).
    pub fallback: bool,
}

/// Where [`Servers::add`] puts new keys.
#[derive(Debug, Clone)]
pub enum AddTarget {
    /// Keys the user pasted, into `group` (`None`: the manual-keys group, created on demand). They
    /// are `origin = manual`, keep their own device and are never archived by a refresh (S-22).
    Keys {
        group: Option<GroupId>,
        device: ClientDevice,
    },
    /// The first import of a subscription. Its group (key: URL + device) is looked up again inside
    /// the commit, so a concurrent import of the same URL appends instead of duplicating.
    Subscription(Box<NewSubscription>),
}

/// A fetched subscription for [`AddTarget::Subscription`].
#[derive(Clone)]
pub struct NewSubscription {
    /// Canonical `http(s)` URL.
    pub url: url::Url,
    pub device: ClientDevice,
    /// Everything the provider sent (S-45: stored at import, not only after the first refresh).
    pub info: SubscriptionMeta,
    /// The parser skipped entries.
    pub partial: bool,
    /// The user's choice for the new group (see [`crate::model::ServerGroup::send_hwid`]).
    pub send_hwid: bool,
    /// The user's extra headers in their stored form ([`crate::subscription::stored_headers`]).
    pub headers: Option<String>,
    /// The provider's controls of the first answer.
    pub controls: Controls,
    /// The provider's fallback URL of the first answer.
    pub fallback: Option<url::Url>,
    /// Set when the first answer moved the subscription (`url` is then the new address).
    pub moved_at: Option<UnixMs>,
}

impl std::fmt::Debug for NewSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSubscription")
            .field("host", &self.url.host_str())
            .field("device", &self.device)
            .field("partial", &self.partial)
            .field("headers", &self.headers.is_some())
            .field("fallback", &self.fallback.is_some())
            .finish_non_exhaustive()
    }
}

/// Request metadata saved with the very first answer, never as follow-up writes.
pub(crate) struct FirstFetch {
    pub agent: String,
    pub route: Option<String>,
    pub from_link: bool,
}

/// What [`Servers::add`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddReport {
    pub group: GroupId,
    pub added: Vec<ProfileId>,
    /// Archived rows of the target group that the same key brought back.
    pub restored: Vec<ProfileId>,
    /// Keys already in the target group (or repeated in the input).
    pub duplicates: usize,
    /// Set when nothing was selected before: the first new row became the selection.
    pub selected: Option<ProfileId>,
}

/// One key-health result for [`Servers::record_health`].
#[derive(Debug, Clone, PartialEq)]
pub struct HealthUpdate {
    pub id: ProfileId,
    /// [`ServerRow::identity`] when the probe started: a key changed meanwhile is not overwritten.
    pub identity: [u8; 16],
    pub record: HealthRecord,
    pub country: Option<VerifiedCountry>,
}

/// One classifier verdict for [`Servers::record_verdicts`].
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictUpdate {
    pub id: ProfileId,
    /// [`ServerRow::identity`] when the check started: a key changed meanwhile is not judged.
    pub identity: [u8; 16],
    pub record: VerdictRecord,
}

/// Handle to the server list (`profiles.json`). Share it in an `Arc`.
pub struct Servers {
    store: Store<ServersDoc>,
    events: broadcast::Sender<ServersEvent>,
    pings: Mutex<HashMap<ProfileId, probes::CachedPing>>,
    /// Bumped by every selection: exit-country lookups started before it are discarded.
    geo_generation: AtomicU64,
}

impl Servers {
    /// Opens `profiles.json` under the data root and purges archive rows past their 30 days.
    pub fn open(root: &Path) -> Self {
        let (events, _) = broadcast::channel(64);
        let servers = Self {
            store: Store::open(root),
            events,
            pings: Mutex::new(HashMap::new()),
            geo_generation: AtomicU64::new(0),
        };
        // A read-only document (newer version, damaged) is left exactly as it is. Placeholders
        // first: the servers they pushed into the archive must not be purged with it.
        if servers.mode() == Mode::Writable {
            if let Err(err) = servers.retire_placeholders(now_ms()) {
                tracing::warn!("servers: placeholder repair at start failed: {err}");
            }
            if let Err(err) = servers.purge_expired(now_ms()) {
                tracing::warn!("servers: archive purge at start failed: {err}");
            }
        }
        servers
    }

    /// Change notifications (on `Lagged`, re-read the view).
    pub fn subscribe(&self) -> broadcast::Receiver<ServersEvent> {
        self.events.subscribe()
    }

    /// Runs `f` on the current document (no lock is held after it returns).
    pub fn read<R>(&self, f: impl FnOnce(&ServersDoc) -> R) -> R {
        self.store.read(f)
    }

    /// Whether changes can be saved; [`Servers::notice`] explains a read-only document.
    pub fn mode(&self) -> Mode {
        self.store.mode()
    }

    /// Reserve the server list in a multi-store config import. No state or
    /// event is published by staging; a dropped, stale or failed batch is quiet.
    pub fn stage_transfer<'a>(
        &'a self,
        batch: &mut vpnte_core::store::Batch<'a>,
        expected: &ServersDoc,
        next: &ServersDoc,
    ) -> AppResult<()> {
        batch.stage(&self.store, expected, next)?;
        if expected != next {
            let active = (expected.active_profile_id != next.active_profile_id)
                .then(|| next.active_profile_id.clone());
            // The running session may be using an implicit fallback, not the
            // stored selection. Supersede its lookups for any key replacement,
            // while the same writer lock as record_country is still reserved.
            let changed_keys = active.is_some() || expected.profiles != next.profiles;
            batch.on_commit(move || {
                if changed_keys {
                    self.geo_generation.fetch_add(1, Ordering::SeqCst);
                }
                self.emit(ServersEvent::Changed);
                if let Some(id) = active {
                    self.emit(ServersEvent::ActiveChanged(id));
                }
            });
        }
        Ok(())
    }

    /// Banner text for a read-only or set-aside `profiles.json`.
    pub fn notice(&self) -> Option<Msg> {
        self.store.notice()
    }

    /// Maintenance: moves a corrupt / unreadable `profiles.json` aside and starts empty.
    pub fn set_aside(&self) -> AppResult<()> {
        self.store.set_aside()?;
        self.pings.lock().clear();
        self.emit(ServersEvent::Changed);
        Ok(())
    }

    /// Applies `f` to a copy of the document and saves it. An `Err` from `f` discards every change
    /// it made; listeners hear about a change only after it is on disk.
    pub(crate) fn update<R>(
        &self,
        f: impl FnOnce(&mut ServersDoc) -> AppResult<R>,
    ) -> AppResult<R> {
        let (mut changed, mut active) = (false, None);
        let out = self.store.update(|doc| {
            let out = f(doc);
            // Under the writer lock the store still holds the saved document: compare against it,
            // or put it back (core would otherwise save the half-applied change).
            self.store.read(|saved| match &out {
                Ok(_) => {
                    changed = doc != saved;
                    if doc.active_profile_id != saved.active_profile_id {
                        active = Some(doc.active_profile_id.clone());
                    }
                    // A refresh can replace the selected key while retaining its row ID.
                    // Supersede exit lookups under the same writer lock as record_country.
                    if active.is_some()
                        || (changed
                            && doc.active_profile_id.as_ref().is_some_and(|id| {
                                doc.row(id).map(|row| &row.profile)
                                    != saved.row(id).map(|row| &row.profile)
                            }))
                    {
                        self.geo_generation.fetch_add(1, Ordering::SeqCst);
                    }
                }
                Err(_) => *doc = saved.clone(),
            });
            out
        })??;
        if changed {
            self.emit(ServersEvent::Changed);
        }
        if let Some(id) = active {
            self.emit(ServersEvent::ActiveChanged(id));
        }
        Ok(out)
    }

    /// Sends an event; having no listener is fine.
    pub(crate) fn emit(&self, event: ServersEvent) {
        let _ = self.events.send(event);
    }
}

// --- reading and selection ---
impl Servers {
    /// Groups and rows without secrets, the effective selection and the live pings.
    pub fn view(&self) -> ServersView {
        let now = now_ms();
        let notice = self.store.notice();
        self.store.read(|doc| {
            let active = resolve_active(doc);
            let selected = active.map(|(row, _)| &row.id);
            ServersView {
                groups: doc
                    .groups
                    .iter()
                    .map(|g| GroupSummary {
                        own_hwid: doc.device_id(&g.id).map(str::to_owned),
                        said: doc.fetch_note(&g.id).and_then(|n| n.said.clone()),
                        ..GroupSummary::of(g, &doc.profiles, now)
                    })
                    .collect(),
                servers: {
                    // Same lock order as the writer: document first, ping cache second.
                    let pings = self.pings.lock();
                    doc.profiles
                        .iter()
                        .map(|r| {
                            let ping = pings.get(&r.id).and_then(|p| p.for_row(r));
                            ServerSummary::of(r, ping, selected == Some(&r.id))
                        })
                        .collect()
                },
                active: selected.cloned(),
                fallback: active.is_some_and(|(_, fallback)| fallback),
                notice,
            }
        })
    }

    /// The row with `id` (with its sealed profile: open it with [`ServerRow::profile`]).
    pub fn get(&self, id: &ProfileId) -> Option<ServerRow> {
        self.store.read(|doc| doc.row(id).cloned())
    }

    /// The selected row when it is still usable (a provider-archived row is, with a warning), else
    /// the first row that is neither archived nor locked, flagged as a fallback.
    pub fn active(&self) -> Option<Active> {
        self.store.read(|doc| {
            resolve_active(doc).map(|(row, fallback)| Active {
                row: row.clone(),
                fallback,
            })
        })
    }

    /// Selects `id` and supersedes in-flight exit-country lookups, even when `id` was already selected.
    pub fn select(&self, id: &ProfileId, by: SelectBy) -> AppResult<ServerRow> {
        self.update(|doc| self.select_in(doc, id, by))
    }

    /// Persist a successful automatic switch only if no later selection (including
    /// reselecting the same server) superseded it and the candidate is still the
    /// same key. The checks and write share the document's writer lock.
    pub fn select_after_switch(
        &self,
        id: &ProfileId,
        generation: u64,
        identity: [u8; 16],
    ) -> AppResult<bool> {
        self.update(|doc| {
            if self.geo_generation() != generation {
                return Ok(false);
            }
            if doc.row(id).and_then(ServerRow::identity) != Some(identity) {
                return Err(server_not_found());
            }
            self.select_in(doc, id, SelectBy::Automation)?;
            Ok(true)
        })
    }

    fn select_in(
        &self,
        doc: &mut ServersDoc,
        id: &ProfileId,
        by: SelectBy,
    ) -> AppResult<ServerRow> {
        let row = doc.row(id).ok_or_else(server_not_found)?;
        let refused = match by {
            SelectBy::User => row.archived_for(ArchiveReason::User),
            SelectBy::Automation => row.archived.is_some(),
        };
        if refused {
            return Err(AppError::conflict(Msg::new("servers.select.archived")));
        }
        if row.is_placeholder() {
            return Err(AppError::conflict(Msg::new("servers.select.placeholder")));
        }
        if row.is_locked() {
            return Err(AppError::conflict(Msg::new("servers.locked")));
        }
        let row = row.clone();
        // An explicit re-selection also supersedes lookups; changes are handled in update.
        if doc.active_profile_id.as_ref() == Some(id) {
            self.geo_generation.fetch_add(1, Ordering::SeqCst);
        }
        doc.active_profile_id = Some(id.clone());
        Ok(row)
    }

    /// Current selection generation (pass it back to [`Servers::record_country`]).
    pub fn geo_generation(&self) -> u64 {
        self.geo_generation.load(Ordering::SeqCst)
    }

    /// The subscription group of `(url, device)`: a re-paste refreshes it instead of importing again.
    pub fn find_subscription(&self, url: &url::Url, device: ClientDevice) -> Option<GroupId> {
        self.store
            .read(|doc| doc.subscription_group(url, device).map(|g| g.id.clone()))
    }

    /// Every server host of the list, lower case and de-duplicated (traffic-history infra filter).
    pub fn all_hosts(&self) -> Vec<String> {
        self.store.read(|doc| {
            let mut seen = HashSet::new();
            doc.profiles
                .iter()
                .map(|r| r.server.to_ascii_lowercase())
                .filter(|h| !h.is_empty() && seen.insert(h.clone()))
                .collect()
        })
    }
}

pub(crate) fn resolve_active(doc: &ServersDoc) -> Option<(&ServerRow, bool)> {
    let selected = doc
        .active_profile_id
        .as_ref()
        .and_then(|id| doc.row(id))
        .filter(|row| !row.archived_for(ArchiveReason::User) && !row.is_placeholder());
    match selected {
        Some(row) => Some((row, false)),
        None => doc
            .profiles
            .iter()
            .find(|r| r.archived.is_none() && !r.is_locked() && !r.is_placeholder())
            .map(|row| (row, true)),
    }
}

/// `Conflict servers.notFound`: the row is gone (deleted meanwhile).
pub(crate) fn server_not_found() -> AppError {
    AppError::conflict(Msg::new("servers.notFound"))
}

/// `Conflict servers.group.notFound`: the group is gone (deleted meanwhile).
pub(crate) fn group_not_found() -> AppError {
    AppError::conflict(Msg::new("servers.group.notFound"))
}
