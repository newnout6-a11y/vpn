//! Adding keys (pasted keys, a first subscription import) and adopting the Electron list.
use std::collections::HashMap;

use vpnte_base::types::{ClientDevice, UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_core::secret::Secret;
use vpnte_profiles::model::{Profile, SubscriptionMeta};

use super::{AddReport, AddTarget, FirstFetch, Servers, group_not_found};
use crate::model::{
    ArchiveReason, FetchState, GroupId, GroupKind, Origin, RowTricks, ServerGroup, ServerRow,
    ServersDoc, clean_group_name, host_name,
};

impl Servers {
    /// Adds parsed `profiles` to `target`, skipping keys the target group already holds (same
    /// [`Profile::identity`]; the scope is that group only, S-21). A key matching a row archived in
    /// that group restores the row; pasted [`AddTarget::Keys`] turn a provider-archived feed row
    /// into a manual one. When nothing was selected, the first new row becomes the selection.
    pub fn add(&self, profiles: Vec<Profile>, target: AddTarget) -> AppResult<AddReport> {
        self.update(|doc| add_rows(doc, profiles, target, false, None, None))
    }

    /// [`Servers::add`]; `hidden`: the keys come from a provider that hides its configs and go
    /// into another group, so every new or restored row keeps that ([`ServerRow::hidden`]).
    /// A legacy import only fills an empty list: repeat that check under the writer lock
    /// because a manual import may have completed during parsing or the request.
    pub(crate) fn commit_import(
        &self,
        profiles: Vec<Profile>,
        target: AddTarget,
        hidden: bool,
        first_fetch: Option<FirstFetch>,
        legacy_selected: Option<usize>,
    ) -> AppResult<Option<AddReport>> {
        self.update(|doc| {
            if legacy_selected.is_some() && !doc.accepts_legacy_import() {
                return Ok(None);
            }
            add_rows(doc, profiles, target, hidden, first_fetch, legacy_selected).map(Some)
        })
    }
}

/// Build an import snapshot before writing. Legacy selection counts the resolved keys,
/// clamped exactly as it was by the old app. A normal import selects the first new row.
fn add_rows(
    doc: &mut ServersDoc,
    profiles: Vec<Profile>,
    target: AddTarget,
    hidden: bool,
    first_fetch: Option<FirstFetch>,
    legacy_selected: Option<usize>,
) -> AppResult<AddReport> {
    if profiles.is_empty() {
        return Err(AppError::validation(Msg::new("servers.parse.nothingFound")));
    }
    let now = now_ms();
    // The provider's TLS tricks go on its new rows once; afterwards the value is the user's.
    let tricks = match &target {
        AddTarget::Subscription(sub) => sub.controls.tls_tricks.map(RowTricks::Set),
        AddTarget::Keys { .. } => None,
    };
    let (group, origin, device) = resolve_target(doc, &target, profiles.len(), now)?;
    // A linked subscription must never become refreshable as a typed URL, even
    // after a failed save or a restart between importing the rows and their settings.
    if let Some(fetch) = first_fetch {
        let note = doc.fetch_notes.entry(group.clone()).or_default();
        note.agent = Some(fetch.agent);
        note.route = fetch.route;
        if fetch.from_link {
            doc.linked.insert(group.clone());
        }
    }
    let mut known: HashMap<[u8; 16], usize> = doc
        .profiles
        .iter()
        .enumerate()
        .filter(|(_, r)| r.group_id == group)
        .filter_map(|(i, r)| Some((r.identity()?, i)))
        .collect();
    let mut report = AddReport {
        group: group.clone(),
        added: Vec::new(),
        restored: Vec::new(),
        duplicates: 0,
        selected: None,
    };
    for profile in &profiles {
        let identity = profile.identity();
        if let Some(&index) = known.get(&identity) {
            let row = &mut doc.profiles[index];
            match row.archived.take() {
                Some(archived) => {
                    // A key the provider dropped and the user pastes back is the user's
                    // now: as a feed row the next refresh would archive it again (S-22).
                    if archived.reason == ArchiveReason::Provider && origin == Origin::Manual {
                        row.origin = Origin::Manual;
                        row.device = device;
                    }
                    row.missing_since = None;
                    row.hidden |= hidden;
                    report.restored.push(row.id.clone());
                }
                None => report.duplicates += 1,
            }
            continue;
        }
        let mut row = ServerRow::new(profile, group.clone(), origin, device, now)?;
        if legacy_selected.is_some() {
            row.profile.verify().map_err(AppError::internal)?;
        }
        row.hidden = hidden;
        row.tls_tricks = tricks;
        known.insert(identity, doc.profiles.len());
        report.added.push(row.id.clone());
        doc.profiles.push(row);
    }
    let has_selection = doc
        .active_profile_id
        .as_ref()
        .is_some_and(|id| doc.row(id).is_some());
    let index = legacy_selected
        .unwrap_or(0)
        .min(report.added.len().saturating_sub(1));
    if !has_selection && let Some(selected) = report.added.get(index) {
        doc.active_profile_id = Some(selected.clone());
        report.selected = Some(selected.clone());
    }
    Ok(report)
}

impl ServersDoc {
    /// Even a document reduced to selection or per-group metadata can belong to a newer
    /// interrupted migration. It is not ours to overwrite or to declare migrated.
    pub(crate) fn accepts_legacy_import(&self) -> bool {
        self == &Self::default()
    }

    /// Stage the old direct-input keys alongside the converted groups *before* calling
    /// [`Servers::import_legacy`]. No writes, no network, no partial mutation on error.
    pub fn add_legacy_keys(&mut self, profiles: Vec<Profile>, selected: usize) -> AppResult<()> {
        let mut staged = self.clone();
        let target = AddTarget::Keys {
            group: None,
            device: ClientDevice::Pc,
        };
        add_rows(&mut staged, profiles, target, false, None, Some(selected))?;
        *self = staged;
        Ok(())
    }
}

/// The group, origin and device of new rows; creates the manual or subscription group on demand.
fn resolve_target(
    doc: &mut ServersDoc,
    target: &AddTarget,
    fetched: usize,
    now: UnixMs,
) -> AppResult<(GroupId, Origin, ClientDevice)> {
    match target {
        AddTarget::Keys {
            group: None,
            device,
        } => Ok((doc.ensure_manual_group(now), Origin::Manual, *device)),
        AddTarget::Keys {
            group: Some(id),
            device,
        } => {
            doc.group(id).ok_or_else(group_not_found)?;
            Ok((id.clone(), Origin::Manual, *device))
        }
        AddTarget::Subscription(sub) => {
            if let Some(group) = doc.subscription_group(&sub.url, sub.device) {
                return Ok((group.id.clone(), Origin::Feed, sub.device));
            }
            let mut group = ServerGroup::subscription(GroupId::random(), &sub.url, sub.device, now);
            group.name = subscription_name(&sub.url, &sub.info);
            group.fetch = FetchState::success(now, fetched, sub.partial);
            group.info = sub.info.clone();
            group.send_hwid = sub.send_hwid;
            group.headers = sub.headers.as_deref().map(Secret::new);
            group.fallback = sub.fallback.as_ref().map(|u| Secret::new(u.as_str()));
            group.moved_at = sub.moved_at;
            group.controls = sub.controls.clone();
            let id = group.id.clone();
            doc.groups.push(group);
            Ok((id, Origin::Feed, sub.device))
        }
    }
}

/// Group name of a new subscription: provider title, else host of its web page, else host of the
/// URL; empty (the default name) otherwise. Never the raw input: it is the access token (S-48).
pub fn subscription_name(url: &url::Url, info: &SubscriptionMeta) -> String {
    [
        info.title.as_deref().map(clean_group_name),
        info.web_page_url.as_deref().and_then(host_name),
        host_name(url.as_str()),
    ]
    .into_iter()
    .flatten()
    .find(|name| !name.is_empty())
    .unwrap_or_default()
}

// --- one-time import ---
impl Servers {
    /// One-time Electron import: adopts `doc` (built by [`crate::legacy::from_legacy`]) when the
    /// document is still empty. False = kept existing data, not a successful migration.
    /// Verify the subscription secrets as well as the keys staged by the importer.
    pub fn import_legacy(&self, doc: ServersDoc) -> AppResult<bool> {
        self.update(|current| {
            if !current.accepts_legacy_import() {
                return Ok(false);
            }
            for group in &doc.groups {
                if let GroupKind::Subscription { url, .. } = &group.kind {
                    url.verify().map_err(AppError::internal)?;
                }
                for value in [group.headers.as_ref(), group.fallback.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    value.verify().map_err(AppError::internal)?;
                }
            }
            *current = doc;
            Ok(true)
        })
    }
}
