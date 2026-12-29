//! The effects [`super::protection::Protection`] needs, behind a small trait so its state
//! machine is unit-tested with a fake; [`WfpBackend`] is the real one over [`Engine`].
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_DISABLED,
};

use super::engine::{Engine, Lifetime, ProviderInfo, WfpError};
use super::filters::{FilterInfo, app_id_of, canonical};
use super::spec::{AppId, FilterSpec, Layer, W_BLOCK};
use super::{PROVIDER_KEY, SUBLAYER_KEY};

/// Our filters as a fresh enumeration sees them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Census {
    /// Runtime IDs of our non-persistent filters (the session set: dynamic or static).
    pub dynamic: Vec<u64>,
    /// Runtime IDs of our intact persistent filters.
    pub persistent: Vec<u64>,
    /// A non-persistent IPv4 block-all of ours is there: "If the VPN drops" was armed (after a
    /// service crash: the block the restarted service takes over).
    pub session_block: bool,
    /// Keep these IDs for cleanup but do not claim they protect traffic.
    pub unconfirmed_session: bool,
    /// An unexpected persistent row cannot count as protection, or as absence.
    pub unconfirmed_persistent: bool,
}

/// What [`super::remove_all`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoveReport {
    /// Filters of our provider that were deleted (dynamic ones of any session included).
    pub filters: usize,
    /// Our sublayer is gone (deleted or already absent).
    pub sublayer: bool,
    /// Our provider is gone (deleted or already absent).
    pub provider: bool,
}

pub(crate) trait Backend: Send {
    /// App ID of an existing executable (missing file = error).
    fn app_id(&mut self, exe: &Path) -> Result<Arc<AppId>, WfpError>;
    /// Our provider as BFE reports it (`None` = absent).
    fn provider(&mut self) -> Result<Option<ProviderInfo>, WfpError>;
    /// Creates provider (registered with `service` when given) + sublayer when missing; returns
    /// the actual sublayer weight.
    fn ensure(&mut self, service: Option<&str>) -> Result<u16, WfpError>;
    /// One transaction of the session set with `lifetime` (dynamic or static): delete `delete`
    /// (`None` = every non-persistent filter of ours, also ones this process never saw), add
    /// `add`; returns the IDs of `add`.
    fn change_session(
        &mut self,
        lifetime: Lifetime,
        delete: Option<&[u64]>,
        add: &[FilterSpec],
    ) -> Result<Vec<u64>, WfpError>;
    /// One persistent transaction: delete `delete` (`None` = every persistent filter of ours),
    /// add `add`; returns the IDs of `add`.
    fn change_persistent(
        &mut self,
        delete: Option<&[u64]>,
        add: &[FilterSpec],
    ) -> Result<Vec<u64>, WfpError>;
    /// Fresh enumeration of our filters.
    fn census(&mut self) -> Result<Census, WfpError>;
    /// Closes the dynamic session; BFE deletes everything it added.
    fn close_dynamic(&mut self);
    /// Deletes every object of ours: filters of all sessions, sublayer, provider.
    fn remove_all(&mut self) -> Result<RemoveReport, WfpError>;
}

/// The real backend: one dynamic session kept for the process lifetime, static and persistent
/// sessions opened per operation, app IDs cached per path.
#[derive(Default)]
pub(crate) struct WfpBackend {
    dynamic: Option<Engine>,
    ids: HashMap<PathBuf, Arc<AppId>>,
}

impl Backend for WfpBackend {
    fn app_id(&mut self, exe: &Path) -> Result<Arc<AppId>, WfpError> {
        // Keyed by the canonical path: every spelling of a file shares one ID, and a file that
        // vanished fails here even while its ID is cached.
        let path = canonical(exe)?;
        if let Some(id) = self.ids.get(&path) {
            return Ok(id.clone());
        }
        let id = Arc::new(app_id_of(&path)?);
        self.ids.insert(path, id.clone());
        Ok(id)
    }

    fn provider(&mut self) -> Result<Option<ProviderInfo>, WfpError> {
        Engine::open_persistent()?.provider(&PROVIDER_KEY)
    }

    fn ensure(&mut self, service: Option<&str>) -> Result<u16, WfpError> {
        Engine::open_persistent()?.ensure_provider_and_sublayer(service)
    }

    fn change_session(
        &mut self,
        lifetime: Lifetime,
        delete: Option<&[u64]>,
        add: &[FilterSpec],
    ) -> Result<Vec<u64>, WfpError> {
        if lifetime != Lifetime::Dynamic {
            // Static filters stay after this session closes: nothing to keep open.
            let engine = Engine::open_static()?;
            return change_owned(&engine, delete, add, |f| !f.is_persistent());
        }
        if self.dynamic.is_none() {
            if add.is_empty() && delete.is_some() {
                // No session means none of its filters exist any more.
                return Ok(Vec::new());
            }
            self.dynamic = Some(Engine::open_dynamic()?);
        }
        let Some(engine) = &self.dynamic else {
            return Ok(Vec::new());
        };
        change_owned(engine, delete, add, |f| !f.is_persistent())
    }

    fn change_persistent(
        &mut self,
        delete: Option<&[u64]>,
        add: &[FilterSpec],
    ) -> Result<Vec<u64>, WfpError> {
        let engine = Engine::open_persistent()?;
        change_owned(&engine, delete, add, FilterInfo::is_persistent)
    }

    fn census(&mut self) -> Result<Census, WfpError> {
        let filters = match &self.dynamic {
            Some(engine) => engine.census_rows()?,
            None => Engine::open_persistent()?.census_rows()?,
        };
        Ok(census_of(filters))
    }

    fn close_dynamic(&mut self) {
        self.dynamic = None;
    }

    fn remove_all(&mut self) -> Result<RemoveReport, WfpError> {
        self.dynamic = None;
        remove_all_objects()
    }
}

/// One transaction: delete `delete` (`None` = every filter of ours `pick` selects), add `add`,
/// all or nothing; returns the IDs of `add`.
fn change_owned(
    engine: &Engine,
    delete: Option<&[u64]>,
    add: &[FilterSpec],
    pick: impl Fn(&FilterInfo) -> bool,
) -> Result<Vec<u64>, WfpError> {
    let all: Vec<u64>;
    let delete = match delete {
        Some(ids) => ids,
        None => {
            all = engine
                .owned_filters()?
                .into_iter()
                .filter(|f| pick(f))
                .map(|f| f.id)
                .collect();
            &all
        }
    };
    match delete.is_empty() && add.is_empty() {
        true => Ok(Vec::new()),
        false => change(engine, delete, add),
    }
}

/// Enumeration intentionally includes disabled and boot-time rows for cleanup.
/// A matching weight alone does not mean that a crashed service was holding
/// "If the VPN drops". Only the unconditional, active IPv4 block of our own
/// sublayer proves it. A genuine hold survives, irrespective of display names.
fn census_of(filters: Vec<(FilterInfo, u32)>) -> Census {
    let mut census = Census::default();
    for (f, conditions) in filters {
        if f.is_persistent() {
            if f.flags_valid(false)
                && f.provider == Some(PROVIDER_KEY)
                && f.sublayer == SUBLAYER_KEY
            {
                census.persistent.push(f.id);
            } else {
                census.unconfirmed_persistent = true;
            }
            continue;
        }
        census.dynamic.push(f.id);
        let active = f.provider == Some(PROVIDER_KEY)
            && f.sublayer == SUBLAYER_KEY
            && f.flags & (FWPM_FILTER_FLAG_DISABLED.0 | FWPM_FILTER_FLAG_BOOTTIME.0) == 0;
        census.unconfirmed_session |= !active;
        census.session_block |= active
            && conditions == 0
            && f.layer == Layer::Connect4.key()
            && f.weight == Some(W_BLOCK)
            && f.action == FWP_ACTION_BLOCK.0;
    }
    census
}

/// One transaction: delete `delete`, add `add`, all or nothing; returns the IDs of `add`.
fn change(engine: &Engine, delete: &[u64], add: &[FilterSpec]) -> Result<Vec<u64>, WfpError> {
    engine.transaction(|e| {
        for &id in delete {
            e.delete(id)?;
        }
        add.iter().map(|s| e.add(s)).collect()
    })
}

/// Deletes every filter of our provider on our layers (persistent, disabled and other
/// sessions' dynamic ones) in one transaction, then the sublayer, then the provider; each step
/// is attempted and the first failure is returned.
pub(crate) fn remove_all_objects() -> Result<RemoveReport, WfpError> {
    let engine = Engine::open_persistent()?;
    let ids: Vec<u64> = engine.owned_filters()?.into_iter().map(|f| f.id).collect();
    let filters = match ids.is_empty() {
        true => Ok(()),
        false => engine.transaction(|e| ids.iter().try_for_each(|&id| e.delete(id))),
    };
    let sublayer = engine.delete_sublayer(&SUBLAYER_KEY);
    let provider = engine.delete_provider(&PROVIDER_KEY);
    let report = RemoveReport {
        filters: if filters.is_ok() { ids.len() } else { 0 },
        sublayer: sublayer.is_ok(),
        provider: provider.is_ok(),
    };
    filters.and(sublayer).and(provider).map(|()| report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use crate::wfp::filters::tests::{Objects, harmless, short_name};

    #[test]
    fn only_a_live_unconditional_owned_block_can_resume_a_paused_session() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_INDEXED, FWPM_FILTER_FLAG_PERSISTENT,
        };
        use windows::core::GUID;
        let row = FilterInfo {
            id: 42,
            key: GUID::zeroed(),
            layer: Layer::Connect4.key(),
            sublayer: SUBLAYER_KEY,
            provider: Some(PROVIDER_KEY),
            flags: 0,
            action: FWP_ACTION_BLOCK.0,
            weight: Some(W_BLOCK),
            name: String::new(),
        };
        let valid = census_of(vec![(row.clone(), 0)]);
        assert!(valid.session_block && !valid.unconfirmed_session);
        assert!(
            census_of(vec![(
                FilterInfo {
                    flags: FWPM_FILTER_FLAG_INDEXED.0,
                    ..row.clone()
                },
                0
            )])
            .session_block
        );
        for (different, count) in [
            (row.clone(), 1),
            (
                FilterInfo {
                    layer: Layer::Accept4.key(),
                    ..row.clone()
                },
                0,
            ),
            (
                FilterInfo {
                    weight: Some(11),
                    ..row.clone()
                },
                0,
            ),
            (
                FilterInfo {
                    action: FWP_ACTION_PERMIT.0,
                    ..row.clone()
                },
                0,
            ),
        ] {
            let report = census_of(vec![(different, count)]);
            assert!(!report.session_block);
            assert_eq!(report.dynamic, [42]);
        }
        for inactive in [
            FilterInfo {
                provider: None,
                ..row.clone()
            },
            FilterInfo {
                sublayer: GUID::zeroed(),
                ..row.clone()
            },
            FilterInfo {
                flags: FWPM_FILTER_FLAG_DISABLED.0,
                ..row.clone()
            },
            FilterInfo {
                flags: FWPM_FILTER_FLAG_BOOTTIME.0,
                ..row.clone()
            },
        ] {
            let report = census_of(vec![(inactive, 0)]);
            assert!(report.unconfirmed_session && !report.session_block);
            assert_eq!(report.dynamic, [42], "still visible to cleanup");
        }
        for bad in [
            FilterInfo {
                flags: FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_DISABLED.0,
                ..row.clone()
            },
            FilterInfo {
                flags: FWPM_FILTER_FLAG_PERSISTENT.0,
                sublayer: GUID::zeroed(),
                ..row.clone()
            },
        ] {
            let census = census_of(vec![(bad, 0)]);
            assert!(census.persistent.is_empty() && census.unconfirmed_persistent);
        }
        let strict = census_of(vec![(
            FilterInfo {
                flags: FWPM_FILTER_FLAG_PERSISTENT.0,
                ..row
            },
            0,
        )]);
        assert!(!strict.session_block && strict.dynamic.is_empty());
        assert_eq!(strict.persistent, [42]);
    }

    /// Review D6 (unelevated): an 8.3 spelling and the long path share one canonical path, one
    /// app ID and one cache entry; a vanished file fails although its ID is cached.
    #[test]
    fn app_ids_are_keyed_by_the_canonical_path() {
        let dir = TempDir::new("appid");
        let long = dir.file("a long program name.exe");
        let mut b = WfpBackend::default();
        let id = b.app_id(&long).unwrap();
        if let Some(short) = short_name(&long) {
            assert_eq!(b.app_id(&short).unwrap(), id);
        }
        assert_eq!(b.ids.len(), 1);
        std::fs::remove_file(&long).unwrap();
        assert!(b.app_id(&long).is_err());
        assert!(b.app_id(dir.path()).is_err(), "a directory is no program");
    }

    /// The real backend: replace / census / close on both sessions, harmless filters only.
    #[test]
    #[ignore = "needs elevation"]
    fn elevated_real_backend_round_trip() {
        let objects = Objects::before();
        if objects.existed() {
            // replace_persistent would rewrite a real installation's strict set.
            eprintln!("skipped: VPNTE WFP objects already exist on this machine");
            return;
        }
        let mut b = WfpBackend::default();
        assert!(b.ensure(None).unwrap() > 0);
        let start = b.census().unwrap();
        let ids = b
            .change_session(
                Lifetime::Dynamic,
                Some(&[]),
                &[harmless("test-a"), harmless("test-b")],
            )
            .unwrap();
        let census = b.census().unwrap();
        assert!(ids.iter().all(|id| census.dynamic.contains(id)));
        let ids = b
            .change_session(Lifetime::Dynamic, Some(&ids), &[harmless("test-c")])
            .unwrap();
        assert_eq!(b.census().unwrap().dynamic.len(), start.dynamic.len() + 1);
        let kept = b.change_persistent(None, &[harmless("test-p")]).unwrap();
        assert_eq!(b.census().unwrap().persistent, kept);
        b.change_persistent(Some(&kept), &[]).unwrap();
        assert!(b.census().unwrap().persistent.is_empty());
        b.close_dynamic();
        let census = b.census().unwrap();
        assert!(
            ids.iter().all(|id| !census.dynamic.contains(id)),
            "closing the session removes its filters"
        );
        assert_eq!(census, start, "no filters left by either session");
        objects.restore();
        let restored = Engine::open_persistent().unwrap();
        assert!(restored.sublayer(&SUBLAYER_KEY).unwrap().is_none());
        assert!(!restored.provider_exists(&PROVIDER_KEY).unwrap());
    }

    /// `remove_all` on a machine without a real installation (it deletes every object of ours).
    #[test]
    #[ignore = "needs elevation"]
    fn elevated_remove_all_objects_clears_everything() {
        let objects = Objects::before();
        if objects.existed() {
            eprintln!("skipped: VPNTE WFP objects already exist on this machine");
            return;
        }
        let mut b = WfpBackend::default();
        b.ensure(None).unwrap();
        b.change_session(Lifetime::Dynamic, Some(&[]), &[harmless("test-d")])
            .unwrap();
        b.change_persistent(None, &[harmless("test-p")]).unwrap();
        let report = b.remove_all().unwrap();
        assert!(report.filters >= 1 && report.sublayer && report.provider);
        let e = Engine::open_persistent().unwrap();
        assert!(e.sublayer(&SUBLAYER_KEY).unwrap().is_none());
        assert!(!e.provider_exists(&PROVIDER_KEY).unwrap());
    }
}
