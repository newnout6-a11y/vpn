//! A preview is computed from immutable copies of this session's actual stores.
//! A commit reserves only the selected sections and their dependencies. A second
//! store opened by path would lose their writers, notifications and generation.
use serde_json::{Value, json};
use std::collections::HashMap;
use vpnte_automation::rotation::RotationConfig;
use vpnte_automation::schedule::Upstream;
use vpnte_automation::scheduler::Schedules;
use vpnte_automation::transfer as timers;
use vpnte_base::types::now_ms;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::settings::Settings;
use vpnte_core::store::Batch;
use vpnte_core::transfer::{LISTS, OBJECTS, VERSION};
use vpnte_engine::routing::{RulesDoc, transfer as routing};
use vpnte_servers::{model::ServersDoc, transfer as servers};
use vpnte_ui::settings::{ConfigSection as Part, ImportMode, ImportPreview};

use super::{Service, policy, prefs};
use crate::services::Backend;
use crate::svc_core::docs::{ProtectionDoc, ThemesDoc};

#[derive(Clone, PartialEq)]
pub(super) struct Docs {
    pub settings: Settings,
    pub protection: ProtectionDoc,
    themes: ThemesDoc,
    servers: ServersDoc,
    schedules: Schedules,
    rotation: RotationConfig,
    rules: RulesDoc,
}

fn sections(root: &Value) -> Vec<Part> {
    Part::ALL
        .into_iter()
        .zip(LISTS.into_iter().chain(OBJECTS))
        .filter_map(|(p, key)| root.get(key).map(|_| p))
        .collect()
}
fn invalid() -> AppError {
    AppError::validation(Msg::new("core.transfer.format"))
}
fn redacted(doc: &Value) -> bool {
    doc.get("redacted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl Docs {
    pub fn read(b: &Backend, svc: &Service) -> Self {
        Self {
            settings: b.settings.snapshot(),
            protection: b.protection.snapshot(),
            themes: b.themes.snapshot(),
            servers: b.servers.read(Clone::clone),
            schedules: svc.schedules.snapshot(),
            rotation: svc.rotation.snapshot(),
            rules: b.rules.snapshot(),
        }
    }

    fn populated(&self, part: Part) -> bool {
        match part {
            Part::Profiles => !self.servers.profiles.is_empty(),
            Part::ServerGroups => !self.servers.groups.is_empty(),
            Part::Schedules => !self.schedules.schedules.is_empty(),
            Part::Rotation => self.rotation != RotationConfig::default(),
            Part::Dns => !self.rules.dns.custom.is_empty() || self.rules.dns.active_id.is_some(),
            Part::SplitTunnel => !self.rules.split_tunnel.apps.is_empty(),
            Part::DomainRouting => !self.rules.domain_rules.is_empty(),
            Part::Themes => !self.themes.custom_themes.is_empty(),
            Part::KillSwitch | Part::Notifications | Part::AppSettings => true,
        }
    }

    pub fn preview(&self, id: u64, file_name: String, root: &Value) -> AppResult<ImportPreview> {
        let sections = sections(root);
        let conflicts = sections
            .iter()
            .copied()
            .filter(|p| self.populated(*p))
            .collect();
        let plan = Plan::build(self.clone(), root, &sections, ImportMode::Merge, true)?;
        Ok(ImportPreview {
            id,
            file_name,
            sections,
            conflicts,
            redacted: redacted(root),
            invalid_entries: plan.skipped,
        })
    }

    pub fn export(&self, b: &Backend, svc: &Service, full: bool) -> AppResult<Value> {
        // Check one coherent point in time and reject a store in fallback/read-only
        // mode. Do not hold any writer while encoding the file or opening a dialog.
        drop(self.reserve(b, svc, self, &Part::ALL)?);
        let (profiles, groups) = servers::export(&self.servers, full)?;
        let valid: Vec<_> = profiles
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .filter(|p| !redacted(p))
            .filter_map(|p| p.get("id")?.as_str().map(str::to_owned))
            .collect();
        let (schedules, rotation) = timers::export(&self.schedules, &self.rotation, full, &valid);
        let mut doc = json!({"version":VERSION,"exportedAt":now_ms(),"redacted":!full});
        doc["profiles"] = profiles;
        doc["serverGroups"] = groups;
        doc["schedules"] = schedules;
        doc["rotation"] = rotation;
        if full {
            doc["killSwitch"] = policy::export(&self.protection.settings);
        }
        for part in [
            prefs::export(&self.settings, &self.themes, full),
            routing::export(&self.rules, full),
        ] {
            if let Value::Object(fields) = part {
                for (key, value) in fields {
                    doc[key] = value;
                }
            }
        }
        Ok(doc)
    }

    fn reserve<'a>(
        &self,
        b: &'a Backend,
        svc: &'a Service,
        next: &Self,
        chosen: &[Part],
    ) -> AppResult<Batch<'a>> {
        let has = |p| chosen.contains(&p);
        let mut batch = Batch::new(&b.dirs.root);
        let profiles = has(Part::Profiles) || has(Part::ServerGroups);
        let prefs = has(Part::AppSettings) || has(Part::Themes);
        if prefs || has(Part::Notifications) || has(Part::KillSwitch) {
            batch.stage(&b.settings, &self.settings, &next.settings)?;
        }
        if has(Part::KillSwitch) {
            batch.stage(&b.protection, &self.protection, &next.protection)?;
        }
        if prefs {
            batch.stage(&b.themes, &self.themes, &next.themes)?;
        }
        if has(Part::SplitTunnel) || has(Part::DomainRouting) || has(Part::Dns) {
            batch.stage(&b.rules, &self.rules, &next.rules)?;
        }
        if profiles || has(Part::Schedules) || has(Part::Rotation) {
            b.servers
                .stage_transfer(&mut batch, &self.servers, &next.servers)?;
        }
        if profiles || has(Part::Schedules) {
            batch.stage(&svc.schedules, &self.schedules, &next.schedules)?;
        }
        if profiles || has(Part::Rotation) {
            batch.stage(&svc.rotation, &self.rotation, &next.rotation)?;
        }
        Ok(batch)
    }

    /// A retained, enabled timer cannot silently inherit a different key just
    /// because the imported row uses the same ID. Neither may an unresolved
    /// reference become active as the side effect of an import.
    fn timers_still_match(&self, next: &Self) -> bool {
        if self.servers.profiles == next.servers.profiles {
            return true;
        }
        let before: HashMap<_, _> = self
            .servers
            .profiles
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        let after: HashMap<_, _> = next
            .servers
            .profiles
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        let same = |id: &str| before.get(id) == after.get(id);
        next.schedules
            .schedules
            .iter()
            .all(|row| !row.enabled || row.upstream != Upstream::Server || same(&row.profile_id))
            && (!next.rotation.enabled || next.rotation.profile_ids.iter().all(|id| same(id)))
    }
}

pub(super) struct Plan {
    pub before: Docs,
    pub after: Docs,
    chosen: Vec<Part>,
    pub skipped: u32,
    pub changes_network: bool,
}

/// Preview counts an invalid object rather than making all of the other
/// sections unavailable. Applying a selected invalid policy remains an error.
fn partial<T: Clone>(
    result: AppResult<(T, u32)>,
    old: &T,
    preview: bool,
    bad: u32,
) -> AppResult<(T, u32)> {
    match result {
        Err(e) if preview && e.kind == ErrorKind::Validation => Ok((old.clone(), bad.max(1))),
        other => other,
    }
}
impl Plan {
    pub fn build(
        before: Docs,
        root: &Value,
        chosen: &[Part],
        mode: ImportMode,
        preview: bool,
    ) -> AppResult<Self> {
        let present = sections(root);
        if chosen.is_empty()
            || chosen
                .iter()
                .enumerate()
                .any(|(i, p)| !present.contains(p) || chosen[..i].contains(p))
        {
            return Err(invalid());
        }
        let merge = mode == ImportMode::Merge;
        let hidden = redacted(root);
        let field = |part, key: &str| {
            if chosen.contains(&part) {
                root.get(key)
            } else {
                None
            }
        };
        let list = |part, key: &str| {
            field(part, key)
                .and_then(Value::as_array)
                .map(Vec::as_slice)
        };
        let mut after = before.clone();
        let mut skipped = 0;
        let p = list(Part::Profiles, "profiles");
        let g = list(Part::ServerGroups, "serverGroups");
        if p.is_some() || g.is_some() {
            (after.servers, skipped) = partial(
                servers::plan(&before.servers, p, g, merge, hidden),
                &before.servers,
                preview,
                count(p.map_or(0, <[Value]>::len) + g.map_or(0, <[Value]>::len)),
            )?;
        }
        let ids: Vec<_> = after
            .servers
            .profiles
            .iter()
            .filter(|r| r.archived.is_none() && !r.is_locked())
            .map(|r| r.id.as_str().to_owned())
            .collect();
        if let Some(rows) = list(Part::Schedules, "schedules") {
            if hidden {
                skipped += count(rows.len());
            } else {
                let (s, n) = partial(
                    timers::schedules(&before.schedules, rows, merge, &ids),
                    &before.schedules,
                    preview,
                    count(rows.len()),
                )?;
                after.schedules = s;
                skipped += n;
            }
        }
        if let Some(entry) = field(Part::Rotation, "rotation") {
            if hidden {
                skipped += 1;
            } else {
                let (r, n) = partial(
                    timers::rotation(&before.rotation, entry, &ids, merge),
                    &before.rotation,
                    preview,
                    1,
                )?;
                after.rotation = r;
                skipped += n;
            }
        }
        if !preview && !before.timers_still_match(&after) {
            return Err(AppError::conflict(Msg::new("app.settings.transfer.timer")));
        }
        let split = list(Part::SplitTunnel, "splitTunnel");
        let dns = list(Part::Dns, "dns");
        let domains = list(Part::DomainRouting, "domainRouting");
        let n_routes = count(
            [split, dns, domains]
                .into_iter()
                .flatten()
                .map(<[Value]>::len)
                .sum(),
        );
        if hidden {
            skipped += n_routes;
        } else if split.is_some() || dns.is_some() || domains.is_some() {
            let sel = routing::Selection {
                split,
                dns,
                domains,
                active_dns: field(Part::Dns, "activeDnsProfileId"),
            };
            let (rules, n) = partial(
                routing::plan(&before.rules, sel, merge),
                &before.rules,
                preview,
                n_routes,
            )?;
            after.rules = rules;
            skipped += n;
        }
        let themes = list(Part::Themes, "themes");
        if hidden {
            skipped += count(themes.map_or(0, <[Value]>::len));
        }
        skipped += prefs::plan(
            &mut after.settings,
            &mut after.themes,
            field(Part::Notifications, "notifications"),
            field(Part::AppSettings, "appSettings"),
            if hidden { None } else { themes },
            merge,
        )?;
        if let Some(entry) = field(Part::KillSwitch, "killSwitch") {
            if hidden {
                skipped += 1;
            } else {
                let old = &before.protection.settings;
                let (policy, n) = partial(
                    policy::plan(old, entry, merge).map(|v| (v, 0)),
                    old,
                    preview,
                    1,
                )?;
                skipped += n;
                if policy != *old {
                    after.settings.kill_switch = policy.level;
                    after.protection.settings = policy;
                }
            }
        }
        let changes_network = before.servers != after.servers
            || before.rules != after.rules
            || before.schedules != after.schedules
            || before.rotation != after.rotation
            || before.protection != after.protection;
        Ok(Self {
            before,
            after,
            chosen: chosen.to_vec(),
            skipped,
            changes_network,
        })
    }

    pub fn refresh_preferences(&self) -> bool {
        self.before.themes != self.after.themes
            || self.before.settings.active_theme_id != self.after.settings.active_theme_id
            || self.before.settings.locale != self.after.settings.locale
    }
    pub fn nothing_applied(&self) -> bool {
        self.before == self.after && self.skipped > 0
    }
    pub fn stage<'a>(&self, b: &'a Backend, service: &'a Service) -> AppResult<Batch<'a>> {
        self.before.reserve(b, service, &self.after, &self.chosen)
    }
}
