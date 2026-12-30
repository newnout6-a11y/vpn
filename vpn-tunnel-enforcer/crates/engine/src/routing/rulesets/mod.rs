//! Smart RU rule-set sources: the files shipped in `resources/`, or a managed copy refreshed
//! from the SagerNet and runetfreedom repositories.
//!
//! A refresh downloads every file over HTTPS, has the bundled sing-box parse each one
//! (`sing-box rule-set match`), checks canaries and bounds the content against the bundled
//! copy (`content`: the files are unsigned and change daily), then promotes ALL together as one new
//! immutable generation directory `gen-<unix ms>`. Anything wrong keeps the active files and
//! tells the user. Generations are never modified in place: sing-box watches `local` rule-set
//! files and reloads them when they change, so a running engine keeps its own generation and
//! old ones are pruned only before an engine start.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use vpnte_base::Msg;
use vpnte_base::types::{Level, Notice, ProxyKind, UnixMs, now_ms};
use vpnte_core::net::{HostPort, Route};
use vpnte_core::paths::DataDirs;
use vpnte_core::settings::{BootstrapRouteMode, RuleSetMode, Settings};
use vpnte_core::store::{Document, Store};

use super::smart_ru::RULE_SETS;
use fetch::download;
use integrity::{files_match, gen_ms, plain_dir};
use validate::validate;

mod content;
mod fetch;
pub mod handover;
mod integrity;
mod validate;

pub(crate) use content::decompile;
pub use integrity::{ManagedState, RuleSetHealth};

#[cfg(test)]
mod tests;

/// Largest rule-set file accepted.
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Bump when changing canaries, content bounds or their bundled reference. A generation
/// or a stored hand-over that passed older checks is checked again before use.
const CHECKS: u32 = 2;
const GEN_PREFIX: &str = "gen-";
const STAGING: &str = "staging";
/// After a refresh refused a file's content, an unforced refresh waits this long (ops4 / conn6).
/// The fetch is HTTPS-only and a non-2xx answer moves to the next route, so `Invalid` means the
/// upstream file itself is bad: in the lab the same file was fetched and refused again after
/// every session start (5 times in 7 minutes). A download failure is still retried at once
/// through a new session (psmart-a1/b6).
const INVALID_BACKOFF_MS: i64 = 3_600_000;

/// `cache/rulesets.json`: which managed generation is active and how the last refresh went.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleSetsDoc {
    /// Directory name of the active managed generation (`gen-<unix ms>`).
    pub current: Option<String>,
    pub last_check: Option<UnixMs>,
    /// Version used for the last refresh attempt, including a refusal with no active files.
    pub last_check_version: u32,
    pub last_ok: Option<UnixMs>,
    pub last_error: Option<RefreshFault>,
    /// The files of the current generation, by file name.
    pub files: BTreeMap<String, FileInfo>,
    /// Version of the checks the current generation passed (0: promoted by an older build).
    pub checks: u32,
}

impl Document for RuleSetsDoc {
    const FILE: &'static str = "cache/rulesets.json";
    const VERSION: u32 = 1;
    const MAX_BYTES: Option<u64> = Some(64 * 1024);
}

/// The size and digest of the downloaded bytes checked by the engine. These
/// detect corruption on disk; upstream trust still comes from the download and validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub size: u64,
    pub sha256: String,
    pub route: RouteKind,
}

/// How a file was fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteKind {
    /// The running session's own route: the proxy capture's loopback inbound.
    Session,
    Direct,
    /// The proxy from settings (`proxyOverride`).
    UserProxy,
    /// Happ's default SOCKS listener `127.0.0.1:10808`.
    HappSocks,
    /// Happ's default HTTP listener `127.0.0.1:10809`.
    HappHttp,
}

impl RouteKind {
    /// User-facing label («напрямую», «через Happ SOCKS 127.0.0.1:10808», …).
    pub fn label(self) -> Msg {
        Msg::new(match self {
            RouteKind::Session => "engine.routing.ruleSets.route.session",
            RouteKind::Direct => "engine.routing.ruleSets.route.direct",
            RouteKind::UserProxy => "engine.routing.ruleSets.route.userProxy",
            RouteKind::HappSocks => "engine.routing.ruleSets.route.happSocks",
            RouteKind::HappHttp => "engine.routing.ruleSets.route.happHttp",
        })
    }
}

/// Why the last refresh did not produce a new generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RefreshFault {
    /// Every allowed route failed for this file.
    Download { file: String },
    /// The engine could not read this file, or a canary did not match.
    Invalid { file: String },
    /// `sing-box.exe` could not run, or the validation inputs failed their release pins.
    EngineUnavailable,
    /// The generation could not be written.
    Storage,
}

impl RefreshFault {
    /// User-facing detail.
    pub fn msg(&self) -> Msg {
        match self {
            RefreshFault::Download { file } => {
                Msg::new("engine.routing.ruleSets.fault.download").arg("file", file)
            }
            RefreshFault::Invalid { file } => {
                Msg::new("engine.routing.ruleSets.fault.invalid").arg("file", file)
            }
            RefreshFault::EngineUnavailable => Msg::new("engine.routing.ruleSets.fault.engine"),
            RefreshFault::Storage => Msg::new("engine.routing.ruleSets.fault.storage"),
        }
    }
}

/// The rule-set related settings (read from [`Settings`]).
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshSettings {
    /// Use the managed copy when it is complete (mode `managed`).
    pub managed: bool,
    pub auto_update: bool,
    /// `false` = download directly only.
    pub use_proxy: bool,
    pub interval_h: u32,
    pub bootstrap: BootstrapRouteMode,
    /// The user's proxy (`proxyOverride` with `proxyType`), if set.
    pub user_proxy: Option<Route>,
    /// The running session's route, tried first (re-check item 12c): the proxy capture's
    /// loopback inbound. `None` under the TUN capture, where a direct request already rides
    /// the tunnel, and while nothing runs. Not in the settings: the caller fills it in.
    pub session: Option<Route>,
}

impl RefreshSettings {
    /// Reads the rule-set keys of the settings document.
    pub fn from_settings(s: &Settings) -> Self {
        Self {
            managed: s.smart_ru_rule_set_mode == RuleSetMode::Managed,
            auto_update: s.smart_ru_rule_set_auto_update,
            use_proxy: s.smart_ru_rule_set_use_proxy,
            interval_h: s.smart_ru_rule_set_update_hours,
            bootstrap: s.bootstrap_route_mode,
            user_proxy: s.proxy_override.as_ref().map(|p| p.route(s.proxy_type)),
            session: None,
        }
    }

    /// Whether the automatic triggers (app start, settings change, the hourly tick) should
    /// call `refresh(false)`.
    pub fn auto_refresh(&self, smart_ru_enabled: bool) -> bool {
        smart_ru_enabled && self.managed && self.auto_update
    }

    /// Download routes in trial order. `auto`: the running session first (our own tunnel: the
    /// lists are blocked or throttled on many Russian networks), then direct, then the other
    /// proxies. The user's explicit choices are kept exactly, as for subscriptions: `direct` =
    /// direct only; `localProxy` = the local proxies only (a user whose direct GitHub is
    /// blackholed must not wait 45 s per file); `use_proxy = false` = direct only.
    pub fn routes(&self) -> Vec<(RouteKind, Route)> {
        let mode = if self.use_proxy {
            self.bootstrap
        } else {
            BootstrapRouteMode::Direct
        };
        let mut out: Vec<(RouteKind, Route)> = Vec::new();
        if mode == BootstrapRouteMode::Auto
            && let Some(session) = &self.session
        {
            out.push((RouteKind::Session, session.clone()));
        }
        if mode != BootstrapRouteMode::LocalProxy {
            out.push((RouteKind::Direct, Route::Direct));
        }
        if mode != BootstrapRouteMode::Direct {
            let happ = |kind, port| {
                HostPort::new("127.0.0.1", port)
                    .ok()
                    .map(|a| Route::proxy(kind, &a, None))
            };
            let candidates = [
                (RouteKind::UserProxy, self.user_proxy.clone()),
                (RouteKind::HappSocks, happ(ProxyKind::Socks5, 10808)),
                (RouteKind::HappHttp, happ(ProxyKind::Http, 10809)),
            ];
            for (kind, route) in candidates {
                if let Some(route) = route
                    && !out.iter().any(|(_, r)| r.label() == route.label())
                {
                    out.push((kind, route));
                }
            }
        }
        out
    }
}

/// Which files the engine reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveSource {
    Bundled,
    /// A managed generation and when it was downloaded.
    Managed {
        generation: String,
        since: UnixMs,
    },
}

/// Result of [`RuleSetService::refresh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// The current generation is younger than the interval; nothing downloaded.
    Fresh,
    Updated {
        generation: String,
    },
    /// Nothing changed; the active files stay in use.
    Failed(RefreshFault),
    Cancelled,
}

impl RefreshOutcome {
    /// The toast for a failed refresh: «Правила Smart RU не обновлены, используется локальная
    /// версия» (owner 10.4: never silent).
    pub fn notice(&self) -> Option<Notice> {
        match self {
            RefreshOutcome::Failed(fault) => Some(
                Notice::new(Level::Warn, "engine.routing.ruleSets.notUpdated").body(fault.msg()),
            ),
            _ => None,
        }
    }
}

/// Rule-set source selection, managed refresh and generation housekeeping.
pub struct RuleSetService {
    store: Arc<Store<RuleSetsDoc>>,
    /// `<data>\cache\rulesets`: generation directories and the staging directory.
    root: PathBuf,
    /// The shipped files (`resources\`).
    bundled: PathBuf,
    /// `resources\sing-box.exe`, used to validate downloads.
    engine: PathBuf,
    /// One refresh at a time; a forced refresh arriving mid-run runs after it.
    running: tokio::sync::Mutex<()>,
}

impl RuleSetService {
    /// Generations under `<data>\cache\rulesets`, engine and bundled files from `resources\`.
    pub fn new(store: Arc<Store<RuleSetsDoc>>, dirs: &DataDirs) -> Self {
        Self::with_paths(store, dirs.cache.join("rulesets"), dirs.resources.clone())
    }

    fn with_paths(store: Arc<Store<RuleSetsDoc>>, root: PathBuf, resources: PathBuf) -> Self {
        Self {
            store,
            root,
            engine: resources.join("sing-box.exe"),
            bundled: resources,
            running: tokio::sync::Mutex::new(()),
        }
    }

    /// Wakes on every change of the rule-set state, a promoted generation among them.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.store.subscribe()
    }

    /// The directory to pass as `RoutingInputs::rule_set_dir`: the current managed generation
    /// when `managed` is set and all files verify, else the pinned bundled files. `None`
    /// when neither verifies: pass `rule_set_dir: None` (Smart RU off for the run, with
    /// a warning) instead of a missing local rule set, which sing-box refuses to start with.
    pub fn active(&self, managed: bool) -> Option<(ActiveSource, PathBuf)> {
        self.select(managed, vpnte_winnet::elevation::is_elevated())
    }

    /// Only a real fallback from a previously promoted set deserves a warning.
    /// A first launch, bundled mode and an elevated launch normally use the bundle.
    pub fn for_start(&self, managed: bool) -> (Option<PathBuf>, Option<Notice>) {
        let elevated = vpnte_winnet::elevation::is_elevated();
        let selected = self.select(managed, elevated);
        let fallback = managed
            && !elevated
            && matches!(selected, Some((ActiveSource::Bundled, _)))
            && self.store.read(|d| d.current.is_some());
        (
            selected.map(|(_, dir)| dir),
            fallback.then(|| Notice::new(Level::Warn, "engine.routing.ruleSets.damaged")),
        )
    }

    /// Elevated, sing-box parses the files with administrator rights from user-writable folders:
    /// only the bundled files are used, and only while they match their release pins (the helper
    /// service does the same with its own copies). A managed generation has no pin to check.
    fn select(&self, managed: bool, elevated: bool) -> Option<(ActiveSource, PathBuf)> {
        if managed
            && !elevated
            && let Some(source) = self.managed_source(&self.store.snapshot())
            && let ActiveSource::Managed { generation, .. } = &source
        {
            let dir = self.root.join(generation);
            return Some((source, dir));
        }
        let verified = if elevated {
            crate::pin::rule_sets_pinned(&self.bundled)
        } else {
            crate::pin::inspect_rule_sets(&self.bundled).is_ok()
        };
        verified.then(|| (ActiveSource::Bundled, self.bundled.clone()))
    }

    /// Deletes generations other than the current one and the newest older one, plus a
    /// leftover staging directory. Call right before an engine start (never while a running
    /// engine may use an older generation); skipped while a refresh runs. Blocking.
    pub fn prune(&self) -> usize {
        let Ok(_guard) = self.running.try_lock() else {
            return 0;
        };
        if !plain_dir(&self.root) {
            return 0;
        }
        let current = self.store.read(|d| d.current.clone());
        let mut gens: Vec<String> = std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| gen_ms(n).is_some() && plain_dir(&self.root.join(n)))
            .collect();
        gens.sort_by_key(|n| std::cmp::Reverse(gen_ms(n)));
        let previous = gens.iter().find(|g| Some(*g) != current.as_ref()).cloned();
        let mut removed = 0;
        for g in gens
            .iter()
            .filter(|g| Some(*g) != current.as_ref() && Some(*g) != previous.as_ref())
        {
            match std::fs::remove_dir_all(self.root.join(g)) {
                Ok(()) => removed += 1,
                Err(err) => {
                    tracing::warn!(%err, generation = %g, "old rule-set generation not removed")
                }
            }
        }
        let staging = self.root.join(STAGING);
        if plain_dir(&staging) {
            let _ = std::fs::remove_dir_all(staging);
        }
        removed
    }
}

/// The content fault of the last refresh while it is younger than [`INVALID_BACKOFF_MS`]: the
/// caller sees the same failure (one notice per failure streak) without a new download.
fn backing_off(doc: &RuleSetsDoc, now: UnixMs) -> Option<RefreshFault> {
    let fault = doc.last_error.as_ref()?;
    let recent = doc
        .last_check
        .is_some_and(|t| recent(t, now, INVALID_BACKOFF_MS));
    (doc.last_check_version == CHECKS && recent && matches!(fault, RefreshFault::Invalid { .. }))
        .then(|| fault.clone())
}

/// A future timestamp after a clock correction must not indefinitely suppress retries.
/// Saturation also handles damaged persisted timestamps without arithmetic overflow.
fn recent(then: UnixMs, now: UnixMs, window: i64) -> bool {
    (0..window).contains(&now.saturating_sub(then))
}

#[derive(Clone, Copy)]
enum RefreshIntent {
    Automatic(u32),
    Forced,
    Repair,
}

/// Refresh: download → validate → promote.
impl RuleSetService {
    /// Downloads, validates and promotes every file (see the module docs). Without `force`
    /// nothing happens while the current generation is younger than the interval and
    /// complete, nor for an hour after a refused file (that fault is returned again). On any
    /// failure the active files stay and the fault is recorded.
    pub async fn refresh(
        &self,
        cfg: &RefreshSettings,
        force: bool,
        cancel: &CancellationToken,
    ) -> RefreshOutcome {
        let intent = if force {
            RefreshIntent::Forced
        } else {
            RefreshIntent::Automatic(cfg.interval_h)
        };
        self.download_with(cfg, intent, cancel).await
    }

    /// Repair an enabled managed cache, not a manual "Update now". Re-check
    /// after taking the lock: a concurrent automatic refresh may have fixed it.
    pub async fn repair(
        &self,
        cfg: &RefreshSettings,
        cancel: &CancellationToken,
    ) -> RefreshOutcome {
        if !cfg.managed || !cfg.auto_update || vpnte_winnet::elevation::is_elevated() {
            return RefreshOutcome::Cancelled;
        }
        self.download_with(cfg, RefreshIntent::Repair, cancel).await
    }

    async fn download_with(
        &self,
        cfg: &RefreshSettings,
        intent: RefreshIntent,
        cancel: &CancellationToken,
    ) -> RefreshOutcome {
        let routes = cfg.routes();
        let fetch = async |url: &'static str| download(url, &routes, cancel).await;
        self.refresh_with(intent, cancel, fetch).await
    }

    async fn refresh_with<F>(
        &self,
        intent: RefreshIntent,
        cancel: &CancellationToken,
        fetch: F,
    ) -> RefreshOutcome
    where
        F: AsyncFn(&'static str) -> Option<(Vec<u8>, RouteKind)>,
    {
        let _guard = tokio::select! {
            biased;
            () = cancel.cancelled() => return RefreshOutcome::Cancelled,
            guard = self.running.lock() => guard,
        };
        self.recheck(cancel).await;
        if cancel.is_cancelled() {
            return RefreshOutcome::Cancelled;
        }
        let doc = self.store.snapshot();
        let may_skip = match intent {
            RefreshIntent::Forced => false,
            RefreshIntent::Repair => true,
            RefreshIntent::Automatic(hours) => doc
                .last_ok
                .is_some_and(|t| recent(t, now_ms(), i64::from(hours) * 3_600_000)),
        };
        if may_skip && doc.last_error.is_none() && self.managed_source(&doc).is_some() {
            return RefreshOutcome::Fresh;
        }
        if matches!(intent, RefreshIntent::Automatic(_))
            && let Some(fault) = backing_off(&doc, now_ms())
        {
            tracing::debug!(
                ?fault,
                "smart-RU rule sets refused recently; refresh skipped"
            );
            return RefreshOutcome::Failed(fault);
        }
        let started = now_ms();
        let staging = self.root.join(STAGING);
        let staged = self.stage(&staging, cancel, &fetch).await;
        self.finish_stage(&staging, started, staged, cancel).await
    }

    /// The commit point: a cancellation observed up to here wins over either verdict.
    /// Once the rename starts we finish publishing and report its real outcome.
    async fn finish_stage(
        &self,
        staging: &Path,
        started: UnixMs,
        staged: Result<BTreeMap<String, FileInfo>, Option<RefreshFault>>,
        cancel: &CancellationToken,
    ) -> RefreshOutcome {
        let staged = if cancel.is_cancelled() {
            Err(None)
        } else {
            staged
        };
        let fault = match staged {
            Ok(files) => match self.promote(staging, started, files).await {
                Ok(generation) => {
                    tracing::info!(%generation, "smart-RU rule sets updated");
                    return RefreshOutcome::Updated { generation };
                }
                Err(fault) => fault,
            },
            Err(None) => {
                self.discard_stage(staging).await;
                return RefreshOutcome::Cancelled;
            }
            Err(Some(fault)) => fault,
        };
        self.discard_stage(staging).await;
        tracing::warn!(
            ?fault,
            "smart-RU rule sets not updated; no new generation published"
        );
        let record = self.store.update(|d| {
            d.last_check = Some(started);
            d.last_check_version = CHECKS;
            d.last_error = Some(fault.clone());
        });
        if let Err(err) = record {
            tracing::warn!(%err, "rule-set refresh state not saved");
        }
        RefreshOutcome::Failed(fault)
    }

    async fn discard_stage(&self, staging: &Path) {
        if plain_dir(&self.root) && plain_dir(staging) {
            let _ = tokio::fs::remove_dir_all(staging).await;
        }
    }

    /// Hashing the validator and its DLLs is blocking. Keep verified handles
    /// for the entire validation, not for the lifetime of the client.
    async fn validation_inputs(&self) -> Option<(crate::pin::Inspection, crate::pin::Inspection)> {
        let (engine, bundled) = (self.engine.clone(), self.bundled.clone());
        tokio::task::spawn_blocking(move || {
            let reference = crate::pin::inspect_rule_sets(&bundled).ok()?;
            let engine = crate::pin::inspect(vpnte_base::types::Engine::SingBox, &engine).ok()?;
            Some((reference, engine))
        })
        .await
        .ok()
        .flatten()
    }

    /// A generation promoted under older checks is checked once under these (fixlists-a7): it
    /// stays when it passes and gives way to the bundled files when it does not. Until then
    /// `select` passes it over; an engine that cannot run leaves it unchecked.
    async fn recheck(&self, cancel: &CancellationToken) {
        let doc = self.store.snapshot();
        let Some(generation) = doc.current.as_ref() else {
            return;
        };
        if doc.checks >= CHECKS || !self.generation_matches(&doc) {
            return;
        }
        let Some(_pins) = self.validation_inputs().await else {
            return;
        };
        let dir = self.root.join(generation);
        let mut verdict = Some(true);
        for (tag, file, _) in RULE_SETS {
            if cancel.is_cancelled() {
                return;
            }
            verdict = validate(&self.engine, &dir.join(file), tag, &self.bundled).await;
            if verdict != Some(true) {
                break;
            }
        }
        if cancel.is_cancelled() || !self.generation_matches(&doc) {
            return;
        }
        let saved = match verdict {
            Some(true) => self.store.update(|d| d.checks = CHECKS),
            Some(false) => {
                tracing::warn!(%generation, "an older rule-set generation fails today's checks");
                self.store.update(|d| {
                    d.current = None;
                    d.last_ok = None;
                    d.files.clear();
                })
            }
            None => return,
        };
        if let Err(err) = saved {
            tracing::warn!(%err, "rule-set state not saved");
        }
    }

    /// Fetches and validates every file into a fresh staging directory. `Err(None)` =
    /// cancelled.
    async fn stage<F>(
        &self,
        staging: &Path,
        cancel: &CancellationToken,
        fetch: &F,
    ) -> Result<BTreeMap<String, FileInfo>, Option<RefreshFault>>
    where
        F: AsyncFn(&'static str) -> Option<(Vec<u8>, RouteKind)>,
    {
        let storage = |err: std::io::Error| {
            tracing::warn!(%err, "rule-set staging failed");
            Some(RefreshFault::Storage)
        };
        if self.store.require_writable().is_err() {
            return Err(Some(RefreshFault::Storage));
        }
        let _pins = self
            .validation_inputs()
            .await
            .ok_or(Some(RefreshFault::EngineUnavailable))?;
        tokio::fs::create_dir_all(&self.root)
            .await
            .map_err(storage)?;
        if !plain_dir(&self.root) {
            return Err(Some(RefreshFault::Storage));
        }
        self.discard_stage(staging).await;
        tokio::fs::create_dir(staging).await.map_err(storage)?;
        let mut files = BTreeMap::new();
        for (tag, file, url) in RULE_SETS {
            if cancel.is_cancelled() {
                return Err(None);
            }
            let fetched = fetch(url).await;
            if cancel.is_cancelled() {
                return Err(None);
            }
            let Some((bytes, route)) = fetched else {
                return Err(Some(RefreshFault::Download {
                    file: file.to_owned(),
                }));
            };
            let path = staging.join(file);
            if !plain_dir(staging) {
                return Err(Some(RefreshFault::Storage));
            }
            write_synced(&path, &bytes).await.map_err(storage)?;
            if cancel.is_cancelled() {
                return Err(None);
            }
            match validate(&self.engine, &path, tag, &self.bundled).await {
                Some(true) => {}
                Some(false) => {
                    return Err(Some(RefreshFault::Invalid {
                        file: file.to_owned(),
                    }));
                }
                None => return Err(Some(RefreshFault::EngineUnavailable)),
            }
            let info = FileInfo {
                size: bytes.len() as u64,
                sha256: hex::encode(Sha256::digest(&bytes)),
                route,
            };
            files.insert(file.to_owned(), info);
        }
        Ok(files)
    }

    /// Renames the staging directory into a new generation and records it.
    async fn promote(
        &self,
        staging: &Path,
        started: UnixMs,
        files: BTreeMap<String, FileInfo>,
    ) -> Result<String, RefreshFault> {
        let generation = format!("{GEN_PREFIX}{started}");
        if started <= 0 || !plain_dir(&self.root) || !plain_dir(staging) {
            return Err(RefreshFault::Storage);
        }
        let dir = self.root.join(&generation);
        tokio::fs::rename(staging, &dir).await.map_err(|err| {
            tracing::warn!(%err, "rule-set generation not created");
            RefreshFault::Storage
        })?;
        if !files_match(&dir, &files) {
            return Err(RefreshFault::Storage);
        }
        self.store
            .update(|d| {
                d.current = Some(generation.clone());
                d.last_check = Some(started);
                d.last_check_version = CHECKS;
                d.last_ok = Some(started);
                d.last_error = None;
                d.files = files;
                d.checks = CHECKS;
            })
            .map_err(|err| {
                tracing::warn!(%err, "rule-set state not saved");
                RefreshFault::Storage
            })?;
        Ok(generation)
    }
}

/// Writes `data` and flushes it to the disk before the caller renames the folder: NTFS logs
/// the rename, not the data, so after a power loss a promoted folder could hold zeros.
async fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create_new(path).await?;
    file.write_all(data).await?;
    file.sync_all().await
}
