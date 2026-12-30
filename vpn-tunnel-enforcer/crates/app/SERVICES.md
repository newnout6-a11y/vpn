# SERVICES — how the app crate is wired (work package `app-base`)

`crate::services` holds the shared types; `crate::svc_core` builds them. Everything the API
packages (`api_*`), `svc_tunnel` and `boot` / `root` share goes through one `Arc<Backend>`.
Add a field or a `TunnelOps` method only additively, re-reading `services.rs` right before the
edit. An installed helper can own TUN and WFP for an unelevated desktop. Local privileged
operations still require elevation (`svc_core::needs_admin`); if neither route is available,
a request for Hard never silently becomes a proxy session. An installed helper that is still
starting or fails to answer is not evidence of a working connection.

## Start order (`root::run`, app-main)
0. `main`: `--crash-watch <pid>` (ks-b) returns into `crash_watch::run` before anything below:
   the crash watcher holds no instance mutex, no log, no data-dir lock, no UI. `--restore-proxy`
   (p-proxy-restore) returns into `restore::run` the same way.
1. `crate::setup::run(&args)`; `Some(code)` = exit. `--smoke` checks installed resources and
   uses a fresh scratch data directory without importing old user data. It does not test a live
   tunnel or render a window. Ordinary launches continue to the single-instance check (a second
   launch hands over and exits before touching the data dir).
2. `let backend = svc_core::build(&args)?;` — blocking, **no tokio runtime needed**: data dir +
   `lock` (a second holder gets `Conflict` `core.store.dataDirLocked`), `logging::init`,
   `store::recover_batch`, then `import::import_if_needed` (before opening the stores), server
   list, operation registry, engine paths, notifier. Unresolved batch recovery retains its record
   and skips automatic import, rather than layering new values over conflicting data. A clean first
   start without imported settings uses Soft when neither a helper nor elevation is available.
   `build` installs the global log subscriber and its panic hook: never call `logging::init` again.
3. Inside the tokio runtime: `let built = svc_tunnel::build(&backend)?;` (`Built { tunnel,
   automation, domains, feed, journal, run_scope }`)
   `let _ = backend.tunnel.set(built.tunnel);` (`Backend::tunnel()` returns `Internal`
   `app.base.tunnelMissing` until then). `built.domains` (the one domain history + site-name
   enricher, `svc_tunnel::DomainHistory`) goes to `api_lists` (Traffic page); `built.feed` (the
   engine cores' lines and last config) and `built.journal` (the tweak journal) go to
   `api_maintenance` (diagnostics export).
4. `vpnte_ui::lang::init_locales(&svc_core::locale_layers())` before `vpnte_ui::launch`; the
   initial theme is `backend.themes.read(|t| t.theme(&settings.active_theme_id))`, the language
   `settings.locale.unwrap_or_else(vpnte_ui::lang::os_lang)`.
4a. `root::contexts` runs once (inside `vpnte_ui::launch`'s runtime); a WebView2 crash rebuilds the
   window with a new `App` over clones of the same contexts (p-webview-recover). `api_*::contexts`
   return type-erased boxes: `root::reusable` lists their types, so a new context type is added
   there too (an unlisted one is provided to the first window only and logged; the window then
   cannot be rebuilt). What must survive a rebuild (later launches' commands, toast clicks, the
   notice list, the page shown) lives in `root::wiring::Inbox`, not in the root's hooks.
5. Background tasks that do network work are started by their owners, never by `build`, each
   under a child of `backend.shutdown`: the subscription scheduler
   (`backend.servers.spawn_scheduler(backend.refresh.clone(), backend.shutdown.child_token())`,
   app-main), the rule-set auto refresh and every tunnel-side monitor (app-tunnel).

The tray and updater serialize their exits on `Backend::exit_gate`. The tray calls
`tunnel.prepare_shutdown(budget)` first: it stops the session and dependent proxy
slots but keeps their control API, observers and guard alive. A refused rollback
leaves the app able to retry. Only a proven full stop allows the next manual action
to reopen admission. On acceptance the tray cancels `backend.shutdown` and calls
`tunnel.finish_shutdown(remaining)`; then both paths close the feature operations.

Unconditional updater shutdown (app-main, bounded): `backend.shutdown.cancel()`; `tunnel.shutdown(budget).await`;
`tokio::time::timeout(.., backend.ops.close())`; `if let Some(c) = backend.clipboard.get() {
c.shutdown() }`; last, `drop(backend.log.lock().take())` drains the app log (the process exits
without running destructors of the `Arc<Backend>`). The tunnel's own transport (the helper
service link's reader, the split runtime's forwarder) does not stop on `backend.shutdown`: the
quit's stop still reaches the service and hears its answer (p-owner-logs O-1).

## `Backend` fields and who uses them
| Field | What | Used by (UI trait) |
| --- | --- | --- |
| `dirs` | data root, `logs`, `history`, `cache`, legacy dir (read only), `resources` | Logs (`open_log_folder`, `read_log`: `logging::tail_lines(&dirs.logs, ..)`; the event journal `events.jsonl` in the root, p-logs), Settings (`open_logs_folder`), Tray (`open_logs`) |
| `lock`, `log` | data-dir lock (process life); log guard (take + drop at the end of shutdown) | app-main |
| `elevated` | process elevated: TUN / WFP available in-process | everyone who labels a privileged feature; `TunnelOps::tun_available` |
| `engines` | `sing-box.exe` / `xray.exe`, canonical when present | app-tunnel (`RealEngines`, WFP `EnginePaths`); `probe_ctx` |
| `settings` | `Store<Settings>` (`settings.json`) | Settings, Wizard, Dashboard (`soft_mode`, `smart_ru`), Apps (a Happ routing import turns `smart_ru_split` on), Tray (`minimize_to_tray`), app-tunnel (`InputsSource`, `LifecycleDeps::settings`), notifier |
| `protection` | `Store<ProtectionDoc>` (`protection.json`): level, leak protection, public Wi-Fi, LAN, exceptions | ordinary updates via app-tunnel `TunnelOps` (WFP `Persist`); settings transfer uses the same policy gate before `Batch` publication; read by Settings (`KillSwitchView`) |
| `themes` | `Store<ThemesDoc>` (`themes.json`): custom themes; `theme(id) -> Theme` resolves an id | Settings (`set_theme`, `themes` list), app-main (initial theme) |
| `soft` | `Store<SoftDoc>` (`soft.json`): `DevTargets` of a Soft session (`soft_git` / `soft_gradle` / `soft_studio`) | Settings (save); app-tunnel reads it at Soft apply; `soft::follow` updates proxy bypass, not these developer targets |
| `cleanup` | `Store<CleanupMarker>` (`legacy-network-cleanup.json`): the old version's network cleanup | app-tunnel (elevated start-up run, skipped while the per-machine 1.x is installed); Maintenance (failures, "run again") |
| `rules` | `Store<RulesDoc>` (`rules.json`): split tunnel, DNS profiles + active, domain rules | Settings (`dns`, `domains` sections); Apps (split tunnel; a Happ routing import appends domain rules on the user's click); app-tunnel (`InputsSource`; engine inputs are rebuilt at an engine start, not automatically restarted by these writes) |
| `rule_sets` | `RuleSetService` over `cache/rulesets.json` | Settings (`refresh_rule_sets`, `RuleSetView`); app-tunnel (`active(..)`, `prune()` before an engine start; the auto refresh goes through `svc_tunnel::session_route` first and retries when a session starts; a service start carries the active files, `remote/start.rs`) |
| `history` | connection history (`history/connections.json`) | Logs (`snapshot`, `export_history`, `clear_history`; new rows become session-end events, p-logs); app-tunnel (`LifecycleDeps::history`) |
| `servers`, `refresh` | server list; subscription fetcher + registry (`RefreshCtx`) | Servers (all list actions, `add_from_input`, `refresh_group`), Dashboard panels (`servers`, `select_server`), Wizard (`check_key`, key import), Apps (routing offers from `controls.routing`, read only), app-tunnel (`ProfileSource`) |
| `ops` | operation registry (single flight per resource, cancel, list) | Servers (refresh, health check), Tray (`check_route`), Settings (exports); app-main closes it at shutdown |
| `geo` | country / ASN lookups (one cache and backoff) | Dashboard (exit country), Servers (`verify_country`, `geo`); whoever saves `disable_geo_lookup` calls `geo.set_enabled(!value)` (app-settings) |
| `notifier` | toasts + in-app list | app-tunnel (lifecycle `Notifier`, WFP notices), Tray (`check_route` verdict), app-main (`subscribe()` feeds the toast host; `set_on_activate` shows the window), p-logs (`set_hook`: every shown notice goes to the event journal, `svc_journal::attach` in `root::run`); p-tails-a: `svc_journal::record` adds the update channel's events (`Updates::journal`) and the kill-switch settings' (`kill_switch_level` / `kill_switch_exception`), `attach` the documents' start notices once (`Store::new_notice`) |
| `import` | `Option<ImportReport>` of this start | app-main (first-run notice), Settings (maintenance text) |
| `shutdown` | app-wide `CancellationToken` | every background task (child tokens) |
| `clipboard` | secret clipboard, started by `Backend::clipboard()` inside the runtime | Servers (`copy_key`), Dashboard (`copy_ip`), Logs (`copy_text`) |
| `tunnel` | `OnceLock<Arc<dyn TunnelOps>>`, read with `Backend::tunnel()` | Dashboard, Panels, Tray, Servers, Settings, Wizard |
| `lang()` | method: the stored language, else Windows' (texts the backend renders: dialogs, exports, group names) | every page that renders a `Msg` itself; shared helpers: `support::{files, detached, blocking, changed}` |

Documents are the single in-process copy: never open a second `Store` of the same type. Store
writes are blocking file I/O (+ DPAPI for secrets): use `spawn_blocking` on hot async paths. A
read-only store (newer version, unreadable) still opens; show `store.notice()` as the banner.

## `TunnelOps` methods and who calls them
Lane operations return `Result<Done, ConnError>` (`ConnError::kind()` / `user_msg()` /
`warnings()`; `AppError::from(err)` for the UI, `Cancelled` is quiet); `Done::warnings` are extra
messages to show, each once: the dashboard's disconnect answers with the first and the hub turns
every other one (all of a failed call's, all of a connect's or switch's) into a notice.

| Method | Calls it |
| --- | --- |
| `connect(source)` | Dashboard `connect` (`Source::Ui`), Tray `start` (`Source::Tray`) |
| `disconnect(source)` | Dashboard `disconnect`, Tray `stop` |
| `cancel()` | Dashboard `cancel`, Servers `cancel_switch` (publish `cancelling` first) |
| `switch_server(id, source)` | Panels `select_server`, Servers `select` (idle: selection only) |
| `apply_settings_change(old, new)` | Settings `save`, Dashboard `set_smart_ru`, Wizard `finish`: after the settings store was written |
| `snapshot()` / `session()` | Dashboard `ConnView`, Tray `TrayState`, Servers `tunnel_running` / `tunnel_busy`, Settings `connected` / `direct_session` |
| `session_key()` | Servers key checks: the session answers for its row only while the row holds the key it dialled (default `None`) |
| `runtime_status()` | Dashboard (`restarting`, `proxy_down` reason), Tray (`restart`, `proxy_addr`, `engine_running`) |
| `kill_switch()` | Settings `kill_switch` section, Dashboard `firewall` / `recheck_firewall`, Tray `kill_switch` |
| `set_kill_switch_level` / `add_exception` / `remove_exception` | Settings, Wizard `finish` (level) |
| `set_protection_toggles(toggles)` | Settings `save` when `leak_protection` changed (read the others from `kill_switch().settings`) |
| `release_kill_switch()` | Dashboard `release_kill_switch` |
| `ip_evidence()` | Dashboard `ExitIp`, Tray `public_ip` / `leak` |
| `leak_check(cancel)` | Dashboard `run_leak_check`, Tray `check_route` (as an `ops` operation, verdict as a notice; in Tunnel mode a public IPv4 the start page's same-exit line explains counts as a warning, L12-4) |
| `traffic()` | Panels `traffic`, Tray speeds |
| `ping(ids, cancel)` | Panels `ping_one` / `ping_all`, Servers `ping_one` / `ping_many` |
| `probe_ctx(device)` | Servers key checks: the list's «Проверить работу» (`check_all_health_watched`), a group's «Проверить» (`check_group_health_watched`) and the Maintenance page's servers check (`check_group_health`) all go through `checks::run_checks` (`key_health::check_list` with `on_stage`, one operation on the shared resource `health:servers`: one check of the servers at a time), and anyone pinging by hand (`.net`) |
| `tun_available()` | Settings routing-mode choice, Wizard `Routing::Hard` option: true with the helper service installed (or in an elevated process without it); otherwise shown unavailable with «Для туннеля нужна служба-помощник.» and the install button; p-noadmin-ui: `api_helper` (the capability view every page reads, the Schedule included) |
| `service_installed()` | svc-wire: Settings «Установить службу-помощник» after Windows ran the service's install verb: Tunnel mode and "Always" go through the service from now on (`true` when it is there; default `false`) |
| `service_protocol()` | p-app-split: Apps page, the line «Служба-помощник старой версии…» under «Только выбранные приложения» (Tunnel mode through a linked service older than `SCOPE_PROTOCOL`); `None` without a link (default) |
| `service_legacy_inventory()` | Maintenance: inspect machine-wide 1.x leftovers without writes. Only a matching `LegacyInventory` reply proves presence or absence; missing or incompatible helper, timeout or failed inspection → `None` (not checked). |
| `service_present()` | p-noadmin-ui: `api_helper` (the capability view): the service is registered, as the tunnel uses it (read-only; default `false`) |
| `service_losses()` | p-noadmin-ui: `api_helper`: a link lost without the app asking (the service restarted, e.g. to update itself): the view re-reads the protocol after the re-link (default `None`) |
| `service_outdated()` | p-lab13 (wire5-a1): the helper service refused this app's Hello for its version (two protocol versions back): `api_helper` shows `Service::Outdated` with «Обновить службу-помощник», a Tunnel connect says `app.service.outdated` (default `false`) |
| `service_starting()` | p-live-fix: the SCM reports the helper service START_PENDING / RUNNING while its pipe does not answer yet (after a Windows restart): a view says «Служба-помощник запускается…», not «не установлена» (default `false`); p-live2: `api_helper` folds it (and its own SCM read: stopped) into `Service::{Starting, Stopped}` for the helper line, the start-page strip and the tray |
| `prepare_shutdown / resume_after_refusal / finish_shutdown` | Tray quit, manual actions after refusal |
| `shutdown(budget)` | app-main updater |
| `proxies()` | Panels proxy column and actions (`api_dashboard/proxies.rs`), Servers `start_proxies`; `None` = the column stays empty, actions answer `Conflict` |
| `live_checks()` | Servers `live_check` / `live_history` / `live_batch` (`api_servers/live.rs`); `None` = `Conflict` `app.servers.liveUnavailable` |
| `kill_switch_view()` | ks-a: Dashboard `pause` / `no_pause_vpn` strips, Tray `paused` (default: never paused) |
| `retry_now()` | ks-a: Dashboard / Tray «Подключить» in the paused state; `false` = nothing paused, then a plain connect |
| `always_available()` | ks-a: Settings kill switch ("Always" offered only with the helper service), maintenance repair (default `false`) |
| `proxy_taken()` | ks-b: Dashboard `proxy_taken` line: another program holds the system proxy our proxy-mode session set (default: never) |
| `reclaim_proxy()` | ks-b: Dashboard «Вернуть»: the journalled system proxy written again, original baseline kept (default: nothing to do) |
| `set_engines(engines)` | p-follow: `svc_update` after an engine install, a revert or a trial rollback: the runtime's next engine start, the server probes and the proxies' key checks run them; `false` (default, and an elevated process holding WFP) = the start's engines stay until the app restarts |
| `reconnect(reason)` | p-follow: «Сейчас (переподключение на 1–3 с)» after an engine switch: `restart_with_last` of the running session (default: nothing runs here) |
| `engine_starts()` | fix-follow: `svc_update` trial: the engine files this process's runtime started (`RealEngines::starts`); a start counts for a version only when its file ran (default: `None`, no runtime here) |
| `engines()` | fix-follow: `Backend::live_engines()` (the diagnostics archive, the repair sweep): the engine files the next start runs (default: `None` = `Backend::engines`, those of the app start) |

## What `app-tunnel` must provide (`svc_tunnel::build(&Arc<Backend>) -> AppResult<Arc<dyn TunnelOps>>`)
- Every method above, exactly as documented on the trait. Runs inside the tokio runtime.
- `wfp::Protection` only when `backend.elevated` (then `startup()`, the watchdog under
  `backend.shutdown`, its `notices()` forwarded to `backend.notifier` as
  `NoticeCategory::ConnectionError`). Unelevated: `kill_switch().wfp == None`; strict, leak
  protection and exceptions return `needs_admin()`; off / standard are Soft-mode behaviour
  (NOADMIN §2) and are persisted in both `Settings::kill_switch` and `protection.json`.
- The choice at start (svc-wire, owner decision 12.11.2026, `svc_tunnel/mod.rs`): with the helper
  service installed, the lifecycle's runtime is `svc_tunnel::remote::Split` — Tunnel-mode starts go
  to the service over its pipe (`remote::Remote`; the pipe's server must be the installed exe),
  proxy mode stays in-process — and the kill switch is applied by the service (no in-process WFP,
  also when elevated); "Always" is offered. Tunnel mode fails over from here (p-speed conn2:
  `Split::set_failover` with the app's `ServerFailover`, `remote/failover.rs`): a service
  `RestartScheduled` longer than 15 s (a quiet time after a fault) starts the next live sibling
  through the service once per outage, named to the lifecycle as `FailedOver` /
  `PostTrialFailover`; a sibling that does not start hands back to the service's schedule
  (`retry_now`). A session the service kept after the window crashed is
  taken over by a connect of the same upstream once start-up recovery ran (`take_over`). A link
  lost without a stop (the service restarted) shows the session ended, then re-attaches the same
  way (`Remote::reattach`, p-follow): connects again for about 22 s (Windows restarts a crashed
  service after 5, then 10 s), then up to 10 s for the session the restarted service resumes,
  whose own events are held back until the take-over (any start or stop of the app ends the wait).
  While no link is up and no re-attach runs, `Remote::keep_linked` asks the SCM every 10 s and links
  once the service runs again, so a stop while the app is idle is a counted loss too (lab F8,
  p-follow3); a session that link finds kept goes to the take-over the same way.
- Leak self-tests and re-checks (RU audit item 11, p-svc-recheck, `svc_tunnel/leaks.rs`): every TUN
  session, in this process or in the service, gets the DNS canary after a wake or a network change.
  The canary warns only on a positive AAAA reply for the same running TUN; a stop, new run,
  Proxy capture or shutdown discards a pending check. This warning alone never changes filters;
  the 30 s self-test and the immediate filter check run where the filters are: here when this
  process holds WFP, else in the service, whose runs arrive with its status (`Remote::self_tests`)
  and go through the same forwarder (a leak -> `Lifecycle::leak_detected` + the
  `app.tunnel.leakDetected` toast; the leak check card shows the latest run). This process's own
  runs are labelled by the app scope the running session started with (appsplit-b4, p-live2:
  `RunScope`, read when the run's `started_at` appears), never by the saved one. One copy
  (`svc_tunnel::scope`, `Built::run_scope`, p-follow3) serves the leak watch, the Maintenance
  self-test and the Apps page's pending line.
- Keep the two copies of the level in sync: `Settings::kill_switch` (read by the lifecycle at start)
  and `ProtectionDoc::settings.level` (the WFP model); `apply_settings_change` hands a changed
  `kill_switch` to the protection (or refuses it with `needs_admin()` when it cannot be enforced).
- The lifecycle's collaborators: `ProfileSource` over `backend.servers`, `SoftProxy`,
  `Monitor` (public-IP monitor), `Forensics` (traffic sampler + domain history, no capture), the
  external proxy slots as `ExternalProxies` (`svc_proxies`, built in `build`: a VPN stop stops
  every slot), and `backend.notifier` as the lifecycle `Notifier` (it implements
  `vpnte_tunnel::lifecycle::Notifier`). The tweak journal (`tweaks::Journal`) and the domain
  history (`forensics::domains::HistoryService`, needs a runtime) are opened by app-tunnel, once.
- The tunnel's peers (package wire-proxies-live): `build` also starts the slots' manager with the
  control API on 127.0.0.1 (`svc_proxies`) and the live-check runner over the tunnel's state
  (`svc_live`, history pruned at start); `shutdown` stops every slot and the runner after the
  lifecycle stop, within the same budget.
- Hard without TUN capture: `connect` fails with `Permission` and a message that offers Soft;
  never falls back to Soft silently.
- `ping` records only current, uncancelled results with `backend.servers.record_ping_if_current` (memory only).
- WP-12 lab build only (feature `lab`, package w7-mihomo; a production build has none of it):
  `svc_tunnel::lab::with_lab_engine` reads the lab record `<data>\lab\at-12.json` once
  (`vpnte_engine::lab::activate`, logged; the gate decides every engine choice from then on) and
  gives `RealEngines` the mihomo exe next to sing-box plus `<data>\lab\runs` for its run homes.
  AmneziaWG then connects in Proxy mode through mihomo chained behind sing-box (tunnel API "WP-12").

## Settings v2 transfer and saved configuration

The existing Settings controls call `api_settings::transfer`. Native dialogs return a bounded,
immutable selection; the view gets one opaque preview ID (10 min, single use even on failure).
The redacted export is not a complete backup. Full exports can contain usable keys. The
credential and policy confirmations default to **No**. Restoring a list does not restore a
subscription endpoint or turn on imported schedules, rotation, or a connection.

Before publishing, the plan checks the selected sections and their dependencies against the
preview snapshot. Publication requires an idle session and holds the writers and rotation guard.
`TunnelOps::apply_config_transfer` checks the effective protection policy. A local batch may
cover settings, protection, themes, rules, servers, schedules and rotation. The DPAPI-protected
`config-import.pending` record is for compensating local document writes on interruption;
it cannot make changes in a separate Windows service part of the same disk transaction.

Startup registration repair (`actions::start_autostart`) is serialized with Settings writes.
It requires a usable import receipt, no pending batch or defaults fallback, and an explicit,
matching boolean in the current settings file before synchronizing the Windows Run entry.
A change of DNS profile, domain rule or split list is saved for new engine inputs. Do not infer
that the current tunnel has already switched rules from a successful save. The Windows proxy
bypass list has a separate, live subscription described below.

## Notifier (`svc_core::notify`)
`backend.notifier.notify(notice, Some(category))` (`None` = uncategorised). Owner decision D-12:
every notice reaches the log and the in-app list (`subscribe()` -> `InAppNotice`); the switches
decide only the Windows toast: `desktop_notifications` off or the category off -> list only
(`popup: false`); method in-app -> `popup: true`, no toast; system -> toast, popped up in the window
too when Windows blocks or fails it or its setting is unknown; both -> toast + popup. Identical
title + body within 1.5 s are dropped (`COALESCE`). Sound: off silences all; on keeps info /
success silent. Toasts run on the notifier's own thread (no runtime needed, never blocks).
The root shows `popup` notices as in-app toasts; a list view may show all.

## Locale layers
`svc_core::locale_layers()`: `crates/base/locales/base.*`, then the `LOCALES` of core, winnet,
profiles, view, servers, engine, forensics, automation, probes, tunnel, proxies, cleanup, and the
app's fragments: one pair per app package. **Every app package ships `crates/app/locales/<package>.{ru,en}.json`**
(top-level key `app`) and adds it to `svc_core::APP`.

## Automation (`svc_auto`, package w3-automation)
`svc_tunnel::build` builds the automation over its own lifecycle and the one tweak journal
(`crates/automation/API.md`, "Wiring in the app"): `AppCoordinator` (owner order on top of the
lane; `TunnelOps::connect` starts through `AppCoordinator::start`, so the adaptive bypass picks the
mode of the user's starts too; a start whose exit stayed silent (`tunnel.runtime.exitSilent`)
records that server offline, so the automatic choices try another one first, p-live2), one `Scheduler` (its store `schedules.json` is opened only there),
`Reactions` + the verdict feed, `Rotation`, `Adaptive`, the AutoPilot launch run (p-live2: only
after the first setup; «no proxy found» is logged, not a notice; this process's own listeners are
never probed), the runtime's
`Failover`, `Browsers` (an elevated process only) and location privacy. The forwarder runs from
the start; the long tasks start after the start-up recovery, each under a child of
`backend.shutdown`. The root hands `built.automation` to `api_lists::contexts` (Schedule page) and
`api_settings::contexts` (rotation, adaptive, location privacy, browser hardening).
`TunnelOps::resumed` wakes the scheduler; `TunnelOps::shutdown` rolls location privacy back.
The automatic server choice (`svc_auto::pick`, package w7-autopick: connect at launch, stall
watch, candidate warm-up, retries after every server failed) is started by the root with
`svc_auto::spawn_autopick(&backend, &built.automation)` right after the tunnel is stored (its host
needs `TunnelOps::{probe_ctx, runtime_status, snapshot}`); the root then hands the
automation to `api_dashboard::contexts` (the status strip) as well. The user's own actions reach it
through `AppCoordinator::user_acted` (fix-autopick): `TunnelOps::disconnect` and a `cancel` with an
operation in flight are `UserAct::Stop`, `switch_server` is `Pick`, `apply_settings_change`,
`set_kill_switch_level`, `set_protection_toggles` and the launch choice are `Change`, a window / tray
connect is `Connect`; every act but `Change` also drops a restore that waits after a lost switch.

## TLS tricks per server (`api_servers::tricks`, package p-tricks-wire)
`ServersApi::tls_tricks` / `set_tls_tricks` read and store `ServerRow::tls_tricks` (`RowTricks`):
the pick that equals what the key brings itself stores nothing, a change on the connected server
reconnects it like `set_engine`. Every path that runs a key takes `ServerRow::run_profile()` (the
choice applied): `svc_tunnel::vpn_profile` (tunnel and helper service), the proxies' candidates,
live checks, autopick probes and the engine update's config checks; export, reconcile and identity
keep `profile()`.

## Links from browsers and messengers (`api_servers::phones`, package w7-phones)
`api_servers::contexts` also provides an `api_servers::LinkInbox` root context. The root offers it the
`--open-link` link of this start (`root::wiring::Inbox`, once per process) and every `Command::OpenLink` of a later launch
(after `show_window`); the overlay `vpnte_ui::servers::LinkHandoff` (in the shell's overlays) opens the
Servers page, whose add dialog takes the link once (`ServersApi::take_link`). Nothing is imported until
the user confirms there. Link schemes: `setup::links` (installer `--setup register-links`, uninstall,
`sync_at_start` in the release housekeeping of the installed copy; a portable copy registers only from
the panel's «Открывать ссылки здесь») over `vpnte_winnet::url_scheme`; the Servers page's «Ссылки»
panel changes them on the user's click. A later launch hands a link only to a pipe served by this exe
in this session; a link it could not hand over is reported in a short box (`app.phones.linkNotTaken`).

## Proxy-mode crash guardian (`crash_watch`, `svc_tunnel::soft`, package ks-b)
While the tweak journal holds Soft values, `SoftTweaks` keeps two guards: the crash watcher (the
app exe with `--crash-watch <own pid>`, started by `crash_watch::arm` before the first write;
CreateProcessW without inherited handles, no window, out of the job when allowed) and the
system-proxy watch (`soft::taken`: registry change notifications on the per-user Internet
Settings, the read-back after each change, the start page's `proxy_taken` line). Both stop once
a rollback left nothing journalled (`crash_watch::disarm` terminates the process the app
started). The watcher waits on the verified app handle. After an exit without rollback it
uses `CheckedJournal` under the file lock; the writer's PID and creation time must match the
watched process (the next start's recovery may run at the same moment). Measured working
set while waiting: `progress/ks-b.md`.

## Logon restore of a proxy session (`restore`, package p-proxy-restore, RU-2026 14c)
No watcher survives a logoff or a power loss, and with autostart off nothing starts the app
again, so `crash_watch::arm` / `disarm` also keep `HKCU\…\RunOnce\VPN Tunnel Enforcer proxy
restore` = `"<exe>" --restore-proxy` in step with the journal. At the next sign-in Windows
deletes the value and starts that process: `roll_back_orphaned` under the checked journal lock,
only when its writer is confirmed dead (an app autostarted at the same sign-in
keeps its session); no window, mutex or log; nothing created without a `tweaks.json`; the
`RunOnce` key is never written while Windows works through it (what a failed rollback leaves
waits for the next start). The watcher updates the value inside the same journal lock as its
rollback (complete = removed, incomplete = kept for the next sign-in), so it never removes the
value of a newer session. `root::run` calls `restore::at_start(root)` after `svc_core::build`: ordinary
startup retires a retry only after confirming no Soft obligation remains. A locked, unreadable or
still occupied journal is not proof of rollback. A hidden top-level window rolls
the Soft values back at `WM_ENDSESSION(TRUE)` (logoff, shutdown) without the variables
broadcast. A process on an overridden data dir (`VPNTE_DATA_DIR`) never touches the value: the
sign-in process would read the default journal. `--setup uninstall` and `--cleanup` remove the
value after their tweak rollback (step "logon restore"; p-follow), unless the system proxy stays
the app's (uninstall stops then; `--cleanup` leaves it for the next sign-in). Decisions:
`progress/p-proxy-restore.md`.

## «Не через прокси» (`api_settings::bypass`, package p-proxy-bypass, RU-2026 14 a-b)
`api_settings::contexts` starts the keeper (never `Shared::start`: page tests must not touch the
process-wide list). It hands `Settings::proxy_bypass` (the user's list, validated by
`routing::bypass::parse_list` on save) plus, while `proxy_bypass_auto` is on and the routing mode is
Proxy, the routing's certain-direct names (`routing::bypass::automatic`; Smart RU's gov list and
blocked names read once per rule-set directory with `sing-box rule-set decompile`) to
`sysproxy::set_bypass` at start and on every settings / rules / rule-set state change (fix-lists:
while a new directory is read nothing automatic is handed over). A running Soft session follows the
list (`svc_tunnel::soft`: one write lock with apply / rollback / «Вернуть»; a proxy another program
took is left alone), so an entry the rules no longer justify never outlives an engine restart. The
lists read back are shared (`bypass::smart_lists`) for the rule notes of the Settings page (Smart
RU's VPN route for a site blocked in Russia).

## Update channel (`svc_update`, package p-updates)
`root::contexts` adds `svc_update::contexts(&backend)`: one `Rc<dyn vpnte_ui::updates::UpdatesApi>`
(the start page's `UpdateBanner`, Settings' «Обновления» and «Движки»). Nothing is checked while
`vpnte_update::policy::keys_ready()` is false (placeholder keys): the section says so in one line.
With keys: the checker (`vpnte_update::check::run`, 2-5 min after start, then daily) fetches the
signed feed through the session's `live-check-in`, then directly (`mixed-direct-in` while a session
runs), from the mirrors in order; an accepted feed is kept in `%LOCALAPPDATA%\VPN Tunnel
Enforcer\updates\` with its signature, its `seq` in `updates.json` (data dir: auto check, download
ahead, skipped versions, last check). «Обновить» downloads the installer (size + SHA-256 from the
feed, held open), writes `updates\pending.json` and starts `"<setup>" /S --updated --force-run` as
the desktop user (`svc_update::launch`); the installer's `--setup await-shutdown` gate then asks
this app to exit (code 73). The next start reads `pending.json`: «Обновлено до …» once, or a banner
with the kept installer. Engines: `svc_core::build` resolves `Backend::engines` through
`vpnte_update::store::EngineStore` (the active downloaded version while usable, else bundled);
«Установить» installs into the store after `AppCheck` (version + our configs through the new
engine's own check). The switch reaches the tunnel without an app restart (p-follow,
`svc_update::switch`): `svc_core::resolve_engines` -> `TunnelOps::set_engines`; a Proxy-mode
session running the old engine gets «Сейчас (переподключение на 1–3 с)» / «При следующем
подключении» (`Note::switch_now`, `UpdatesApi::switch_engine_now` -> `TunnelOps::reconnect`), an
idle one the line «… заработает при следующем подключении в режиме «Прокси»». An elevated process
holding the WFP filters keeps the start's engines (its permits name those paths): there the old
«после перезапуска приложения» lines stay. Tunnel mode through the helper service runs the
service's own engines, which the service updates itself from the same signed feed (p-svc-update,
`crates/service/API.md` «Updates»). The trial watch (`svc_update::trial`) counts what ran
(fix-follow): at each settle of the tunnel, every engine file this process's runtime started since
the last one (`TunnelOps::engine_starts`) for the version whose exe it is, while that version is
the active one on trial; an in-place server switch and a Tunnel-mode start in the service start
none here. Security releases: one notice through
`backend.notifier`, no «Пропустить», never forced.
The helper service (p-svc-update, `svc_update::service`): Settings «Обновления» shows one line from
the installed service's answer to `Request::Update(UpdateAsk::State)` (a first frame on a short
connection of its own: the tunnel's connection keeps the controller slot; no service, or an older
one that refuses the request: no line), read at start and after each check. Before «Обновить» runs
the installer of release V, `service_first(V)` sends `Take { version: V }` and follows the
service's `State` (answered at once; up to 120 s while it checks, 45 s while it restarts): the
service takes V's service from the signed feed itself and restarts into it (only when no session
runs or the session is this user's), so the installer's `request-install` finds it current and
Windows asks nothing. Any other outcome: the installer runs and asks as before. The service checks
only on such a `Take` (p-svc-fix: no schedule of its own; Tunnel mode's engines come with a
release), and the line says «актуальна» only when the service runs the release this app's own last
check found newest (`service::line`; never from the service's answer alone). The live server check (`svc_live`) reads the engine paths from
the same watch as `TunnelOps::probe_ctx` (`AppLiveEnv::exes`), so it follows an engine switch.
