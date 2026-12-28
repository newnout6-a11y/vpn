# vpnte-automation — API map for dependent crates

Scheduler, profile rotation, AutoPilot, adaptive bypass (with the reactions to the server checks'
verdicts), reversible Soft-mode tweaks and browser / location hardening. The only consumer is
`vpnte-app`: it implements the five host traits over the tunnel, profiles and probes, spawns the
four tasks and wires the lifecycle hooks below.

- **Generic, not `dyn`.** `Coordinator`, `RotationProfiles`, `AdaptiveHost`, `ReactionHost` and
  `AutoPilotEnv` return `impl Future + Send` (RPITIT, no `async-trait`): implement them on concrete
  app types and hold `Arc<AppCoordinator>` etc. Every future must be `Send` (the tasks run under
  `tokio::spawn`).
- **Four long-running tasks**, each `async fn run(&self, cancel: CancellationToken)`, one runner
  each: `Scheduler::run`, `Rotation::run`, `Adaptive::run`, `Reactions::run`. They own their
  state; the UI reads `watch` snapshots. AutoPilot is a one-shot `run(trigger)`.
- **Tweaks / hardening are blocking cores with async facades** (`apply` / `rollback` / `status`
  run on tokio's blocking pool; `*_blocking` variants for a thread that may block). One
  `tweaks::Journal` per process is shared by Soft mode, browsers and location.
- **No user text is formatted here.** Results and errors carry `Msg` (keys under `automation.`);
  notices go out through `Coordinator::notify(category, Notice)`; `tracing` lines are English and
  never contain profile ids, URLs, credentials or proxy values.
- **Documents** (`vpnte_core::store::Store<T>`, data dir root): `schedules.json` (`Schedules`),
  `rotation.json` (`RotationConfig`), `adaptive.json` (`AdaptiveDoc`, `HOLDS_SECRETS`: DPAPI-sealed
  HMAC key), `tweaks.json` (`TweakDoc`, opened by `Journal::open`), `hardening.json`
  (`HardeningDoc`, legacy marker). Each file has exactly one `Store` in the process.
- **Elevation.** Only browser policies need it (HKLM): unelevated, `Browsers::apply` and
  `Browsers::rollback` (with journalled values) return `Err(Permission,
  "automation.hardening.needsAdmin")` before writing anything; the app shows them as unavailable
  (NOADMIN §0: no helper service in this phase). Location privacy writes only the user's consent
  (NOADMIN §3) and needs no elevation; unelevated, `Location::rollback` does not try the HKLM
  policy records of the old version (kept for an elevated process, not reported as a failure) and
  `is_applied` ignores them; an unelevated legacy import does not adopt them at all (one notice
  `automation.hardening.legacy.locationPolicy` while one the old version set is still set, read
  from its manifest's `hklmKeyExisted` / `hklmBackup` like the elevated branch: a policy already
  there before it is nobody's leftover; unreadable backup → `locationLeftover`). Everything else (scheduler, rotation, AutoPilot, adaptive
  bypass incl. the Win32 network identity, Soft mode) runs as the signed-in user.

## Crate root
```rust
pub const LOCALES: &[(&str, &str)];   // (ru_json, en_json) per package, file-name order:
                                      // automation-adaptive, -hardening, -sched, -tweaks, noadmin-system,
                                      // w7-autopick
```
Register with the other crates' layers at start, after the UI's base layer:
`vpnte_base::i18n::init(&[ui_layers, .., vpnte_automation::LOCALES, ..].concat())`. Every key is
under `automation.` (`adaptive`, `autopilot`, `coordinator`, `hardening`, `rotation`, `scheduler`,
`tweaks`); a test pins `LOCALES` to the files in `locales/`.

## `coordinator` — the tunnel as automation sees it (the app implements it)
```rust
use vpnte_automation::coordinator::*;

pub struct RuntimeId(pub u64);                         // Copy + Ord + Hash; new on every engine (re)start
pub struct ProxyEndpoint { pub addr: HostPort, pub kind: ProxyKind, pub creds: Option<Creds> }
pub enum ConnectRequest {                              // capture (TUN / system proxy) x upstream (server / local proxy)
    Direct { profile_id: String },                     // TUN through a list server (elevated only)
    SoftDirect { profile_id: String },                 // system proxy through a list server (NOADMIN §2: the main no-admin mode)
    LocalProxyHard { endpoint: Option<ProxyEndpoint> },  // None: resolve like a manual connect
    Soft { endpoint: Option<ProxyEndpoint> },            // (settings override, else detection)
}
impl ConnectRequest { pub fn kind(&self) -> SessionKind; pub fn profile_id(&self) -> Option<&str>; }
pub enum SessionKind { Direct, SoftDirect, LocalProxyHard, Soft }
impl SessionKind { pub fn server(self) -> bool /* Direct | SoftDirect */; pub fn tun(self) -> bool /* Direct | LocalProxyHard */ }
pub struct SessionInfo { pub kind: SessionKind, pub owner: Owner, pub profile_id: Option<String>,
                         pub runtime_id: RuntimeId, pub mode: AdaptiveMode }
pub enum ConnectOutcome { Connected, AlreadyConnected }
pub enum OpError { Conflict, Cancelled, Timeout, ProfileUnavailable, NoLocalProxy, Failed(AppError) }
impl OpError { pub fn reason(&self) -> Msg; }          // automation.coordinator.* | errors.* | the inner msg
impl From<OpError> for AppError;                       // Conflict/ProfileUnavailable/NoLocalProxy → Conflict
pub enum SwitchError { NotStarted(OpError), Failed { reason: OpError, restored_previous: bool } }
pub enum StopCause { Requested(Owner), Fault, Shutdown }   // Requested(Owner::Manual) = the user
pub enum LifecycleEvent {
    Started { owner: Owner, runtime_id: RuntimeId, kind: SessionKind, profile_id: Option<String>, mode: AdaptiveMode },
    Stopped { owner: Owner, runtime_id: RuntimeId, cause: StopCause },
    Fault { runtime_id: RuntimeId, fault: OutboundFault },
    NetworkChanged,
}
pub enum NoticeCategory { ScheduleTriggered, ProfileRotation, ConnectionError }

pub trait Coordinator: Send + Sync + 'static {
    fn session(&self) -> Option<SessionInfo>;
    fn left_by(&self) -> Option<Owner>;                // no session: the owner whose session left something
                                                       // in the lane (a kept kill-switch block, a restore on
                                                       // its way); `disconnect` by it or a higher owner releases
    fn busy(&self) -> bool;                            // a lifecycle operation is in flight
    fn connect(&self, owner: Owner, req: ConnectRequest) -> impl Future<Output = Result<ConnectOutcome, OpError>> + Send;
    fn disconnect(&self, owner: Owner) -> impl Future<Output = Result<(), OpError>> + Send;
    fn switch_profile(&self, owner: Owner, profile_id: &str) -> impl Future<Output = Result<(), SwitchError>> + Send;
    fn adaptive_restart(&self, owner: Owner, mode: AdaptiveMode, sibling: Option<&str>)
        -> impl Future<Output = Result<RuntimeId, OpError>> + Send;
    fn events(&self) -> broadcast::Receiver<LifecycleEvent>;
    fn notify(&self, category: NoticeCategory, notice: Notice);  // in-app always; toast if the category is on
}
```
The contract automation relies on (implement it exactly):
- Admission by `Owner` order: a strictly higher owner pre-empts a running lower operation; an equal
  or lower one gets `Conflict`. Dropping a returned future cancels the request (finish or roll back
  natively; no half-started engine).
- `connect`: an equal session → `AlreadyConnected` and a higher caller takes the session over; a
  different session is switched only if `owner >= session.owner`. `disconnect` without a session →
  releases what `left_by` names when `owner` is at least that owner (full stop), else `Ok` without
  effects; with a higher-owned session → `Conflict`. A restore of the previous server (failed
  `switch_profile`) never undoes a stop that came while it waited for the lane.
- `switch_profile` (a session over the server list, either capture, kept): protected restart,
  egress + tunnel proof, selection committed only on success,
  owner kept; failure → previous profile restarted (`Failed { restored_previous: true }`); double
  failure → full stop with protection rolled back (`false`); refused or failed before the tunnel was
  touched → `NotStarted` (previous session intact).
- `adaptive_restart` (`Owner::AdaptiveRetry`): protected restart in `mode`, on `sibling` when given;
  returns the new runtime only after its fresh egress was proven and **after** emitting its
  `Started { runtime_id, mode }`.
- Restarts that continue a session (crash auto-restart, settings restart, adaptive restart, switch)
  keep `SessionInfo::owner`. `Started` fires for every engine (re)start (a switch emits only
  `Started`); `Stopped` means no session afterwards; `Stopped { cause: Fault }` = restarts exhausted.
- `Fault` events come from the engine log classifier; `NetworkChanged` from winnet's
  `watch_network` (physical network changed, debounced). The scheduler and adaptive bypass subscribe
  once each when their task starts; events sent before that are not replayed.
- `notify`: the app honours the user's `notifications.*` toggles per category; the in-app list
  always gets the notice.

## `schedule` — pure weekly-window algebra (jiff; the zone is always passed in)
```rust
pub struct HhMm(u16);                 // Copy + Ord + Hash; minutes since midnight; Display "HH:MM";
                                      // serde: string, read with the lenient rules
impl HhMm {
    pub const fn new(hour: u8, minute: u8) -> Option<Self>;
    pub const fn minutes(self) -> u16;  pub const fn hour(self) -> i8;  pub const fn minute(self) -> i8;
    pub fn parse_lenient(text: &str) -> Option<Self>;   // old parseInt rules: stored / imported values only
}
impl FromStr for HhMm { type Err = InvalidTime; }      // strict UI input ^([01]?\d|2[0-3]):([0-5]\d)$
pub struct InvalidTime;                                // thiserror
pub enum Capture { Tun, Proxy }                         // serde "tun" | "proxy" (NOADMIN §2)
pub enum Upstream { LocalProxy, Server }               // serde "local-proxy" | "server"
pub enum ScheduleMode { Hard, Soft, Direct }           // the old one-word mode (read only): split() -> (Capture, Upstream)
pub struct ScheduleEntry {                             // serde camelCase
    pub id: String, pub name: String, pub enabled: bool,
    pub days: Vec<u8>,                                 // weekday of the window START, 0 = Sunday … 6
    pub start_time: HhMm, pub end_time: HhMm,          // end < start: overnight; end == start: 24 h
    pub profile_id: String,                            // Upstream::Server only
    pub capture: Capture, pub upstream: Upstream,      // stored apart; a record with only `mode` reads 1:1
}
pub struct Window { pub start: Timestamp, pub stop: Timestamp, pub entry: usize }      // [start, stop)
pub struct Run { pub start: Timestamp, pub stop: Timestamp, pub first: usize, pub last: usize } // merged windows
impl Run { pub fn contains(&self, t: Timestamp) -> bool; }
pub enum NextEvent { Start { at: Timestamp, entry: usize }, Stop { at: Timestamp, entry: usize } }
impl NextEvent { pub fn at(&self) -> Timestamp; }
pub fn windows(e: &ScheduleEntry, idx: usize, tz: &TimeZone, now: Timestamp, days_ahead: i32) -> Vec<Window>;
pub fn is_active(e: &ScheduleEntry, tz: &TimeZone, t: Timestamp) -> bool;
pub fn active_entries(entries: &[ScheduleEntry], tz: &TimeZone, t: Timestamp) -> Vec<usize>;
pub fn active_run(entries: &[ScheduleEntry], tz: &TimeZone, now: Timestamp) -> Option<Run>;
pub fn next_event(entries: &[ScheduleEntry], tz: &TimeZone, now: Timestamp) -> Option<NextEvent>;
```
DST: a local time in a gap moves forward by the gap, a repeated time takes the earlier instant (the
old `Date` behaviour). Runs are merged over −8 … +8 days.

## `scheduler` — `schedules.json` and the reconcile task
```rust
use vpnte_automation::scheduler::*;

pub struct Schedules { pub schedules: Vec<ScheduleEntry>, pub suppressed_at: Option<UnixMs> } // Document v1
impl Schedules { pub fn from_legacy(legacy: &Value) -> (Schedules, Vec<Msg>); } // old scheduler.json;
                                                       // Msg = automation.scheduler.importSkipped {name},
                                                       // .importInvalidList, .importDisabledDay {name}
pub struct ScheduleDraft { pub name: String, pub enabled: bool, pub days: Vec<u8>, pub start_time: HhMm,
                           pub end_time: HhMm, pub profile_id: String, pub capture: Capture, pub upstream: Upstream }
impl From<ScheduleEntry> for ScheduleDraft;            // edit form prefill
pub enum Wake { Edited, Resume, TimeChanged }
pub enum BoundaryKind { Start, Stop }
pub struct Upcoming { pub kind: BoundaryKind, pub at: UnixMs, pub schedule_id: String }
pub struct SchedulerStatus {                           // Default + Clone + PartialEq (watch snapshot)
    pub ready: bool,                                   // first pass after start done
    pub run: Option<(UnixMs, UnixMs)>,                 // active merged run
    pub suppressed: bool,                              // the user stopped / took over this run by hand
    pub connecting: bool, pub retry_at: Option<UnixMs>, pub next: Option<Upcoming>,
}
pub struct Scheduler<C: Coordinator>;
impl<C: Coordinator> Scheduler<C> {
    pub fn new(store: Arc<Store<Schedules>>, coord: Arc<C>) -> Self;
    pub fn list(&self) -> Vec<ScheduleEntry>;
    pub fn create(&self, draft: ScheduleDraft) -> AppResult<ScheduleEntry>;            // Validation errors
    pub fn update(&self, id: &str, draft: ScheduleDraft) -> AppResult<ScheduleEntry>;  // unknown id: Validation notFound
    pub fn delete(&self, id: &str) -> AppResult<()>;                                   // unknown id: no-op
    pub fn next_event(&self) -> Option<Upcoming>;                                      // system zone, now
    pub fn status(&self) -> watch::Receiver<SchedulerStatus>;
    pub fn wake(&self, reason: Wake);
    pub async fn run(&self, cancel: CancellationToken);                                // the task
}
```
Behaviour the app and UI see:
- Connects as `Owner::Schedule`: (Tun, Server) → `Direct`, (Proxy, Server) → `SoftDirect`, (Tun,
  LocalProxy) → `LocalProxyHard { endpoint: None }`, (Proxy, LocalProxy) → `Soft { endpoint: None }`
  (a local-proxy schedule never uses the profile id). A run whose session is
  held by `Manual` / `Recovery` is left alone; a manual start / stop inside a run suppresses it (also
  across restarts) until it ends. Only its own session is stopped at the run's end; with no session,
  what a schedule-held session left in the lane (`Coordinator::left_by() == Schedule`: a kept
  kill-switch block, a restore on its way) is released then, so nothing of the run outlives it.
- Failed connects retry after 60 / 120 / 300 / 600 / 600 … s (`retry_at`); `Conflict` retries quietly.
  Failed stops retry on the same cadence while the scheduler still owns the session or its
  remaining stop, outside all runs. The first non-busy stop failure reports `.stopFailed` {name}.
- Legacy import keeps previously inert equal-time windows disabled, with a warning; enabling
  one explicitly creates the usual 24 h window. Missing / duplicate IDs are repaired stably,
  preserving every original first ID and subsequent edits. A malformed list reports a warning.
- Notices: `ScheduleTriggered` Info, title `automation.scheduler.title`, body `.started` / `.stopped`
  {name}; `ConnectionError` Warn on the first failure of a run, title `.connectFailed` /
  `.profileUnavailable` {name}, body = the coordinator's reason.
- Edits through the API wake the task itself; call `wake(Edited)` after an import rewrote the
  file, `wake(Resume)` on winnet `PowerEvent::Resumed` / `SessionUnlocked`, `wake(TimeChanged)` on a
  clock change if the app learns of one (the 60 s re-check covers it otherwise; a zone change
  applies within ≤ 5 min, jiff's system-zone cache).
- `create` / `update` errors (`Validation`): `automation.scheduler.invalidName` (empty or > 200
  chars), `.invalidDays` (a day > 6), `.profileRequired` (server upstream without profile), `.notFound`.
  Empty `days` is allowed (never active); days are stored sorted without duplicates.

## `rotation` — `rotation.json`, candidate pick, timer, "rotate now"
```rust
use vpnte_automation::rotation::*;

pub const INTERVAL_MINUTES: (u32, u32) = (5, 1440);
pub fn clamp_interval(minutes: f64) -> u32;            // rounded into the range; NaN / ∞ → 5
pub enum RotationOrder { Sequential, Random }          // serde lowercase, default Sequential
pub struct RotationConfig {                            // Document "rotation.json" v1, serde camelCase
    pub enabled: bool, pub interval_minutes: u32,      // default 30
    pub order: RotationOrder, pub profile_ids: Vec<String>,   // deduplicated, in order
    pub current_index: usize,                          // advances only on success
    pub next_rotation_at: Option<UnixMs>,              // a future value survives restarts
}
impl RotationConfig { pub fn from_legacy(legacy: &Value) -> RotationConfig; }  // old profile-rotation.json
pub struct RotationPatch { pub enabled: Option<bool>, pub interval_minutes: Option<f64>,
                           pub order: Option<RotationOrder>, pub profile_ids: Option<Vec<String>> }
pub fn candidate_order(len: usize, current: usize, order: RotationOrder, rng: &mut fastrand::Rng) -> Vec<usize>;
pub enum ProfileStatus { Unknown, Online, Offline }
pub struct ProfileFacts { pub id: String, pub name: String, pub enabled: bool, pub archived: bool,
                          pub has_outbound: bool, pub status: ProfileStatus, pub checked_at: Option<UnixMs>,
                          pub udp: bool /* Hysteria2 / TUIC / WireGuard / QUIC transport */ }
pub trait RotationProfiles: Send + Sync + 'static {   // the app: profile store + offline ping
    fn facts(&self, id: &str) -> Option<ProfileFacts>;
    fn all(&self) -> Vec<ProfileFacts>;                // store order (seeds an empty list)
    fn reachable(&self, id: &str) -> impl Future<Output = bool> + Send;   // offline ICMP / TCP ping
    fn select(&self, id: &str) -> AppResult<()>;      // selection without a session; refuse unusable
}
pub enum RotationTrigger { Timer, User }
pub enum RotationOutcome {                             // Clone + PartialEq
    Rotated { profile_id: String }, NothingToRotate, NotDirect, NoProfiles, NoneAvailable,
    NotStarted { reason: Msg }, Aborted { reason: Msg },
    Failed { profile_id: String, reason: Msg, restored_previous: bool },
}
impl RotationOutcome { pub fn message(&self) -> Option<Msg>; }  // UI text after "rotate now"; None = a notice said it
pub struct Rotation<C: Coordinator, P: RotationProfiles>;
impl<C: Coordinator, P: RotationProfiles> Rotation<C, P> {
    pub fn new(store: Arc<Store<RotationConfig>>, coord: Arc<C>, profiles: Arc<P>) -> Self;
    pub fn with_verdicts(self, verdicts: Arc<Verdicts>) -> Self;   // Reactions::verdicts(), see adaptive::reaction
    pub fn config(&self) -> RotationConfig;
    pub fn subscribe(&self) -> watch::Receiver<u64>;  // store generation: re-read config() (countdown, index)
    pub fn while_idle<T>(&self, commit: impl FnOnce() -> AppResult<T>) -> AppResult<T>; // reserve a short local transfer; no calls back into rotation
    pub fn set_config(&self, patch: RotationPatch) -> AppResult<RotationConfig>;  // store write errors only
    pub async fn rotate(&self, trigger: RotationTrigger) -> RotationOutcome;     // single flight
    pub async fn run(&self, cancel: CancellationToken); // the timer task
}
```
- A live rotation moves a session **over the server list** (`Direct` or `SoftDirect`: either capture)
  through `Coordinator::switch_profile(Owner::Rotation, ..)`
  under a 120 s deadline; local-proxy sessions are never converted (`NotDirect`). Without a
  session "rotate now" only calls `RotationProfiles::select` (after an offline `reachable` probe;
  an "online" status younger than 2 min skips the probe).
- A real config change restarts the countdown and cancels a rotation in flight; an unchanged patch is
  a no-op; enabling with an empty list seeds it with every usable profile. Reorders and duplicate
  removal keep the cursor on the same profile when present. A disabled timer cannot rotate, and
  an idle selection is discarded if a session takes over during an offline check.
- Notices: success `ProfileRotation` Info, title `automation.rotation.title`, body `.switched`
  {name}; failures `ConnectionError`: `.failedRestored` (Warn), `.failedUnprotected` (Error),
  `.failedNotStarted` (Warn). "Busy" (`NotStarted { reason: .busy }`) is quiet.
- With `with_verdicts`: a profile a check ruled out on this network (`Verdicts::avoided`) is not
  eligible; while UDP is cut (`Verdicts::udp_blocked`) the candidates with `udp: true` come after
  the TCP-based ones (order otherwise kept).

## `transfer` — inert v2 schedule and rotation sections

```rust
use vpnte_automation::transfer;
pub fn export(schedules: &Schedules, rotation: &RotationConfig, with_secrets: bool,
              valid_profiles: &[String]) -> (Value, Value);
pub fn schedules(before: &Schedules, entries: &[Value], merge: bool,
                 valid_profiles: &[String]) -> AppResult<(Schedules, u32)>;
pub fn rotation(before: &RotationConfig, entry: &Value, valid_profiles: &[String],
                merge: bool) -> AppResult<(RotationConfig, u32)>;
```

- Pure preparation only. The app validates the bounded v2 envelope, selects sections, checks
  consent and profile references, and commits against the original stores. The count reports
  skipped rows, unusable references or a protected active rotation; it is not an activation flag.
- Supply IDs of the actual non-redacted profiles **included** in a full export. A redacted file
  is an inventory with ordinal IDs, not names, profile references or weekly routines. Imports
  use available profile IDs **after** the profile plan. A local-proxy schedule needs none.
- New entries are always off, including on export (Electron can restart the scheduler on import).
  The legacy modes are `hard`, `soft`, `direct`; explicit `capture` and `upstream` preserve Rust's
  fourth combination. Proxy capture through a server is projected to a disabled `soft` row for
  old readers, never silently converted to an active TUN schedule. The timer and manual-stop
  receipt do not travel. No imported hook, path or startup command is executed or retained.
- Merge preserves the original manual-stop receipt and active rows, updates idle rows by ID,
  and does not retarget running rotation. Malformed replacement data is rejected rather than
  interpreted as an empty list. An explicit empty schedule array is a real Replace.
- A `partial:true` rotation omitted inaccessible references. It cannot replace an existing list.
  `redacted:true` placeholders never become entries. Runtime activation needs a separate user action.

## `adaptive` — adaptive bypass (verify every tunnel start, escalate, learn)
```rust
use vpnte_automation::adaptive::*;

pub const MAX_SIBLINGS: usize = 2;
pub struct ProfileView {                               // never logged: the outbound holds credentials
    pub id: String,
    pub outbound: Value,                               // emit_singbox with EmitPolicy::default(); chain = array
    pub client_device: Option<ClientDevice>, pub client_fingerprint: Option<String>, pub engine: Engine,
    pub tls_compat_applies: bool,                     // Debug of the whole view is redacted
}
pub struct Sibling { pub profile: ProfileView, pub latency_ms: Option<u32> }
pub struct Capabilities { pub tls: bool, pub mtu: bool, pub external: bool, pub reason: Option<Msg> }
impl Capabilities { pub fn allows(&self, mode: AdaptiveMode) -> bool; }
pub fn capabilities(kind: SessionKind, profile: Option<&ProfileView>) -> Capabilities;
pub fn next_mode(mode: AdaptiveMode, caps: &Capabilities) -> Option<AdaptiveMode>; // Baseline → Tls → Mtu
pub fn family(outbound: &Value) -> String;             // "type/reality-flag/transport"
pub fn order_siblings(active: &ProfileView, candidates: Vec<Sibling>) -> Vec<Sibling>; // other family first
pub enum Phase { Idle, Connecting, Verifying, Adapting, Connected, Failed }   // serde kebab-case
pub struct AdaptiveStatus { pub phase: Phase, pub mode: AdaptiveMode, pub external: bool, pub attempts: u8,
                            pub message: Msg, pub reason: Option<Msg>, pub updated_at: UnixMs } // watch snapshot
impl AdaptiveStatus { pub fn idle(now: UnixMs) -> Self; }
pub trait AdaptiveHost: Send + Sync + 'static {        // the app
    fn profile(&self, id: &str) -> Option<ProfileView>;
    fn siblings(&self, id: &str) -> Vec<Sibling>;      // usable same-group profiles, store order, `id` excluded
    fn probe(&self, cancel: CancellationToken) -> impl Future<Output = Option<Duration>> + Send;
        // one tunnel HTTPS probe through the OS stack (probes crate, cache skipped, 1 retry); prompt on cancel
    fn select(&self, id: &str) -> AppResult<()>;      // commit a verified sibling as the selection
    fn abandon(&self) -> impl Future<Output = ()> + Send;
        // stop the engine, keep the kill switch (tunnel stop with preserve_protection), Stopped { cause: Fault }
    fn network_identity(&self) -> impl Future<Output = Option<NetworkSnapshot>> + Send; // default identity::read()
}
pub struct Adaptive<C: Coordinator, H: AdaptiveHost>;
impl<C: Coordinator, H: AdaptiveHost> Adaptive<C, H> {
    pub fn new(coord: Arc<C>, host: Arc<H>, settings: Arc<Store<Settings>>, store: Arc<Store<AdaptiveDoc>>) -> Self;
    pub fn with_verdicts(self, verdicts: Arc<Verdicts>) -> Self; // sibling fallback skips ruled-out servers, TCP first while UDP is cut
    pub fn status(&self) -> watch::Receiver<AdaptiveStatus>;
    pub async fn begin(&self, kind: SessionKind, profile: Option<ProfileView>) -> Begun; // start in Begun::mode
    pub fn start_failed(&self, ticket: u64, reason: Option<Msg>);  // ends only that preparation: Some = start
    // error shown, None = cancelled → Idle, unless another prepared start is still in flight
pub struct Begun { pub mode: AdaptiveMode, pub ticket: u64 }  // overlapping starts keep their own context
    pub fn restart_mode(&self, running: AdaptiveMode) -> AdaptiveMode;  // settings / crash restarts
    pub fn retry(&self) -> bool;                       // UI "retry": re-verify with a fresh budget; false = no tunnel
    pub fn reset_learning(&self) -> AppResult<()>;     // «Сбросить запомненные настройки сети»
    pub async fn run(&self, cancel: CancellationToken);  // the task
}
// adaptive::learning — `adaptive.json`
pub const TTL_MS: i64; pub const MAX_RECORDS: usize;  // 30 days, 24 records
pub struct LearnedRecord { pub mode: AdaptiveMode, pub learned_at: UnixMs, pub last_used_at: UnixMs,
                           pub expires_at: UnixMs }   // serde camelCase
pub struct AdaptiveDoc { pub secret: Option<Secret>, pub learning: BTreeMap<String, LearnedRecord> }
    // Document "adaptive.json" v1, HOLDS_SECRETS; keys "v3:<HMAC(network)>:<HMAC(profile)>"
pub fn compact(learning: &mut BTreeMap<String, LearnedRecord>, now: UnixMs);
pub struct Learning;                                   // used by Adaptive; public for tools / tests
impl Learning { pub fn open(store: Arc<Store<AdaptiveDoc>>) -> Self; pub fn enabled(&self) -> bool;
    pub fn key(&self, network: &NetworkSnapshot, profile: &ProfileView) -> Option<String>;
    pub fn lookup(&self, key: &str, usable: impl Fn(AdaptiveMode) -> bool, now: UnixMs) -> Option<AdaptiveMode>;
    pub fn learn(&self, key: &str, mode: AdaptiveMode, now: UnixMs); pub fn forget(&self, key: &str);
    pub fn clear(&self) -> AppResult<()>; }
// adaptive::identity — the physical network, without names or addresses in clear
pub struct NetworkSnapshot;                            // Debug "NetworkSnapshot(..)"
impl NetworkSnapshot { pub fn from_rows(rows: Vec<IdentityRow>) -> Option<Self>; }
/// Debug "IdentityRow(..)", like the snapshot above.
pub struct IdentityRow { pub guid: String, pub mac: String, pub prefixes: Vec<String>, pub gateways: Vec<String> }
pub fn rows(adapters: &[Adapter], gateway_mac: impl Fn(u64, IpAddr) -> Option<String>) -> Vec<IdentityRow>;
pub async fn read() -> Option<NetworkSnapshot>;       // Win32 on the blocking pool, ≤ 3 s, unelevated
```
- Settings read: `adaptive_bypass` (off → `Baseline`, no learning, no escalation),
  `adaptive_bypass_server_fallback` (siblings), `stealth_mode` (seeds the first mode, only one the
  start can run: a proxy capture never gets the TUN-only MTU mode).
- Per tunnel start (sessions over a server, either capture, and local-proxy Hard; a local proxy
  behind the system proxy is never verified): 20 s settle, then 2 of 3
  probes; on failure TLS compatibility (TLS without REALITY whose tricks are not fixed, either engine)
  → MTU 1280 (TUN over a UDP relay or an unknown server: TCP keys never change with the TUN MTU, RU study
  T11; ≤ 2 mode restarts) → up to 2 siblings; what
  worked is learned per (network, profile) for 30 days. A terminal failure is status `Failed` plus
  one `ConnectionError` Warn notice; the tunnel stays up unless a provisional sibling failed (then
  `abandon`). A `Started` the task did not ask for (user, switch, crash restart) supersedes the run.
- The learning key is DPAPI-sealed; when DPAPI, the store or the RNG fails, learning is off for the
  run and the connect still proceeds.

## `adaptive::reaction` — reactions to the server checks' verdicts (RU networks, Nov 2026)
```rust
use vpnte_automation::adaptive::reaction::*;

pub const ALLOWED_FINGERPRINTS: [&str; 3];            // chrome, firefox, safari (Xray ≥ 26.9.8 REALITY)
pub enum CheckVerdict { Healthy, Frozen, Stalled, HandshakeFailed, KeyRejected, IpBanned, UdpBlocked,
    Offline, Deferred, NotVerified }                    // = vpnte_probes::discipline::Verdict (kebab-case serde)
pub enum CheckReaction { None, SwitchServer, TryAnotherFingerprint, PreferTcpTransport, RetryLater }
                                                       // = vpnte_probes::discipline::Reaction
pub struct Report { pub profile_id: String, pub verdict: CheckVerdict, pub reaction: CheckReaction }
pub enum Transport { Tcp, Ws, Grpc, Http, HttpUpgrade, Xhttp, Udp /* Hysteria2, TUIC, WireGuard, QUIC */ }
impl Transport { pub fn udp(self) -> bool; }
pub struct ServerFacts { pub id: String, pub name: String, pub host: String /* as stored, lower case */,
    pub transport: Transport, pub reality: bool, pub fingerprint: Option<String> /* effective, override incl. */,
    pub verdict: Option<CheckVerdict> /* stored, Servers::verdicts() */, pub latency_ms: Option<u32> }
pub trait ReactionHost: Send + Sync + 'static {       // the app (RPITIT)
    fn server(&self, id: &str) -> Option<ServerFacts>;
    fn servers(&self) -> Vec<ServerFacts>;             // usable profiles (enabled, not archived, connectable), store order
    fn handshake_slot(&self, id: &str, max_wait: Duration, cancel: CancellationToken)
        -> impl Future<Output = bool> + Send;          // discipline::budget().acquire(&Endpoint::of(&p), max_wait, &cancel).is_ok()
    fn override_fingerprint(&self, id: &str, fingerprint: Option<&'static str>);
        // uTLS fingerprint for this profile's engine starts in this app run; never stored; None clears
}
pub struct Verdicts;                                   // the network session's memory (reset on NetworkChanged)
impl Verdicts { pub fn new() -> Self; pub fn udp_blocked(&self) -> bool; pub fn avoided(&self, id: &str) -> bool;
    pub fn network_udp(&self, blocked: bool);          // a check of the network itself: sets / lifts udp_blocked
    pub fn whitelist(&self) -> bool;                   // p-net-aware: the network check found a mobile whitelist
    pub fn network_whitelist(&self, on: bool); }       // the network check decided: sets / lifts it (no switch)
pub struct Reactions<C: Coordinator, H: ReactionHost>;
impl<C: Coordinator, H: ReactionHost> Reactions<C, H> {
    pub fn new(coord: Arc<C>, host: Arc<H>, settings: Arc<Store<Settings>>) -> Self;
    pub fn verdicts(&self) -> Arc<Verdicts>;           // hand to Rotation / Adaptive ::with_verdicts
    pub fn report(&self, report: Report);              // after every finished check; never blocks (inbox 32)
    pub async fn deliver(&self, report: Report) -> bool;  // waits for room (a feed replaying a burst); false: task gone
    pub async fn run(&self, cancel: CancellationToken); // the task (one runner)
}
```
- Every report teaches the network memory (until `LifecycleEvent::NetworkChanged`; a lagged event
  stream counts as one): ip-banned rules out every profile on that host, frozen every profile with
  the same transport towards the same site (IPv4 /24, IPv6 /48, else the host name), offline /
  key-rejected / handshake-failed (not a hang) the profile; udp-blocked sets `udp_blocked` (the
  app's network check, which measures the network and no server, sets or lifts it directly through
  `Verdicts::network_udp`, and the whitelist mark through `Verdicts::network_whitelist`: no
  report, so no session switch);
  healthy lifts the profile and a ban of its host. Stalled, deferred, not-verified and a
  handshake hang (`retry-later`) change nothing.
- Only a report about the profile of the running session **over the server list** (`Direct` or
  `SoftDirect`) restarts anything: ip-banned /
  offline / key-rejected → switch (never to the banned host); frozen → switch, XHTTP first, then
  another site, never the same transport on the same site; handshake-failed + try-another-
  fingerprint on REALITY → once the next of `ALLOWED_FINGERPRINTS` (none counts as chrome)
  through `override_fingerprint` + `Coordinator::adaptive_restart(AdaptiveRetry, mode, None)`;
  it fails → the override is removed and the server given up (switch); without REALITY → switch;
  udp-blocked on a UDP profile → switch to a TCP-based one. Candidates: at most 2, ranked TCP
  first while UDP is cut, then stored verdict healthy < none < bad, then latency, then store order.
- Switches are `Coordinator::switch_profile(Owner::AdaptiveRetry, ..)` (lowest owner: a refusal
  or cancellation is quiet and not a failure). Before each dial the host reserves a budget slot:
  a candidate waits ≤ 10 s (deferred → next one; all deferred → quiet, the next check may react),
  the fingerprint retry ≤ 65 s (still deferred → the server is given up).
- Never a loop: per server and network session one fingerprint retry and one switch reaction;
  a failed switch target is ruled out; at most 4 reaction restarts per network session, then one
  `automation.adaptive.reaction.paused.*` notice. Settings: switching needs `adaptive_bypass &&
  adaptive_bypass_server_fallback`, the fingerprint retry `adaptive_bypass`; off → one notice
  (body `.action.autoOff`) and nothing restarted.
- Notices (`ConnectionError`; Warn, Error when a failed switch stopped the session): title
  `automation.adaptive.reaction.cause.{ipBanned,frozen,offline,keyRejected,handshakeFailed,
  udpBlocked}` {name} (the ip-banned title says a port or transport change will not help), body
  `.action.{switched,switchedTcp}` {name}, `.action.fingerprint` {fingerprint},
  `.action.noAlternative`, `.action.autoOff`, or the coordinator's reason.

## `autopilot` — the launch-time planner (local-proxy Hard)
```rust
use vpnte_automation::autopilot::*;

pub enum AutoPilotTrigger { AppLaunch, UserRequest }  // UserRequest ignores the `autopilot` switch
pub enum AutoPilotMode { Off, External, Hard, Soft }   // serde lowercase
pub enum StepStatus { Ok, Warn, Fail, Info }           // serde lowercase
pub struct AutoPilotStep { pub label: Msg, pub before: Msg, pub after: Msg, pub status: StepStatus }
pub struct AutoPilotResult { pub ran_at: UnixMs, pub summary: StepStatus, pub mode: AutoPilotMode,
    pub title: Msg, pub message: Msg, pub changed: bool /* a tunnel was started */, pub steps: Vec<AutoPilotStep> }
pub struct Listener { pub host: String, pub port: u16, pub process: String }
pub trait AutoPilotEnv: Send + Sync + 'static {        // the app
    fn listeners(&self) -> Vec<Listener>;              // the monitoring listener table (loopback / wildcard)
    fn detect(&self) -> impl Future<Output = Option<ProxyEndpoint>> + Send;   // the probes local-proxy detection
    fn foreign_tunnels(&self) -> impl Future<Output = AppResult<Vec<String>>> + Send; // default: winnet foreign_tun
}
pub fn normalize_host(host: &str) -> &str;             // "::" | "::1" | "0.0.0.0" | "" → "127.0.0.1"
pub fn score(port: u16, process: &str) -> i32;         // well-known port +10, proxy-core name +5
pub fn rank_listeners(listeners: &[Listener]) -> Vec<(HostPort, &Listener)>;  // best first, deduplicated
pub struct Timing { pub tcp: Duration, pub handshake: Duration }   // Default 1200 / 3000 ms
pub struct AutoPilot<C: Coordinator, E: AutoPilotEnv>;
impl<C: Coordinator, E: AutoPilotEnv> AutoPilot<C, E> {
    pub fn new(coord: Arc<C>, env: Arc<E>, settings: Arc<Store<Settings>>,
               schedule: Option<watch::Receiver<SchedulerStatus>>) -> Self;
    pub fn with_timing(coord: Arc<C>, env: Arc<E>, settings: Arc<Store<Settings>>,
               schedule: Option<watch::Receiver<SchedulerStatus>>, timing: Timing) -> Self;
    pub async fn run(&self, trigger: AutoPilotTrigger) -> Option<AutoPilotResult>;  // None = skipped silently
}
```
- Runs only when `routing_mode == Hard && connection_mode == LocalProxy` (and, for `AppLaunch`, the
  `autopilot` switch is on and the first setup is finished: `first_run_complete`, lab F-7); an
  `AppLaunch` run waits for the scheduler's `ready` and is skipped while a schedule run is active
  or connecting. It never stops a session, never writes settings. No working local proxy is an
  `Info` result (`noProxy`): the app logs it and shows no notice (p-live2).
- Decision order: a second concurrent run → "busy"; an existing session or a busy coordinator →
  "already active"; adapter list unreadable → Warn, no start; a foreign tunnel → `External`
  (observe only); endpoint = `proxy_override` (with `proxy_type`) → `detect()` → ranked
  listeners, each verified by a SOCKS5 / HTTP CONNECT handshake (complete bounded header); then
  `connect(Owner::Autopilot, LocalProxyHard { endpoint: Some(..) })`.
- At app launch only, listener fallback ignores zero-score entries; explicit configuration,
  client detection and manual requests keep their precedence. A pending restore or held stop is
  left alone. During discovery, a changed launch setting, lifecycle event or active schedule
  invalidates that plan; a foreign tunnel check is repeated before admission.
- The app shows `title` / `message` once (toast + log) and logs each step as
  `AutoPilot: <label> → <after>`; every text is an `automation.autopilot.*` key.

## `tweaks` — the shared journal and Soft mode (per-user, no elevation)
```rust
use vpnte_automation::tweaks::{self, *};   // root re-exports: Backend, Feature, Journal, Record,
    // RollbackReport, Target, TweakError, TweakState, Val, DevTargets, ProxyOwner, Soft, SoftReport,
    // SoftStatus, SoftSystem, SystemProxy, WinInet, Writer

// journal — one per process, shared by Soft, browsers and location; blocking, serialised by a mutex
pub enum Feature { SoftEnv, SoftProxy, DevGit, DevGradle, DevStudio, BrowserWebRtc, LocationPrivacy } // serde kebab-case
pub fn tool_name(feature: Feature) -> &'static str;   // "System proxy", "Git", "Gradle", "Android Studio", …
pub enum EnvVar { HttpProxy, HttpsProxy, AllProxy, NoProxy }   // ALL; name() -> "HTTP_PROXY" …
pub enum GitKey { HttpProxy, HttpsProxy }                       // ALL; name() -> "http.proxy" …
pub enum BlockKind { Gradle, VmOptions }                        // file_name()
pub enum StudioOption { UseHttpProxy, ProxyHost, ProxyPort, ProxyTypeIsSocks } // ALL; name()
pub enum RegHive { Hkcu, Hklm }
pub enum Target {                                      // serde tag "t"
    Env { var: EnvVar }, Git { key: GitKey }, Block { kind: BlockKind, path: PathBuf },
    StudioOpt { path: PathBuf, option: StudioOption }, Lines { path: PathBuf, lines: Vec<String> },
    Reg { hive: RegHive, key: String, name: String },
    SystemProxy,                                       // the whole WinINet setting as one value
}
impl Target { pub fn label(&self) -> String; }         // log-safe: file name only, never a value
pub enum Val { Absent, Sz(String), ExpandSz(String), Dword(u32), Text(String) }  // serde tag "t", content "v"
    // Text: file / Git text, or the system proxy as canonical JSON (sysproxy::encode)
pub struct Record { pub feature: Feature, pub target: Target, pub baseline: Val, pub applied: Val,
                    pub previous_owned: Option<Val>, pub created: bool }
pub type RegAdmit = fn(RegHive, &str, &str, &Val) -> bool;      // load-time allow-list for Reg records
pub fn no_registry(_: RegHive, _: &str, _: &str, _: &Val) -> bool;  // admits none
pub struct TweakDoc { pub records: Vec<Record>, pub legacy_imported: bool,   // Document "tweaks.json" v1
                      pub legacy_pending: Vec<LegacyKey>,  // optional, default []; names only
                      pub writer: Option<Writer> }   // ks-b: the process that last changed the obligations
pub struct Writer { pub pid: u32, pub started: u64 }  // a process across PID reuse (start FILETIME); serde camelCase
impl Writer { pub fn current() -> Self; pub fn of_process(pid: u32, handle: HANDLE) -> windows::core::Result<Self>;
    pub fn is_running(self) -> bool; }   // 14c: same PID + start time, not exited; unopenable = gone
pub const LOCK_FILE: &str = "tweaks.lock";            // ks-b: the cross-process lock next to tweaks.json
pub trait Backend: Send + Sync {
    fn read(&self, target: &Target) -> io::Result<Val>;              // Err = cannot tell
    fn write(&self, target: &Target, value: &Val) -> io::Result<bool>;  // Absent removes; true = created container
    fn prune(&self, target: &Target) -> io::Result<()>;              // remove a container we created, if empty
    fn changed(&self, _targets: &[Target]) {}                        // once per batch (env broadcast)
}
pub enum TweakError { Unreadable(String, io::Error), Write(String, io::Error), NotVerified(String),
                      Journal(AppError), NotDetected(Feature), OtherUser }   // thiserror
impl TweakError { pub fn describe(&self) -> (ErrorKind, Msg); }     // automation.tweaks.* {target | tool}
impl From<TweakError> for AppError;
pub enum TweakState { Off, On, Drifted, Unknown }      // serde kebab-case; Unknown = not checked
pub struct RollbackReport { pub restored: Vec<Target>, pub kept_user_value: Vec<Target>, pub failed: Vec<Target> }
impl RollbackReport { pub fn is_complete(&self) -> bool; pub fn merge(&mut self, other: RollbackReport);
    pub fn failure_msg(&self) -> Option<Msg>; pub fn kept_msg(&self) -> Option<Msg>; }
pub struct Journal;
impl Journal {
    pub fn open(root: &Path, admit_reg: RegAdmit) -> Self;   // pass hardening::admit (see below)
    pub fn notice(&self) -> Option<Msg>;               // journalCorrupt (moved aside) / store read-only
    pub fn records(&self, feature: Feature) -> Vec<Record>;  pub fn is_applied(&self, feature: Feature) -> bool;
    pub fn apply(&self, backend: &dyn Backend, plan: &[(Feature, Target, Val)]) -> Result<(), TweakError>;
    pub fn rollback(&self, backend: &dyn Backend, features: &[Feature]) -> RollbackReport;
    pub fn status(&self, backend: &dyn Backend, feature: Feature) -> TweakState;
    pub fn legacy_pending(&self) -> Vec<LegacyKey>;  // LegacyKey::Env(EnvVar) or ::Git(GitKey)
    pub fn legacy_imported(&self) -> bool;  pub fn adopt_legacy(&self, records: Vec<Record>) -> AppResult<usize>;
    pub fn rollback_left(&self, backend: &dyn Backend, features: &[Feature], left: impl FnOnce(Writer) -> bool,
        after: impl FnOnce(&RollbackReport)) -> Option<RollbackReport>;
        // ks-b / 14c: only while `left` accepts the last writer (none recorded = never); `after` runs
        // under the same lock; None = not accepted, another process handles it
}

// soft — the Soft session: system proxy + env variables + the opted-in dev targets, together
pub const SOFT_FEATURES: [Feature; 5];                 // SoftProxy, SoftEnv, DevGit, DevGradle, DevStudio
pub struct SoftSystem { pub proxy: Arc<dyn SystemProxy>, pub env: UserEnv, pub git: Option<GitCli>,
    pub gradle_home: Option<PathBuf>, pub studio_root: Option<PathBuf>, pub broadcast: bool,
    pub check_user: bool }                             // impl Backend
impl SoftSystem { pub fn current_user() -> Self; }    // WinInet, HKCU\Environment, Git, GRADLE_USER_HOME|~\.gradle, %APPDATA%\Google
pub struct DevTargets { pub git: bool, pub gradle: bool, pub android_studio: bool }
    // serde camelCase + default: {"git","gradle","androidStudio"}; all off by default
pub struct SoftReport { pub applied: Vec<Feature> /* SoftProxy, SoftEnv, dev… */, pub not_detected: Vec<Feature>,
    pub dropped: RollbackReport }
pub enum ProxyOwner { Ours, User, Unreadable }          // serde kebab-case
pub struct SoftStatus { pub system_proxy: ProxyOwner, pub env: TweakState, pub git: TweakState,
                        pub gradle: TweakState, pub android_studio: TweakState }   // serde camelCase
#[derive(Clone)] pub struct Soft;
impl Soft {
    pub fn new(journal: Arc<Journal>, sys: SoftSystem) -> Self;
    pub async fn apply(&self, addr: HostPort, kind: ProxyKind, dev: DevTargets) -> AppResult<SoftReport>;
    pub async fn rollback(&self) -> AppResult<RollbackReport>;   // Err only if the blocking task panicked
    pub async fn status(&self) -> AppResult<SoftStatus>;
    pub fn is_applied(&self) -> bool;
    pub async fn proxy_owner(&self) -> AppResult<ProxyOwner>;   // ks-b: the system proxy alone (no Git / file reads)
    pub async fn reclaim_proxy(&self) -> AppResult<bool>;       // ks-b «Вернуть»: journalled value again; false = none
    pub fn rollback_left_by(&self, writer: Writer, after: impl FnOnce(&RollbackReport))
        -> Option<RollbackReport>;                     // ks-b: the crash watcher (blocking)
    pub fn rollback_orphaned(&self) -> Option<RollbackReport>;  // 14c: None = no confirmed exit (live or unknown writer)
    // blocking twins: apply_blocking(&HostPort, ProxyKind, DevTargets), rollback_blocking() -> RollbackReport,
    // status_blocking() -> SoftStatus, proxy_owner_blocking() -> ProxyOwner, reclaim_proxy_blocking() -> AppResult<bool>
}
pub fn feature_name(feature: Feature) -> Msg;  pub fn feature_warning(feature: Feature) -> Msg;  // opt-in list

// sysproxy — the system-proxy tweak (blocking trait; production = WinInet over vpnte_winnet::sysproxy)
pub trait SystemProxy: Send + Sync + Debug { fn read(&self) -> io::Result<ProxyConfig>;
    fn write(&self, config: &ProxyConfig) -> io::Result<()>; }
pub struct WinInet;                                    // impl SystemProxy (the real per-user setting)
pub const BYPASS: &str = "localhost;127.0.0.1;[::1];<local>";  // no address glob (fix-lists, pbypass-b4)
pub const MAX_OVERRIDE: usize = 2064;                  // Windows' exception list limit; the value is cut there
pub struct Bypass { pub proxy_override: Vec<String>, pub no_proxy: Vec<String> }  // «Не через прокси» items
pub fn set_bypass(list: Bypass);                       // the entries of the next apply; a change wakes changes()
pub fn changes() -> watch::Receiver<u64>;              // fix-lists: a running session follows the list
pub fn taken() -> Bypass;                              // the entries the current session took
pub fn next() -> Bypass;                               // the entries of the next apply
pub fn applied(addr: &HostPort) -> ProxyConfig;        // addr for every protocol, BYPASS + taken(), PAC / auto-detect off
pub fn applied_with(addr: &HostPort, list: &Bypass) -> ProxyConfig;
pub fn plan(addr: &HostPort) -> Vec<(Feature, Target, Val)>;  // takes the next list as the session's
pub fn encode(&ProxyConfig) -> Val;
pub fn decode(&Val) -> Option<ProxyConfig>;            // Text ≤ 64 KiB of ProxyConfig JSON, else None

// building blocks (soft, legacy and hardening use them; the app normally does not)
endpoint::{proxy_url(&HostPort, ProxyKind) -> String /* socks5h://… | http://…, [v6] */, host_bare(&HostPort) -> String}
env::{NO_PROXY, plan /* + taken().no_proxy */, plan_with(&HostPort, ProxyKind, &Bypass), read, write,
     os_error(windows::core::Error) -> io::Error /* keeps "access denied" */}
git::{GitCli { pub exe: PathBuf, pub global_file: Option<PathBuf> }, GitCli::find() -> Option<GitCli>, plan}
block::{render, is_block, is_legacy_gradle_line, read, write, prune, read_lines, remove_lines, legacy_gradle_lines}
studio::{newest_install, settings_file, vmoptions_file, plan, read_option, write_option, prune}
user::ensure_session_user() -> Result<(), TweakError>  // E3: process user == session user, else OtherUser
legacy::{LegacySources { receipts_dir, gradle_props, studio_root } + current_user(),
         LegacyReport { adopted: usize, unresolved: usize, retry: bool, notice: Option<Msg> },
         unresolved(keys: &[LegacyKey], backend: &dyn Backend, src: &LegacySources) -> usize,
         import(journal: &Journal, backend: &dyn Backend, src: &LegacySources) -> LegacyReport,
         import_with_settings(journal: &Journal, backend: &dyn Backend, src: &LegacySources,
                              legacy: Option<&vpnte_core::legacy::LegacyDir>) -> LegacyReport}
```
- Every original value is read before anything is written (unreadable → nothing written); a refresh
  keeps the first baselines; rollback restores a value only while it still holds ours (a later user
  change is kept: `kept_user_value`); failed records stay journalled for the next rollback.
  When refreshing a previously applied system proxy or environment variable, the v1 intent
  may also contain `previousOwned`: the exact still-owned value read before this apply.
  It is temporary rollback evidence only, not a second live endpoint. A completed refresh
  clears it. Older rows without this field still load, and unrelated targets ignore it.
- Electron proxy receipts hold baselines, not active addresses. An exact, non-secret
  historical override can corroborate the old URL. Without one, the receipt plus three
  equal local proxy variables (or two and the exact old bypass list) is a conservative
  heuristic, not proof of process identity. Git alone cannot establish that cohort.
  Unknown settings stay untouched: only their names are saved as `legacyPending`.
  Rechecking them is read-only and never grants new rollback authority. A journal
  commit failure reports `retry = true`, `unresolved > 0` and `automation.tweaks.legacyNotRecorded`.
  In that case defer the hardening importer and overall migration marker until retry.
- Git's opt-in target reads exactly one NUL-delimited value per key (empty differs from
  absent). Multiple or non-reversible values abort this apply before any system write;
  no `--replace-all` or `--unset-all` can destroy an existing list.
- `Soft::apply` points the per-user system proxy at `addr` (WinINet default connection: `addr` as
  an HTTP proxy for every protocol, so it must be the engine's mixed inbound; loopback and local
  names direct; setup script and auto-detection off), writes `HTTP(S)_PROXY` / `ALL_PROXY` = the
  proxy URL of `kind` and `NO_PROXY` to `HKCU\Environment` (new processes only;
  `WM_SETTINGCHANGE` broadcast) and the selected dev targets, all in one journal apply (the
  system proxy's whole baseline is journalled before the write and restored exactly);
  proxy credentials are never written. A selected but missing tool is skipped (`not_detected`); an
  unreadable or malformed one fails the whole apply with nothing left half-applied. Errors:
  `automation.tweaks.unreadable` / `.writeFailed` / `.notVerified` {target}, `.otherUser`
  (Permission), journal store errors.
- «Не через прокси» (RU-2026 item 14 a-b): the app hands the user's list plus the routing's
  certain-direct names (`vpnte_engine::routing::bypass`) to `sysproxy::set_bypass` whenever
  they change; `Soft::apply` snapshots them for the session (after the local entries in
  `ProxyOverride`, after `NO_PROXY`'s loopback names), `applied` / `env::plan` use the taken
  list. Only a successful journal apply publishes that snapshot; an error keeps the last
  verified session's list. A change arriving during the write stays pending for the follower.
  The entries are part of the journalled values, so stop, the crash guardian and the logon
  restore roll them back with the rest. The NO_PROXY text is cut at 32 KiB.
- Lifecycle: `apply` on a Soft start / refresh; `rollback` on stop, before a Hard / Direct start,
  at shutdown and in startup recovery when the settings are not Soft (Soft → re-apply = re-verify).
  NOADMIN §2: "connected" in Soft needs `status().system_proxy == ProxyOwner::Ours` besides the
  engine accepting on the mixed port; `User` = never set or changed by someone since (rollback
  keeps it: `kept_user_value`), `Unreadable` = not checked. Kill switch `off` → `rollback` when
  the engine dies; `standard` → leave it applied until reconnect / stop (the app decides).
  Append `report.failure_msg()` to the stop result; show `report.kept_msg()` as info.
- Several processes (ks-b: the app, its crash watcher, the next start, installer helpers) may
  hold the same journal, each with its own copy. Every change (apply, rollback, adoption, the
  open-time clean-up) runs under the file lock `tweaks.lock` (waits up to 10 s, then goes on
  with a warning) on a copy read from disk under it; reads (`records`, `is_applied`, `status`)
  use the copy as of the last change or open. A record already back at its baseline is retired
  without a write, so a rollback another process already did changes nothing. `writer` is set
  by every change of the obligations (not by the clean-up); `Soft::rollback_left_by(w)` acts
  only while `writer == Some(w)`, so a crash watcher that wakes late never undoes the next
  start's session, and `Soft::rollback_orphaned` (the app's `--restore-proxy` at sign-in, RU-2026
  14c) only while the recorded writer no longer runs, so the session of an app started at the
  same sign-in is never undone. `rollback_left_by` takes an `after` hook that runs under the
  same lock (the crash watcher keeps the app's `RunOnce` value in step there). Open the journal with `hardening::admit` in every process: a narrower allow-list
  drops the browser records from the file.

## `hardening` — browser policies and location privacy (registry, journalled)
```rust
use vpnte_automation::hardening::{self, *};

pub fn admit(hive: RegHive, key: &str, name: &str, value: &Val) -> bool;   // the journal's RegAdmit

// system — where values are read / written (blocking)
pub trait System: Backend {                            // tweaks::Backend for Target::Reg
    fn dir_exists(&self, path: &Path) -> bool;
    fn elevated(&self) -> bool;
    fn check_user(&self) -> Result<(), TweakError>;    // E3 (tweaks::user)
}
#[derive(Debug, Clone, Default)] pub struct WinSystem;   // vpnte_winnet::registry
impl WinSystem { pub fn new() -> Self; pub fn under(root: impl Into<String>) -> Self; } // under = HKCU sandbox (tests)

// browser — HKLM policies of the verified Chromium browsers
pub const WEBRTC_POLICY: (&str, &str);   // ("WebRtcIPHandlingPolicy", "disable_non_proxied_udp")
pub const DOH_POLICY: (&str, &str);      // ("DnsOverHttpsMode", "off")
pub enum Browser { Chrome, Edge, Brave, Yandex, Chromium, Vivaldi, Opera, Firefox }   // serde kebab-case
impl Browser { pub const ALL: [Browser; 8]; pub fn name(self) -> &'static str; pub fn verified(self) -> bool; }
pub struct BrowserDirs { pub local: Option<PathBuf>, pub roaming: Option<PathBuf> }   // Default
impl BrowserDirs { pub fn current_user() -> Self; }
pub fn plan(browser: Browser) -> Vec<(Feature, Target, Val)>;   // empty for unverified browsers
pub enum BrowserState { NotInstalled, NotVerified, Off, Protected, Drifted, Unknown, Failed { reason: Msg } }
    // serde tag "state", kebab-case
pub struct BrowserEntry { pub browser: Browser, pub state: BrowserState }
pub struct BrowserReport { pub browsers: Vec<BrowserEntry>, pub restart_required: bool, pub success: bool,
                           pub message: Option<Msg>, pub notes: Vec<Msg> }
#[derive(Clone)] pub struct Browsers;
impl Browsers {
    pub fn new(journal: Arc<Journal>, sys: Arc<dyn System>, dirs: BrowserDirs) -> Self;
    pub async fn apply(&self) -> AppResult<BrowserReport>;      // needs elevation
    pub async fn rollback(&self) -> AppResult<BrowserReport>;   // needs elevation when something is journalled
    pub async fn status(&self) -> AppResult<BrowserReport>;     // read-only, unelevated
    pub fn is_applied(&self) -> bool;
    // blocking twins: apply_blocking() / rollback_blocking() -> AppResult<BrowserReport>, status_blocking() -> BrowserReport
}

// location — session-scoped Windows location privacy (per user, no elevation: NOADMIN §3)
pub const CONSENT: (RegHive, &str, &str);  // HKCU …\CapabilityAccessManager\ConsentStore\location, "Value"
pub const POLICY_KEY: &str;                // HKLM SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors
pub const POLICY_VALUES: [&str; 2];        // DisableLocation, DisableWindowsLocationProvider (read / rollback only)
pub fn plan() -> Vec<(Feature, Target, Val)>;   // consent Sz("Deny") only
pub struct LocationStatus { pub ours: TweakState, pub user_denied: Option<bool>, pub policy_disabled: Option<bool> }
impl LocationStatus { pub fn os_denied(&self) -> Option<bool>; }   // user_denied || policy_disabled
pub fn rollback_failure_msg(report: &RollbackReport) -> Option<Msg>;   // automation.hardening.location.rollbackFailed
#[derive(Clone)] pub struct Location;
impl Location {
    pub fn new(journal: Arc<Journal>, sys: Arc<dyn System>) -> Self;
    pub async fn apply(&self) -> AppResult<LocationStatus>;     // unelevated OK (+ E3 check)
    pub async fn rollback(&self) -> AppResult<RollbackReport>;  // HKLM policy records of the old version
                                                                // need elevation; unelevated: not tried, kept,
                                                                // not in `failed`
    // is_applied: the user's consent (plus the HKLM records only when elevated)
    pub async fn status(&self) -> AppResult<LocationStatus>;
    pub fn is_applied(&self) -> bool;
    // blocking twins: apply_blocking() -> AppResult<LocationStatus>, rollback_blocking() -> RollbackReport,
    // status_blocking() -> LocationStatus
}

// legacy — one-time adoption of the old app's browser / location leftovers (no system writes)
pub struct HardeningDoc { pub legacy_imported: bool, /* optional browser receipt */ }  // Document "hardening.json" v1 (marker)
pub struct LegacySources { pub browser_manifest: Option<PathBuf>, pub location_manifest: Option<PathBuf> }
impl LegacySources { pub fn new(legacy_dir: &Path) -> Self; }   // <old dir>\browser-hardening\…, %ProgramData%\VPN-Tunnel-Enforcer\…
pub struct LegacyReport { pub adopted: usize, pub notices: Vec<Msg>, pub retry: bool }
pub fn import(journal: &Journal, root: &Path, sys: &dyn System, src: &LegacySources) -> LegacyReport;
pub fn can_retire_browser(root: &Path, legacy_dir: &Path) -> bool; // read-only; never deletes files
```
- On a failed journal or marker write, defer the outer migration marker (retry). A pre-existing
  marker without a browser receipt never authorizes removal of a browser manifest. At a separate
  user-confirmed retirement, check can_retire_browser outside any journal lock: a present manifest
  must match the imported bytes and the named registry exports, with no pending browser obligations
  or browser-file backups. A missing browser manifest requires no browser receipt. Unrelated machine
  location backups are outside this directory. The old browser check established absence of a *value*,
  not ownership of a registry key. A missing proof is never permission to delete a policy.
- Browsers: Chrome / Edge / Brave / Yandex get `WebRtcIPHandlingPolicy` and `DnsOverHttpsMode` under
  `HKLM\SOFTWARE\Policies\…` (Yandex on both of its roots); Chromium, Vivaldi, Opera, Firefox are
  detected and reported `NotVerified` («Не проверено»), never touched. Each browser is one unit: a
  failure undoes that browser only (`Failed { reason }`). Policies take effect after a full browser
  restart (`restart_required`). Old values outside today's plan are rolled back on the next apply.
- Errors: unelevated browser apply / rollback → `Permission` `automation.hardening.needsAdmin`
  (before any write); location as another account → `Permission` `automation.tweaks.otherUser`;
  unreadable consent → `automation.hardening.location.unreadable` {hive: HKCU}; write / read-back
  failure → `.location.failed`; a current value of a type the allow-list cannot hold → `Conflict`
  `.location.foreignValue`. `{{target}}` in `automation.tweaks.*` messages is `Target::label()`:
  technical identifiers only (`HTTP_PROXY`, `http.proxy`, `gradle.properties`, `HKLM\…\Name`,
  `HKCU\…\Internet Settings` for the system proxy), the same in every language.
- Location is session-scoped: after a successful connect with `settings.location_privacy` →
  `apply()`; on disconnect, shutdown and startup recovery → `if is_applied() { rollback() }`, append
  `rollback_failure_msg(&report)` to the stop result. The setting is never rewritten from a result.
  Since review-automation (2026-11-12) apply writes only the user's consent (NOADMIN §3: per user,
  no administrator rights); the old machine policies are still admitted, read for the status and
  rolled back when journalled (old version / legacy import).

## `autopick` — the automatic server choice (RU research items 7 and 8, w7-autopick)
```rust
use vpnte_automation::autopick::*;

pub enum LaunchChoice { Off, LastUsed, LowestDelay }   // the user's (serde kebab-case)
pub enum LaunchPick { LastUsed, LowestDelay, Random /* provider only */ }
pub enum ProviderWord { Off, On(LaunchPick) }          // subscription-autoconnect (+ -type)
pub enum LaunchSource { User, Provider, Default }
pub struct AutoPickConfig { pub launch: Option<LaunchChoice> }   // Document "autopick.json" v1
pub fn launch_pick(choice, provider) -> Option<LaunchPick>;   // user > provider > off
pub fn launch_source(choice, provider) -> LaunchSource;
pub struct Candidate { pub id, pub group, pub name: String, pub alive: Option<bool>,
                       pub checked_at: Option<UnixMs>, pub latency_ms: Option<u32>,
                       pub udp: bool /* Hysteria2, TUIC, WireGuard, QUIC */,
                       pub ru_entry: bool /* host name or entry country the probes call Russian */,
                       pub whitelist: WhitelistFacts }
pub struct WhitelistFacts { pub marked: bool /* the user's mark */,
                            pub worked_on: Vec<Option<String>> /* network tags of the proofs */ }
impl WhitelistFacts { pub fn here(&self, tag: Option<&str>) -> bool; pub fn ready(&self) -> bool; }
pub struct Network { pub udp_blocked: bool, pub whitelist: bool, pub tag: Option<String>,
                     pub avoided: HashSet<String> }       // what the network memory knows (rank's input)
pub const WHITELIST_PROOF: u64;                         // 64 KiB: what a server must carry in whitelist mode
pub async fn network_tag() -> Option<String>;           // 16 hex digits of SHA-256 over the network identity
pub struct Checked { pub alive: bool, pub latency_ms: Option<u32> }
pub struct Counters { pub up: u64, pub down: u64, pub proxy_down: bool }   // VPN flows only + watchdog
pub enum Confirmation { Passed, Frozen, NoTraffic, Inconclusive, Deferred }  // the probes' classes
pub struct UserActs { pub seq: u64, pub stopped: bool }   // stopped = after Disconnect / Cancel
pub struct Allowed { pub reconnect: bool, pub switch: bool }   // the user's opt-outs, read now
pub enum NoRequest { LocalProxy, Refused(Msg) }      // why no server session can start
pub enum Exposure { Direct, Blocked, ProxyBlocked, Tunnel, ProxyTunnel, Unknown }  // live; msg()
pub enum Phase { Idle, Launching, Confirming, Refreshing, Trying, Waiting, GaveUp }
pub struct PickStatus { pub phase, pub server: Option<String>, pub round: u8,
                        pub retry_at: Option<UnixMs> }   // watch snapshot (no traffic claim in it)
impl PickStatus { pub fn headline(&self) -> Option<Msg>; pub fn exposure_line(&self, now: Exposure) -> Option<Msg>; }
pub fn rank<'a>(servers: &'a [Candidate], net: &Network, skip: impl Fn(&str) -> bool) -> Vec<&'a Candidate>;
pub fn next_to_warm<'a>(servers: &'a [Candidate], net: &Network, running: &str, now: UnixMs) -> Option<&'a Candidate>;
pub const WARM_TICK: Duration /* 5 min */; pub const WARM_COUNT: usize /* 3 */; pub const WARM_FRESH: Duration /* 30 min */;
// The warm-up (owner logs O-5): one check per WARM_TICK at most, only while someone is at the
// PC (input within 5 min: no check while locked, display off or away), none while the next
// WARM_COUNT candidates were checked within WARM_FRESH; each behind the handshake budget.
pub struct Detector;  impl Detector { pub fn push(&mut self, at: Instant, c: Counters) -> Suspicion }
pub trait PickHost: Send + Sync + 'static {            // the app (RPITIT)
    fn servers(&self) -> Vec<Candidate>;  fn last_used(&self) -> Option<String>;
    fn provider_word(&self, id: &str) -> Option<ProviderWord>;
    fn request(&self, id: &str) -> Result<ConnectRequest, NoRequest>;
    fn allowed(&self) -> Allowed;
    fn check(&self, id, cancel) -> impl Future<Output = Option<Checked>>;   // budgeted, recorded
    fn counters(&self) -> impl Future<Output = Option<Counters>>;
    fn confirm(&self, id, cancel) -> impl Future<Output = Confirmation>;   // 64 KiB via the session
    fn refresh(&self, id, cancel) -> impl Future<Output = Option<Vec<String>>>; // fresh / re-keyed ids
    fn slot(&self, id, max_wait, cancel) -> impl Future<Output = bool>;
    fn exposure(&self) -> Exposure;  fn user_acts(&self) -> watch::Receiver<UserActs>;
    fn report(&self, report: Report);                  // to the reactions
    fn network(&self) -> impl Future<Output = Option<String>>;   // network_tag() (p-net-aware)
    fn worked_under_whitelist(&self, id: &str, network: Option<String>);  // store the proof, never block
}
pub struct AutoPick<C: Coordinator, H: PickHost>;
impl<C, H> AutoPick<C, H> {
    pub fn new(coord, host, config: Arc<Store<AutoPickConfig>>, schedule: Option<watch::Receiver<SchedulerStatus>>) -> Self;
    pub fn with_verdicts(self, verdicts: Arc<Verdicts>) -> Self;   // rank by / learn into the network memory
    pub fn status(&self) -> watch::Receiver<PickStatus>;
    pub fn choice(&self) -> Option<LaunchChoice>;  pub fn set_choice(&self, c: LaunchChoice) -> AppResult<()>;
    pub fn launch_rule(&self) -> (Option<LaunchPick>, LaunchSource);  pub fn subscribe(&self) -> watch::Receiver<u64>;
    pub async fn launch(&self, cancel) -> Launched;    // one-shot: Skipped | UserFirst | Connected | Failed
    pub async fn run(&self, cancel);                   // the session watch + the warm-up
}
```
- **A failed exit proof is final for the retries** (p-follow3): a server whose start ended with
  `tunnel.runtime.exitSilent` or whose new session carried nothing (`Confirmation::NoTraffic`) is
  not dialled again by the rescue rounds of this app session, even with nothing else left; the
  user's own start on it (`Started { owner: Manual }`), a new key from its subscription's refresh or
  a network change gives it back.
- **The user always wins** (fix-autopick): every action of the user (Connect, Disconnect, Cancel,
  a server picked by hand, a changed setting) moves `UserActs.seq`, and every automatic path
  that saw another value ends at once (measurements, slot waits and pauses are cancelled, not
  only checked later). After a Disconnect or a Cancel (`stopped`) nothing automatic runs until
  the user connects again: no confirmation, no escalation, no episode, no warm-up. A fresh
  process starts with `stopped = false` (connect at launch is the one exception).
- **Launch** (after the scheduler's first pass, skipped while a schedule run holds it): user >
  provider of the last-used server's group > off; an explicit Off is stored and always wins; an
  install migrated from the old version starts off. Skipped when the user acted, a session / an
  operation / a kept block holds the lane, or `request` says `LocalProxy`; `Refused` (the TUN
  without the rights) = one `automation.autopick.launch.failed` notice with the reason, nothing
  measured or dialled. Lowest delay: of the best three by rank, a stored check younger than
  10 min counts as it is, the others are checked one after another until the user acts or the
  lane is taken. One connect as `Owner::Autopilot`; `Conflict` / `Cancelled` are quiet;
  `Permission` = the notice; another failure = an episode (below) when one may start, else the
  notice.
- **Stall** (server sessions only; 5 s samples of the VPN flows): upload >= 4 KiB with download
  <= 1 KiB over 30 s, or the watchdog's `proxy_down`, makes one `confirm` (no more than one per
  window; none while an operation runs). Passed = backoff 60 s doubling to 10 min; Inconclusive =
  next look after 130 s, never reported; Frozen / NoTraffic = one `report` (frozen / offline,
  switch server) for that run; still stalled on the same run 90 s later = an episode only with
  `Allowed.switch` and no user action since the report; either way the watch then leaves that
  run alone.
- **Warm-up**: every 2 min at most one `check` of the next 3 candidates (the running server's
  group first, then the others, by rank), the stalest one older than 10 min; never the running
  server; skipped while an episode runs or after the user's stop.
- **Episodes** (the retries). Triggers: the end of the run the watch tracks (`Stopped { Fault }`
  with that `runtime_id`, not owned by `Schedule`, not within 150 s of the user's own action),
  a failed launch, an escalated stall. Gates: fault and launch need `Allowed.reconnect`, a stall
  needs `Allowed.switch`; one episode per failed server per network (a `NetworkChanged` clears
  it); after a fault the lane must settle with nothing in it (a kept block is never replaced by
  an automatic connect; a coordinator restore or anyone's session wins). What queued during an
  episode (its own switches, their restores) is dropped afterwards. Rounds: `refresh` the failed
  server's subscription once; round 1 its fresh keys (its own new key first, <= 3) then the best
  of the other groups (<= 3); rounds 2..6 rank everything not dialled within 130 s (<= 3 each)
  after pauses of 30 s, 60 s, 120 s, 300 s, 600 s (a `NetworkChanged` ends a pause early).
  Without `Allowed.switch` only the failed server itself is dialled again. Each dial takes
  `slot` (<= 10 s) first: the episode's own session (or the stalled one) moves (`AdaptiveRetry`
  switch, or a protected `adaptive_restart` on the same server's new key), else a connect
  (`Autopilot`). A dial succeeds only when `confirm` through the new session passes;
  Frozen / NoTraffic = that dial failed; Inconclusive / Deferred = the episode ends quietly with
  the session kept. Ends quietly on the user's action, someone else's session, `Conflict` /
  `Cancelled` (also inside `SwitchError::Failed`) / `Permission`. Notices (`ConnectionError`),
  only at the end: `automation.autopick.rescue.recovered` {name} (Info; after a launch
  `.launch.connected` {name}), `.rescue.gaveUp` (Warn, body = what traffic does then). The
  status line says the step; the page adds `Exposure::msg()` of the live state in every step
  (`automation.autopick.exposure.{direct,blocked,proxyBlocked,tunnel,proxyTunnel,unknown}`).
- **Network-aware order** (RU re-check item 23, p-net-aware). Every rank (launch, rescue
  rounds, warm-up) reads the reactions' memory (`with_verdicts`): a server ruled out on this
  network (`Verdicts::avoided`) goes last; a server that carried `WHITELIST_PROOF` on this very
  network (its tag) goes first, also before the network check marked the whitelist again; on a
  whitelist then the user's mark or proof from another network, then a Russian entry, the rest
  after them; while UDP is cut TCP-based servers before UDP ones; then alive evidence, latency,
  store order. Without the memory the plain order holds. The tag is read once per network session
  and only when a candidate has proof from a known network.
- **Whitelist evidence.** While the memory says whitelist: 64 KiB received through the running
  server since the run's first sample in that mode, or a passed confirmation (the watch's false
  alarm, a rescue dial), is handed to `worked_under_whitelist(id, tag)`, once per server and
  network session (`NetworkChanged` or a lagged event stream starts over). No probe is added: the
  handshake budget is untouched.
- Test double: `coordinator::testing::FakeCoordinator` emits `Started` / `Stopped` as the app's
  coordinator does (a switch: `Started` only; a lost switch: `Stopped { Fault }` then the
  restore's `Started`; a disconnect: `Stopped { Requested(owner) }`; a replaced session: its
  `Stopped` first).

## Wiring in the app
```rust
use vpnte_automation::{adaptive::*, autopilot::*, hardening, rotation::*, scheduler::*, tweaks};

// --- once at start, after DataDirs, settings, logging and the app's coordinator (Arc<AppCoordinator>)
let journal = Arc::new(tweaks::Journal::open(&dirs.root, hardening::admit)); // NOT no_registry: that
notices.extend(journal.notice());                     // would drop (and delete) the hardening records
let soft = tweaks::Soft::new(journal.clone(), tweaks::SoftSystem::current_user());
let sys: Arc<dyn hardening::System> = Arc::new(hardening::WinSystem::new());
let browsers = hardening::Browsers::new(journal.clone(), sys.clone(), hardening::BrowserDirs::current_user());
let location = hardening::Location::new(journal.clone(), sys.clone());

// --- legacy import, before startup recovery; idempotent (own markers); on a blocking thread
let t = tweaks::legacy::import(&journal, &tweaks::SoftSystem::current_user(),
                               &tweaks::legacy::LegacySources::current_user());       // first
if t.retry { return; } // do not publish a global migration marker
let h = hardening::legacy::import(&journal, &dirs.root, &*sys,
                                  &hardening::legacy::LegacySources::new(&dirs.legacy_electron)); // second
notices.extend(t.notice); notices.extend(h.notices);
if h.retry { return; } // do not publish a global migration marker
let schedules = Arc::new(Store::<Schedules>::open(&dirs.root));
let rotation_cfg = Arc::new(Store::<RotationConfig>::open(&dirs.root));
if let Some(old) = open("scheduler") {                // core::legacy opened document (app's import)
    let (doc, warnings) = Schedules::from_legacy(&old); schedules.replace(doc)?; report.extend(warnings);
}
if let Some(old) = open("profile-rotation") { rotation_cfg.replace(RotationConfig::from_legacy(&old))?; }

// --- tasks, after startup recovery; the scheduler before the AutoPilot launch run
let scheduler = Arc::new(Scheduler::new(schedules, coord.clone()));
tokio::spawn({ let (s, c) = (scheduler.clone(), cancel.clone()); async move { s.run(c).await } });
let reactions = Arc::new(Reactions::new(coord.clone(), reaction_host, settings.clone())); // ReactionHost
tokio::spawn({ let (r, c) = (reactions.clone(), cancel.clone()); async move { r.run(c).await } });
let rotation = Arc::new(Rotation::new(rotation_cfg, coord.clone(), profiles.clone()) // profiles: RotationProfiles
    .with_verdicts(reactions.verdicts()));
tokio::spawn({ let (r, c) = (rotation.clone(), cancel.clone()); async move { r.run(c).await } });
let adaptive = Arc::new(Adaptive::new(coord.clone(), host, settings.clone(),           // host: AdaptiveHost
    Arc::new(Store::<AdaptiveDoc>::open(&dirs.root))).with_verdicts(reactions.verdicts()));
tokio::spawn({ let (a, c) = (adaptive.clone(), cancel.clone()); async move { a.run(c).await } });
let pilot = AutoPilot::new(coord.clone(), env, settings.clone(), Some(scheduler.status())); // env: AutoPilotEnv
if let Some(result) = pilot.run(AutoPilotTrigger::AppLaunch).await { /* badge, log lines, one toast */ }

// --- hooks inside the app's connect / restart / stop paths
let begun = adaptive.begin(kind, profile_view).await;  // before every start; start in begun.mode
// start error → adaptive.start_failed(begun.ticket, Some(err.user_msg())); cancelled → (begun.ticket, None)
// settings / crash restart → start with adaptive.restart_mode(session.mode)
// Soft start / refresh → soft.apply(ep.addr, ep.kind, dev_targets).await?   (dev_targets: the app's setting)
// stop, Hard / Direct start, shutdown, recovery (settings not Soft) → soft.rollback().await
// connected + settings.location_privacy → location.apply().await; stop / shutdown / recovery →
//   if location.is_applied() { location.rollback().await }
// winnet PowerEvent::Resumed | SessionUnlocked → scheduler.wake(Wake::Resume); config import → wake(Edited)
// every finished server check (key_health::check_profile_verdict / check_many_verdicts, live check):
//   reactions.report(Report { profile_id, verdict, reaction })  (map the probes' Classification by wire name)
// shutdown: cancel.cancel() (tasks return; nothing is rolled back by them)
```

How `vpnte-app` does it (w3-automation, `crates/app/src/svc_auto/`; review fixes: fix-automation):
`svc_tunnel::build` builds the `AppCoordinator` over the lifecycle (owner rules on top of the lane;
every start — the user's too — goes through it, so `Adaptive::begin` picks the mode, and a failed
start ends only its own `Begun::ticket`). A switch that lost the tunnel restores the previous
server only after `Lifecycle::idle()` (the lane's own recovery stop holds the lane when the switch
answers; bounded at 30 s). `ServerHost` implements `RotationProfiles`, `AdaptiveHost` (the probe
through the session's own exit, never without a handshake-budget slot for a list server;
`abandon` = a stop with `keep_protection`, so a kill switch that is on keeps blocking) and
`ReactionHost` (fingerprint overrides applied by the tunnel's profile source); `PilotEnv`; the
runtime `Failover` (next live sibling of the same group, never one ruled out on this network,
never a server that crashed out of a session within the last 130 s; its round starts from the
server that runs, which the lifecycle names after a failover). A forwarder maps the lane's
session events to `LifecycleEvent`s: the row of a session another run replaces at once
(`SessionEvent::Ended { continues: true }`: a switch that took, a failover) emits only that run's
`Started`; any other end is `Stopped` (a switch that lost the tunnel too: a fault unless the
coordinator asked); plus engine faults and `NetworkChanged` (winnet's watch plus a changed
physical identity). Location privacy follows the session events under one lock shared with the
Settings toggle, which decides from the lane's session (applied on `Up` with the setting on,
rolled back on `Ended`, at shutdown and in start-up recovery; a rollback failure is a Warn
notice). The tasks start after the start-up recovery; the verdict feed waits for room in the
reactions' inbox (`Reactions::deliver`) and marks a verdict seen only once delivered; at start it
replays only refused keys ≤ 24 h old (a stored verdict has no network: a ban, freeze or UDP cut
of another network must not rule servers out); new `Servers` verdicts and live checks (handshake
ok → healthy, auth → key-rejected, Hysteria2 UDP cut → udp-blocked) follow as they come.
The automatic server choice (w7-autopick, `crates/app/src/svc_auto/pick/`): root calls
`svc_auto::spawn_autopick(&backend, &automation)` once the tunnel is stored (its host needs the
tunnel's probe context, traffic counters and lane snapshot); it is built `with_verdicts(reactions
.verdicts())` and `AutoHost` fills `Candidate.{udp, ru_entry, whitelist}` from the row (transport,
`is_ru_hostname` or a Russian display country, `ServerRow::whitelist`), answers `network()` with
`network_tag()` and stores proofs with `Servers::record_whitelist` (p-net-aware); `AutoHost` checks with
`key_health::check_profile_verdict` (recorded in the list, so the feed teaches the reactions),
confirms with a 64 KiB download through the session's exit behind `BudgetGate` (TUN-bound IPv4,
or SOCKS5 to the mixed port; raw bytes counted below the inner TLS, verified against the Windows
trust store), samples the VPN flows of the Clash API (`proxy-out` only), records a stall verdict
in the list (the feed delivers it; straight to `Reactions::report` when it cannot be stored),
refreshes as `Owner::Schedule` (never pre-empts the user's refresh), refuses a TUN request up
front without TUN capture, reads `Allowed` from `auto_restart_on_crash` and
`adaptive_bypass && adaptive_bypass_server_fallback`, and takes the user's actions from
`AppCoordinator::user_acted(UserAct::{Connect, Stop, Pick, Change})` (window / tray connects,
`TunnelOps::{disconnect, cancel, switch_server, apply_settings_change, set_kill_switch_level,
set_protection_toggles}`, the launch choice). The
start page shows `PickStatus` as one strip with `svc_auto::traffic_exposure` of the live state;
Settings shows the launch choice the user made (none while unchosen) and what applies.

## Events, snapshots and texts the app / UI handles
- `Coordinator::notify(category, Notice)`: `ScheduleTriggered` (scheduler start / stop),
  `ProfileRotation` (rotation success), `ConnectionError` (schedule connect failure, rotation
  failures, adaptive terminal failure, check-verdict reactions). Titles and bodies are `Msg`s of
  this crate or the reason the coordinator returned.
- Watch snapshots: `Scheduler::status()` → `SchedulerStatus` (next boundary, retry, suppressed),
  `Adaptive::status()` → `AdaptiveStatus` (`message` = `automation.adaptive.status.*`, `reason` =
  `automation.adaptive.reason.*` or a tunnel reason), `Rotation::subscribe()` → generation (re-read
  `config()` for the countdown). Results: `AutoPilotResult`, `RotationOutcome::message()`,
  `SoftReport`, `BrowserReport`, `LocationStatus`, `RollbackReport::{failure_msg, kept_msg}`.
- UI-only keys (labels the backend never emits): `automation.hardening.browser.state.*` (one per
  `BrowserState`), `automation.tweaks.target.*.{name,warning}` (also via `feature_name` /
  `feature_warning`). The "not checked" states are `TweakState::Unknown`, `BrowserState::Unknown` /
  `NotVerified`, `LocationStatus` fields `None`: show them as «Не проверено», never as protected.

## Not implemented / not verified
- Not run here: anything elevated (real HKLM writes: CI runs `cargo test -p vpnte-automation --
  --ignored elevated_` on an elevated runner, the one sandboxed HKLM test
  `elevated_machine_hive_write_and_prune`); the real `Coordinator`, `RotationProfiles`,
  `AdaptiveHost`, `AutoPilotEnv`, `ReactionHost` (the app's; only test fakes exercise the contracts);
  check-verdict reactions against real banned / frozen / UDP-cut servers and a real REALITY
  fingerprint rejection; browsers obeying the policies; Windows honouring the location consent; a
  real Android Studio layout; the E3 other-user path; the `ResolveIpNetEntry2` (active ARP) path of
  the identity reader.
- Privilege model (NOADMIN §0, no helper service in this phase): browser policies need an elevated
  process (`Permission` otherwise, shown as unavailable); location privacy is per user and needs
  none.
- Not in this crate: persistence of the Soft dev-target list (`DevTargets`; `Settings` has no field
  for it), `WM_TIMECHANGE` (winnet has no event; the 60 s re-check covers clock changes), the old
  adaptive-learning import and install-secret migration (dropped), Chromium `Preferences` / Firefox
  `user.js` editing (replaced by the `legacy.browserFiles` notice), process-environment mirroring of
  the proxy variables, NLA network names (the gateway MAC is used instead). Planned WP-12 features
  are not implemented.
